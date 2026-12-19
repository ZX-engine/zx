use crate::{MetadataManifest, MetadataState, WorkspaceConfig};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use zx_edit::EditEngine;
use zx_fs::{FileContent, PreparedFileMutation, WorkspaceFs};
use zx_index::{IndexHealth, IndexInventory, IndexOptions, ProjectIndex, ScanReport};
use zx_project::{IgnoreRules, ProjectInfo};
use zx_search::SearchEngine;
use zx_transaction::TransactionEngine;
use zx_types::{ContentHash, ErrorCode, Recoverability, WorkspaceId, ZxError, ZxResult};

#[derive(Debug)]
pub struct WorkspaceSession {
    id: WorkspaceId,
    workspace_root: PathBuf,
    project: ProjectInfo,
    metadata_root: PathBuf,
    configuration: WorkspaceConfig,
    metadata_state: MetadataState,
    filesystem: Arc<WorkspaceFs>,
    closed: bool,
}

impl WorkspaceSession {
    pub(crate) fn open(project: ProjectInfo, defaults: WorkspaceConfig) -> ZxResult<Self> {
        defaults.validate()?;
        let workspace_root = project.root.clone();
        let filesystem = Arc::new(WorkspaceFs::open(&workspace_root)?);
        let metadata_root = workspace_root.join(".zx");
        let (metadata_state, configuration) = load_metadata(&filesystem, &workspace_root, defaults);
        let id = match &metadata_state {
            MetadataState::Valid(manifest) => manifest.workspace_id,
            _ => WorkspaceId::new(),
        };
        Ok(Self {
            id,
            workspace_root,
            project,
            metadata_root,
            configuration,
            metadata_state,
            filesystem,
            closed: false,
        })
    }

    #[must_use]
    pub const fn id(&self) -> WorkspaceId {
        self.id
    }
    #[must_use]
    pub const fn project(&self) -> &ProjectInfo {
        &self.project
    }
    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }
    #[must_use]
    pub fn project_root(&self) -> &Path {
        &self.project.root
    }
    #[must_use]
    pub fn metadata_root(&self) -> &Path {
        &self.metadata_root
    }
    #[must_use]
    pub const fn configuration(&self) -> &WorkspaceConfig {
        &self.configuration
    }
    #[must_use]
    pub const fn metadata_state(&self) -> &MetadataState {
        &self.metadata_state
    }
    #[must_use]
    pub fn ignore_rules(&self) -> IgnoreRules {
        IgnoreRules::new(self.configuration.ignore_rules.clone())
            .with_hidden(self.configuration.include_hidden)
    }

    /// Returns the active platform capability-boundary strategy.
    #[must_use]
    pub fn filesystem_security_model(&self) -> &'static str {
        self.filesystem.security_model()
    }

    /// Initializes deterministic project metadata or validates existing metadata.
    ///
    /// # Errors
    ///
    /// Returns configuration, security, persistence, or existing-corruption errors.
    pub fn initialize_metadata(&mut self) -> ZxResult<()> {
        self.ensure_open()?;
        if let MetadataState::Invalid(reason) = &self.metadata_state {
            return Err(ZxError::new(
                ErrorCode::InvalidConfiguration,
                reason.clone(),
                Recoverability::Repair,
            ));
        }
        if matches!(self.metadata_state, MetadataState::Valid(_)) {
            return Ok(());
        }
        self.configuration.validate()?;
        self.filesystem.ensure_directory(".zx")?;
        let config_bytes = self.configuration.encode();
        let config_hash = ContentHash::digest(&config_bytes);
        match self
            .filesystem
            .write_new_atomic(".zx/config.zxc", &config_bytes)
        {
            Ok(()) => {}
            Err(error) if error.code == ErrorCode::DestinationExists => {
                let existing = self.filesystem.read(".zx/config.zxc")?;
                self.configuration = WorkspaceConfig::decode(&existing.bytes)?;
                if ContentHash::digest(&existing.bytes) != config_hash {
                    return Err(ZxError::new(
                        ErrorCode::InvalidConfiguration,
                        "existing configuration differs from initialization defaults",
                        Recoverability::Repair,
                    ));
                }
            }
            Err(error) => return Err(error),
        }
        let manifest = MetadataManifest::new(&self.workspace_root, config_hash);
        match self
            .filesystem
            .write_new_atomic(".zx/manifest.zxm", &manifest.encode())
        {
            Ok(()) => {}
            Err(error) if error.code == ErrorCode::DestinationExists => {
                let existing = self.filesystem.read(".zx/manifest.zxm")?;
                let existing = MetadataManifest::decode(&existing.bytes, &self.workspace_root)?;
                if existing.config_hash != config_hash {
                    return Err(ZxError::new(
                        ErrorCode::InvalidConfiguration,
                        "manifest configuration hash mismatch",
                        Recoverability::Repair,
                    ));
                }
                self.id = existing.workspace_id;
                self.metadata_state = MetadataState::Valid(existing);
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        self.id = manifest.workspace_id;
        self.metadata_state = MetadataState::Valid(manifest);
        Ok(())
    }

    /// Reads one existing regular file contained by this workspace.
    ///
    /// # Errors
    ///
    /// Returns lifecycle, path containment, target type, file-size, or filesystem errors.
    pub fn read(&self, relative: impl AsRef<Path>) -> ZxResult<FileContent> {
        self.ensure_open()?;
        let metadata = self.filesystem.metadata(&relative)?;
        if metadata.size > self.configuration.max_file_bytes {
            return Err(ZxError::new(
                ErrorCode::InvalidOperation,
                "file exceeds configured read limit",
                Recoverability::Replan,
            ));
        }
        self.filesystem.read(relative)
    }

    /// Opens the persistent project index over this session's filesystem capability.
    ///
    /// # Errors
    ///
    /// Returns lifecycle, uninitialized-metadata, corruption-state loading, or I/O errors.
    pub fn open_index(&self) -> ZxResult<ProjectIndex> {
        self.ensure_open()?;
        if !matches!(self.metadata_state, MetadataState::Valid(_)) {
            return Err(ZxError::new(
                ErrorCode::InvalidOperation,
                "workspace metadata must be initialized before indexing",
                Recoverability::Repair,
            ));
        }
        ProjectIndex::open(
            Arc::clone(&self.filesystem),
            self.ignore_rules(),
            IndexOptions {
                max_file_bytes: self.configuration.max_file_bytes,
            },
        )
    }

    /// Runs an incremental scan using the persisted index generation.
    ///
    /// # Errors
    ///
    /// Returns the errors from [`Self::open_index`] or the secure index scan.
    pub fn scan_index(&self) -> ZxResult<ScanReport> {
        self.open_index()?.scan()
    }

    /// Reconstructs the index without trusting prior records.
    ///
    /// # Errors
    ///
    /// Returns the errors from [`Self::open_index`] or the secure rebuild.
    pub fn rebuild_index(&self) -> ZxResult<ScanReport> {
        self.open_index()?.rebuild()
    }

    /// Reports persistent index state without scanning source contents.
    ///
    /// # Errors
    ///
    /// Returns lifecycle, initialization, or capability filesystem errors.
    pub fn index_health(&self) -> ZxResult<IndexHealth> {
        Ok(self.open_index()?.health())
    }

    /// Builds the opt-in `IGNORE-INVENTORY` report: a metadata-only walk that
    /// quantifies included versus excluded bytes and names the largest
    /// indexable files, without scanning contents or mutating index state.
    ///
    /// # Errors
    ///
    /// Returns the errors from [`Self::open_index`] or capability enumeration.
    pub fn inventory_index(&self, largest: usize) -> ZxResult<IndexInventory> {
        self.open_index()?.inventory(largest)
    }

    /// Replaces persistent workspace configuration with a manifest-consistent
    /// rewrite that preserves workspace identity.
    ///
    /// Both `.zx/config.zxc` and `.zx/manifest.zxm` are prepared together
    /// (their current contents are hash- and identity-verified) and then
    /// committed in that order, so the observed failure window is minimal. A
    /// crash between the two commits leaves one stale file: the next invocation
    /// recovers through the identity-derived replacement path, and opening the
    /// workspace reports the mismatch as `InvalidConfiguration` until then.
    /// The in-memory session adopts the successor configuration only after both
    /// commits succeed.
    ///
    /// # Errors
    ///
    /// Returns validation errors before any mutation, and structured
    /// filesystem, stale-state, or recovery errors during the staged rewrite.
    pub fn replace_workspace_configuration(
        &mut self,
        configuration: WorkspaceConfig,
    ) -> ZxResult<WorkspaceConfig> {
        self.ensure_open()?;
        configuration.validate()?;
        let successor = match &self.metadata_state {
            MetadataState::Valid(manifest) => {
                let mut manifest = manifest.clone();
                manifest.config_hash = ContentHash::digest(&configuration.encode());
                manifest
            }
            _ => {
                return Err(ZxError::new(
                    ErrorCode::InvalidConfiguration,
                    "workspace metadata is not initialized",
                    Recoverability::Repair,
                ));
            }
        };
        let config_bytes = configuration.encode();
        let successor_bytes = successor.encode();
        let config_prepared = prepared_metadata_mutation(&self.filesystem, ".zx/config.zxc")?;
        let manifest_prepared = prepared_metadata_mutation(&self.filesystem, ".zx/manifest.zxm")?;
        WorkspaceFs::commit_prepared_file_mutation(config_prepared, &config_bytes)?;
        WorkspaceFs::commit_prepared_file_mutation(manifest_prepared, &successor_bytes)?;
        self.configuration = configuration;
        self.metadata_state = MetadataState::Valid(successor);
        Ok(self.configuration.clone())
    }

    /// Opens deterministic search over the current persistent index generation.
    ///
    /// # Errors
    ///
    /// Returns lifecycle, initialization, index loading, or capability errors.
    pub fn open_search(&self) -> ZxResult<SearchEngine> {
        Ok(SearchEngine::new(Arc::new(self.open_index()?)))
    }

    /// Opens the exact byte editing service over this workspace capability and index.
    ///
    /// # Errors
    ///
    /// Returns lifecycle, initialization, index loading, or capability errors.
    pub fn open_editor(&self) -> ZxResult<EditEngine> {
        Ok(EditEngine::new(Arc::new(self.open_index()?)))
    }

    /// Opens durable multi-file transaction and recovery services.
    ///
    /// # Errors
    ///
    /// Returns lifecycle, initialization, index loading, or capability errors.
    pub fn open_transactions(&self) -> ZxResult<TransactionEngine> {
        Ok(TransactionEngine::new(Arc::new(self.open_index()?)))
    }

    /// Closes the session. This is idempotent and performs no source mutation.
    pub fn close(&mut self) {
        self.closed = true;
    }

    fn ensure_open(&self) -> ZxResult<()> {
        if self.closed {
            Err(ZxError::new(
                ErrorCode::InvalidOperation,
                "workspace session is closed",
                Recoverability::Fatal,
            ))
        } else {
            Ok(())
        }
    }
}

fn load_metadata(
    filesystem: &WorkspaceFs,
    root: &Path,
    defaults: WorkspaceConfig,
) -> (MetadataState, WorkspaceConfig) {
    let manifest_bytes = match filesystem.read(".zx/manifest.zxm") {
        Ok(content) => Some(content.bytes),
        Err(error)
            if matches!(
                error.code,
                ErrorCode::TargetNotFound | ErrorCode::FileDisappeared
            ) =>
        {
            None
        }
        Err(error) => return (MetadataState::Invalid(error.to_string()), defaults),
    };
    let config_bytes = match filesystem.read(".zx/config.zxc") {
        Ok(content) => Some(content.bytes),
        Err(error)
            if matches!(
                error.code,
                ErrorCode::TargetNotFound | ErrorCode::FileDisappeared
            ) =>
        {
            None
        }
        Err(error) => return (MetadataState::Invalid(error.to_string()), defaults),
    };
    let (manifest_bytes, config_bytes) = match (manifest_bytes, config_bytes) {
        (Some(manifest_bytes), Some(config_bytes)) => (manifest_bytes, config_bytes),
        pair => {
            return match pair {
                (None, None) => (MetadataState::Missing, defaults),
                (None, Some(bytes)) => match WorkspaceConfig::decode(&bytes) {
                    Ok(config) => (MetadataState::Missing, config),
                    Err(error) => (MetadataState::Invalid(error.to_string()), defaults),
                },
                (Some(_), None) => (
                    MetadataState::Invalid("manifest exists without configuration".into()),
                    defaults,
                ),
                (Some(_), Some(_)) => unreachable!("handled above"),
            };
        }
    };
    let config = match WorkspaceConfig::decode(&config_bytes) {
        Ok(config) => config,
        Err(error) => return (MetadataState::Invalid(error.to_string()), defaults),
    };
    match MetadataManifest::decode(&manifest_bytes, root) {
        Ok(manifest) if manifest.config_hash == ContentHash::digest(&config_bytes) => {
            (MetadataState::Valid(manifest), config)
        }
        Ok(_) => (
            MetadataState::Invalid("manifest configuration hash mismatch".into()),
            defaults,
        ),
        Err(error) => (MetadataState::Invalid(error.to_string()), defaults),
    }
}

/// Verifies an existing metadata file and prepares its transactional
/// replacement without emitting bytes yet.
fn prepared_metadata_mutation(
    filesystem: &WorkspaceFs,
    relative: &str,
) -> ZxResult<PreparedFileMutation> {
    let existing = filesystem.read(relative)?;
    let metadata = filesystem.metadata_relative(relative)?;
    let identity = metadata.filesystem_identity.ok_or_else(|| {
        ZxError::new(
            ErrorCode::RecoveryRequired,
            format!("{relative} has no stable filesystem identity"),
            Recoverability::Repair,
        )
    })?;
    filesystem.prepare_file_mutation(relative, existing.hash, identity)
}
