//! High-level orchestration for ZX Engine foundation capabilities.

mod config;
mod metadata;
mod workspace;

pub use config::{LogLevel, WorkspaceConfig};
pub use metadata::{MetadataManifest, MetadataState};
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
pub use workspace::WorkspaceSession;
pub use zx_edit::{ByteEdit, EditEngine, EditOperation, EditResult, FileMutationResult};
pub use zx_index::{
    ChangeKind, FileRecord, IndexHealth, IndexInventory, InventoryBucket, ProjectIndex, ScanReport,
};
use zx_project::{discover, inspect_exact};
pub use zx_search::{
    ContextResponse, SearchEngine, SearchFilters, SearchMatch, SearchMode, SearchRequest,
    SearchResponse, SearchScope, SearchSkip, SearchSkipReason, SearchStatistics,
};
pub use zx_transaction::{
    FailureInjection, FailurePoint, RecoveryReport, Transaction, TransactionEngine,
    TransactionMetrics, TransactionOperation, TransactionResult,
};
pub use zx_types::FileKind;
use zx_types::{ErrorCode, Recoverability, ZxError, ZxResult};
pub use zx_verify::{ExpectedFileState, VerificationEngine, VerificationReport};

#[derive(Clone, Copy, Debug, Default)]
pub struct EngineCapabilities {
    pub safe_read: bool,
    pub project_discovery: bool,
    pub metadata_persistence: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ZXEngineConfig {
    pub workspace_defaults: WorkspaceConfig,
}

#[derive(Debug)]
pub struct ZXEngine {
    config: ZXEngineConfig,
    closed: AtomicBool,
}

impl ZXEngine {
    #[must_use]
    pub fn new(config: ZXEngineConfig) -> Self {
        Self {
            config,
            closed: AtomicBool::new(false),
        }
    }

    #[must_use]
    pub const fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            safe_read: true,
            project_discovery: true,
            metadata_persistence: true,
        }
    }

    /// Discovers a project and opens a contained workspace session.
    ///
    /// # Errors
    ///
    /// Returns lifecycle, project discovery, path validation, metadata, or filesystem errors.
    pub fn open_workspace(&self, start: impl AsRef<Path>) -> ZxResult<WorkspaceSession> {
        self.ensure_open()?;
        let project = discover(start)?;
        WorkspaceSession::open(project, self.config.workspace_defaults.clone())
    }

    /// Opens exactly the authorized directory without inheriting project
    /// metadata from an ancestor.
    ///
    /// # Errors
    ///
    /// Returns lifecycle, exact-root validation, metadata, or filesystem errors.
    pub fn open_workspace_exact(&self, root: impl AsRef<Path>) -> ZxResult<WorkspaceSession> {
        self.ensure_open()?;
        WorkspaceSession::open(inspect_exact(root)?, self.config.workspace_defaults.clone())
    }

    /// Discovers, validates, and initializes the workspace metadata foundation.
    ///
    /// # Errors
    ///
    /// Returns lifecycle, project discovery, configuration, security, metadata,
    /// or filesystem errors. Existing valid metadata is preserved.
    pub fn init_workspace(&self, start: impl AsRef<Path>) -> ZxResult<WorkspaceSession> {
        let mut session = self.open_workspace(start)?;
        session.initialize_metadata()?;
        Ok(session)
    }

    /// Closes the engine. Existing sessions remain independently closable, but
    /// no new sessions can be opened afterward.
    pub fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn ensure_open(&self) -> ZxResult<()> {
        if self.closed.load(Ordering::Acquire) {
            Err(ZxError::new(
                ErrorCode::InvalidOperation,
                "engine is closed",
                Recoverability::Fatal,
            ))
        } else {
            Ok(())
        }
    }
}

impl Default for ZXEngine {
    fn default() -> Self {
        Self::new(ZXEngineConfig::default())
    }
}
