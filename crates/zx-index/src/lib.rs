//! Deterministic, capability-contained project file indexing.

mod codec;
mod inventory;
mod model;
mod semantic;

pub use inventory::{
    IndexInventory, InventoryBucket, InventoryGroup, InventoryLargest, build_inventory,
};
pub use model::{
    BlockRecord, ChangeKind, FileRecord, IndexChange, IndexHealth, IndexOptions, IndexSnapshot,
    ScanReport, SharedSnapshot, TrigramPostings,
};
pub use semantic::{
    SemanticCallEdge, SemanticDependencyRecord, SemanticFileFingerprint, SemanticFingerprintInputs,
    SemanticImportRecord, SemanticIndexHealth, SemanticIndexSnapshot, SemanticIndexStore,
    SemanticInvalidationCause, SemanticLocation, SemanticReferenceRecord, SemanticSymbolRecord,
    plan_semantic_invalidation, stable_symbol_id,
};

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};
use zx_fs::{FileMetadata, FileSystemIdentity, WorkspaceFs};
use zx_project::{IgnoreRules, PathDisposition};
use zx_types::{
    BlockId, ContentHash, ContentHasher, Deadline, EncodingKind, ErrorCode, FileId, FileKind,
    LanguageKind, ModifiedState, Recoverability, TextKind, ZxError, ZxResult,
};

const INDEX_DIRECTORY: &str = ".zx/index";
const STREAM_BUFFER_BYTES: usize = 64 * 1024;
const BLOCK_MIN_BYTES: usize = 2 * 1024;
const BLOCK_MAX_BYTES: usize = 16 * 1024;
const BLOCK_MAX_LINES: usize = 64;

/// INDEX-GENERATIONS: keep this many newest generation artifacts after every
/// successful publication. The newest file is the publication record; the two
/// older survivors are an operator rollback window and give concurrent
/// readers time to finish any decode they had already selected. Everything
/// below the window is reconstructible cache data whose only effect is
/// unbounded `.zx/index` growth, so it is garbage-collected.
pub const MIN_GENERATIONS_RETAINED: u64 = 3;

// Instrumentation: nanoseconds of the last refresh_from_disk plus 1 when the
// outcome was the validated skip path — used by the warm_scan_cost example.
static LAST_REFRESH: AtomicU64 = AtomicU64::new(0);
static LAST_REFRESH_SKIP: AtomicU64 = AtomicU64::new(0);

/// Measurement accessor: `(refresh nanoseconds, skip flag)` of the most recent
/// `refresh_from_disk` call (startup-duplicate-scan phase instrumentation).
#[must_use]
pub fn debug_last_refresh() -> (u64, u64) {
    (
        LAST_REFRESH.load(Ordering::Relaxed),
        LAST_REFRESH_SKIP.load(Ordering::Relaxed),
    )
}

/// A concurrency-safe index service. Readers retain immutable snapshots while
/// one serialized writer constructs and publishes a successor generation.
#[derive(Debug)]
pub struct ProjectIndex {
    filesystem: Arc<WorkspaceFs>,
    ignore_rules: IgnoreRules,
    options: IndexOptions,
    snapshot: RwLock<SharedSnapshot>,
    health: RwLock<IndexHealth>,
    writer: Mutex<()>,
    maximum_generation: Mutex<u64>,
    /// STARTUP-DUPLICATE-SCAN: encoded byte length of the generation file this
    /// instance last loaded or published, keyed by its generation number.
    generation_footprint: Mutex<Option<(u64, u64)>>,
    /// STARTUP-DUPLICATE-SCAN instrumentation: warm scans that validated the
    /// on-disk generation without decoding it, and scans that required a full
    /// generation decode.
    stat_generation_decode_skips: AtomicU64,
    stat_generation_decodes: AtomicU64,
}

/// A transaction's required logical identity at one final path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciledFile {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub content_hash: ContentHash,
}

/// A transaction's verified prior identity that must be absent after commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemovedFile {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub content_hash: ContentHash,
}

impl ProjectIndex {
    /// Loads the newest immutable index generation, if one exists.
    ///
    /// Corruption is retained as explicit health state so callers can report it
    /// and invoke [`Self::rebuild`] without losing diagnostic information.
    ///
    /// # Errors
    ///
    /// Returns capability/filesystem errors while enumerating index metadata.
    pub fn open(
        filesystem: Arc<WorkspaceFs>,
        ignore_rules: IgnoreRules,
        options: IndexOptions,
    ) -> ZxResult<Self> {
        options.validate()?;
        let (snapshot, health, maximum_generation, footprint) = load_latest(&filesystem)?;
        Ok(Self {
            filesystem,
            ignore_rules,
            options,
            snapshot: RwLock::new(Arc::new(snapshot)),
            health: RwLock::new(health),
            writer: Mutex::new(()),
            maximum_generation: Mutex::new(maximum_generation),
            generation_footprint: Mutex::new(footprint.map(|size| (maximum_generation, size))),
            stat_generation_decode_skips: AtomicU64::new(0),
            stat_generation_decodes: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn snapshot(&self) -> SharedSnapshot {
        self.snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn health(&self) -> IndexHealth {
        self.health
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// True when a usable published generation is loaded.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        matches!(
            self.health(),
            IndexHealth::Ready { .. } | IndexHealth::Recovered { .. }
        )
    }

    /// True when the workspace's current file membership matches the snapshot.
    ///
    /// This walks directory entries only (no file contents and no per-file
    /// metadata), so a caller can cheaply detect additions, deletions, and
    /// renames before trusting indexed search results. Content changes are not
    /// detected here; the search path already rejects those as stale when it
    /// verifies the file hash.
    ///
    /// # Errors
    ///
    /// Returns containment, path-encoding, or filesystem errors from the walk.
    pub fn membership_is_current(&self) -> ZxResult<bool> {
        let discovered = discover_membership(&self.filesystem, &self.ignore_rules)?;
        let snapshot = self.snapshot();
        let mut current = BTreeSet::new();
        for record in snapshot.files() {
            current.insert(record.relative_path.clone());
        }
        Ok(discovered == current)
    }

    /// Returns the same capability-bound filesystem used by this index.
    #[must_use]
    pub fn filesystem(&self) -> Arc<WorkspaceFs> {
        Arc::clone(&self.filesystem)
    }

    /// D2 postings fresh gate: whether the record's stored identity hints are
    /// still confirmed by one metadata inspection, i.e., the file still
    /// satisfies exactly the incremental scan's unchanged-candidate contract
    /// (byte size, modification time, platform file key). Pruning decisions
    /// must require this, so absent-match pruning carries the same trust as
    /// the scan's own content-free record reuse.
    pub fn record_unchanged_on_filesystem(&self, record: &FileRecord) -> bool {
        self.filesystem
            .metadata_relative(&record.relative_path)
            .is_ok_and(|current| metadata_matches(record, &current))
    }

    /// Builds the opt-in `IGNORE-INVENTORY` report: a metadata-only walk that
    /// classifies every workspace entry through this index's ignore rules and
    /// reports included/excluded byte impact plus the largest indexable files.
    ///
    /// The report also carries the currently published generation/file count so
    /// the walk numbers can be compared against scan reality. It never mutates
    /// index state and never reads file contents.
    ///
    /// # Errors
    ///
    /// Returns structured filesystem errors when capability-bound enumeration
    /// fails.
    pub fn inventory(&self, largest_limit: usize) -> ZxResult<IndexInventory> {
        let mut report = build_inventory(&self.filesystem, &self.ignore_rules, largest_limit)?;
        let health = self.health();
        match health {
            IndexHealth::Ready { generation, files }
            | IndexHealth::Recovered {
                generation, files, ..
            } => {
                report.published_generation = Some(generation);
                report.published_files = Some(files);
            }
            IndexHealth::Corrupted { generation, .. } => {
                report.published_generation = Some(generation);
                report.published_files = None;
            }
            IndexHealth::Missing => {}
        }
        Ok(report)
    }

    /// Publishes one verified editor replacement while preserving its logical file ID.
    ///
    /// This narrow path avoids a whole-project scan after an exact edit. It
    /// re-inspects the replaced file, rebuilds its line map and blocks, persists
    /// a successor generation, and only then publishes the in-memory snapshot.
    ///
    /// # Errors
    ///
    /// Returns stale state if the indexed precondition no longer matches, or a
    /// filesystem/index error if inspection or generation persistence fails.
    pub fn publish_edited_file(
        &self,
        file_id: FileId,
        relative_path: &Path,
        expected_old_hash: ContentHash,
        expected_new_hash: ContentHash,
    ) -> ZxResult<ScanReport> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _publication_lock = self.filesystem.lock_index_publication()?;
        self.refresh_from_disk()?;
        let previous = self.snapshot();
        let prior = previous.file(file_id).ok_or_else(stale)?.clone();
        if prior.relative_path != relative_path || prior.content_hash != expected_old_hash {
            return Err(stale());
        }
        let metadata = self.filesystem.metadata_relative(relative_path)?;
        let edited = self.inspect_file(relative_path, &metadata, file_id)?;
        if edited.content_hash != expected_new_hash {
            return Err(ZxError::new(
                ErrorCode::VerificationFailed,
                "edited file hash changed before index publication",
                Recoverability::Repair,
            ));
        }
        let mut records = previous
            .file_arcs()
            .filter(|record| record.id != file_id)
            .cloned()
            .collect::<Vec<_>>();
        records.push(Arc::new(edited));
        self.complete_scan(
            false,
            previous.generation(),
            records,
            vec![change(
                ChangeKind::Modified,
                file_id,
                Some(relative_path.to_path_buf()),
                Some(relative_path.to_path_buf()),
            )],
            1,
        )
    }

    /// Returns whether a path participates in the deterministic project index.
    #[must_use]
    pub fn path_is_indexable(&self, relative_path: &Path) -> bool {
        self.ignore_rules.classify(relative_path) == PathDisposition::Included
    }

    /// Publishes one verified newly-created file without rediscovering the workspace.
    ///
    /// # Errors
    ///
    /// Returns conflict/verification/index errors if the path is not indexable,
    /// already exists in the snapshot, or changed before publication.
    pub fn publish_created_file(
        &self,
        relative_path: &Path,
        expected_hash: ContentHash,
    ) -> ZxResult<ScanReport> {
        if !self.path_is_indexable(relative_path) {
            return Err(ZxError::new(
                ErrorCode::InvalidOperation,
                "created path is excluded from the project index",
                Recoverability::Replan,
            ));
        }
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _publication_lock = self.filesystem.lock_index_publication()?;
        self.refresh_from_disk()?;
        let previous = self.snapshot();
        if previous.file_by_path(relative_path).is_some() {
            return Err(ZxError::new(
                ErrorCode::Conflict,
                "created path already exists in the published index",
                Recoverability::Refresh,
            ));
        }
        let metadata = self.filesystem.metadata_relative(relative_path)?;
        let id = FileId::new();
        let record = self.inspect_file(relative_path, &metadata, id)?;
        if record.content_hash != expected_hash {
            return Err(ZxError::new(
                ErrorCode::VerificationFailed,
                "created file hash changed before index publication",
                Recoverability::Repair,
            ));
        }
        let mut records = previous.file_arcs().cloned().collect::<Vec<_>>();
        records.push(Arc::new(record));
        self.complete_scan(
            false,
            previous.generation(),
            records,
            vec![change(
                ChangeKind::Added,
                id,
                None,
                Some(relative_path.to_path_buf()),
            )],
            1,
        )
    }

    /// Publishes one verified deletion without rediscovering or rereading unaffected files.
    ///
    /// # Errors
    ///
    /// Returns stale/index errors if the previous identity does not match or the
    /// deleted path still exists.
    pub fn publish_deleted_file(
        &self,
        file_id: FileId,
        relative_path: &Path,
        expected_old_hash: ContentHash,
    ) -> ZxResult<ScanReport> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _publication_lock = self.filesystem.lock_index_publication()?;
        self.refresh_from_disk()?;
        let previous = self.snapshot();
        let prior = previous.file(file_id).ok_or_else(stale)?;
        if prior.relative_path != relative_path || prior.content_hash != expected_old_hash {
            return Err(stale());
        }
        if self.filesystem.path_exists(relative_path)? {
            return Err(ZxError::new(
                ErrorCode::VerificationFailed,
                "deleted file still exists before index publication",
                Recoverability::Repair,
            ));
        }
        let records = previous
            .file_arcs()
            .filter(|record| record.id != file_id)
            .cloned()
            .collect::<Vec<_>>();
        self.complete_scan(
            false,
            previous.generation(),
            records,
            vec![change(
                ChangeKind::Deleted,
                file_id,
                Some(relative_path.to_path_buf()),
                None,
            )],
            0,
        )
    }

    /// Publishes one verified rename/move while preserving its logical file ID.
    ///
    /// # Errors
    ///
    /// Returns stale/conflict/verification/index errors if either namespace state
    /// differs from the expected post-rename state.
    pub fn publish_renamed_file(
        &self,
        file_id: FileId,
        source: &Path,
        destination: &Path,
        expected_hash: ContentHash,
    ) -> ZxResult<ScanReport> {
        if !self.path_is_indexable(destination) {
            return Err(ZxError::new(
                ErrorCode::InvalidOperation,
                "rename destination is excluded from the project index",
                Recoverability::Replan,
            ));
        }
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _publication_lock = self.filesystem.lock_index_publication()?;
        self.refresh_from_disk()?;
        let previous = self.snapshot();
        let prior = previous.file(file_id).ok_or_else(stale)?;
        if prior.relative_path != source || prior.content_hash != expected_hash {
            return Err(stale());
        }
        if previous
            .file_by_path(destination)
            .is_some_and(|record| record.id != file_id)
        {
            return Err(ZxError::new(
                ErrorCode::Conflict,
                "rename destination is already occupied in the published index",
                Recoverability::Refresh,
            ));
        }
        if self.filesystem.path_exists(source)? {
            return Err(ZxError::new(
                ErrorCode::VerificationFailed,
                "rename source still exists before index publication",
                Recoverability::Repair,
            ));
        }
        let metadata = self.filesystem.metadata_relative(destination)?;
        let record = self.inspect_file(destination, &metadata, file_id)?;
        if record.content_hash != expected_hash {
            return Err(ZxError::new(
                ErrorCode::VerificationFailed,
                "renamed file hash changed before index publication",
                Recoverability::Repair,
            ));
        }
        let mut records = previous
            .file_arcs()
            .filter(|record| record.id != file_id)
            .cloned()
            .collect::<Vec<_>>();
        records.push(Arc::new(record));
        self.complete_scan(
            false,
            previous.generation(),
            records,
            vec![change(
                ChangeKind::Renamed,
                file_id,
                Some(source.to_path_buf()),
                Some(destination.to_path_buf()),
            )],
            1,
        )
    }

    /// Reconciles only a transaction's affected files against the immutable
    /// prior snapshot. Unaffected file records are reused without filesystem
    /// traversal, content reads, hashing, or reparsing.
    ///
    /// # Errors
    ///
    /// Returns stale/verification/index errors if final files do not match the
    /// declared transaction result or deleted files remain present.
    pub fn reconcile_transaction_delta(
        &self,
        expected: &[ReconciledFile],
        removed: &[RemovedFile],
    ) -> ZxResult<ScanReport> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _publication_lock = self.filesystem.lock_index_publication()?;
        self.refresh_from_disk()?;
        let previous = self.snapshot();
        let removed_ids = removed
            .iter()
            .map(|item| item.file_id)
            .collect::<HashSet<_>>();
        let expected_ids = expected
            .iter()
            .map(|item| item.file_id)
            .collect::<HashSet<_>>();
        let expected_paths = expected
            .iter()
            .map(|item| item.relative_path.clone())
            .collect::<HashSet<_>>();

        for item in removed {
            let prior = previous.file(item.file_id).ok_or_else(stale)?;
            if prior.relative_path != item.relative_path || prior.content_hash != item.content_hash
            {
                return Err(stale());
            }
            if self.filesystem.path_exists(&item.relative_path)? {
                return Err(ZxError::new(
                    ErrorCode::IndexInconsistent,
                    "transaction-deleted file still exists during delta reconciliation",
                    Recoverability::Repair,
                ));
            }
        }

        let mut final_records: Vec<Arc<FileRecord>> = Vec::with_capacity(expected.len());
        let mut changes = Vec::with_capacity(expected.len().saturating_add(removed.len()));
        for item in expected {
            if !self.path_is_indexable(&item.relative_path) {
                return Err(ZxError::new(
                    ErrorCode::IndexInconsistent,
                    "transaction final path is excluded from the project index",
                    Recoverability::Repair,
                ));
            }
            if let Some(occupant) = previous.file_by_path(&item.relative_path)
                && occupant.id != item.file_id
                && !removed_ids.contains(&occupant.id)
                && !expected_ids.contains(&occupant.id)
            {
                return Err(ZxError::new(
                    ErrorCode::IndexInconsistent,
                    "transaction destination collides with an unaffected indexed file",
                    Recoverability::Repair,
                ));
            }
            let metadata = self.filesystem.metadata_relative(&item.relative_path)?;
            let record = self.inspect_file(&item.relative_path, &metadata, item.file_id)?;
            if record.content_hash != item.content_hash {
                return Err(ZxError::new(
                    ErrorCode::IndexInconsistent,
                    "transaction result changed before delta index reconciliation",
                    Recoverability::Repair,
                ));
            }
            let prior = previous.file(item.file_id);
            let kind = match prior {
                None => ChangeKind::Added,
                Some(prior) if prior.relative_path == item.relative_path => ChangeKind::Modified,
                Some(_) => ChangeKind::Renamed,
            };
            changes.push(change(
                kind,
                item.file_id,
                prior.map(|record| record.relative_path.clone()),
                Some(item.relative_path.clone()),
            ));
            final_records.push(Arc::new(record));
        }
        for item in removed {
            changes.push(change(
                ChangeKind::Deleted,
                item.file_id,
                Some(item.relative_path.clone()),
                None,
            ));
        }

        let mut records = previous
            .file_arcs()
            .filter(|record| {
                !removed_ids.contains(&record.id)
                    && !expected_ids.contains(&record.id)
                    && !expected_paths.contains(&record.relative_path)
            })
            .cloned()
            .collect::<Vec<_>>();
        records.extend(final_records);
        self.complete_scan(
            false,
            previous.generation(),
            records,
            changes,
            expected.len(),
        )
    }

    /// Reconciles the complete workspace after a multi-file transaction while
    /// preserving caller-supplied logical IDs for affected final files.
    ///
    /// # Errors
    ///
    /// Returns stale/verification, filesystem, or generation persistence errors.
    pub fn reconcile_transaction(&self, expected: &[ReconciledFile]) -> ZxResult<ScanReport> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _publication_lock = self.filesystem.lock_index_publication()?;
        self.refresh_from_disk()?;
        let previous = self.snapshot();
        let expected_by_path = expected
            .iter()
            .map(|item| (item.relative_path.clone(), item))
            .collect::<HashMap<_, _>>();
        let discovered = discover_files(&self.filesystem, &self.ignore_rules)?;
        let mut records = Vec::with_capacity(discovered.len());
        for (path, metadata) in discovered {
            let id = expected_by_path.get(&path).map_or_else(
                || {
                    previous
                        .file_by_path(&path)
                        .map_or_else(FileId::new, |r| r.id)
                },
                |r| r.file_id,
            );
            let record = self.inspect_file(&path, &metadata, id)?;
            if let Some(expected) = expected_by_path.get(&path)
                && record.content_hash != expected.content_hash
            {
                return Err(ZxError::new(
                    ErrorCode::IndexInconsistent,
                    "transaction result changed before index reconciliation",
                    Recoverability::Repair,
                ));
            }
            records.push(Arc::new(record));
        }
        if expected.iter().any(|item| {
            !records.iter().any(|record| {
                record.id == item.file_id && record.relative_path == item.relative_path
            })
        }) {
            return Err(ZxError::new(
                ErrorCode::IndexInconsistent,
                "transaction expected file is missing during index reconciliation",
                Recoverability::Repair,
            ));
        }
        let changes = expected
            .iter()
            .map(|item| {
                change(
                    ChangeKind::Modified,
                    item.file_id,
                    previous.file(item.file_id).map(|r| r.relative_path.clone()),
                    Some(item.relative_path.clone()),
                )
            })
            .collect();
        self.complete_scan(
            false,
            previous.generation(),
            records,
            changes,
            expected.len(),
        )
    }

    /// Performs an incremental deterministic scan and publishes only when the
    /// indexed state changed or no prior generation exists.
    ///
    /// # Errors
    ///
    /// Returns explicit corruption, containment, race, size, encoding-path, or
    /// filesystem errors. A corrupt generation requires [`Self::rebuild`].
    pub fn scan(&self) -> ZxResult<ScanReport> {
        self.scan_with_deadline(&Deadline::unbounded())
    }

    /// Same as [`Self::scan`] with cooperative deadline cancellation.
    ///
    /// Checkpoints run per discovered file, before each inspection. Either
    /// checklist timeout aborts before publication, so a canceled scan never
    /// advances the index generation.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::scan`] plus `Canceled`.
    pub fn scan_with_deadline(&self, deadline: &Deadline) -> ZxResult<ScanReport> {
        // Lock ordering is visibility -> process-local writer -> publication.
        // Transaction commit/recovery holds the visibility lock while mutating
        // multiple files, so a scan can never publish a partial transaction.
        let _visibility_lock = self.filesystem.lock_transaction_visibility()?;
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _publication_lock = self.filesystem.lock_index_publication()?;
        self.refresh_from_disk()?;
        if matches!(self.health(), IndexHealth::Corrupted { .. }) {
            return Err(index_corrupted("index is corrupt; run an explicit rebuild"));
        }
        self.scan_locked(false, deadline)
    }

    /// Ignores prior index records and publishes a fully reconstructed generation.
    ///
    /// # Errors
    ///
    /// Returns containment, race, file-size, path-encoding, persistence, or I/O errors.
    pub fn rebuild(&self) -> ZxResult<ScanReport> {
        let _visibility_lock = self.filesystem.lock_transaction_visibility()?;
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _publication_lock = self.filesystem.lock_index_publication()?;
        self.refresh_from_disk()?;
        self.scan_locked(true, &Deadline::unbounded())
    }

    fn scan_locked(&self, rebuild: bool, deadline: &Deadline) -> ZxResult<ScanReport> {
        let discovered = discover_files(&self.filesystem, &self.ignore_rules)?;
        // STARTUP-DUPLICATE-SCAN: classify against the referenced snapshot
        // instead of deep-cloning every record. Unchanged records are cloned
        // only when a successor generation is actually published, and a scan
        // with no changes returns the current snapshot without materializing
        // any successor state.
        let previous_arc = self.snapshot();
        let empty = IndexSnapshot::default();
        let previous: &IndexSnapshot = if rebuild {
            &empty
        } else {
            previous_arc.as_ref()
        };
        let classification = classify_discovery(previous, discovered, deadline)?;
        let ScanClassification {
            unchanged_refs,
            modified,
            pending,
            deleted,
        } = classification;
        let any_change = !pending.is_empty() || !modified.is_empty() || !deleted.is_empty();
        if !rebuild && !any_change && !matches!(self.health(), IndexHealth::Missing) {
            let mut changes = unchanged_changes(&unchanged_refs);
            changes.sort_by(|left, right| {
                change_path(left)
                    .cmp(change_path(right))
                    .then(left.file_id.cmp(&right.file_id))
            });
            return Ok(ScanReport {
                generation: previous.generation(),
                indexed_files: previous.len(),
                content_files_read: 0,
                changes,
            });
        }

        let mut records: Vec<Arc<FileRecord>> =
            Vec::with_capacity(unchanged_refs.len() + modified.len() + pending.len());
        for record_ref in unchanged_refs.values() {
            // INDEX-INCREMENTAL: warm records are re-shared by reference
            // count, not deep-cloned into the successor snapshot.
            records.push(Arc::clone(record_ref));
        }
        let mut changes = unchanged_changes(&unchanged_refs);
        let mut content_files_read = 0usize;
        let mut renamed_old_paths = HashSet::new();

        for (path, metadata, prior) in modified {
            deadline.check()?;
            let record = self.inspect_file(&path, &metadata, prior.id)?;
            content_files_read += 1;
            changes.push(change(
                ChangeKind::Modified,
                prior.id,
                Some(path.clone()),
                Some(path),
            ));
            records.push(Arc::new(record));
        }

        content_files_read += self.resolve_pending_records(
            pending,
            &deleted,
            deadline,
            &mut records,
            &mut changes,
            &mut renamed_old_paths,
        )?;

        for record in deleted {
            if !renamed_old_paths.contains(&record.relative_path) {
                changes.push(change(
                    ChangeKind::Deleted,
                    record.id,
                    Some(record.relative_path.clone()),
                    None,
                ));
            }
        }
        // Final checkpoint: a canceled scan never advances the generation.
        deadline.check()?;
        self.complete_scan(
            rebuild,
            previous.generation(),
            records,
            changes,
            content_files_read,
        )
    }

    fn resolve_pending_records(
        &self,
        pending: Vec<(PathBuf, FileMetadata)>,
        deleted: &[&Arc<FileRecord>],
        deadline: &Deadline,
        records: &mut Vec<Arc<FileRecord>>,
        changes: &mut Vec<IndexChange>,
        renamed_old_paths: &mut HashSet<PathBuf>,
    ) -> ZxResult<usize> {
        let mut content_files_read = 0usize;
        let old_identity_counts =
            identity_counts(deleted.iter().map(|record| record.filesystem_identity));
        let new_identity_counts = identity_counts(
            pending
                .iter()
                .map(|(_, metadata)| metadata.filesystem_identity),
        );
        let old_identity_paths = deleted
            .iter()
            .filter_map(|record| {
                record
                    .filesystem_identity
                    .map(|identity| (identity, record.relative_path.clone()))
            })
            .collect::<HashMap<_, _>>();

        for (path, metadata) in pending {
            deadline.check()?;
            let rename_candidate = metadata.filesystem_identity.and_then(|identity| {
                let unambiguous = old_identity_counts.get(&identity) == Some(&1)
                    && new_identity_counts.get(&identity) == Some(&1)
                    && metadata.hard_link_count.unwrap_or(1) == 1;
                unambiguous
                    .then(|| old_identity_paths.get(&identity).cloned())
                    .flatten()
            });

            let prior_at_old = rename_candidate.as_ref().and_then(|old_path| {
                deleted
                    .iter()
                    .find(|record| record.relative_path.as_path() == old_path.as_path())
            });
            let candidate_id = prior_at_old.map_or_else(FileId::new, |record| record.id);
            let mut record = self.inspect_file(&path, &metadata, candidate_id)?;
            content_files_read += 1;

            let rename_from = rename_candidate
                .as_ref()
                .filter(|_| prior_at_old.is_some_and(|prior| reliable_rename_match(prior, &record)))
                .cloned();

            let (id, kind, old_path) = if let Some(old_path) = rename_from {
                renamed_old_paths.insert(old_path.clone());
                // The inspected record was built with candidate_id, which is
                // the prior record's logical file id — preserved on rename.
                (record.id, ChangeKind::Renamed, Some(old_path))
            } else {
                if rename_candidate.is_some() {
                    let new_id = FileId::new();
                    record = self.inspect_file(&path, &metadata, new_id)?;
                    content_files_read += 1;
                }
                (record.id, ChangeKind::Added, None)
            };
            changes.push(change(kind, id, old_path, Some(path)));
            records.push(Arc::new(record));
        }
        Ok(content_files_read)
    }

    fn refresh_from_disk(&self) -> ZxResult<()> {
        // STARTUP-DUPLICATE-SCAN: a warm scan reconciles with other runtime
        // instances by generation number and encoded byte size alone. When the
        // newest persisted generation is the one this instance already holds,
        // the full read+decode is redundant decoding work; the caller still
        // walks discovery+metadata afterwards, which preserves external-change
        // visibility.
        let started = std::time::Instant::now();
        let skipped = self.on_disk_generation_matches_in_memory();
        if skipped {
            self.stat_generation_decode_skips
                .fetch_add(1, Ordering::Relaxed);
        } else {
            let (snapshot, health, maximum_generation, footprint) = load_latest(&self.filesystem)?;
            *self
                .generation_footprint
                .lock()
                .unwrap_or_else(PoisonError::into_inner) =
                footprint.map(|size| (snapshot.generation(), size));
            *self
                .snapshot
                .write()
                .unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
            *self.health.write().unwrap_or_else(PoisonError::into_inner) = health;
            *self
                .maximum_generation
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = maximum_generation;
            self.stat_generation_decodes.fetch_add(1, Ordering::Relaxed);
        }
        LAST_REFRESH.store(
            u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        LAST_REFRESH_SKIP.store(u64::from(skipped), Ordering::Relaxed);
        Ok(())
    }

    /// Validates the newest persisted generation without decoding it.
    ///
    /// Generation numbers are unique per publish under the publication lock,
    /// so a matching number identifies the committed snapshot this instance
    /// already holds; the encoded byte size confirms no replacement file was
    /// written under the same number. Any mismatch falls back to the full
    /// load path.
    fn on_disk_generation_matches_in_memory(&self) -> bool {
        let current = self.snapshot().generation();
        let Some(generation) = newest_generation_on_disk(&self.filesystem) else {
            return false;
        };
        if generation != current {
            return false;
        }
        let footprint = *self
            .generation_footprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some((recorded_generation, recorded_size)) = footprint else {
            return false;
        };
        if recorded_generation != generation {
            return false;
        }
        let path = generation_file_path(generation);
        let Ok(metadata) = self.filesystem.metadata_relative(&path) else {
            return false;
        };
        metadata.size == recorded_size
    }

    /// STARTUP-DUPLICATE-SCAN instrumentation: `(full loads, validated skips)`.
    /// A *full load* re-reads and decodes index state from disk, including the
    /// absent-generation refresh of an empty workspace; a *skip* validated the
    /// on-disk generation by number and encoded size without a decode.
    #[must_use]
    pub fn generation_load_statistics(&self) -> (u64, u64) {
        (
            self.stat_generation_decodes.load(Ordering::Relaxed),
            self.stat_generation_decode_skips.load(Ordering::Relaxed),
        )
    }

    fn complete_scan(
        &self,
        rebuild: bool,
        previous_generation: u64,
        records: Vec<Arc<FileRecord>>,
        mut changes: Vec<IndexChange>,
        content_files_read: usize,
    ) -> ZxResult<ScanReport> {
        changes.sort_by(|left, right| {
            change_path(left)
                .cmp(change_path(right))
                .then(left.file_id.cmp(&right.file_id))
        });
        let should_publish = rebuild
            || matches!(self.health(), IndexHealth::Missing)
            || changes
                .iter()
                .any(|item| item.kind != ChangeKind::Unchanged);
        let generation = if should_publish {
            let generation = self.next_generation();
            // INDEX-INCREMENTAL: the successor snapshot re-shares warm
            // records by `Arc` and sorts the path order inline.
            let snapshot = IndexSnapshot::from_record_arcs(generation, records)?;
            let encoded_bytes = persist(&self.filesystem, &snapshot)?;
            *self
                .generation_footprint
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some((generation, encoded_bytes));
            self.publish(snapshot);
            generation
        } else {
            previous_generation
        };
        Ok(ScanReport {
            generation,
            indexed_files: self.snapshot().len(),
            content_files_read,
            changes,
        })
    }

    fn inspect_file(&self, path: &Path, before: &FileMetadata, id: FileId) -> ZxResult<FileRecord> {
        if before.size > self.options.max_file_bytes {
            return Err(ZxError::new(
                ErrorCode::InvalidOperation,
                format!("{} exceeds the configured index file limit", path.display()),
                Recoverability::Replan,
            ));
        }
        let content = self.filesystem.read_relative(path)?;
        let after = self.filesystem.metadata_relative(path)?;
        if before.size != after.size
            || before.modified_at != after.modified_at
            || before.filesystem_identity != after.filesystem_identity
            || after.size != content.bytes.len() as u64
        {
            return Err(ZxError::new(
                ErrorCode::PathRaceDetected,
                "file changed while it was being indexed",
                Recoverability::Retry,
            ));
        }
        let file_kind = match content.text_kind {
            TextKind::Text => FileKind::Text,
            TextKind::Binary => FileKind::Binary,
            TextKind::Unknown => FileKind::Regular,
        };
        let line_starts = if content.text_kind == TextKind::Text {
            build_line_map(&content.bytes, content.encoding)
        } else {
            Vec::new()
        };
        let blocks = if content.text_kind == TextKind::Text {
            build_blocks(id, &content.bytes, &line_starts)
        } else {
            Vec::new()
        };
        // D2 trigram postings: derived from the exact same verified bytes as
        // the content hash, so they reuse under the identical scan-trust
        // contract. Only UTF-8 (optionally BOM-marked) bodies get postings;
        // the exact search path treats those bytes verbatim (BOM excluded).
        let trigram_postings = match (content.text_kind, content.encoding) {
            (TextKind::Text, EncodingKind::Utf8) => TrigramPostings::known(&content.bytes),
            (TextKind::Text, EncodingKind::Utf8Bom) => TrigramPostings::known(
                content
                    .bytes
                    .strip_prefix(&[0xef, 0xbb, 0xbf])
                    .unwrap_or(&content.bytes),
            ),
            _ => TrigramPostings::Unknown,
        };
        Ok(FileRecord {
            id,
            relative_path: path.to_path_buf(),
            file_kind,
            language: language_for_path(path),
            size: after.size,
            content_hash: content.hash,
            encoding: content.encoding,
            line_ending: content.line_ending,
            modified: ModifiedState::Unmodified,
            modified_at: after.modified_at,
            filesystem_identity: after.filesystem_identity,
            hard_link_count: after.hard_link_count,
            line_starts,
            blocks,
            trigram_postings,
        })
    }

    fn next_generation(&self) -> u64 {
        let mut maximum = self
            .maximum_generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *maximum = maximum.saturating_add(1);
        *maximum
    }

    fn publish(&self, snapshot: IndexSnapshot) {
        let generation = snapshot.generation();
        let files = snapshot.len();
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
        *self.health.write().unwrap_or_else(PoisonError::into_inner) =
            IndexHealth::Ready { generation, files };
    }

    /// Reads the exact indexed file and rejects changed bytes as stale.
    ///
    /// # Errors
    ///
    /// Returns `IndexStale` when current bytes do not match the indexed hash.
    pub fn read_file(&self, file_id: FileId) -> ZxResult<Vec<u8>> {
        let record = self.record(file_id).map_err(missing_is_stale)?;
        let content = self.filesystem.read_relative(&record.relative_path)?;
        if content.hash != record.content_hash {
            return Err(stale());
        }
        Ok(content.bytes)
    }

    /// Reads only when ID, relative path, and hash still identify the requested state.
    ///
    /// # Errors
    ///
    /// Returns `IndexStale` when a newer snapshot replaced or moved the file.
    pub fn read_file_state(
        &self,
        file_id: FileId,
        relative_path: &Path,
        content_hash: ContentHash,
    ) -> ZxResult<Vec<u8>> {
        let record = self.record(file_id).map_err(missing_is_stale)?;
        if record.relative_path != relative_path || record.content_hash != content_hash {
            return Err(stale());
        }
        let content = self
            .filesystem
            .read_relative(relative_path)
            .map_err(missing_is_stale)?;
        if content.hash != content_hash {
            return Err(stale());
        }
        Ok(content.bytes)
    }

    /// Reads an exact half-open byte range after validating the same open handle.
    ///
    /// # Errors
    ///
    /// Returns invalid-range, missing-file, containment, I/O, or stale-index errors.
    pub fn read_range(&self, file_id: FileId, start: u64, end: u64) -> ZxResult<Vec<u8>> {
        let record = self.record(file_id)?;
        if start > end || end > record.size {
            return Err(invalid_range());
        }
        self.verified_range(&record, start, end)
    }

    /// Reads an exact byte range only from an explicitly identified indexed state.
    ///
    /// # Errors
    ///
    /// Returns `IndexStale` when ID, path, hash, or current bytes changed, and
    /// rejects invalid half-open ranges.
    pub fn read_range_state(
        &self,
        file_id: FileId,
        relative_path: &Path,
        content_hash: ContentHash,
        start: u64,
        end: u64,
    ) -> ZxResult<Vec<u8>> {
        let record = self.record(file_id).map_err(missing_is_stale)?;
        if record.relative_path != relative_path || record.content_hash != content_hash {
            return Err(stale());
        }
        if start > end || end > record.size {
            return Err(invalid_range());
        }
        self.verified_range(&record, start, end)
    }

    /// Reads several byte ranges from one explicitly identified file state with one
    /// sequential file pass and one content hash.
    ///
    /// Logical ranges remain independent and may overlap; the underlying bytes are
    /// read only once. The strong indexed content identity is validated after the
    /// pass before any result is returned.
    ///
    /// # Errors
    ///
    /// Returns stale state, invalid range, containment, or filesystem errors.
    pub fn read_ranges_state(
        &self,
        file_id: FileId,
        relative_path: &Path,
        content_hash: ContentHash,
        ranges: &[(u64, u64)],
    ) -> ZxResult<Vec<Vec<u8>>> {
        let record = self.record(file_id).map_err(missing_is_stale)?;
        if record.relative_path != relative_path || record.content_hash != content_hash {
            return Err(stale());
        }
        if ranges
            .iter()
            .any(|(start, end)| start > end || *end > record.size)
        {
            return Err(invalid_range());
        }
        self.verified_ranges(&record, ranges)
    }

    /// Reads inclusive one-based line numbers using the persisted byte map.
    ///
    /// # Errors
    ///
    /// Returns invalid-line, binary-file, missing-file, containment, I/O, or stale errors.
    pub fn read_lines(&self, file_id: FileId, first: u64, last: u64) -> ZxResult<Vec<u8>> {
        let record = self.record(file_id)?;
        if record.line_starts.is_empty() {
            return Err(ZxError::new(
                ErrorCode::BinaryFile,
                "indexed file has no text line map",
                Recoverability::Replan,
            ));
        }
        let count = record.line_starts.len() as u64;
        if first == 0 || first > last || last > count {
            return Err(invalid_range());
        }
        let first_index = usize::try_from(first - 1).map_err(|_| invalid_range())?;
        let last_index = usize::try_from(last).map_err(|_| invalid_range())?;
        let start = record.line_starts[first_index];
        let end = record
            .line_starts
            .get(last_index)
            .copied()
            .unwrap_or(record.size);
        self.verified_range(&record, start, end)
    }

    /// Reads lines only from an explicitly identified indexed file state.
    ///
    /// # Errors
    ///
    /// Returns `IndexStale` when ID, path, hash, or current bytes changed.
    pub fn read_lines_state(
        &self,
        file_id: FileId,
        relative_path: &Path,
        content_hash: ContentHash,
        first: u64,
        last: u64,
    ) -> ZxResult<Vec<u8>> {
        let record = self.record(file_id).map_err(missing_is_stale)?;
        if record.relative_path != relative_path || record.content_hash != content_hash {
            return Err(stale());
        }
        if record.line_starts.is_empty() {
            return Err(ZxError::new(
                ErrorCode::BinaryFile,
                "indexed file has no text line map",
                Recoverability::Replan,
            ));
        }
        let count = record.line_starts.len() as u64;
        if first == 0 || first > last || last > count {
            return Err(invalid_range());
        }
        let first_index = usize::try_from(first - 1).map_err(|_| invalid_range())?;
        let last_index = usize::try_from(last).map_err(|_| invalid_range())?;
        let start = record.line_starts[first_index];
        let end = record
            .line_starts
            .get(last_index)
            .copied()
            .unwrap_or(record.size);
        self.verified_range(&record, start, end)
    }

    fn verified_range(&self, record: &FileRecord, start: u64, end: u64) -> ZxResult<Vec<u8>> {
        let length = usize::try_from(end - start).map_err(|_| invalid_range())?;
        let mut bytes = Vec::with_capacity(length);
        let mut file = self
            .filesystem
            .open_relative(&record.relative_path)
            .map_err(missing_is_stale)?;
        let mut hasher = ContentHasher::new();
        let mut buffer = vec![0_u8; STREAM_BUFFER_BYTES];
        let mut offset = 0_u64;

        loop {
            let count = file.read(&mut buffer).map_err(|error| read_error(&error))?;
            if count == 0 {
                break;
            }
            let count_u64 = u64::try_from(count).map_err(|_| invalid_range())?;
            let chunk_start = offset;
            let chunk_end = chunk_start
                .checked_add(count_u64)
                .ok_or_else(invalid_range)?;
            hasher.update(&buffer[..count]);

            let overlap_start = start.max(chunk_start);
            let overlap_end = end.min(chunk_end);
            if overlap_start < overlap_end {
                let local_start =
                    usize::try_from(overlap_start - chunk_start).map_err(|_| invalid_range())?;
                let local_end =
                    usize::try_from(overlap_end - chunk_start).map_err(|_| invalid_range())?;
                bytes.extend_from_slice(&buffer[local_start..local_end]);
            }
            offset = chunk_end;
        }

        if offset != record.size
            || bytes.len() != length
            || hasher.finalize() != record.content_hash
        {
            return Err(stale());
        }
        Ok(bytes)
    }

    fn verified_ranges(
        &self,
        record: &FileRecord,
        ranges: &[(u64, u64)],
    ) -> ZxResult<Vec<Vec<u8>>> {
        let aggregate_bytes = ranges.iter().try_fold(0_u64, |total, (start, end)| {
            total.checked_add(end.saturating_sub(*start))
        });
        if aggregate_bytes.is_none_or(|total| total > self.options.max_file_bytes) {
            return Err(ZxError::new(
                ErrorCode::InvalidRange,
                "aggregate read ranges exceed the configured file byte limit",
                Recoverability::Replan,
            ));
        }
        let mut outputs = ranges
            .iter()
            .map(|(start, end)| {
                usize::try_from(*end - *start)
                    .map(Vec::with_capacity)
                    .map_err(|_| invalid_range())
            })
            .collect::<ZxResult<Vec<_>>>()?;
        let mut file = self
            .filesystem
            .open_relative(&record.relative_path)
            .map_err(missing_is_stale)?;
        let mut hasher = ContentHasher::new();
        let mut buffer = vec![0_u8; STREAM_BUFFER_BYTES];
        let mut offset = 0_u64;

        loop {
            let count = file.read(&mut buffer).map_err(|error| read_error(&error))?;
            if count == 0 {
                break;
            }
            let count_u64 = u64::try_from(count).map_err(|_| invalid_range())?;
            let chunk_start = offset;
            let chunk_end = chunk_start
                .checked_add(count_u64)
                .ok_or_else(invalid_range)?;
            hasher.update(&buffer[..count]);

            for ((start, end), output) in ranges.iter().zip(outputs.iter_mut()) {
                let overlap_start = (*start).max(chunk_start);
                let overlap_end = (*end).min(chunk_end);
                if overlap_start < overlap_end {
                    let local_start = usize::try_from(overlap_start - chunk_start)
                        .map_err(|_| invalid_range())?;
                    let local_end =
                        usize::try_from(overlap_end - chunk_start).map_err(|_| invalid_range())?;
                    output.extend_from_slice(&buffer[local_start..local_end]);
                }
            }
            offset = chunk_end;
        }

        let lengths_match = ranges.iter().zip(&outputs).all(|((start, end), output)| {
            usize::try_from(*end - *start).is_ok_and(|length| output.len() == length)
        });
        if offset != record.size || !lengths_match || hasher.finalize() != record.content_hash {
            return Err(stale());
        }
        Ok(outputs)
    }

    fn record(&self, file_id: FileId) -> ZxResult<FileRecord> {
        self.snapshot().file(file_id).cloned().ok_or_else(|| {
            ZxError::new(
                ErrorCode::TargetNotFound,
                "file ID is not present in the current index",
                Recoverability::Refresh,
            )
        })
    }
}

/// Walks directory entries only to collect the current included file paths.
///
/// This is the membership companion of [`discover_files`]: it follows the same
/// ignore rules and file-kind policy but intentionally avoids reading file
/// metadata or contents, making it suitable for a cheap freshness check before
/// a search.
fn discover_membership(
    filesystem: &WorkspaceFs,
    rules: &IgnoreRules,
) -> ZxResult<BTreeSet<PathBuf>> {
    let mut directories = vec![PathBuf::from(".")];
    let mut files = BTreeSet::new();
    while let Some(directory) = directories.pop() {
        for entry in filesystem.read_directory_relative(&directory)? {
            if rules.classify(&entry.relative_path) != PathDisposition::Included {
                continue;
            }
            match entry.file_kind {
                FileKind::Directory => directories.push(entry.relative_path),
                FileKind::Regular | FileKind::Text | FileKind::Binary => {
                    files.insert(entry.relative_path);
                }
                FileKind::Symlink | FileKind::Special => {}
            }
        }
    }
    Ok(files)
}

fn discover_files(
    filesystem: &WorkspaceFs,
    rules: &IgnoreRules,
) -> ZxResult<BTreeMap<PathBuf, FileMetadata>> {
    let mut directories = vec![PathBuf::from(".")];
    let mut files = BTreeMap::new();
    while let Some(directory) = directories.pop() {
        let mut child_directories = Vec::new();
        for entry in filesystem.read_directory_relative(&directory)? {
            if rules.classify(&entry.relative_path) != PathDisposition::Included {
                continue;
            }
            match entry.file_kind {
                FileKind::Directory => child_directories.push(entry.relative_path),
                FileKind::Regular | FileKind::Text | FileKind::Binary => {
                    // STARTUP-DUPLICATE-SCAN: reuse the metadata observation the
                    // directory walk already collected; re-stating every file
                    // would double the discovery syscall cost.
                    let metadata = match entry.metadata {
                        Some(value) => value,
                        None => filesystem.metadata_relative(&entry.relative_path)?,
                    };
                    if matches!(
                        metadata.file_kind,
                        FileKind::Regular | FileKind::Text | FileKind::Binary
                    ) {
                        files.insert(entry.relative_path, metadata);
                    }
                }
                FileKind::Symlink | FileKind::Special => {}
            }
        }
        child_directories.sort_by(|left, right| right.cmp(left));
        directories.extend(child_directories);
    }
    Ok(files)
}

fn load_latest(
    filesystem: &WorkspaceFs,
) -> ZxResult<(IndexSnapshot, IndexHealth, u64, Option<u64>)> {
    let entries = match filesystem.read_directory_relative(INDEX_DIRECTORY) {
        Ok(entries) => entries,
        Err(error)
            if matches!(
                error.code,
                ErrorCode::TargetNotFound | ErrorCode::FileDisappeared
            ) =>
        {
            return Ok((IndexSnapshot::default(), IndexHealth::Missing, 0, None));
        }
        Err(error) => return Err(error),
    };
    let mut generations = entries
        .into_iter()
        .filter_map(|entry| {
            parse_generation(&entry.relative_path)
                .map(|generation| (generation, entry.relative_path))
        })
        .collect::<Vec<_>>();
    generations.sort_by_key(|(generation, _)| *generation);
    let Some((maximum, _)) = generations.last() else {
        return Ok((IndexSnapshot::default(), IndexHealth::Missing, 0, None));
    };
    let maximum = *maximum;
    let mut skipped = 0usize;
    let mut newest_failure = None::<(u64, String)>;
    for (generation, path) in generations.into_iter().rev() {
        let decoded = filesystem.read_relative(&path).and_then(|content| {
            // The byte length that fed the decode is the authoritative size
            // hint for the STARTUP-DUPLICATE-SCAN warm path; a later re-stat of
            // the same path could observe a racing replacement instead.
            let encoded_bytes = content.bytes.len() as u64;
            codec::decode(&content.bytes).map(|snapshot| (snapshot, encoded_bytes))
        });
        match decoded {
            Ok((snapshot, encoded_bytes)) if snapshot.generation() == generation => {
                let files = snapshot.len();
                let health = if skipped == 0 {
                    IndexHealth::Ready { generation, files }
                } else {
                    IndexHealth::Recovered {
                        generation,
                        files,
                        skipped_generations: skipped,
                    }
                };
                return Ok((snapshot, health, maximum, Some(encoded_bytes)));
            }
            Ok(_) => {
                newest_failure.get_or_insert_with(|| {
                    (generation, "generation filename/header mismatch".to_owned())
                });
                skipped = skipped.saturating_add(1);
            }
            Err(error) => {
                newest_failure.get_or_insert((generation, error.message));
                skipped = skipped.saturating_add(1);
            }
        }
    }
    let (generation, reason) =
        newest_failure.unwrap_or((maximum, "no valid committed index generation".to_owned()));
    Ok((
        IndexSnapshot::default(),
        IndexHealth::Corrupted { generation, reason },
        maximum,
        None,
    ))
}

fn persist(filesystem: &WorkspaceFs, snapshot: &IndexSnapshot) -> ZxResult<u64> {
    filesystem.ensure_directory(INDEX_DIRECTORY)?;
    let encoded = codec::encode(snapshot, true)?;
    let encoded_bytes = encoded.len() as u64;
    let path = format!("{INDEX_DIRECTORY}/gen-{:020}.zxi", snapshot.generation());
    filesystem.write_new_atomic(path, &encoded)?;
    // INDEX-GENERATIONS: bounded retention runs only after the new artifact
    // was atomically published. Failures are best-effort ignored: a shared
    // violation with another instance's in-flight decode costs nothing — the
    // survivor set remains at least this wide and is never below the newest
    // artifact, which is never a deletion candidate.
    retain_generations(filesystem);
    Ok(encoded_bytes)
}

/// Deletes generation artifacts strictly below the retained newest window.
/// Only artifacts parseable as generation files are candidates; anything else
/// in the directory is untouched.
fn retain_generations(filesystem: &WorkspaceFs) {
    if MIN_GENERATIONS_RETAINED == 0 {
        return;
    }
    let Ok(entries) = filesystem.read_directory_relative(INDEX_DIRECTORY) else {
        return;
    };
    let mut generations: Vec<u64> = entries
        .iter()
        .filter_map(|entry| parse_generation(&entry.relative_path))
        .collect();
    if let Ok(window) = usize::try_from(MIN_GENERATIONS_RETAINED)
        && generations.len() > window
    {
        generations.sort_unstable();
        for generation in &generations[..generations.len() - window] {
            let _ = filesystem.remove_file_relative(generation_file_path(*generation));
        }
    }
}

/// STARTUP-DUPLICATE-SCAN: the strictly highest generation number persisted
/// under the index directory, or `None` when the directory is absent or holds
/// no parseable generation names.
fn newest_generation_on_disk(filesystem: &WorkspaceFs) -> Option<u64> {
    let entries = filesystem.read_directory_relative(INDEX_DIRECTORY).ok()?;
    entries
        .iter()
        .filter_map(|entry| parse_generation(&entry.relative_path))
        .max()
}

fn generation_file_path(generation: u64) -> PathBuf {
    PathBuf::from(format!("{INDEX_DIRECTORY}/gen-{generation:020}.zxi"))
}

fn parse_generation(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    name.strip_prefix("gen-")?
        .strip_suffix(".zxi")?
        .parse()
        .ok()
}

fn metadata_matches(record: &FileRecord, metadata: &FileMetadata) -> bool {
    record.size == metadata.size
        && record.modified_at == metadata.modified_at
        && record.filesystem_identity == metadata.filesystem_identity
}

fn identity_replaced(record: &FileRecord, metadata: &FileMetadata) -> bool {
    matches!((record.filesystem_identity, metadata.filesystem_identity), (Some(old), Some(new)) if old != new)
}

fn identity_counts(
    values: impl Iterator<Item = Option<FileSystemIdentity>>,
) -> HashMap<FileSystemIdentity, usize> {
    let mut counts = HashMap::new();
    for identity in values.flatten() {
        *counts.entry(identity).or_insert(0) += 1;
    }
    counts
}

/// STARTUP-DUPLICATE-SCAN: classify discovery against the referenced snapshot
/// without deep-cloning any record.
#[derive(Debug, Default)]
struct ScanClassification<'a> {
    unchanged_refs: HashMap<PathBuf, &'a Arc<FileRecord>>,
    modified: Vec<(PathBuf, FileMetadata, &'a Arc<FileRecord>)>,
    pending: Vec<(PathBuf, FileMetadata)>,
    deleted: Vec<&'a Arc<FileRecord>>,
}

fn classify_discovery<'a>(
    previous: &'a IndexSnapshot,
    discovered: BTreeMap<PathBuf, FileMetadata>,
    deadline: &Deadline,
) -> ZxResult<ScanClassification<'a>> {
    let mut classification = ScanClassification::default();
    for (path, metadata) in discovered {
        // Cooperative cancellation checkpoint before per-file inspection:
        // aborting here happens before publication, so the indexed state
        // is unchanged when a canceled scan returns.
        deadline.check()?;
        match previous.file_arc_by_path(&path) {
            Some(prior) => {
                if identity_replaced(prior, &metadata) {
                    classification.pending.push((path, metadata));
                } else if metadata_matches(prior, &metadata) {
                    classification.unchanged_refs.insert(path, prior);
                } else {
                    classification.modified.push((path, metadata, prior));
                }
            }
            None => classification.pending.push((path, metadata)),
        }
    }
    // Deletions are the referenced snapshot's records whose paths discovery
    // no longer observes — the same bookkeeping records_by_path performed
    // via map removal, without cloning every record.
    let modified_paths = classification
        .modified
        .iter()
        .map(|(path, _, _)| path.as_path())
        .collect::<HashSet<_>>();
    classification.deleted = previous
        .file_arcs()
        .filter(|record| {
            !classification
                .unchanged_refs
                .contains_key(&record.relative_path)
                && !modified_paths.contains(record.relative_path.as_path())
        })
        .collect::<Vec<_>>();
    Ok(classification)
}

/// STARTUP-DUPLICATE-SCAN: per-unchanged-file report entries built from the
/// referenced snapshot without materializing records.
fn unchanged_changes(unchanged_refs: &HashMap<PathBuf, &Arc<FileRecord>>) -> Vec<IndexChange> {
    unchanged_refs
        .iter()
        .map(|(path, record)| {
            change(
                ChangeKind::Unchanged,
                record.id,
                Some(path.clone()),
                Some(path.clone()),
            )
        })
        .collect()
}

fn change(
    kind: ChangeKind,
    file_id: FileId,
    old_path: Option<PathBuf>,
    new_path: Option<PathBuf>,
) -> IndexChange {
    IndexChange {
        kind,
        file_id,
        old_path,
        new_path,
    }
}
fn change_path(change: &IndexChange) -> &Path {
    change
        .new_path
        .as_deref()
        .or(change.old_path.as_deref())
        .unwrap_or_else(|| Path::new(""))
}

fn reliable_rename_match(prior: &FileRecord, current: &FileRecord) -> bool {
    prior.content_hash == current.content_hash
        && prior.size == current.size
        && prior.modified_at == current.modified_at
}

fn language_for_path(path: &Path) -> LanguageKind {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match name.as_str() {
        "dockerfile" | "containerfile" => return LanguageKind::Dockerfile,
        "makefile" | "gnumakefile" => return LanguageKind::Make,
        "cmakelists.txt" => return LanguageKind::CMake,
        "jenkinsfile" => return LanguageKind::Groovy,
        _ => {}
    }
    let path_lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if Path::new(&name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("cls"))
        && (path_lower.contains("/force-app/")
            || path_lower.contains("/classes/")
            || path_lower.contains("/salesforce/"))
    {
        return LanguageKind::Apex;
    }
    match path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("rs") => LanguageKind::Rust,
        Some("ts" | "tsx" | "mts" | "cts") => LanguageKind::TypeScript,
        Some("js" | "jsx" | "mjs" | "cjs") => LanguageKind::JavaScript,
        Some("py" | "pyi") => LanguageKind::Python,
        Some("cs") => LanguageKind::CSharp,
        Some("c" | "h") => LanguageKind::C,
        Some("cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx") => LanguageKind::Cpp,
        Some("m" | "mm") => LanguageKind::ObjectiveC,
        Some("go") => LanguageKind::Go,
        Some("java") => LanguageKind::Java,
        Some("kt" | "kts") => LanguageKind::Kotlin,
        Some("swift") => LanguageKind::Swift,
        Some("php" | "phtml") => LanguageKind::Php,
        Some("rb" | "rake" | "gemspec") => LanguageKind::Ruby,
        Some("dart") => LanguageKind::Dart,
        Some("scala" | "sc") => LanguageKind::Scala,
        Some("lua") => LanguageKind::Lua,
        Some("pl" | "pm") => LanguageKind::Perl,
        Some("r") => LanguageKind::R,
        Some("jl") => LanguageKind::Julia,
        Some("sh" | "bash" | "zsh" | "ksh") => LanguageKind::Shell,
        Some("ps1" | "psm1" | "psd1") => LanguageKind::PowerShell,
        Some("bat" | "cmd") => LanguageKind::Batch,
        Some("sql" | "psql") => LanguageKind::Sql,
        Some("html" | "htm" | "xhtml") => LanguageKind::Html,
        Some("css" | "scss" | "sass" | "less") => LanguageKind::Css,
        Some("json" | "jsonc") => LanguageKind::Json,
        Some("yaml" | "yml") => LanguageKind::Yaml,
        Some("toml") => LanguageKind::Toml,
        Some("xml" | "xsd" | "xsl" | "xslt") => LanguageKind::Xml,
        Some("tf" | "tfvars" | "hcl") => LanguageKind::Hcl,
        Some("cmake") => LanguageKind::CMake,
        Some("bzl" | "star") => LanguageKind::Starlark,
        Some("sol") => LanguageKind::Solidity,
        Some("vy") => LanguageKind::Vyper,
        Some("move") => LanguageKind::Move,
        Some("cob" | "cbl" | "cpy") => LanguageKind::Cobol,
        Some("f" | "for" | "f77" | "f90" | "f95" | "f03" | "f08") => LanguageKind::Fortran,
        Some("adb" | "ads") => LanguageKind::Ada,
        Some("pas" | "pp" | "dpr") => LanguageKind::Pascal,
        Some("vb") => LanguageKind::VisualBasic,
        Some("vba" | "bas" | "cls" | "frm") => LanguageKind::Vba,
        Some("erl" | "hrl") => LanguageKind::Erlang,
        Some("ex" | "exs") => LanguageKind::Elixir,
        Some("hs" | "lhs") => LanguageKind::Haskell,
        Some("ml" | "mli") => LanguageKind::Ocaml,
        Some("fs" | "fsi" | "fsx") => LanguageKind::FSharp,
        Some("clj" | "cljs" | "cljc" | "edn") => LanguageKind::Clojure,
        Some("groovy" | "gradle") => LanguageKind::Groovy,
        Some("abap") => LanguageKind::Abap,
        Some("trigger") => LanguageKind::Apex,
        Some("s" | "asm" | "inc") => LanguageKind::Assembly,
        Some("ll") => LanguageKind::LlvmIr,
        Some("wat" | "wasm") => LanguageKind::WebAssembly,
        Some("class" | "jar") => LanguageKind::JvmBytecode,
        Some("dll" | "exe") => LanguageKind::Cil,
        Some("bin" | "hex" | "ihex" | "srec" | "rom" | "fw") => LanguageKind::Firmware,
        Some(_) => LanguageKind::Generic,
        None => LanguageKind::Unknown,
    }
}

fn build_line_map(bytes: &[u8], encoding: EncodingKind) -> Vec<u64> {
    let mut starts = vec![0];
    let (unit, newline, carriage) = match encoding {
        EncodingKind::Utf16Le => (2, [0x0a, 0x00], [0x0d, 0x00]),
        EncodingKind::Utf16Be => (2, [0x00, 0x0a], [0x00, 0x0d]),
        _ => (1, [0x0a, 0x00], [0x0d, 0x00]),
    };
    let mut offset = if unit == 2 { 2 } else { 0 };
    while offset < bytes.len() {
        let is_lf = if unit == 2 {
            bytes.get(offset..offset + 2) == Some(&newline)
        } else {
            bytes[offset] == b'\n'
        };
        let is_cr = if unit == 2 {
            bytes.get(offset..offset + 2) == Some(&carriage)
        } else {
            bytes[offset] == b'\r'
        };
        if is_cr {
            let next = offset + unit;
            let crlf = if unit == 2 {
                bytes.get(next..next + 2) == Some(&newline)
            } else {
                bytes.get(next) == Some(&b'\n')
            };
            offset += unit + if crlf { unit } else { 0 };
            if offset < bytes.len() {
                starts.push(offset as u64);
            }
        } else if is_lf {
            offset += unit;
            if offset < bytes.len() {
                starts.push(offset as u64);
            }
        } else {
            offset += unit;
        }
    }
    starts
}

fn build_blocks(file_id: FileId, bytes: &[u8], lines: &[u64]) -> Vec<BlockRecord> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut boundaries = lines
        .iter()
        .copied()
        .skip(1)
        .filter_map(|value| usize::try_from(value).ok())
        .collect::<Vec<_>>();
    if boundaries.last().copied() != Some(bytes.len()) {
        boundaries.push(bytes.len());
    }
    let mut blocks = Vec::new();
    let mut start = 0;
    let mut line_count = 0;
    for boundary in boundaries {
        line_count += 1;
        while boundary - start > BLOCK_MAX_BYTES {
            let end = start + BLOCK_MAX_BYTES;
            push_block(&mut blocks, file_id, bytes, lines, start, end);
            start = end;
            line_count = 0;
        }
        let length = boundary - start;
        let digest = ContentHash::digest(&bytes[start..boundary]);
        let content_boundary =
            length >= BLOCK_MIN_BYTES && digest.as_bytes()[0].trailing_zeros() >= 5;
        if content_boundary
            || length >= BLOCK_MAX_BYTES
            || line_count >= BLOCK_MAX_LINES
            || boundary == bytes.len()
        {
            push_block(&mut blocks, file_id, bytes, lines, start, boundary);
            start = boundary;
            line_count = 0;
        }
    }
    while start < bytes.len() {
        let end = (start + BLOCK_MAX_BYTES).min(bytes.len());
        push_block(&mut blocks, file_id, bytes, lines, start, end);
        start = end;
    }
    blocks
}

fn push_block(
    blocks: &mut Vec<BlockRecord>,
    file_id: FileId,
    bytes: &[u8],
    lines: &[u64],
    start: usize,
    end: usize,
) {
    if start == end {
        return;
    }
    let content_hash = ContentHash::digest(&bytes[start..end]);
    let occurrence = blocks
        .iter()
        .filter(|block| block.content_hash == content_hash)
        .count() as u64;
    let mut identity = Vec::with_capacity(16 + 32 + 8);
    identity.extend_from_slice(file_id.as_bytes());
    identity.extend_from_slice(content_hash.as_bytes());
    identity.extend_from_slice(&occurrence.to_le_bytes());
    let digest = ContentHash::digest(&identity);
    let mut id_bytes = [0_u8; 16];
    id_bytes.copy_from_slice(&digest.as_bytes()[..16]);
    blocks.push(BlockRecord {
        id: BlockId::from_bytes(id_bytes),
        file_id,
        byte_start: start as u64,
        byte_end: end as u64,
        line_start: line_for_offset(lines, start as u64),
        line_end: line_for_offset(lines, end.saturating_sub(1) as u64),
        content_hash,
    });
}

fn line_for_offset(lines: &[u64], offset: u64) -> u64 {
    lines.partition_point(|start| *start <= offset) as u64
}
fn stale() -> ZxError {
    ZxError::new(
        ErrorCode::IndexStale,
        "file bytes no longer match the indexed hash",
        Recoverability::Refresh,
    )
}
fn missing_is_stale(error: ZxError) -> ZxError {
    if matches!(
        error.code,
        ErrorCode::TargetNotFound | ErrorCode::FileDisappeared
    ) {
        stale()
    } else {
        error
    }
}

/// Maps a read-loop I/O failure of an already-indexed file. A file that
/// disappears mid-read is stale indexed state, not an internal engine failure;
/// permission loss stays a typed security denial.
fn read_error(error: &std::io::Error) -> ZxError {
    match error.kind() {
        std::io::ErrorKind::NotFound => stale(),
        std::io::ErrorKind::PermissionDenied => ZxError::new(
            ErrorCode::PermissionDenied,
            error.to_string(),
            Recoverability::Denied,
        ),
        _ => map_io(error),
    }
}
fn invalid_range() -> ZxError {
    ZxError::new(
        ErrorCode::InvalidInput,
        "requested byte or line range is invalid",
        Recoverability::Replan,
    )
}
fn index_corrupted(message: impl Into<String>) -> ZxError {
    ZxError::new(ErrorCode::IndexCorrupted, message, Recoverability::Repair)
}
fn map_io(error: &std::io::Error) -> ZxError {
    ZxError::new(ErrorCode::Io, error.to_string(), Recoverability::Retry)
}
