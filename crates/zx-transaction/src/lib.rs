//! Durable multi-file transactions for ZX.

use std::{
    collections::HashSet,
    ffi::OsStr,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};
use zx_edit::{ByteEdit, EditEngine, PreparedFileEdit};
use zx_fs::{
    FileSystemIdentity, WorkspaceFs, WorkspaceLockGuard, inspect_bytes, replacement_recovery_path,
    validate_relative_path,
};
use zx_index::{ProjectIndex, ReconciledFile, RemovedFile};
use zx_types::{
    ContentHash, Deadline, EncodingKind, ErrorCode, FileId, LineEnding, Recoverability, TextKind,
    TransactionId, TransactionState, VerificationState, ZxError, ZxResult,
};
use zx_verify::{ExpectedFileState, VerificationEngine, VerificationReport};

const TRANSACTIONS: &str = ".zx/transactions";
const JOURNAL_MAGIC: &[u8; 4] = b"ZXTR";
const JOURNAL_VERSION: u16 = 3;
const MAX_OPERATIONS: usize = 10_000;
const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
const PROGRESS_JOURNAL_INTERVAL: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransactionOperation {
    Edit {
        file_id: FileId,
        expected_hash: ContentHash,
        edits: Vec<ByteEdit>,
    },
    Create {
        relative_path: PathBuf,
        content: Vec<u8>,
        mkdir_parents: bool,
    },
    Delete {
        file_id: FileId,
        expected_hash: ContentHash,
    },
    Rename {
        file_id: FileId,
        expected_hash: ContentHash,
        destination: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailurePoint {
    JournalWrite,
    JournalWriteSequence(u64),
    JournalFlushSequence(u64),
    StagingWrite,
    CommitOperation(usize),
    RollbackOperation(usize),
    IndexPublication,
    Verification,
    Cleanup,
}

#[derive(Clone, Debug, Default)]
pub struct FailureInjection {
    pub point: Option<FailurePoint>,
}

#[derive(Clone, Debug)]
pub struct TransactionMetrics {
    pub validation_time: Duration,
    pub preparation_time: Duration,
    pub commit_time: Duration,
    pub verification_time: Duration,
    pub index_update_time: Duration,
    pub total_time: Duration,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub temporary_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct TransactionResult {
    pub transaction_id: TransactionId,
    pub state: TransactionState,
    pub verification_state: VerificationState,
    pub operations: usize,
    pub verification: Option<VerificationReport>,
    pub metrics: TransactionMetrics,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryReport {
    pub transaction_id: TransactionId,
    pub state: TransactionState,
}

#[derive(Clone, Debug)]
enum PreparedOperation {
    Edit {
        file_id: FileId,
        path: PathBuf,
        old_hash: ContentHash,
        new_hash: ContentHash,
        old_size: u64,
        new_size: u64,
        identity: FileSystemIdentity,
        publication_identity: Option<FileSystemIdentity>,
        restoration_identity: Option<FileSystemIdentity>,
        undo: PathBuf,
        stage: PathBuf,
        encoding: EncodingKind,
        line_ending: LineEnding,
    },
    Create {
        file_id: FileId,
        path: PathBuf,
        new_hash: ContentHash,
        new_size: u64,
        stage: PathBuf,
        publication_identity: Option<FileSystemIdentity>,
        encoding: EncodingKind,
        line_ending: LineEnding,
    },
    Delete {
        file_id: FileId,
        path: PathBuf,
        old_hash: ContentHash,
        old_size: u64,
        identity: FileSystemIdentity,
        restoration_identity: Option<FileSystemIdentity>,
        undo: PathBuf,
        encoding: EncodingKind,
        line_ending: LineEnding,
    },
    Rename {
        file_id: FileId,
        source: PathBuf,
        destination: PathBuf,
        hash: ContentHash,
        size: u64,
        identity: FileSystemIdentity,
        encoding: EncodingKind,
        line_ending: LineEnding,
    },
}

#[derive(Clone, Debug)]
pub struct TransactionEngine {
    filesystem: Arc<WorkspaceFs>,
    index: Arc<ProjectIndex>,
    editor: Arc<EditEngine>,
    verifier: Arc<VerificationEngine>,
    writer: Arc<Mutex<()>>,
    failure: FailureInjection,
}

impl TransactionEngine {
    #[must_use]
    pub fn new(index: Arc<ProjectIndex>) -> Self {
        Self {
            filesystem: index.filesystem(),
            editor: Arc::new(EditEngine::new(Arc::clone(&index))),
            verifier: Arc::new(VerificationEngine::new(Arc::clone(&index))),
            index,
            writer: Arc::new(Mutex::new(())),
            failure: FailureInjection::default(),
        }
    }

    #[must_use]
    pub fn with_failure_injection(mut self, failure: FailureInjection) -> Self {
        self.failure = failure;
        self
    }

    #[must_use]
    pub fn create(&self, operations: Vec<TransactionOperation>) -> Transaction {
        Transaction {
            engine: self.clone(),
            id: TransactionId::new(),
            state: TransactionState::Created,
            verification_state: VerificationState::NotRun,
            operations,
            prepared: Vec::new(),
            sequence: 0,
            progress: 0,
            metrics: TransactionMetrics::zero(),
            started: Instant::now(),
            deadline: None,
            ownership_lock: None,
            path_locks: None,
        }
    }

    /// Discovers every retained transaction journal and deterministically rolls
    /// back recognizable interrupted commits.
    ///
    /// # Errors
    ///
    /// Returns corrupt/incomplete journal, recovery conflict, or rollback errors.
    pub fn recover_all(&self) -> ZxResult<Vec<RecoveryReport>> {
        self.recover_all_with_deadline(&Deadline::unbounded())
    }

    /// Same as [`Self::recover_all`] with cooperative deadline cancellation.
    ///
    /// Checkpoints run between journals: the previous journal is always fully
    /// processed (rolled back and cleaned) when the check runs, so a canceled
    /// recovery leaves every partially repaired journal recoverable by the
    /// next `recover_all` call.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::recover_all`] plus `Canceled`.
    pub fn recover_all_with_deadline(&self, deadline: &Deadline) -> ZxResult<Vec<RecoveryReport>> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let entries = match self.filesystem.read_directory_relative(TRANSACTIONS) {
            Ok(entries) => entries,
            Err(error)
                if matches!(
                    error.code,
                    ErrorCode::FileDisappeared | ErrorCode::TargetNotFound
                ) =>
            {
                return Ok(Vec::new());
            }
            Err(error) => return Err(error),
        };
        let mut reports = Vec::new();
        let mut first_error: Option<ZxError> = None;
        for entry in entries {
            deadline.check()?;
            if entry.file_kind != zx_types::FileKind::Directory {
                continue;
            }
            let Some(lock_identity) = entry
                .relative_path
                .file_name()
                .and_then(|value| value.to_str())
            else {
                continue;
            };
            let _transaction_lock = match self.filesystem.try_lock_transaction(lock_identity) {
                Ok(Some(lock)) => lock,
                Ok(None) => {
                    // A live ZX process still owns this transaction. Never roll back
                    // another process's in-flight journal.
                    continue;
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                    continue;
                }
            };
            let mut journal = match load_latest_journal(&self.filesystem, &entry.relative_path) {
                Ok(journal) => journal,
                Err(error) if error.code == ErrorCode::RecoveryJournalIncomplete => {
                    // A crash before the first journal publication leaves only an
                    // internal staging shell. It cannot own committed work (no final
                    // file is mutated before the first journal), so it may be removed
                    // — but only after proving the directory is exactly that shell.
                    if let Err(error) =
                        cleanup_unjournaled_transaction(&self.filesystem, &entry.relative_path)
                    {
                        first_error.get_or_insert(error);
                    }
                    continue;
                }
                Err(error) => {
                    // Keep the corrupt journal in place as evidence and keep going:
                    // unrelated valid transactions must still be recovered.
                    first_error.get_or_insert(error);
                    continue;
                }
            };
            if let Err(error) = validate_journal_semantics(&entry.relative_path, &journal) {
                first_error.get_or_insert(error);
                continue;
            }
            let mutation_paths = prepared_operation_paths(&journal.prepared)?;
            let _path_locks = self.filesystem.lock_paths(&mutation_paths)?;
            let _visibility_lock = self.filesystem.lock_transaction_visibility()?;
            if matches!(
                journal.state,
                TransactionState::Verified | TransactionState::RolledBack
            ) {
                cleanup_transaction(&self.filesystem, &entry.relative_path)?;
                continue;
            }
            let progress = detect_applied_prefix(self, &journal.prepared)?;
            rollback_prepared(self, &mut journal.prepared, progress, |prepared| {
                record_restoration(
                    &self.filesystem,
                    journal.id,
                    &mut journal.sequence,
                    progress,
                    prepared,
                )
            })?;
            cleanup_transaction(&self.filesystem, &entry.relative_path)?;
            reports.push(RecoveryReport {
                transaction_id: journal.id,
                state: TransactionState::RolledBack,
            });
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(reports)
    }
}

#[derive(Debug)]
pub struct Transaction {
    engine: TransactionEngine,
    id: TransactionId,
    state: TransactionState,
    verification_state: VerificationState,
    operations: Vec<TransactionOperation>,
    prepared: Vec<PreparedOperation>,
    sequence: u64,
    progress: usize,
    metrics: TransactionMetrics,
    started: Instant,
    deadline: Option<Deadline>,
    ownership_lock: Option<WorkspaceLockGuard>,
    path_locks: Option<WorkspaceLockGuard>,
}

impl Transaction {
    #[must_use]
    pub const fn id(&self) -> TransactionId {
        self.id
    }
    #[must_use]
    pub const fn state(&self) -> TransactionState {
        self.state
    }

    /// Attaches a cooperative cancellation deadline for all subsequent
    /// stages (`validate`, `prepare`, `commit_and_verify`).
    ///
    /// The deadline is honored only at safe checkpoints between operations,
    /// so a canceled transaction either never mutated final files or is
    /// recoverable through its journal.
    pub fn set_deadline(&mut self, deadline: Deadline) {
        self.deadline = Some(deadline);
    }

    /// Removes a previously attached deadline.
    pub fn clear_deadline(&mut self) {
        self.deadline = None;
    }

    fn checkpoint(&self) -> ZxResult<()> {
        self.deadline.as_ref().map_or(Ok(()), Deadline::check)
    }

    /// Marks a transaction with no published changes as failed and removes its
    /// staged artifacts and journal, mirroring any other abort before
    /// publication. Returns the original error for the caller to surface.
    fn discard_after_cancel(&mut self, error: ZxError) -> ZxError {
        self.state = TransactionState::Failed;
        let _ = cleanup_transaction(&self.engine.filesystem, &transaction_root(self.id));
        error
    }

    /// Records an operation whose post-failure state could not be proven:
    /// the journal moves to recovery custody and the caller surfaces
    /// `RecoveryRequired`.
    fn unprovable_commit_failure(&mut self, error: &ZxError, state_error: &ZxError) -> ZxError {
        self.state = TransactionState::RecoveryRequired;
        let _ = self.append_journal();
        self.release_runtime_locks();
        ZxError::new(
            ErrorCode::RecoveryRequired,
            format!(
                "commit failed: {}; transaction state could not be proven: {}",
                error.message, state_error.message
            ),
            Recoverability::Repair,
        )
    }

    #[must_use]
    fn verification_deadline(&self) -> Deadline {
        self.deadline.clone().unwrap_or_else(Deadline::unbounded)
    }

    /// Validates all operations without mutating final files.
    ///
    /// # Errors
    ///
    /// Rejects invalid state, conflicts, stale inputs, unsafe paths, encodings, and hard links.
    pub fn validate(&mut self) -> ZxResult<()> {
        match self.validate_inner() {
            Ok(()) => Ok(()),
            Err(error) => {
                if self.state == TransactionState::Created {
                    self.state = TransactionState::Failed;
                }
                Err(error)
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn validate_inner(&mut self) -> ZxResult<()> {
        self.require_state(TransactionState::Created)?;
        let started = Instant::now();
        if self.operations.is_empty() || self.operations.len() > MAX_OPERATIONS {
            return self.fail(
                ErrorCode::TransactionInvalid,
                "transaction operation count is invalid",
            );
        }
        let mut sources = HashSet::new();
        let mut destinations = HashSet::new();
        let mut prepared = Vec::with_capacity(self.operations.len());
        for (number, operation) in self.operations.iter().enumerate() {
            self.checkpoint()?;
            match operation {
                TransactionOperation::Edit {
                    file_id,
                    expected_hash,
                    edits,
                } => {
                    if !sources.insert(*file_id) {
                        return self.fail(
                            ErrorCode::TransactionConflict,
                            "multiple operations target the same file ID",
                        );
                    }
                    prepared.push(prepared_edit(
                        self.engine
                            .editor
                            .prepare_ranges(*file_id, *expected_hash, edits)?,
                        self.id,
                        number,
                    ));
                }
                TransactionOperation::Create {
                    relative_path,
                    content,
                    mkdir_parents,
                } => {
                    let path = validate_transaction_path(relative_path)?;
                    if !destinations.insert(path.clone())
                        || self.engine.filesystem.path_exists(&path)?
                    {
                        return self.fail(
                            ErrorCode::TransactionConflict,
                            "create destination exists or is duplicated",
                        );
                    }
                    let text = inspect_bytes(content);
                    if text.text_kind != TextKind::Text || text.encoding == EncodingKind::Unknown {
                        return self.fail(
                            ErrorCode::UnsupportedEncoding,
                            "created content is not supported text",
                        );
                    }
                    let file_id = FileId::new();
                    if self.engine.index.snapshot().file(file_id).is_some()
                        || !sources.insert(file_id)
                    {
                        return self.fail(
                            ErrorCode::TransactionConflict,
                            "generated file identity collided with an existing or prepared file",
                        );
                    }
                    // Validation must never mutate the workspace. Parent
                    // directories created here could not be rolled back
                    // group-atomically (no directory journal exists), so accept
                    // the flag only when every parent already exists.
                    if *mkdir_parents
                        && let Some(parent) = path.parent()
                        && !parent.as_os_str().is_empty()
                        && !self.engine.filesystem.path_exists(parent)?
                    {
                        return self.fail(
                            ErrorCode::InvalidOperation,
                            "transaction create cannot create parent directories atomically; create the parents first or use mkdir_parents:false",
                        );
                    }
                    prepared.push(PreparedOperation::Create {
                        file_id,
                        path,
                        new_hash: ContentHash::digest(content),
                        new_size: content.len() as u64,
                        stage: artifact(self.id, "stage", number),
                        publication_identity: None,
                        encoding: text.encoding,
                        line_ending: text.line_ending,
                    });
                }
                TransactionOperation::Delete {
                    file_id,
                    expected_hash,
                } => {
                    if !sources.insert(*file_id) {
                        return self.fail(
                            ErrorCode::TransactionConflict,
                            "multiple operations target the same file ID",
                        );
                    }
                    prepared.push(self.prepare_delete(*file_id, *expected_hash, number)?);
                }
                TransactionOperation::Rename {
                    file_id,
                    expected_hash,
                    destination,
                } => {
                    if !sources.insert(*file_id) {
                        return self.fail(
                            ErrorCode::TransactionConflict,
                            "multiple operations target the same file ID",
                        );
                    }
                    let destination = validate_transaction_path(destination)?;
                    if !destinations.insert(destination.clone())
                        || self.engine.filesystem.path_exists(&destination)?
                    {
                        return self.fail(
                            ErrorCode::TransactionConflict,
                            "rename destination exists or is duplicated",
                        );
                    }
                    prepared.push(self.prepare_rename(*file_id, *expected_hash, destination)?);
                }
            }
        }
        self.prepared = prepared;
        self.state = TransactionState::Validated;
        self.metrics.validation_time = started.elapsed();
        Ok(())
    }

    /// Persists staged result and undo bytes plus the first integrity-protected journal.
    ///
    /// # Errors
    ///
    /// Returns invalid-state, staging, journal, or injected failures without changing final files.
    pub fn prepare(&mut self) -> ZxResult<()> {
        match self.prepare_inner() {
            Ok(()) => Ok(()),
            Err(error) => {
                self.state = TransactionState::Failed;
                let _ = cleanup_transaction(&self.engine.filesystem, &transaction_root(self.id));
                self.release_runtime_locks();
                Err(error)
            }
        }
    }

    fn prepare_inner(&mut self) -> ZxResult<()> {
        self.require_state(TransactionState::Validated)?;
        let started = Instant::now();
        let transaction_lock = self
            .engine
            .filesystem
            .lock_transaction(&self.id.to_string())?;
        let mutation_paths = prepared_operation_paths(&self.prepared)?;
        let path_locks = self.engine.filesystem.lock_paths(&mutation_paths)?;
        self.ownership_lock = Some(transaction_lock);
        self.path_locks = Some(path_locks);
        let root = transaction_root(self.id);
        self.engine.filesystem.ensure_directory(TRANSACTIONS)?;
        self.engine.filesystem.ensure_directory(&root)?;
        self.engine
            .filesystem
            .ensure_directory(root.join("stage"))?;
        self.engine.filesystem.ensure_directory(root.join("undo"))?;
        let prepared_operations = self.prepared.clone();
        let requested_operations = self.operations.clone();
        for (number, prepared) in prepared_operations.iter().enumerate() {
            self.checkpoint()?;
            self.inject(FailurePoint::StagingWrite)?;
            self.stage_prepared_operation(number, prepared, &requested_operations[number])?;
        }
        self.state = TransactionState::Prepared;
        self.append_journal()?;
        self.metrics.preparation_time = started.elapsed();
        Ok(())
    }

    /// Stages one operation's artifacts after proving, in a single verified
    /// read under the preparation locks, that the source still matches the
    /// validated plan. The same read feeds the undo image and (for edits) the
    /// recomputed staged result; the deterministic byte composition in
    /// `zx-edit` reproduces the exact bytes the plan was validated against.
    ///
    /// # Errors
    ///
    /// Rejects changed sources/destinations, staging failures, and
    /// prepared/request mismatches without touching final files.
    fn stage_prepared_operation(
        &mut self,
        number: usize,
        prepared: &PreparedOperation,
        requested: &TransactionOperation,
    ) -> ZxResult<()> {
        match (prepared, requested) {
            (
                PreparedOperation::Edit {
                    path,
                    old_hash,
                    identity,
                    undo,
                    stage,
                    ..
                },
                TransactionOperation::Edit { edits, .. },
            ) => {
                let original = read_verified_original(&self.engine, path, *old_hash, *identity)?;
                let result = zx_edit::compose_exact_result(&original, edits)?;
                self.write_artifact(undo, &original)?;
                self.write_artifact(stage, &result)?;
            }
            (
                PreparedOperation::Create { path, stage, .. },
                TransactionOperation::Create { content, .. },
            ) => {
                if self.engine.filesystem.path_exists(path)? {
                    return self.fail(
                        ErrorCode::TransactionConflict,
                        "create destination changed after validation",
                    );
                }
                self.write_artifact(stage, content)?;
                let identity = self
                    .engine
                    .filesystem
                    .metadata_relative(stage)?
                    .filesystem_identity
                    .ok_or_else(recovery_conflict)?;
                if let PreparedOperation::Create {
                    publication_identity,
                    ..
                } = &mut self.prepared[number]
                {
                    *publication_identity = Some(identity);
                }
            }
            (
                PreparedOperation::Delete {
                    undo,
                    path,
                    old_hash,
                    identity,
                    ..
                },
                _,
            ) => {
                let original = read_verified_original(&self.engine, path, *old_hash, *identity)?;
                self.write_artifact(undo, &original)?;
            }
            (
                PreparedOperation::Rename {
                    source,
                    destination,
                    hash,
                    identity,
                    ..
                },
                _,
            ) => {
                read_verified_original(&self.engine, source, *hash, *identity)?;
                if self.engine.filesystem.path_exists(destination)? {
                    return self.fail(
                        ErrorCode::TransactionConflict,
                        "rename destination changed after validation",
                    );
                }
            }
            _ => {
                return self.fail(
                    ErrorCode::TransactionInvalid,
                    "prepared operation/request mismatch",
                );
            }
        }
        Ok(())
    }

    /// Commits, reconciles the index, verifies actual state, and removes recovery artifacts.
    ///
    /// # Errors
    ///
    /// On commit failure attempts reverse rollback; an unprovable rollback becomes `RecoveryRequired`.
    pub fn commit_and_verify(&mut self) -> ZxResult<TransactionResult> {
        self.require_state(TransactionState::Prepared)?;
        if let Err(error) = self.checkpoint() {
            return Err(self.discard_after_cancel(error));
        }
        let writer = Arc::clone(&self.engine.writer);
        let _writer = writer.lock().unwrap_or_else(PoisonError::into_inner);
        // Full workspace scans acquire this same OS lock before discovery. Hold
        // it across every final-file mutation, rollback, and index publication
        // so another process cannot publish a half-committed generation.
        let _visibility_lock = self.engine.filesystem.lock_transaction_visibility()?;
        self.state = TransactionState::Committing;
        self.append_journal()?;
        let commit_started = Instant::now();
        for number in 0..self.prepared.len() {
            // A canceled commit takes the same reverse-rollback path as any
            // other failed operation, so the applied prefix stays provable.
            if let Err(error) = self
                .checkpoint()
                .and_then(|()| self.inject(FailurePoint::CommitOperation(number)))
                .and_then(|()| self.commit_one(number))
            {
                match self.operation_is_final(number) {
                    Ok(true) => self.progress = number + 1,
                    Ok(false) => {}
                    Err(state_error) => {
                        self.metrics.commit_time = commit_started.elapsed();
                        return Err(self.unprovable_commit_failure(&error, &state_error));
                    }
                }
                self.metrics.commit_time = commit_started.elapsed();
                return self.rollback_after(&error);
            }
            self.progress = number + 1;
            let checkpoint_due = self.progress.is_multiple_of(PROGRESS_JOURNAL_INTERVAL)
                && self.progress < self.prepared.len();
            if checkpoint_due && let Err(error) = self.append_journal() {
                self.metrics.commit_time = commit_started.elapsed();
                return self.rollback_after(&error);
            }
        }
        // Recovery does not trust the progress counter blindly: on restart it
        // derives the applied prefix from actual file hashes/identities; the
        // periodic journal above keeps commit intent durable while removing
        // O(N) fsyncs from large atomic edits.
        self.metrics.commit_time = commit_started.elapsed();
        self.state = TransactionState::Committed;
        if let Err(error) = self.append_journal() {
            return self.rollback_after(&error);
        }
        let index_started = Instant::now();
        let publication = self.publish_final_index();
        if let Err(error) = publication {
            self.state = TransactionState::RecoveryRequired;
            let _ = self.append_journal();
            self.release_runtime_locks();
            return Err(wrap(ErrorCode::RecoveryRequired, &error));
        }
        self.metrics.index_update_time = index_started.elapsed();
        self.state = TransactionState::Verifying;
        if let Err(error) = self.append_journal() {
            self.state = TransactionState::RecoveryRequired;
            self.release_runtime_locks();
            return Err(wrap(ErrorCode::RecoveryRequired, &error));
        }
        let verify_started = Instant::now();
        let verification = match self.inject(FailurePoint::Verification).and_then(|()| {
            let deadline = self.verification_deadline();
            self.engine
                .verifier
                .verify_with_deadline(&self.expected_states(), &deadline)
        }) {
            Ok(report) => report,
            Err(error) => {
                self.verification_state = VerificationState::Failed;
                self.state = TransactionState::RecoveryRequired;
                let _ = self.append_journal();
                self.release_runtime_locks();
                return Err(wrap(ErrorCode::RecoveryRequired, &error));
            }
        };
        self.metrics.verification_time = verify_started.elapsed();
        self.verification_state = VerificationState::Passed;
        self.state = TransactionState::Verified;
        if let Err(error) = self.append_journal() {
            self.state = TransactionState::RecoveryRequired;
            self.release_runtime_locks();
            return Err(wrap(ErrorCode::RecoveryRequired, &error));
        }
        if let Err(error) = self
            .inject(FailurePoint::Cleanup)
            .and_then(|()| cleanup_transaction(&self.engine.filesystem, &transaction_root(self.id)))
        {
            self.release_runtime_locks();
            return Err(error);
        }
        self.metrics.total_time = self.started.elapsed();
        self.release_runtime_locks();
        Ok(TransactionResult {
            transaction_id: self.id,
            state: self.state,
            verification_state: self.verification_state,
            operations: self.operations.len(),
            verification: Some(verification),
            metrics: self.metrics.clone(),
        })
    }

    fn publish_final_index(&self) -> ZxResult<()> {
        self.inject(FailurePoint::IndexPublication)?;
        self.engine
            .index
            .reconcile_transaction_delta(&self.final_index_states(), &self.removed_index_states())
            .map(|_| ())
            .map_err(|error| wrap(ErrorCode::IndexInconsistent, &error))
    }

    /// Test/recovery harness: durably records commit intent, applies an exact
    /// prefix, and returns without rollback as if the process terminated.
    ///
    /// # Errors
    ///
    /// Returns invalid-state or commit/journal errors.
    #[doc(hidden)]
    pub fn interrupt_after(&mut self, steps: usize) -> ZxResult<()> {
        self.require_state(TransactionState::Prepared)?;
        if steps > self.prepared.len() {
            return self.fail(
                ErrorCode::TransactionInvalid,
                "interruption prefix exceeds operation count",
            );
        }
        self.state = TransactionState::Committing;
        self.append_journal()?;
        for number in 0..steps {
            self.commit_one(number)?;
            self.progress = number + 1;
            self.append_journal()?;
        }
        self.state = TransactionState::RecoveryRequired;
        let result = self.append_journal();
        self.release_runtime_locks();
        result
    }

    /// Test/recovery harness for the narrow crash window after a filesystem
    /// operation completes but before its progress record is durable.
    ///
    /// # Errors
    ///
    /// Returns invalid-state or commit/journal errors.
    #[doc(hidden)]
    pub fn interrupt_after_unjournaled_operation(&mut self) -> ZxResult<()> {
        self.require_state(TransactionState::Prepared)?;
        if self.prepared.is_empty() {
            return self.fail(
                ErrorCode::TransactionInvalid,
                "cannot interrupt an empty transaction",
            );
        }
        self.state = TransactionState::Committing;
        self.append_journal()?;
        let result = self.commit_one(0);
        self.release_runtime_locks();
        result
    }

    fn release_runtime_locks(&mut self) {
        self.path_locks = None;
        self.ownership_lock = None;
    }

    fn commit_one(&mut self, number: usize) -> ZxResult<()> {
        let operation = self.prepared[number].clone();
        match &operation {
            PreparedOperation::Edit {
                path,
                old_hash,
                new_hash,
                identity,
                stage,
                ..
            } => {
                let bytes = self.engine.filesystem.read_relative(stage)?.bytes;
                if ContentHash::digest(&bytes) != *new_hash {
                    return Err(ZxError::new(
                        ErrorCode::StagingFailed,
                        "staged edit content failed its integrity check",
                        Recoverability::Repair,
                    ));
                }
                self.metrics.bytes_read += bytes.len() as u64;
                self.metrics.bytes_written += bytes.len() as u64;
                let filesystem = Arc::clone(&self.engine.filesystem);
                filesystem.replace_file_atomic_recording_identity(
                    path,
                    *old_hash,
                    *identity,
                    &bytes,
                    |published| {
                        if let PreparedOperation::Edit {
                            publication_identity,
                            ..
                        } = &mut self.prepared[number]
                        {
                            *publication_identity = Some(published);
                        }
                        self.append_journal()
                    },
                )?;
            }
            PreparedOperation::Create {
                path,
                new_hash,
                stage,
                publication_identity,
                ..
            } => {
                let bytes = self.engine.filesystem.read_relative(stage)?.bytes;
                if ContentHash::digest(&bytes) != *new_hash {
                    return Err(ZxError::new(
                        ErrorCode::StagingFailed,
                        "staged create content failed its integrity check",
                        Recoverability::Repair,
                    ));
                }
                self.metrics.bytes_read += bytes.len() as u64;
                self.metrics.bytes_written += bytes.len() as u64;
                self.engine.filesystem.rename_file_if(
                    stage,
                    path,
                    *new_hash,
                    publication_identity.ok_or_else(corrupt_journal)?,
                )?;
            }
            PreparedOperation::Delete {
                path,
                old_hash,
                identity,
                ..
            } => self
                .engine
                .filesystem
                .remove_file_if(path, *old_hash, *identity)?,
            PreparedOperation::Rename {
                source,
                destination,
                hash,
                identity,
                ..
            } => self
                .engine
                .filesystem
                .rename_file_if(source, destination, *hash, *identity)?,
        }
        Ok(())
    }

    fn operation_is_final(&self, number: usize) -> ZxResult<bool> {
        Ok(match &self.prepared[number] {
            operation @ (PreparedOperation::Edit { .. } | PreparedOperation::Create { .. }) => {
                matches!(
                    operation_state(&self.engine, operation)?,
                    AppliedState::Final
                )
            }
            PreparedOperation::Delete { path, .. } => !self.engine.filesystem.path_exists(path)?,
            PreparedOperation::Rename {
                source,
                destination,
                hash,
                identity,
                ..
            } => {
                !self.engine.filesystem.path_exists(source)?
                    && self
                        .engine
                        .filesystem
                        .read_relative(destination)
                        .is_ok_and(|content| content.hash == *hash)
                    && self
                        .engine
                        .filesystem
                        .metadata_relative(destination)?
                        .filesystem_identity
                        == Some(*identity)
            }
        })
    }

    fn rollback_after<T>(&mut self, original: &ZxError) -> ZxResult<T> {
        let result = rollback_prepared(
            &self.engine,
            &mut self.prepared,
            self.progress,
            |prepared| {
                record_restoration(
                    &self.engine.filesystem,
                    self.id,
                    &mut self.sequence,
                    self.progress,
                    prepared,
                )
            },
        );
        match result {
            Ok(()) => {
                self.state = TransactionState::RolledBack;
                let _ = self.append_journal();
                let _ = cleanup_transaction(&self.engine.filesystem, &transaction_root(self.id));
                self.release_runtime_locks();
                if original.code == ErrorCode::Canceled {
                    // A deadline canceled the commit; the applied prefix was
                    // fully rolled back, so surface the cancellation itself
                    // (the workspace is unchanged) rather than a repair issue.
                    Err(ZxError::new(
                        ErrorCode::Canceled,
                        format!(
                            "{:?}: {}; the committed prefix was rolled back",
                            original.code, original.message
                        ),
                        original.recoverability,
                    ))
                } else {
                    Err(wrap(ErrorCode::CommitFailed, original))
                }
            }
            Err(rollback) => {
                self.state = TransactionState::RecoveryRequired;
                let _ = self.append_journal();
                self.release_runtime_locks();
                Err(wrap(ErrorCode::RecoveryRequired, &rollback))
            }
        }
    }

    fn prepare_delete(
        &self,
        id: FileId,
        hash: ContentHash,
        number: usize,
    ) -> ZxResult<PreparedOperation> {
        let record = checked_record(&self.engine, id, hash)?;
        let identity = required_identity(&record)?;
        Ok(PreparedOperation::Delete {
            file_id: id,
            path: record.relative_path,
            old_hash: hash,
            old_size: record.size,
            identity,
            restoration_identity: None,
            undo: artifact(self.id, "undo", number),
            encoding: record.encoding,
            line_ending: record.line_ending,
        })
    }
    fn prepare_rename(
        &self,
        id: FileId,
        hash: ContentHash,
        destination: PathBuf,
    ) -> ZxResult<PreparedOperation> {
        let record = checked_record(&self.engine, id, hash)?;
        let identity = required_identity(&record)?;
        Ok(PreparedOperation::Rename {
            file_id: id,
            source: record.relative_path,
            destination,
            hash,
            size: record.size,
            identity,
            encoding: record.encoding,
            line_ending: record.line_ending,
        })
    }
    fn write_artifact(&mut self, path: &Path, bytes: &[u8]) -> ZxResult<()> {
        self.engine
            .filesystem
            .write_new_atomic(path, bytes)
            .map_err(|e| wrap(ErrorCode::StagingFailed, &e))?;
        self.metrics.temporary_bytes += bytes.len() as u64;
        Ok(())
    }
    fn append_journal(&mut self) -> ZxResult<()> {
        self.inject(FailurePoint::JournalWrite)?;
        let next_sequence = self.sequence.checked_add(1).ok_or_else(corrupt_journal)?;
        self.inject(FailurePoint::JournalWriteSequence(next_sequence))?;
        self.sequence = next_sequence;
        let bytes = encode_journal(
            self.id,
            self.state,
            self.sequence,
            self.progress,
            &self.prepared,
        )?;
        let path = transaction_root(self.id).join(format!("journal-{:020}.zxt", self.sequence));
        self.engine
            .filesystem
            .write_new_atomic(path, &bytes)
            .map_err(|e| wrap(ErrorCode::RecoveryJournalIncomplete, &e))?;
        self.inject(FailurePoint::JournalFlushSequence(self.sequence))
            .map_err(|error| wrap(ErrorCode::RecoveryJournalIncomplete, &error))
    }
    fn require_state(&self, state: TransactionState) -> ZxResult<()> {
        if self.state == state {
            Ok(())
        } else {
            Err(ZxError::new(
                ErrorCode::TransactionStateInvalid,
                format!("expected {state:?}, found {:?}", self.state),
                Recoverability::Replan,
            ))
        }
    }
    fn inject(&self, point: FailurePoint) -> ZxResult<()> {
        if self.engine.failure.point == Some(point) {
            Err(ZxError::new(
                ErrorCode::TransactionFailed,
                format!("injected failure at {point:?}"),
                Recoverability::Retry,
            ))
        } else {
            Ok(())
        }
    }
    #[allow(clippy::unused_self)]
    fn fail<T>(&self, code: ErrorCode, message: &str) -> ZxResult<T> {
        Err(ZxError::new(code, message, Recoverability::Replan))
    }
    fn final_index_states(&self) -> Vec<ReconciledFile> {
        self.prepared
            .iter()
            .filter_map(|op| match op {
                PreparedOperation::Edit {
                    file_id,
                    path,
                    new_hash,
                    ..
                }
                | PreparedOperation::Create {
                    file_id,
                    path,
                    new_hash,
                    ..
                } => Some(reconciled(*file_id, path, *new_hash)),
                PreparedOperation::Delete { .. } => None,
                PreparedOperation::Rename {
                    file_id,
                    destination,
                    hash,
                    ..
                } => Some(reconciled(*file_id, destination, *hash)),
            })
            .collect()
    }
    fn removed_index_states(&self) -> Vec<RemovedFile> {
        self.prepared
            .iter()
            .filter_map(|operation| match operation {
                PreparedOperation::Delete {
                    file_id,
                    path,
                    old_hash,
                    ..
                } => Some(RemovedFile {
                    file_id: *file_id,
                    relative_path: path.clone(),
                    content_hash: *old_hash,
                }),
                _ => None,
            })
            .collect()
    }

    fn expected_states(&self) -> Vec<ExpectedFileState> {
        expected_states(&self.prepared, false)
    }
}

impl TransactionMetrics {
    fn zero() -> Self {
        Self {
            validation_time: Duration::ZERO,
            preparation_time: Duration::ZERO,
            commit_time: Duration::ZERO,
            verification_time: Duration::ZERO,
            index_update_time: Duration::ZERO,
            total_time: Duration::ZERO,
            bytes_read: 0,
            bytes_written: 0,
            temporary_bytes: 0,
        }
    }
}

fn prepared_edit(edit: PreparedFileEdit, id: TransactionId, number: usize) -> PreparedOperation {
    let text = inspect_bytes(&edit.result_bytes);
    PreparedOperation::Edit {
        file_id: edit.file_id,
        path: edit.relative_path,
        old_hash: edit.original_hash,
        new_hash: edit.result_hash,
        old_size: edit.original_bytes.len() as u64,
        new_size: edit.result_bytes.len() as u64,
        identity: edit.filesystem_identity,
        publication_identity: None,
        restoration_identity: None,
        undo: artifact(id, "undo", number),
        stage: artifact(id, "stage", number),
        encoding: text.encoding,
        line_ending: text.line_ending,
    }
}
fn checked_record(
    engine: &TransactionEngine,
    id: FileId,
    hash: ContentHash,
) -> ZxResult<zx_index::FileRecord> {
    let record = engine
        .index
        .snapshot()
        .file(id)
        .cloned()
        .ok_or_else(|| conflict("file ID is absent"))?;
    if record.content_hash != hash {
        return Err(conflict("file hash is stale"));
    }
    // Full content read: validate must detect content-only tamper (index-stale)
    // before any staging work and keep the snapshot record's provenience. The
    // prepare stage re-proves liveness once under the path locks, and the
    // commit's protected mutation re-verifies again; this pass is the plan's
    // staleness gate, not a duplicate of those.
    engine
        .index
        .read_file_state(id, &record.relative_path, hash)?;
    let current = engine.filesystem.metadata_relative(&record.relative_path)?;
    if record.hard_link_count != Some(1) || current.hard_link_count != Some(1) {
        return Err(ZxError::new(
            ErrorCode::HardLinkAmbiguous,
            "transaction target has multiple/unknown hard links",
            Recoverability::Denied,
        ));
    }
    if current.filesystem_identity != record.filesystem_identity {
        return Err(conflict("file identity changed"));
    }
    Ok(record)
}
fn required_identity(record: &zx_index::FileRecord) -> ZxResult<FileSystemIdentity> {
    record
        .filesystem_identity
        .ok_or_else(|| conflict("filesystem identity unavailable"))
}
fn conflict(message: &str) -> ZxError {
    ZxError::new(
        ErrorCode::TransactionConflict,
        message,
        Recoverability::Refresh,
    )
}
fn artifact(id: TransactionId, kind: &str, number: usize) -> PathBuf {
    transaction_root(id)
        .join(kind)
        .join(format!("{number:08}.bin"))
}
fn transaction_root(id: TransactionId) -> PathBuf {
    PathBuf::from(TRANSACTIONS).join(id.to_string())
}
fn validate_transaction_path(path: impl AsRef<Path>) -> ZxResult<PathBuf> {
    let path = validate_relative_path(path)?;
    // Any component naming the engine metadata namespace is reserved, not just
    // the first one: a normalized `./.zx` or a nested `.zx` must not reach the
    // transaction engine either.
    if path.components().any(|component| {
        matches!(component, Component::Normal(part) if is_reserved_metadata_component(part))
    }) {
        return Err(ZxError::new(
            ErrorCode::InvalidPath,
            "transaction operations cannot target the reserved .zx namespace",
            Recoverability::Denied,
        ));
    }
    if path.components().any(|component| {
        component
            .as_os_str()
            .to_string_lossy()
            .to_ascii_lowercase()
            .starts_with(".zx-recovery-")
    }) {
        return Err(ZxError::new(
            ErrorCode::InvalidPath,
            "transaction operations cannot target internal replacement-recovery entries",
            Recoverability::Denied,
        ));
    }
    Ok(path)
}

/// True when one path component names the engine metadata namespace under the
/// spellings Windows treats as equivalent: ASCII case differences, an NTFS
/// alternate-data-stream suffix (`:stream`), and trailing dots or spaces (which
/// Windows strips from a name) all resolve to `.zx`.
fn is_reserved_metadata_component(component: &OsStr) -> bool {
    let text = component.to_string_lossy();
    let base = text.split(':').next().unwrap_or_default();
    base.trim_end_matches([' ', '.'])
        .eq_ignore_ascii_case(".zx")
}
fn reconciled(id: FileId, path: &Path, hash: ContentHash) -> ReconciledFile {
    ReconciledFile {
        file_id: id,
        relative_path: path.to_path_buf(),
        content_hash: hash,
    }
}
fn wrap(code: ErrorCode, error: &ZxError) -> ZxError {
    ZxError::new(
        code,
        format!("{:?}: {}", error.code, error.message),
        Recoverability::Repair,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AppliedState {
    Original,
    Final,
}

fn prepared_operation_paths(prepared: &[PreparedOperation]) -> ZxResult<Vec<PathBuf>> {
    let mut paths = Vec::with_capacity(prepared.len().saturating_mul(4));
    for operation in prepared {
        match operation {
            PreparedOperation::Edit {
                path,
                identity,
                publication_identity,
                restoration_identity,
                ..
            } => {
                paths.push(path.clone());
                paths.push(replacement_recovery_path(path, *identity)?);
                if let Some(identity) = publication_identity {
                    paths.push(replacement_recovery_path(path, *identity)?);
                }
                if let Some(identity) = restoration_identity {
                    paths.push(replacement_recovery_path(path, *identity)?);
                }
            }
            PreparedOperation::Create { path, .. } | PreparedOperation::Delete { path, .. } => {
                paths.push(path.clone());
            }
            PreparedOperation::Rename {
                source,
                destination,
                ..
            } => {
                paths.push(source.clone());
                paths.push(destination.clone());
            }
        }
    }
    Ok(paths)
}

/// Reads the true original bytes of a prepared source and proves they still
/// match the validated plan (hash + identity + unambiguous hard-link count).
///
/// Called once per operation inside `prepare` under the transaction and path
/// locks, so its returned bytes are exactly the undo/stage inputs; separate
/// validation and staging reads of the same file are no longer required.
fn read_verified_original(
    engine: &TransactionEngine,
    path: &Path,
    expected_hash: ContentHash,
    expected_identity: FileSystemIdentity,
) -> ZxResult<Vec<u8>> {
    let content = engine.filesystem.read_relative(path)?;
    let metadata = engine.filesystem.metadata_relative(path)?;
    if content.hash != expected_hash
        || metadata.filesystem_identity != Some(expected_identity)
        || metadata.hard_link_count != Some(1)
    {
        return Err(conflict("transaction source changed after validation"));
    }
    Ok(content.bytes)
}

fn detect_applied_prefix(
    engine: &TransactionEngine,
    prepared: &[PreparedOperation],
) -> ZxResult<usize> {
    let mut progress = 0;
    let mut found_original = false;
    for operation in prepared {
        match operation_state(engine, operation)? {
            AppliedState::Final if found_original => return Err(recovery_conflict()),
            AppliedState::Final => progress += 1,
            AppliedState::Original => found_original = true,
        }
    }
    Ok(progress)
}

fn matches_original_identity(
    current: Option<FileSystemIdentity>,
    original: FileSystemIdentity,
    restored: Option<FileSystemIdentity>,
) -> bool {
    current == Some(original) || (restored.is_some() && current == restored)
}

fn original_state(
    current: ContentHash,
    expected: ContentHash,
    metadata: &zx_fs::FileMetadata,
    identity: FileSystemIdentity,
    restored: Option<FileSystemIdentity>,
) -> ZxResult<AppliedState> {
    if current == expected
        && metadata.hard_link_count == Some(1)
        && matches_original_identity(metadata.filesystem_identity, identity, restored)
    {
        Ok(AppliedState::Original)
    } else {
        Err(recovery_conflict())
    }
}

fn recovery_object_matches(
    engine: &TransactionEngine,
    target: &Path,
    expected_hash: ContentHash,
    expected_identity: FileSystemIdentity,
) -> ZxResult<bool> {
    let recovery = replacement_recovery_path(target, expected_identity)?;
    if !engine.filesystem.path_exists(&recovery)? {
        return Ok(false);
    }
    let content = engine
        .filesystem
        .read_relative(&recovery)
        .map_err(|_| recovery_conflict())?;
    let metadata = engine
        .filesystem
        .metadata_relative(&recovery)
        .map_err(|_| recovery_conflict())?;
    Ok(content.hash == expected_hash
        && metadata.filesystem_identity == Some(expected_identity)
        && metadata.hard_link_count == Some(1))
}

fn edit_operation_state(
    engine: &TransactionEngine,
    path: &Path,
    old_hash: ContentHash,
    new_hash: ContentHash,
    identity: FileSystemIdentity,
    restoration_identity: Option<FileSystemIdentity>,
    publication_identity: Option<FileSystemIdentity>,
) -> ZxResult<AppliedState> {
    let path_exists = engine.filesystem.path_exists(path)?;

    if !path_exists {
        let original_is_staged = recovery_object_matches(engine, path, old_hash, identity)?;

        let published_is_staged = if let Some(published) = publication_identity {
            recovery_object_matches(engine, path, new_hash, published)?
        } else {
            false
        };

        if original_is_staged || published_is_staged {
            return Ok(AppliedState::Final);
        }

        return Err(recovery_conflict());
    }

    let current = engine
        .filesystem
        .read_relative(path)
        .map_err(|_| recovery_conflict())?;
    let metadata = engine
        .filesystem
        .metadata_relative(path)
        .map_err(|_| recovery_conflict())?;

    if current.hash == new_hash
        && publication_identity.is_some()
        && metadata.filesystem_identity == publication_identity
        && metadata.hard_link_count == Some(1)
    {
        return Ok(AppliedState::Final);
    }

    let state = original_state(
        current.hash,
        old_hash,
        &metadata,
        identity,
        restoration_identity,
    );

    match state {
        Ok(AppliedState::Original) => {
            if let Some(published) = publication_identity
                && recovery_object_matches(engine, path, new_hash, published)?
            {
                return Ok(AppliedState::Final);
            }

            if recovery_object_matches(engine, path, old_hash, identity)? {
                return Ok(AppliedState::Final);
            }

            Ok(AppliedState::Original)
        }
        other => other,
    }
}

fn operation_state(
    engine: &TransactionEngine,
    operation: &PreparedOperation,
) -> ZxResult<AppliedState> {
    match operation {
        PreparedOperation::Edit {
            path,
            old_hash,
            restoration_identity,
            new_hash,
            identity,
            publication_identity,
            ..
        } => edit_operation_state(
            engine,
            path,
            *old_hash,
            *new_hash,
            *identity,
            *restoration_identity,
            *publication_identity,
        ),
        PreparedOperation::Create {
            path,
            new_hash,
            new_size,
            publication_identity,
            ..
        } => {
            if !engine.filesystem.path_exists(path)? {
                return Ok(AppliedState::Original);
            }
            let current = engine.filesystem.read_relative(path)?;
            let metadata = engine.filesystem.metadata_relative(path)?;
            if current.hash == *new_hash
                && current.bytes.len() as u64 == *new_size
                && metadata.filesystem_identity
                    == Some(publication_identity.ok_or_else(corrupt_journal)?)
                && metadata.hard_link_count == Some(1)
            {
                Ok(AppliedState::Final)
            } else {
                Err(recovery_conflict())
            }
        }
        PreparedOperation::Delete {
            path,
            old_hash,
            restoration_identity,
            identity,
            ..
        } => {
            if !engine.filesystem.path_exists(path)? {
                return Ok(AppliedState::Final);
            }
            let current = engine.filesystem.read_relative(path)?;
            let metadata = engine.filesystem.metadata_relative(path)?;
            original_state(
                current.hash,
                *old_hash,
                &metadata,
                *identity,
                *restoration_identity,
            )
        }
        PreparedOperation::Rename {
            source,
            destination,
            hash,
            identity,
            ..
        } => {
            let source_exists = engine.filesystem.path_exists(source)?;
            let destination_exists = engine.filesystem.path_exists(destination)?;
            if source_exists && !destination_exists {
                let current = engine.filesystem.read_relative(source)?;
                let metadata = engine.filesystem.metadata_relative(source)?;
                if current.hash == *hash && metadata.filesystem_identity == Some(*identity) {
                    return Ok(AppliedState::Original);
                }
            } else if !source_exists && destination_exists {
                let current = engine.filesystem.read_relative(destination)?;
                let metadata = engine.filesystem.metadata_relative(destination)?;
                if current.hash == *hash && metadata.filesystem_identity == Some(*identity) {
                    return Ok(AppliedState::Final);
                }
            }
            Err(recovery_conflict())
        }
    }
}

fn record_restoration(
    fs: &WorkspaceFs,
    id: TransactionId,
    sequence: &mut u64,
    progress: usize,
    prepared: &[PreparedOperation],
) -> ZxResult<()> {
    *sequence = sequence.checked_add(1).ok_or_else(corrupt_journal)?;
    let bytes = encode_journal(
        id,
        TransactionState::RecoveryRequired,
        *sequence,
        progress,
        prepared,
    )?;
    fs.write_new_atomic(
        transaction_root(id).join(format!("journal-{:020}.zxt", *sequence)),
        &bytes,
    )
}

fn set_restoration_identity(
    operation: &mut PreparedOperation,
    restored: FileSystemIdentity,
) -> ZxResult<()> {
    match operation {
        PreparedOperation::Edit {
            restoration_identity,
            ..
        }
        | PreparedOperation::Delete {
            restoration_identity,
            ..
        } => {
            *restoration_identity = Some(restored);
            Ok(())
        }
        _ => Err(corrupt_journal()),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn rollback_edit_safely(
    engine: &TransactionEngine,
    prepared: &mut [PreparedOperation],
    number: usize,
    path: &Path,
    old_hash: ContentHash,
    new_hash: ContentHash,
    original_identity: FileSystemIdentity,
    publication_identity: Option<FileSystemIdentity>,
    restoration_identity: Option<FileSystemIdentity>,
    undo: &Path,
    record: &mut impl FnMut(&[PreparedOperation]) -> ZxResult<()>,
) -> ZxResult<()> {
    let original_recovery = replacement_recovery_path(path, original_identity)?;
    if recovery_object_matches(engine, path, old_hash, original_identity)? {
        if engine.filesystem.path_exists(path)? {
            let current = engine
                .filesystem
                .read_relative(path)
                .map_err(|_| recovery_conflict())?;
            let metadata = engine
                .filesystem
                .metadata_relative(path)
                .map_err(|_| recovery_conflict())?;
            let is_published = publication_identity.is_some_and(|published| {
                current.hash == new_hash
                    && metadata.filesystem_identity == Some(published)
                    && metadata.hard_link_count == Some(1)
            });
            let is_restored_copy = restoration_identity.is_some_and(|restored| {
                current.hash == old_hash
                    && metadata.filesystem_identity == Some(restored)
                    && metadata.hard_link_count == Some(1)
            });
            if is_published {
                engine.filesystem.remove_file_if(
                    path,
                    new_hash,
                    publication_identity.ok_or_else(recovery_conflict)?,
                )?;
            } else if is_restored_copy {
                engine.filesystem.remove_file_if(
                    path,
                    old_hash,
                    restoration_identity.ok_or_else(recovery_conflict)?,
                )?;
            } else {
                // Do not remove an unrelated object even if it has the expected
                // pathname or coincidentally matching bytes.
                return Err(recovery_conflict());
            }
        }
        engine
            .filesystem
            .rename_file_if(&original_recovery, path, old_hash, original_identity)?;
        return Ok(());
    }

    if let Some(published_identity) = publication_identity {
        let published_recovery = replacement_recovery_path(path, published_identity)?;
        if recovery_object_matches(engine, path, new_hash, published_identity)? {
            if engine.filesystem.path_exists(path)? {
                let current = engine
                    .filesystem
                    .read_relative(path)
                    .map_err(|_| recovery_conflict())?;
                let metadata = engine
                    .filesystem
                    .metadata_relative(path)
                    .map_err(|_| recovery_conflict())?;
                if current.hash != old_hash
                    || !matches_original_identity(
                        metadata.filesystem_identity,
                        original_identity,
                        restoration_identity,
                    )
                    || metadata.hard_link_count != Some(1)
                {
                    return Err(recovery_conflict());
                }
                // The old state is already visible; remove only the exactly
                // identified published object retained at its recovery name.
                engine.filesystem.remove_file_if(
                    &published_recovery,
                    new_hash,
                    published_identity,
                )?;
                return Ok(());
            }
            let old = engine.filesystem.read_relative(undo)?.bytes;
            if ContentHash::digest(&old) != old_hash {
                return Err(corrupt_journal());
            }
            // The target is vacant and the published object is safely retained.
            // Create the old bytes with no-replace semantics; if a foreign target
            // appears, leave the recovery object intact and fail closed.
            engine
                .filesystem
                .write_new_atomic_recording_identity(path, &old, |restored| {
                    set_restoration_identity(&mut prepared[number], restored)?;
                    record(prepared)
                })?;
            engine
                .filesystem
                .remove_file_if(&published_recovery, new_hash, published_identity)?;
            return Ok(());
        }
    }

    let current = engine
        .filesystem
        .read_relative(path)
        .map_err(|_| recovery_conflict())?;
    if current.hash != new_hash {
        return Err(recovery_conflict());
    }
    let identity = publication_identity.ok_or_else(recovery_conflict)?;
    let old = engine.filesystem.read_relative(undo)?.bytes;
    if ContentHash::digest(&old) != old_hash {
        return Err(corrupt_journal());
    }
    engine.filesystem.replace_file_atomic_recording_identity(
        path,
        new_hash,
        identity,
        &old,
        |restored| {
            set_restoration_identity(&mut prepared[number], restored)?;
            record(prepared)
        },
    )?;
    Ok(())
}

fn rollback_prepared(
    engine: &TransactionEngine,
    prepared: &mut [PreparedOperation],
    progress: usize,
    mut record: impl FnMut(&[PreparedOperation]) -> ZxResult<()>,
) -> ZxResult<()> {
    for (reverse, number) in (0..progress).rev().enumerate() {
        let operation = prepared[number].clone();
        if engine.failure.point == Some(FailurePoint::RollbackOperation(reverse)) {
            return Err(ZxError::new(
                ErrorCode::RollbackFailed,
                "injected rollback failure",
                Recoverability::Repair,
            ));
        }
        match &operation {
            PreparedOperation::Edit {
                path,
                old_hash,
                new_hash,
                undo,
                identity,
                publication_identity,
                restoration_identity,
                ..
            } => rollback_edit_safely(
                engine,
                prepared,
                number,
                path,
                *old_hash,
                *new_hash,
                *identity,
                *publication_identity,
                *restoration_identity,
                undo,
                &mut record,
            )?,
            PreparedOperation::Create {
                path,
                new_hash,
                publication_identity,
                ..
            } => {
                let current = engine.filesystem.read_relative(path)?;
                if current.hash != *new_hash {
                    return Err(recovery_conflict());
                }
                engine.filesystem.remove_file_if(
                    path,
                    *new_hash,
                    publication_identity.ok_or_else(corrupt_journal)?,
                )?;
            }
            PreparedOperation::Delete {
                path,
                old_hash,
                undo,
                ..
            } => {
                if engine.filesystem.path_exists(path)? {
                    return Err(recovery_conflict());
                }
                let old = engine.filesystem.read_relative(undo)?.bytes;
                if ContentHash::digest(&old) != *old_hash {
                    return Err(corrupt_journal());
                }
                engine
                    .filesystem
                    .write_new_atomic_recording_identity(path, &old, |restored| {
                        set_restoration_identity(&mut prepared[number], restored)?;
                        record(prepared)
                    })?;
            }
            PreparedOperation::Rename {
                source,
                destination,
                hash,
                identity,
                ..
            } => {
                if engine.filesystem.path_exists(source)? {
                    return Err(recovery_conflict());
                }
                let current = engine.filesystem.read_relative(destination)?;
                if current.hash != *hash {
                    return Err(recovery_conflict());
                }
                engine
                    .filesystem
                    .rename_file_if(destination, source, *hash, *identity)?;
            }
        }
    }
    let original_index = original_index_states(prepared);
    // Atomic file replacement changes filesystem identity even when the restored
    // bytes/hash match the original. Reconcile the published index after every
    // successful rollback so identity/metadata are refreshed before verification.
    // This publishes one complete all-original generation; readers never observe
    // a partially rolled-back generation.
    engine.index.reconcile_transaction(&original_index)?;
    engine.verifier.verify(&expected_states(prepared, true))?;
    Ok(())
}

fn original_index_states(ops: &[PreparedOperation]) -> Vec<ReconciledFile> {
    ops.iter()
        .filter_map(|op| match op {
            PreparedOperation::Edit {
                file_id,
                path,
                old_hash,
                ..
            }
            | PreparedOperation::Delete {
                file_id,
                path,
                old_hash,
                ..
            } => Some(reconciled(*file_id, path, *old_hash)),
            PreparedOperation::Create { .. } => None,
            PreparedOperation::Rename {
                file_id,
                source,
                hash,
                ..
            } => Some(reconciled(*file_id, source, *hash)),
        })
        .collect()
}
#[allow(clippy::too_many_lines)]
fn expected_states(ops: &[PreparedOperation], original: bool) -> Vec<ExpectedFileState> {
    let mut states = Vec::new();
    for op in ops {
        match (op, original) {
            (
                PreparedOperation::Edit {
                    file_id,
                    path,
                    old_hash,
                    new_hash,
                    old_size,
                    new_size,
                    encoding,
                    line_ending,
                    ..
                },
                _,
            ) => states.push(expected(
                Some(*file_id),
                path,
                if original { *old_hash } else { *new_hash },
                if original { *old_size } else { *new_size },
                *encoding,
                *line_ending,
            )),
            (
                PreparedOperation::Create {
                    file_id,
                    path,
                    new_hash,
                    new_size,
                    encoding,
                    line_ending,
                    ..
                },
                false,
            ) => states.push(expected(
                Some(*file_id),
                path,
                *new_hash,
                *new_size,
                *encoding,
                *line_ending,
            )),
            (PreparedOperation::Create { path, .. }, true)
            | (PreparedOperation::Delete { path, .. }, false) => {
                states.push(ExpectedFileState::absent(path.clone()));
            }
            (
                PreparedOperation::Delete {
                    file_id,
                    path,
                    old_hash,
                    old_size,
                    encoding,
                    line_ending,
                    ..
                },
                true,
            ) => states.push(expected(
                Some(*file_id),
                path,
                *old_hash,
                *old_size,
                *encoding,
                *line_ending,
            )),
            (
                PreparedOperation::Rename {
                    file_id,
                    source,
                    destination,
                    hash,
                    size,
                    encoding,
                    line_ending,
                    ..
                },
                false,
            ) => {
                states.push(ExpectedFileState::absent(source.clone()));
                states.push(expected(
                    Some(*file_id),
                    destination,
                    *hash,
                    *size,
                    *encoding,
                    *line_ending,
                ));
            }
            (
                PreparedOperation::Rename {
                    file_id,
                    source,
                    destination,
                    hash,
                    size,
                    encoding,
                    line_ending,
                    ..
                },
                true,
            ) => {
                states.push(expected(
                    Some(*file_id),
                    source,
                    *hash,
                    *size,
                    *encoding,
                    *line_ending,
                ));
                states.push(ExpectedFileState::absent(destination.clone()));
            }
        }
    }
    states
}
fn expected(
    id: Option<FileId>,
    path: &Path,
    hash: ContentHash,
    size: u64,
    encoding: EncodingKind,
    line_ending: LineEnding,
) -> ExpectedFileState {
    ExpectedFileState {
        file_id: id,
        relative_path: path.to_path_buf(),
        content_hash: Some(hash),
        size: Some(size),
        encoding: Some(encoding),
        line_ending: Some(line_ending),
    }
}
fn recovery_conflict() -> ZxError {
    ZxError::new(
        ErrorCode::RecoveryConflict,
        "current filesystem state is neither the journaled original nor transaction result",
        Recoverability::Denied,
    )
}
fn corrupt_journal() -> ZxError {
    ZxError::new(
        ErrorCode::RecoveryJournalCorrupt,
        "transaction journal or artifact integrity check failed",
        Recoverability::Denied,
    )
}

#[derive(Debug)]
struct JournalSnapshot {
    sequence: u64,
    id: TransactionId,
    state: TransactionState,
    prepared: Vec<PreparedOperation>,
}

fn validate_journal_semantics(root: &Path, journal: &JournalSnapshot) -> ZxResult<()> {
    if root != transaction_root(journal.id) || journal.prepared.is_empty() {
        return Err(corrupt_journal());
    }
    let mut file_ids = HashSet::new();
    let mut namespace_paths = HashSet::new();
    for (number, operation) in journal.prepared.iter().enumerate() {
        let valid = match operation {
            PreparedOperation::Edit {
                file_id,
                path,
                undo,
                stage,
                ..
            } => {
                file_ids.insert(*file_id)
                    && namespace_paths.insert(path.clone())
                    && validate_transaction_path(path).is_ok()
                    && *undo == artifact(journal.id, "undo", number)
                    && *stage == artifact(journal.id, "stage", number)
            }
            PreparedOperation::Create {
                file_id,
                path,
                stage,
                ..
            } => {
                file_ids.insert(*file_id)
                    && namespace_paths.insert(path.clone())
                    && validate_transaction_path(path).is_ok()
                    && *stage == artifact(journal.id, "stage", number)
            }
            PreparedOperation::Delete {
                file_id,
                path,
                undo,
                ..
            } => {
                file_ids.insert(*file_id)
                    && namespace_paths.insert(path.clone())
                    && validate_transaction_path(path).is_ok()
                    && *undo == artifact(journal.id, "undo", number)
            }
            PreparedOperation::Rename {
                file_id,
                source,
                destination,
                ..
            } => {
                file_ids.insert(*file_id)
                    && namespace_paths.insert(source.clone())
                    && namespace_paths.insert(destination.clone())
                    && validate_transaction_path(source).is_ok()
                    && validate_transaction_path(destination).is_ok()
            }
        };
        if !valid {
            return Err(corrupt_journal());
        }
    }
    Ok(())
}
fn encode_journal(
    id: TransactionId,
    state: TransactionState,
    sequence: u64,
    progress: usize,
    ops: &[PreparedOperation],
) -> ZxResult<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(JOURNAL_MAGIC);
    out.extend_from_slice(&JOURNAL_VERSION.to_le_bytes());
    out.extend_from_slice(id.as_bytes());
    out.push(state_code(state));
    out.extend_from_slice(&sequence.to_le_bytes());
    let progress = u32::try_from(progress).map_err(|_| corrupt_journal())?;
    let operation_count = u32::try_from(ops.len()).map_err(|_| corrupt_journal())?;
    out.extend_from_slice(&progress.to_le_bytes());
    out.extend_from_slice(&operation_count.to_le_bytes());
    for op in ops {
        encode_op(&mut out, op)?;
    }
    let hash = ContentHash::digest(&out);
    out.extend_from_slice(hash.as_bytes());
    Ok(out)
}
fn encode_op(out: &mut Vec<u8>, op: &PreparedOperation) -> ZxResult<()> {
    match op {
        PreparedOperation::Edit {
            file_id,
            path,
            old_hash,
            new_hash,
            old_size,
            new_size,
            identity,
            publication_identity,
            restoration_identity,
            undo,
            stage,
            encoding,
            line_ending,
        } => {
            out.push(1);
            id_hash_identity(out, *file_id, *old_hash, *identity);
            match publication_identity {
                Some(value) => {
                    out.push(1);
                    out.extend_from_slice(&value.filesystem.to_le_bytes());
                    out.extend_from_slice(&value.file.to_le_bytes());
                }
                None => out.push(0),
            }
            optional_identity_out(out, *restoration_identity);
            out.extend_from_slice(new_hash.as_bytes());
            out.extend_from_slice(&old_size.to_le_bytes());
            out.extend_from_slice(&new_size.to_le_bytes());
            path_out(out, path)?;
            path_out(out, undo)?;
            path_out(out, stage)?;
            out.push(encoding_code(*encoding));
            out.push(line_code(*line_ending));
        }
        PreparedOperation::Create {
            file_id,
            path,
            new_hash,
            new_size,
            stage,
            publication_identity,
            encoding,
            line_ending,
        } => {
            out.push(2);
            id_hash_identity(
                out,
                *file_id,
                *new_hash,
                publication_identity.ok_or_else(corrupt_journal)?,
            );
            out.extend_from_slice(&new_size.to_le_bytes());
            path_out(out, path)?;
            path_out(out, stage)?;
            out.push(encoding_code(*encoding));
            out.push(line_code(*line_ending));
        }
        PreparedOperation::Delete {
            file_id,
            path,
            old_hash,
            old_size,
            identity,
            restoration_identity,
            undo,
            encoding,
            line_ending,
        } => {
            out.push(3);
            id_hash_identity(out, *file_id, *old_hash, *identity);
            optional_identity_out(out, *restoration_identity);
            out.extend_from_slice(&old_size.to_le_bytes());
            path_out(out, path)?;
            path_out(out, undo)?;
            out.push(encoding_code(*encoding));
            out.push(line_code(*line_ending));
        }
        PreparedOperation::Rename {
            file_id,
            source,
            destination,
            hash,
            size,
            identity,
            encoding,
            line_ending,
        } => {
            out.push(4);
            id_hash_identity(out, *file_id, *hash, *identity);
            out.extend_from_slice(&size.to_le_bytes());
            path_out(out, source)?;
            path_out(out, destination)?;
            out.push(encoding_code(*encoding));
            out.push(line_code(*line_ending));
        }
    }
    Ok(())
}
fn optional_identity_out(out: &mut Vec<u8>, identity: Option<FileSystemIdentity>) {
    match identity {
        Some(value) => {
            out.push(1);
            out.extend_from_slice(&value.filesystem.to_le_bytes());
            out.extend_from_slice(&value.file.to_le_bytes());
        }
        None => out.push(0),
    }
}
fn id_hash_identity(
    out: &mut Vec<u8>,
    id: FileId,
    hash: ContentHash,
    identity: FileSystemIdentity,
) {
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(&identity.filesystem.to_le_bytes());
    out.extend_from_slice(&identity.file.to_le_bytes());
}
fn path_out(out: &mut Vec<u8>, path: &Path) -> ZxResult<()> {
    let value = path
        .to_str()
        .ok_or_else(|| {
            ZxError::new(
                ErrorCode::TransactionInvalid,
                "transaction paths must be UTF-8",
                Recoverability::Replan,
            )
        })?
        .as_bytes();
    let len = u32::try_from(value.len()).map_err(|_| corrupt_journal())?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn load_latest_journal(fs: &WorkspaceFs, root: &Path) -> ZxResult<JournalSnapshot> {
    let mut journals = fs
        .read_directory_relative(root)?
        .into_iter()
        .filter(|e| {
            e.relative_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| {
                    n.starts_with("journal-")
                        && Path::new(n)
                            .extension()
                            .is_some_and(|extension| extension.eq_ignore_ascii_case("zxt"))
                })
        })
        .collect::<Vec<_>>();
    journals.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    let path = &journals
        .last()
        .ok_or_else(|| {
            ZxError::new(
                ErrorCode::RecoveryJournalIncomplete,
                "transaction directory has no journal",
                Recoverability::Repair,
            )
        })?
        .relative_path;
    let bytes = fs.read_relative(path)?.bytes;
    decode_journal(&bytes)
}
fn decode_journal(bytes: &[u8]) -> ZxResult<JournalSnapshot> {
    if bytes.len() > MAX_JOURNAL_BYTES || bytes.len() < 67 {
        return Err(corrupt_journal());
    }
    let (data, checksum) = bytes.split_at(bytes.len() - 32);
    if ContentHash::digest(data).as_bytes() != checksum {
        return Err(corrupt_journal());
    }
    let mut r = Reader {
        bytes: data,
        pos: 0,
    };
    if r.take(4)? != JOURNAL_MAGIC || r.u16()? != JOURNAL_VERSION {
        return Err(corrupt_journal());
    }
    let id = TransactionId::from_bytes(r.array()?);
    let state = state_from(r.u8()?)?;
    let sequence = r.u64()?;
    let progress = r.u32()? as usize;
    let count = r.u32()? as usize;
    if count > MAX_OPERATIONS || progress > count {
        return Err(corrupt_journal());
    }
    let mut prepared = Vec::with_capacity(count);
    for _ in 0..count {
        prepared.push(decode_op(&mut r)?);
    }
    if r.pos != data.len() {
        return Err(corrupt_journal());
    }
    Ok(JournalSnapshot {
        sequence,
        id,
        state,
        prepared,
    })
}
fn decode_op(r: &mut Reader<'_>) -> ZxResult<PreparedOperation> {
    let kind = r.u8()?;
    let file_id = FileId::from_bytes(r.array()?);
    let hash = ContentHash::from_bytes(r.array()?);
    match kind {
        1 => {
            let identity = r.identity()?;
            let publication_identity = match r.u8()? {
                0 => None,
                1 => Some(r.identity()?),
                _ => return Err(corrupt_journal()),
            };
            let restoration_identity = r.optional_identity()?;
            let new_hash = ContentHash::from_bytes(r.array()?);
            let old_size = r.u64()?;
            let new_size = r.u64()?;
            Ok(PreparedOperation::Edit {
                file_id,
                path: r.path()?,
                old_hash: hash,
                new_hash,
                old_size,
                new_size,
                identity,
                publication_identity,
                restoration_identity,
                undo: r.path()?,
                stage: r.path()?,
                encoding: encoding_from(r.u8()?)?,
                line_ending: line_from(r.u8()?)?,
            })
        }
        2 => {
            let publication_identity = Some(r.identity()?);
            let new_size = r.u64()?;
            Ok(PreparedOperation::Create {
                file_id,
                path: r.path()?,
                new_hash: hash,
                new_size,
                stage: r.path()?,
                publication_identity,
                encoding: encoding_from(r.u8()?)?,
                line_ending: line_from(r.u8()?)?,
            })
        }
        3 => {
            let identity = r.identity()?;
            let restoration_identity = r.optional_identity()?;
            let old_size = r.u64()?;
            Ok(PreparedOperation::Delete {
                file_id,
                path: r.path()?,
                old_hash: hash,
                old_size,
                identity,
                restoration_identity,
                undo: r.path()?,
                encoding: encoding_from(r.u8()?)?,
                line_ending: line_from(r.u8()?)?,
            })
        }
        4 => {
            let identity = r.identity()?;
            let size = r.u64()?;
            Ok(PreparedOperation::Rename {
                file_id,
                source: r.path()?,
                destination: r.path()?,
                hash,
                size,
                identity,
                encoding: encoding_from(r.u8()?)?,
                line_ending: line_from(r.u8()?)?,
            })
        }
        _ => Err(corrupt_journal()),
    }
}
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> ZxResult<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(corrupt_journal)?;
        let value = self.bytes.get(self.pos..end).ok_or_else(corrupt_journal)?;
        self.pos = end;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> ZxResult<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| corrupt_journal())
    }
    fn u8(&mut self) -> ZxResult<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> ZxResult<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    fn u32(&mut self) -> ZxResult<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> ZxResult<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn path(&mut self) -> ZxResult<PathBuf> {
        let n = self.u32()? as usize;
        let value = std::str::from_utf8(self.take(n)?).map_err(|_| corrupt_journal())?;
        validate_relative_path(value).map_err(|_| corrupt_journal())
    }
    fn optional_identity(&mut self) -> ZxResult<Option<FileSystemIdentity>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.identity()?)),
            _ => Err(corrupt_journal()),
        }
    }
    fn identity(&mut self) -> ZxResult<FileSystemIdentity> {
        Ok(FileSystemIdentity {
            filesystem: self.u64()?,
            file: self.u64()?,
        })
    }
}
fn cleanup_transaction(fs: &WorkspaceFs, root: &Path) -> ZxResult<()> {
    for child in [root.join("stage"), root.join("undo")] {
        if let Ok(entries) = fs.read_directory_relative(&child) {
            for entry in entries {
                fs.remove_file_relative(entry.relative_path)?;
            }
            fs.remove_directory_relative(&child)?;
        }
    }
    for entry in fs.read_directory_relative(root)? {
        fs.remove_file_relative(entry.relative_path)?;
    }
    fs.remove_directory_relative(root)
}

/// Removes a crash-window transaction directory that has no journal yet.
///
/// `prepare_inner` creates the transaction directory and its `stage`/`undo`
/// artifact shells before the first journal is published, and no final file is
/// mutated before that journal exists. Such a directory therefore cannot own
/// committed work. Deletion is allowed only when the directory name is a
/// transaction id and every entry is one of the internal artifact shells;
/// anything unrecognized is reported instead of removed, so evidence is never
/// destroyed by a missing-journal guess.
fn cleanup_unjournaled_transaction(fs: &WorkspaceFs, root: &Path) -> ZxResult<()> {
    let recognized_id = root
        .file_name()
        .and_then(|value| value.to_str())
        .is_some_and(is_transaction_id_text);
    if !recognized_id || !unjournaled_transaction_is_staging_shell(fs, root)? {
        return Err(ZxError::new(
            ErrorCode::RecoveryJournalIncomplete,
            "transaction directory has no journal and is not a recognized staging shell",
            Recoverability::Repair,
        ));
    }
    cleanup_transaction(fs, root)
}

fn is_transaction_id_text(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(index, character)| match index {
            8 | 13 | 18 | 23 => character == '-',
            _ => character.is_ascii_hexdigit(),
        })
}

fn unjournaled_transaction_is_staging_shell(fs: &WorkspaceFs, root: &Path) -> ZxResult<bool> {
    let mut children = fs.read_directory_relative(root)?;
    children.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    for child in children {
        let Some(name) = child
            .relative_path
            .file_name()
            .and_then(|value| value.to_str())
        else {
            return Ok(false);
        };
        if child.file_kind != zx_types::FileKind::Directory || !matches!(name, "stage" | "undo") {
            return Ok(false);
        }
        for file in fs.read_directory_relative(&child.relative_path)? {
            let Some(file_name) = file
                .relative_path
                .file_name()
                .and_then(|value| value.to_str())
            else {
                return Ok(false);
            };
            let Some(number) = file_name.strip_suffix(".bin") else {
                return Ok(false);
            };
            if file.file_kind != zx_types::FileKind::Regular
                || number.len() != 8
                || !number.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
fn state_code(s: TransactionState) -> u8 {
    match s {
        TransactionState::Created => 0,
        TransactionState::Validated => 1,
        TransactionState::Prepared => 2,
        TransactionState::Committing => 3,
        TransactionState::Committed => 4,
        TransactionState::Verifying => 5,
        TransactionState::Verified => 6,
        TransactionState::Failed => 7,
        TransactionState::RolledBack => 8,
        TransactionState::RecoveryRequired => 9,
    }
}
fn state_from(v: u8) -> ZxResult<TransactionState> {
    Ok(match v {
        0 => TransactionState::Created,
        1 => TransactionState::Validated,
        2 => TransactionState::Prepared,
        3 => TransactionState::Committing,
        4 => TransactionState::Committed,
        5 => TransactionState::Verifying,
        6 => TransactionState::Verified,
        7 => TransactionState::Failed,
        8 => TransactionState::RolledBack,
        9 => TransactionState::RecoveryRequired,
        _ => return Err(corrupt_journal()),
    })
}
fn encoding_code(v: EncodingKind) -> u8 {
    match v {
        EncodingKind::Utf8 => 1,
        EncodingKind::Utf8Bom => 2,
        EncodingKind::Utf16Le => 3,
        EncodingKind::Utf16Be => 4,
        EncodingKind::Unknown => 0,
    }
}
fn encoding_from(v: u8) -> ZxResult<EncodingKind> {
    Ok(match v {
        1 => EncodingKind::Utf8,
        2 => EncodingKind::Utf8Bom,
        3 => EncodingKind::Utf16Le,
        4 => EncodingKind::Utf16Be,
        _ => return Err(corrupt_journal()),
    })
}
fn line_code(v: LineEnding) -> u8 {
    match v {
        LineEnding::None => 0,
        LineEnding::Lf => 1,
        LineEnding::CrLf => 2,
        LineEnding::Cr => 3,
        LineEnding::Mixed => 4,
        LineEnding::Unknown => 5,
    }
}
fn line_from(v: u8) -> ZxResult<LineEnding> {
    Ok(match v {
        0 => LineEnding::None,
        1 => LineEnding::Lf,
        2 => LineEnding::CrLf,
        3 => LineEnding::Cr,
        4 => LineEnding::Mixed,
        5 => LineEnding::Unknown,
        _ => return Err(corrupt_journal()),
    })
}
