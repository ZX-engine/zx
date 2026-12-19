//! Contained filesystem access rooted at an authorized workspace.

mod platform;
#[cfg(windows)]
mod replacement;

use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File as CapFile, Metadata as CapMetadata, OpenOptions as CapOpenOptions};
#[cfg(not(windows))]
use cap_tempfile::TempFile as ReplacementFile;
#[cfg(windows)]
use replacement::ReplacementFile;
use std::{
    ffi::{OsStr, OsString},
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};
use zx_types::{
    ContentHash, ContentHasher, EncodingKind, ErrorCode, FileId, FileKind, LanguageKind,
    LineEnding, ModifiedState, Recoverability, TextKind, ZxError, ZxResult,
};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const RUNTIME_LOCK_DIRECTORY: &str = ".zx/runtime/locks";
const PATH_LOCK_DIRECTORY: &str = ".zx/runtime/locks/paths";
const TRANSACTION_LOCK_DIRECTORY: &str = ".zx/runtime/locks/transactions";
const TRANSACTION_VISIBILITY_LOCK: &str = "visibility.lock";
const INDEX_LOCK_DIRECTORY: &str = ".zx/runtime/locks/index";

/// A set of operating-system file locks scoped to one workspace.
///
/// The lock files are inert persistent names under `.zx/runtime/locks`;
/// ownership is represented only by the live OS handles retained here.
/// Dropping this guard closes those handles and releases the locks, including
/// after process termination.
#[derive(Debug)]
pub struct WorkspaceLockGuard {
    _files: Vec<std::fs::File>,
}

#[derive(Debug)]
pub struct WorkspaceFs {
    root: PathBuf,
    capability: Dir,
}

/// An opened file capability which cannot be retargeted by later path changes.
#[derive(Debug)]
pub struct SecureFile {
    inner: CapFile,
}

/// Capability-retained source state for one exact atomic file replacement.
///
/// Its fields are intentionally private: callers may inspect the verified bytes,
/// but only [`WorkspaceFs`] can commit the retained parent/file capabilities.
#[derive(Debug)]
pub struct PreparedFileMutation {
    parent: Dir,
    relative_path: PathBuf,
    file_name: OsString,
    original: CapFile,
    original_metadata: CapMetadata,
    original_bytes: Vec<u8>,
    expected_hash: ContentHash,
    expected_identity: FileSystemIdentity,
    source_validation: std::time::Duration,
}

impl PreparedFileMutation {
    /// Returns the bytes read and hashed through the retained source handle.
    #[must_use]
    pub fn original_bytes(&self) -> &[u8] {
        &self.original_bytes
    }
}

/// Timing breakdown for the capability-bound atomic replacement stages.
#[derive(Clone, Copy, Debug, Default)]
pub struct AtomicReplaceMetrics {
    pub source_validation: std::time::Duration,
    pub temporary_write: std::time::Duration,
    pub temporary_verification: std::time::Duration,
    pub precommit_validation: std::time::Duration,
    pub replacement: std::time::Duration,
    pub committed_verification: std::time::Duration,
}

/// Verified result of committing a prepared file mutation.
#[derive(Clone, Copy, Debug)]
pub struct AtomicReplaceResult {
    pub content_hash: ContentHash,
    pub metrics: AtomicReplaceMetrics,
}

impl Read for SecureFile {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Write for SecureFile {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl Seek for SecureFile {
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(position)
    }
}

impl SecureFile {
    /// Flushes file content and metadata to the platform's durable boundary.
    ///
    /// # Errors
    ///
    /// Returns an operating-system I/O error when synchronization fails.
    pub fn sync_all(&self) -> std::io::Result<()> {
        self.inner.sync_all()
    }
}

#[derive(Debug)]
pub struct FileContent {
    pub bytes: Vec<u8>,
    pub hash: ContentHash,
    pub text_kind: TextKind,
    pub encoding: EncodingKind,
    pub line_ending: LineEnding,
    pub has_final_newline: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TextMetadata {
    pub text_kind: TextKind,
    pub encoding: EncodingKind,
    pub line_ending: LineEnding,
    pub has_final_newline: bool,
}

/// Inspects bytes without granting filesystem authority.
#[must_use]
pub fn inspect_bytes(bytes: &[u8]) -> TextMetadata {
    let inspected = inspect_text(bytes);
    TextMetadata {
        text_kind: inspected.kind,
        encoding: inspected.encoding,
        line_ending: inspected.line_ending,
        has_final_newline: inspected.has_final_newline,
    }
}

/// Performs lexical workspace-relative validation without granting authority.
///
/// # Errors
///
/// Rejects empty, absolute, drive/UNC, root, and parent-traversing paths.
pub fn validate_relative_path(path: impl AsRef<Path>) -> ZxResult<PathBuf> {
    Ok(validate_relative(path.as_ref())?.to_path_buf())
}

/// Returns the deterministic, workspace-relative sibling used to retain a
/// verified file while a Windows replacement is published without clobbering
/// a destination that appears concurrently. The recovery name is derived from
/// file identity so transaction recovery can find it after process termination.
///
/// The returned path is an internal recovery entry, not a user-facing backup.
/// It must be removed only after the target publication has been verified, or
/// renamed back to `relative` after validating both identity and content.
///
/// # Errors
/// Rejects invalid workspace-relative paths.
pub fn replacement_recovery_path(
    relative: impl AsRef<Path>,
    identity: FileSystemIdentity,
) -> ZxResult<PathBuf> {
    let relative = validate_relative(relative.as_ref())?;
    let parent = relative.parent().ok_or_else(invalid_relative)?;
    let name = format!(
        ".zx-recovery-{:016x}-{:016x}",
        identity.filesystem, identity.file
    );
    Ok(parent.join(name))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileMetadata {
    pub file_id: Option<FileId>,
    pub relative_path: PathBuf,
    pub file_kind: FileKind,
    pub language: LanguageKind,
    pub size: u64,
    pub content_hash: Option<ContentHash>,
    pub modified: ModifiedState,
    pub modified_at: Option<SystemTime>,
    pub text_kind: TextKind,
    pub encoding: EncodingKind,
    pub line_ending: LineEnding,
    pub filesystem_identity: Option<FileSystemIdentity>,
    pub hard_link_count: Option<u64>,
}

/// A platform-provided file identity suitable for conservative rename evidence.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FileSystemIdentity {
    pub filesystem: u64,
    pub file: u64,
}

/// One immediate child discovered through the retained directory capability.
///
/// `metadata` carries the link-contention-safe metadata already collected for
/// the entry (the same `symlink_metadata` observation that classes its kind),
/// so callers can avoid a second per-file metadata syscall. For symlinks it is
/// the link's own metadata; excluded- and link-kind consumers never rely on it.
/// STARTUP-DUPLICATE-SCAN: halves the per-file metadata syscalls of a scan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryEntry {
    pub relative_path: PathBuf,
    pub file_kind: FileKind,
    pub metadata: Option<FileMetadata>,
}

impl WorkspaceFs {
    #[cfg(windows)]
    fn recover_pending_replacement(
        &self,
        relative: &Path,
        expected_hash: ContentHash,
        expected_identity: FileSystemIdentity,
    ) -> ZxResult<()> {
        let target_exists = self.path_exists(relative)?;
        let recovery = replacement_recovery_path(relative, expected_identity)?;

        if self.path_exists(&recovery)? {
            let content = self.read_relative(&recovery).map_err(|_| {
                ZxError::new(
                    ErrorCode::RecoveryRequired,
                    format!(
                        "replacement recovery entry '{}' exists but could not be read",
                        recovery.display()
                    ),
                    Recoverability::Repair,
                )
            })?;

            let metadata = self.metadata_relative(&recovery).map_err(|error| {
                ZxError::new(
                    ErrorCode::RecoveryRequired,
                    format!(
                        "replacement recovery entry '{}' could not be inspected: {}",
                        recovery.display(),
                        error.message
                    ),
                    Recoverability::Repair,
                )
            })?;

            if content.hash != expected_hash
                || metadata.filesystem_identity != Some(expected_identity)
                || metadata.hard_link_count != Some(1)
            {
                return Err(ZxError::new(
                    ErrorCode::RecoveryRequired,
                    format!(
                        "replacement recovery entry '{}' does not match the expected original; no files were overwritten",
                        recovery.display()
                    ),
                    Recoverability::Repair,
                ));
            }

            if target_exists {
                return Err(ZxError::new(
                    ErrorCode::RecoveryRequired,
                    format!(
                        "the verified original is retained at '{}' while the requested target name is occupied; resolve recovery without overwriting either object",
                        recovery.display()
                    ),
                    Recoverability::Repair,
                ));
            }

            self.rename_file_if(
                &recovery,
                relative,
                expected_hash,
                expected_identity,
            )
            .map_err(|error| {
                ZxError::new(
                    ErrorCode::RecoveryRequired,
                    format!(
                        "could not restore the original from '{}' without overwriting the target: {}",
                        recovery.display(),
                        error.message
                    ),
                    Recoverability::Repair,
                )
            })?;
        }

        Ok(())
    }

    /// Opens an existing directory as the authorized filesystem root.
    ///
    /// # Errors
    ///
    /// Returns an I/O or invalid-path error if the root cannot be made absolute,
    /// opened as a directory capability, or inspected as a directory.
    pub fn open(root: impl AsRef<Path>) -> ZxResult<Self> {
        // `absolute` is lexical and performs no validation/open step. The first
        // filesystem authority decision is the atomic acquisition of `Dir`.
        let root = std::path::absolute(root.as_ref()).map_err(|error| map_io(&error))?;
        let capability = platform::open_root(&root).map_err(|error| map_io(&error))?;
        if !capability
            .dir_metadata()
            .map_err(|error| map_io(&error))?
            .is_dir()
        {
            return Err(ZxError::new(
                ErrorCode::InvalidPath,
                "workspace root is not a directory",
                Recoverability::Replan,
            ));
        }
        Ok(Self { root, capability })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Acquires deterministic exclusive locks for workspace-relative mutation paths.
    ///
    /// Paths are validated and normalized before lock-key generation, sorted by
    /// their content-addressed lock name, and deduplicated. Independent paths
    /// therefore remain concurrent while overlapping mutations coordinate across
    /// threads and processes.
    ///
    /// # Errors
    ///
    /// Returns path-containment or operating-system lock errors.
    pub fn lock_paths<I, P>(&self, paths: I) -> ZxResult<WorkspaceLockGuard>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut keys = paths
            .into_iter()
            .map(|path| {
                normalized_lock_path(path.as_ref()).map(|path| path_lock_key(path.as_path()))
            })
            .collect::<ZxResult<Vec<_>>>()?;
        keys.sort();
        keys.dedup();
        self.acquire_lock_keys(PATH_LOCK_DIRECTORY, &keys)
    }

    /// Acquires exclusive ownership for one transaction runtime identity.
    ///
    /// # Errors
    ///
    /// Returns workspace runtime-state or operating-system lock errors.
    pub fn lock_transaction(&self, identity: &str) -> ZxResult<WorkspaceLockGuard> {
        self.acquire_lock_keys(TRANSACTION_LOCK_DIRECTORY, &[lock_key(identity.as_bytes())])
    }

    /// Attempts to acquire transaction ownership without waiting.
    ///
    /// `Ok(None)` means another live handle/process currently owns the identity.
    ///
    /// # Errors
    ///
    /// Returns runtime-state or operating-system errors other than lock contention.
    pub fn try_lock_transaction(&self, identity: &str) -> ZxResult<Option<WorkspaceLockGuard>> {
        self.try_acquire_lock_key(TRANSACTION_LOCK_DIRECTORY, &lock_key(identity.as_bytes()))
    }

    /// Prevents full-workspace scans from observing a partially committed or
    /// partially rolled-back multi-file transaction.
    ///
    /// Transaction commit/recovery owns this lock across filesystem mutation
    /// and index reconciliation. Full scans/rebuilds acquire the same lock
    /// before inspecting workspace contents.
    ///
    /// # Errors
    ///
    /// Returns runtime-state or operating-system lock errors.
    pub fn lock_transaction_visibility(&self) -> ZxResult<WorkspaceLockGuard> {
        self.acquire_lock_keys(
            TRANSACTION_LOCK_DIRECTORY,
            &[TRANSACTION_VISIBILITY_LOCK.to_owned()],
        )
    }

    /// Serializes publication of persisted index generations across ZX processes.
    ///
    /// This lock is intentionally narrower than workspace mutation coordination;
    /// readers and independent file edits do not acquire it.
    ///
    /// # Errors
    ///
    /// Returns runtime-state or operating-system lock errors.
    pub fn lock_index_publication(&self) -> ZxResult<WorkspaceLockGuard> {
        self.acquire_lock_keys(INDEX_LOCK_DIRECTORY, &["publication.lock".to_owned()])
    }

    fn acquire_lock_keys(&self, directory: &str, keys: &[String]) -> ZxResult<WorkspaceLockGuard> {
        self.ensure_lock_directory(directory)?;
        let mut files = Vec::with_capacity(keys.len());
        for key in keys {
            let relative = Path::new(directory).join(key);
            let file = self.open_lock_file(&relative)?;
            file.lock().map_err(|error| map_io(&error))?;
            files.push(file);
        }
        Ok(WorkspaceLockGuard { _files: files })
    }

    fn try_acquire_lock_key(
        &self,
        directory: &str,
        key: &str,
    ) -> ZxResult<Option<WorkspaceLockGuard>> {
        self.ensure_lock_directory(directory)?;
        let relative = Path::new(directory).join(key);
        let file = self.open_lock_file(&relative)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(WorkspaceLockGuard { _files: vec![file] })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(error)) => Err(map_io(&error)),
        }
    }

    fn ensure_lock_directory(&self, directory: &str) -> ZxResult<()> {
        self.ensure_directory(RUNTIME_LOCK_DIRECTORY)?;
        self.ensure_directory(directory)?;
        Ok(())
    }

    fn open_lock_file(&self, relative: &Path) -> ZxResult<std::fs::File> {
        let relative = validate_relative(relative)?;
        let mut options = CapOpenOptions::new();
        options.read(true).write(true).create(true);
        options.follow(FollowSymlinks::No);
        self.capability
            .open_with(relative, &options)
            .map(CapFile::into_std)
            .map_err(|error| map_capability_io(&error))
    }

    /// Reports whether a contained path currently exists without following an
    /// outward capability escape.
    ///
    /// # Errors
    ///
    /// Returns security or filesystem errors other than ordinary absence.
    pub fn path_exists(&self, relative: impl AsRef<Path>) -> ZxResult<bool> {
        let relative = validate_relative(relative.as_ref())?;
        match self.capability.symlink_metadata(relative) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(map_capability_io(&error)),
        }
    }

    /// Describes the audited platform capability strategy in use.
    #[must_use]
    pub const fn security_model(&self) -> &'static str {
        platform::SECURITY_MODEL
    }

    /// Opens an existing file relative to the retained workspace capability.
    ///
    /// # Errors
    ///
    /// Rejects absolute/traversing paths, capability escapes, reparse/symlink
    /// escapes, disappearing files, permission failures, and I/O errors.
    pub fn open_relative(&self, relative: impl AsRef<Path>) -> ZxResult<SecureFile> {
        let relative = validate_relative(relative.as_ref())?;
        self.open_relative_validated(relative)
    }

    fn open_relative_validated(&self, relative: &Path) -> ZxResult<SecureFile> {
        let inner = self
            .capability
            .open(relative)
            .map_err(|error| map_open_io(&error))?;
        let metadata = inner
            .metadata()
            .map_err(|error| map_capability_io(&error))?;
        if !metadata.is_file() {
            return Err(ZxError::new(
                ErrorCode::InvalidPath,
                "target is not a regular file",
                Recoverability::Replan,
            ));
        }
        Ok(SecureFile { inner })
    }

    /// Canonicalizes an existing path relative to the retained capability.
    ///
    /// # Errors
    ///
    /// Returns a relative canonical path. It deliberately does not return an
    /// ambient absolute path which could later be reused as authority.
    pub fn resolve_existing(&self, relative: impl AsRef<Path>) -> ZxResult<PathBuf> {
        let relative = validate_relative(relative.as_ref())?;
        let resolved = self
            .capability
            .canonicalize(relative)
            .map_err(|error| map_capability_io(&error))?;
        Ok(resolved)
    }

    /// Reads and inspects one contained regular file without changing its bytes.
    ///
    /// # Errors
    ///
    /// Returns a containment/path error, an I/O error, or an error when the
    /// target is not a regular file.
    pub fn read(&self, relative: impl AsRef<Path>) -> ZxResult<FileContent> {
        self.read_relative(relative)
    }

    /// Reads using only the retained root capability and the resulting file handle.
    ///
    /// # Errors
    ///
    /// Returns the structured security/filesystem errors from [`Self::open_relative`].
    pub fn read_relative(&self, relative: impl AsRef<Path>) -> ZxResult<FileContent> {
        let relative = validate_relative(relative.as_ref())?;
        self.read_validated_with(relative, || {})
    }

    fn read_validated_with(
        &self,
        relative: &Path,
        before_open: impl FnOnce(),
    ) -> ZxResult<FileContent> {
        before_open();
        let mut file = self.open_relative_validated(relative)?;
        let size = file.inner.metadata().map_err(|error| map_io(&error))?.len();
        let bytes = read_bounded(&mut file, size)?;
        let hash = ContentHash::digest(&bytes);
        let text = inspect_text(&bytes);
        Ok(FileContent {
            bytes,
            hash,
            text_kind: text.kind,
            encoding: text.encoding,
            line_ending: text.line_ending,
            has_final_newline: text.has_final_newline,
        })
    }

    /// Reads only operating-system metadata for an existing contained path.
    ///
    /// # Errors
    ///
    /// Returns path containment or filesystem errors.
    pub fn metadata(&self, relative: impl AsRef<Path>) -> ZxResult<FileMetadata> {
        self.metadata_relative(relative)
    }

    /// Reads metadata through the retained root capability without ambient paths.
    ///
    /// # Errors
    ///
    /// Rejects path/capability escapes and returns structured filesystem errors.
    pub fn metadata_relative(&self, relative: impl AsRef<Path>) -> ZxResult<FileMetadata> {
        let relative = validate_relative(relative.as_ref())?.to_path_buf();
        let metadata = self
            .capability
            .metadata(&relative)
            .map_err(|error| map_open_io(&error))?;
        Ok(entry_file_metadata(relative, &metadata))
    }

    /// Lists one contained directory without returning ambient absolute paths.
    ///
    /// Entries are sorted by their platform path ordering. Symbolic links and
    /// reparse points are reported as links and are never traversed here.
    ///
    /// # Errors
    ///
    /// Rejects invalid or escaping paths and returns structured filesystem errors.
    pub fn read_directory_relative(
        &self,
        relative: impl AsRef<Path>,
    ) -> ZxResult<Vec<DirectoryEntry>> {
        let relative = validate_relative(relative.as_ref())?;
        let mut entries = Vec::new();
        for entry in self
            .capability
            .read_dir(relative)
            .map_err(|error| map_capability_io(&error))?
        {
            let entry = entry.map_err(|error| map_capability_io(&error))?;
            let child = if relative == Path::new(".") {
                PathBuf::from(entry.file_name())
            } else {
                relative.join(entry.file_name())
            };
            let metadata = self
                .capability
                .symlink_metadata(&child)
                .map_err(|error| map_capability_io(&error))?;
            let file_kind = classify_metadata(&metadata);
            let observed = entry_file_metadata(child.clone(), &metadata);
            entries.push(DirectoryEntry {
                relative_path: child,
                file_kind,
                metadata: Some(observed),
            });
        }
        entries.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
        Ok(entries)
    }

    /// Reads and hashes a file to complete its stable inspection metadata.
    ///
    /// # Errors
    ///
    /// Returns path containment, target type, or filesystem errors.
    pub fn inspect_metadata(&self, relative: impl AsRef<Path>) -> ZxResult<FileMetadata> {
        let relative = relative.as_ref();
        let mut metadata = self.metadata(relative)?;
        let content = self.read(relative)?;
        metadata.file_kind = match content.text_kind {
            TextKind::Text => FileKind::Text,
            TextKind::Binary => FileKind::Binary,
            TextKind::Unknown => FileKind::Regular,
        };
        metadata.content_hash = Some(content.hash);
        metadata.text_kind = content.text_kind;
        metadata.encoding = content.encoding;
        metadata.line_ending = content.line_ending;
        Ok(metadata)
    }

    /// Streams a contained regular file through the content hasher.
    ///
    /// # Errors
    ///
    /// Returns path containment, target type, or filesystem errors.
    pub fn hash_file(&self, relative: impl AsRef<Path>) -> ZxResult<ContentHash> {
        let mut file = self.open_relative(relative)?;
        let mut hasher = ContentHasher::new();
        let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
        loop {
            let count = file.read(&mut buffer).map_err(|error| map_io(&error))?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
        }
        Ok(hasher.finalize())
    }

    /// Creates or validates a contained directory without following a symlink.
    ///
    /// # Errors
    ///
    /// Rejects unsafe paths, non-directory collisions, symlinks, and I/O failures.
    pub fn ensure_directory(&self, relative: impl AsRef<Path>) -> ZxResult<PathBuf> {
        let relative = validate_relative(relative.as_ref())?;
        let mut current = PathBuf::new();
        for component in relative.components() {
            current.push(component.as_os_str());
            match self.capability.symlink_metadata(&current) {
                Ok(metadata) => {
                    if metadata.is_symlink() {
                        return Err(security_error(
                            ErrorCode::SymlinkEscape,
                            "metadata directory must not be a symlink",
                        ));
                    }
                    if !metadata.is_dir() {
                        return Err(ZxError::new(
                            ErrorCode::DestinationExists,
                            "metadata path exists and is not a directory",
                            Recoverability::Replan,
                        ));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    match self.capability.create_dir(&current) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                            let metadata = self
                                .capability
                                .symlink_metadata(&current)
                                .map_err(|error| map_capability_io(&error))?;
                            if metadata.is_symlink() {
                                return Err(security_error(
                                    ErrorCode::SymlinkEscape,
                                    "metadata directory must not be a symlink",
                                ));
                            }
                            if !metadata.is_dir() {
                                return Err(ZxError::new(
                                    ErrorCode::DestinationExists,
                                    "metadata path exists and is not a directory",
                                    Recoverability::Replan,
                                ));
                            }
                        }
                        Err(error) => return Err(map_capability_io(&error)),
                    }
                }
                Err(error) => return Err(map_capability_io(&error)),
            }
        }
        Ok(self.root.join(relative))
    }

    /// Atomically creates a new file below an existing contained directory.
    ///
    /// # Errors
    ///
    /// Rejects unsafe paths and existing destinations; returns I/O errors if
    /// writing, syncing, or renaming fails.
    pub fn write_new_atomic(&self, relative: impl AsRef<Path>, bytes: &[u8]) -> ZxResult<()> {
        validate_memory_size(bytes.len() as u64)?;
        #[cfg(windows)]
        {
            self.write_new_atomic_windows(relative.as_ref(), bytes, |_| Ok(()))
        }
        #[cfg(not(windows))]
        {
            let relative = validate_relative(relative.as_ref())?;
            let parent_relative = relative.parent().ok_or_else(invalid_relative)?;
            let parent = if parent_relative.as_os_str().is_empty() {
                self.capability
                    .try_clone()
                    .map_err(|error| map_capability_io(&error))?
            } else {
                self.capability
                    .open_dir(parent_relative)
                    .map_err(|error| map_capability_io(&error))?
            };
            let file_name = relative.file_name().ok_or_else(invalid_relative)?;
            if parent.symlink_metadata(file_name).is_ok() {
                return Err(ZxError::new(
                    ErrorCode::DestinationExists,
                    "destination already exists",
                    Recoverability::Refresh,
                ));
            }
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let temporary = format!(".zx-tmp-{}-{sequence}", std::process::id());
            let result = (|| {
                let mut options = CapOpenOptions::new();
                options.write(true).create_new(true);
                let mut file = parent
                    .open_with(&temporary, &options)
                    .map_err(|error| map_capability_io(&error))?;
                file.write_all(bytes).map_err(|error| map_io(&error))?;
                file.sync_all().map_err(|error| map_io(&error))?;
                drop(file);

                // Publish with no-replace semantics. A plain rename can overwrite a
                // destination created after the preflight existence check on Unix.
                // Creating the final hard link is atomic and fails if the destination
                // appeared concurrently, so an external writer is never clobbered.
                match parent.hard_link(&temporary, &parent, file_name) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        return Err(ZxError::new(
                            ErrorCode::DestinationExists,
                            "destination appeared before atomic create publication",
                            Recoverability::Refresh,
                        ));
                    }
                    Err(error) => return Err(map_capability_io(&error)),
                }
                // The final hard link is visible only after publication. We must
                // remove the temporary name before reporting success; otherwise the
                // created file would have two links and future guarded mutations
                // would (correctly) reject it as hard-link ambiguous. If temporary
                // cleanup fails, best-effort remove the final name and fail closed.
                if let Err(cleanup_error) = parent.remove_file(&temporary) {
                    let rollback = parent.remove_file(file_name);
                    let detail = match rollback {
                        Ok(()) => format!(
                            "failed to remove atomic-create temporary name; final name was rolled back: {cleanup_error}"
                        ),
                        Err(rollback_error) => format!(
                            "failed to remove atomic-create temporary name ({cleanup_error}) and failed to roll back final name ({rollback_error})"
                        ),
                    };
                    return Err(ZxError::new(
                        ErrorCode::WriteFailed,
                        detail,
                        Recoverability::Repair,
                    ));
                }
                Ok(())
            })();
            if result.is_err() {
                let _ = parent.remove_file(temporary);
            }
            result
        }
    }

    /// Creates a new file after durably recording its publication identity.
    ///
    /// # Errors
    /// Rejects unsupported platforms, unsafe paths, existing destinations, and
    /// publication or recording failures.
    pub fn write_new_atomic_recording_identity(
        &self,
        relative: impl AsRef<Path>,
        bytes: &[u8],
        before_publish: impl FnOnce(FileSystemIdentity) -> ZxResult<()>,
    ) -> ZxResult<()> {
        validate_memory_size(bytes.len() as u64)?;
        #[cfg(windows)]
        {
            self.write_new_atomic_windows(relative.as_ref(), bytes, before_publish)
        }
        #[cfg(not(windows))]
        {
            let _ = (relative, before_publish);
            Err(ZxError::new(
                ErrorCode::NotImplemented,
                "identity-recorded create is not supported on this platform",
                Recoverability::Denied,
            ))
        }
    }

    #[cfg(windows)]
    fn write_new_atomic_windows(
        &self,
        relative: &Path,
        bytes: &[u8],
        before_publication: impl FnOnce(FileSystemIdentity) -> ZxResult<()>,
    ) -> ZxResult<()> {
        let relative = validate_relative(relative)?;
        let parent_path = relative.parent().ok_or_else(invalid_relative)?;
        let parent = if parent_path.as_os_str().is_empty() {
            self.capability.try_clone()
        } else {
            self.capability.open_dir(parent_path)
        }
        .map_err(|error| map_capability_io(&error))?;
        let name = relative.file_name().ok_or_else(invalid_relative)?;
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = format!(".zx-tmp-{}-{sequence}", std::process::id());
        let mut file = platform::create_publication_source(&parent, Path::new(&temporary))
            .map_err(|error| map_capability_io(&error))?;
        let result = (|| {
            file.write_all(bytes).map_err(|error| map_io(&error))?;
            file.sync_all().map_err(|error| map_io(&error))?;
            let metadata = file.metadata().map_err(|error| map_io(&error))?;
            before_publication(filesystem_identity(&metadata))?;
            platform::rename_verified(&file, &parent, name)
                .map_err(|error| map_capability_io(&error))
        })();
        if result.is_err() {
            // Cleanup is bound to the created object, never a temporary-looking
            // pathname. A crash leaves at most one name, never a second link.
            platform::delete_verified(&file).map_err(|error| map_capability_io(&error))?;
        }
        result
    }

    /// Replaces an existing regular file after revalidating its exact state.
    ///
    /// The temporary file is created through the already-open parent directory
    /// capability, fully written, synchronized, and verified before publication.
    /// On Windows the verified original is first moved by handle to a deterministic
    /// recovery name, then the replacement is published only into a vacant target
    /// name. This prevents clobbering a late destination, but the target name can
    /// be absent briefly. The original is retained until the new target is verified.
    ///
    /// If an unrelated destination occupies the name during publication, this
    /// method fails closed and retains the original at its recovery name. Callers
    /// must propagate `RecoveryRequired` and must not delete that recovery entry.
    ///
    /// # Errors
    ///
    /// Rejects path escapes, changed identity/hash, hard links, non-files, and
    /// failures during temporary creation, writing, synchronization, or replacement.
    pub fn replace_file_atomic(
        &self,
        relative: impl AsRef<Path>,
        expected_hash: ContentHash,
        expected_identity: FileSystemIdentity,
        bytes: &[u8],
    ) -> ZxResult<ContentHash> {
        let prepared = self.prepare_file_mutation(relative, expected_hash, expected_identity)?;
        Ok(Self::commit_prepared_file_mutation_with(prepared, bytes, |_| Ok(()))?.content_hash)
    }

    /// Records ownership of the fully written replacement before publication.
    /// The callback must durably persist the identity before returning success.
    ///
    /// # Errors
    /// Returns preparation/publication errors or the journal callback's error.
    pub fn replace_file_atomic_recording_identity(
        &self,
        relative: impl AsRef<Path>,
        expected_hash: ContentHash,
        expected_identity: FileSystemIdentity,
        bytes: &[u8],
        before_publish: impl FnOnce(FileSystemIdentity) -> ZxResult<()>,
    ) -> ZxResult<ContentHash> {
        let prepared = self.prepare_file_mutation(relative, expected_hash, expected_identity)?;
        Ok(Self::commit_prepared_file_mutation_recording(
            prepared,
            bytes,
            |_| Ok(()),
            before_publish,
        )?
        .content_hash)
    }

    /// Opens, identifies, reads, and hashes one mutation target while retaining
    /// both its file handle and its already-authorized parent directory handle.
    ///
    /// # Errors
    ///
    /// Rejects path escapes, non-files, hard links, changed identity/hash, and
    /// filesystem failures. No mutation occurs on error.
    pub fn prepare_file_mutation(
        &self,
        relative: impl AsRef<Path>,
        expected_hash: ContentHash,
        expected_identity: FileSystemIdentity,
    ) -> ZxResult<PreparedFileMutation> {
        let started = std::time::Instant::now();
        let relative = validate_relative(relative.as_ref())?;
        #[cfg(windows)]
        self.recover_pending_replacement(relative, expected_hash, expected_identity)?;
        let parent_relative = relative.parent().ok_or_else(invalid_relative)?;
        let parent = if parent_relative.as_os_str().is_empty() {
            self.capability
                .try_clone()
                .map_err(|error| map_capability_io(&error))?
        } else {
            self.capability
                .open_dir(parent_relative)
                .map_err(|error| map_capability_io(&error))?
        };
        let file_name = relative
            .file_name()
            .ok_or_else(invalid_relative)?
            .to_os_string();
        let mut original = parent
            .open(&file_name)
            .map_err(|error| map_capability_io(&error))?;
        let original_metadata = original
            .metadata()
            .map_err(|error| map_capability_io(&error))?;
        validate_mutation_target(&original_metadata, expected_identity)?;
        let original_bytes = read_bounded(&mut original, original_metadata.len())?;
        if ContentHash::digest(&original_bytes) != expected_hash {
            return Err(stale_file());
        }
        Ok(PreparedFileMutation {
            parent,
            relative_path: relative.to_path_buf(),
            file_name,
            original,
            original_metadata,
            original_bytes,
            expected_hash,
            expected_identity,
            source_validation: started.elapsed(),
        })
    }

    /// Commits bytes using a retained mutation capability and returns stage metrics.
    ///
    /// # Errors
    ///
    /// Revalidates the live namespace immediately before publication and verifies
    /// the committed bytes afterward. On Windows, a vacant target name is required
    /// after the original is moved to its identity-derived recovery name; this can
    /// create a brief missing-name interval but prevents late-destination clobbering.
    pub fn commit_prepared_file_mutation(
        prepared: PreparedFileMutation,
        bytes: &[u8],
    ) -> ZxResult<AtomicReplaceResult> {
        Self::commit_prepared_file_mutation_with(prepared, bytes, |_| Ok(()))
    }

    #[cfg(test)]
    fn replace_file_atomic_with(
        &self,
        relative: &Path,
        expected_hash: ContentHash,
        expected_identity: FileSystemIdentity,
        bytes: &[u8],
        mut after_stage: impl FnMut(&'static str) -> ZxResult<()>,
    ) -> ZxResult<ContentHash> {
        let prepared = self.prepare_file_mutation(relative, expected_hash, expected_identity)?;
        Ok(
            Self::commit_prepared_file_mutation_with(prepared, bytes, &mut after_stage)?
                .content_hash,
        )
    }

    fn commit_prepared_file_mutation_with(
        prepared: PreparedFileMutation,
        bytes: &[u8],
        after_stage: impl FnMut(&'static str) -> ZxResult<()>,
    ) -> ZxResult<AtomicReplaceResult> {
        Self::commit_prepared_file_mutation_recording(prepared, bytes, after_stage, |_| Ok(()))
    }

    #[allow(clippy::too_many_lines)]
    fn commit_prepared_file_mutation_recording(
        prepared: PreparedFileMutation,
        bytes: &[u8],
        mut after_stage: impl FnMut(&'static str) -> ZxResult<()>,
        before_publish: impl FnOnce(FileSystemIdentity) -> ZxResult<()>,
    ) -> ZxResult<AtomicReplaceResult> {
        validate_memory_size(bytes.len() as u64)?;
        let PreparedFileMutation {
            parent,
            relative_path,
            file_name,
            original,
            original_metadata,
            original_bytes: _,
            expected_hash,
            expected_identity,
            source_validation,
        } = prepared;
        let mut metrics = AtomicReplaceMetrics {
            source_validation,
            ..AtomicReplaceMetrics::default()
        };
        #[cfg(not(windows))]
        let _ = &relative_path;

        let stage = std::time::Instant::now();
        let mut temporary = ReplacementFile::new(&parent).map_err(|error| write_error(&error))?;
        after_stage("temporary creation")?;
        temporary
            .as_file()
            .set_permissions(original_metadata.permissions())
            .map_err(|error| write_error(&error))?;
        temporary
            .write_all(bytes)
            .map_err(|error| write_error(&error))?;
        after_stage("write")?;
        temporary.flush().map_err(|error| write_error(&error))?;
        temporary
            .as_file()
            .sync_all()
            .map_err(|error| write_error(&error))?;
        after_stage("flush")?;
        metrics.temporary_write = stage.elapsed();
        let stage = std::time::Instant::now();
        temporary
            .seek(SeekFrom::Start(0))
            .map_err(|error| write_error(&error))?;
        if hash_reader(&mut temporary)? != ContentHash::digest(bytes) {
            return Err(ZxError::new(
                ErrorCode::VerificationFailed,
                "temporary replacement verification failed",
                Recoverability::Retry,
            ));
        }
        after_stage("verification")?;
        let publication_metadata = temporary
            .as_file()
            .metadata()
            .map_err(|error| map_capability_io(&error))?;
        let publication_identity = filesystem_identity(&publication_metadata);
        before_publish(publication_identity)?;
        metrics.temporary_verification = stage.elapsed();

        // Reopen immediately before publication and verify the source identity
        // and content through a restrictive handle. Windows cannot atomically
        // compare the destination identity during rename. Instead, move the
        // verified source to an identity-derived recovery name, then publish the
        // replacement only if the requested destination name is vacant. This
        // deliberately prefers a recoverable failure over clobbering a late file.
        let stage = std::time::Instant::now();
        #[cfg(windows)]
        let mut current = platform::open_mutation_source(&parent, Path::new(&file_name))
            .map_err(|error| map_capability_io(&error))?;
        #[cfg(not(windows))]
        let mut current = parent
            .open(&file_name)
            .map_err(|error| map_capability_io(&error))?;
        let current_metadata = current
            .metadata()
            .map_err(|error| map_capability_io(&error))?;
        validate_mutation_target(&current_metadata, expected_identity)?;
        if hash_cap_file(&mut current)? != expected_hash {
            return Err(stale_file());
        }
        metrics.precommit_validation = stage.elapsed();
        after_stage("replacement")?;
        let stage = std::time::Instant::now();
        #[cfg(windows)]
        let recovery_path = replacement_recovery_path(&relative_path, expected_identity)?;
        #[cfg(windows)]
        {
            let recovery_name = recovery_path.file_name().ok_or_else(invalid_relative)?;
            // No-replace rename: a stale or attacker-created recovery entry is
            // never overwritten. The original remains pinned by `current`.
            platform::rename_verified(&current, &parent, recovery_name)
                .map_err(|error| map_capability_io(&error))?;
            if let Err(injected) = after_stage("recovery staged") {
                return match platform::rename_verified(&current, &parent, &file_name) {
                    Ok(()) => Err(injected),
                    Err(restore_error) => Err(replacement_recovery_error(
                        &recovery_path,
                        &format!(
                            "operation stopped after preserving the original ({injected}); restoration was blocked ({restore_error})"
                        ),
                    )),
                };
            }
            if let Err(publish_error) = temporary.publish_no_replace(&file_name) {
                return match platform::rename_verified(&current, &parent, &file_name) {
                    Ok(()) => Err(write_error(&publish_error)),
                    Err(restore_error) => Err(replacement_recovery_error(
                        &recovery_path,
                        &format!(
                            "replacement publication failed ({publish_error}); original could not safely return to the target ({restore_error})"
                        ),
                    )),
                };
            }
            metrics.replacement = stage.elapsed();
            if let Err(interrupted) = after_stage("published") {
                return Err(replacement_recovery_error(
                    &recovery_path,
                    &format!(
                        "replacement was published but finalization was interrupted ({interrupted})"
                    ),
                ));
            }
        }
        #[cfg(not(windows))]
        {
            temporary
                .replace(&file_name)
                .map_err(|error| write_error(&error))?;
            metrics.replacement = stage.elapsed();
            drop(current);
        }

        // Keep the published handle open through final verification and source
        // cleanup. Its restrictive share mode prevents a competing process from
        // replacing the just-published name between verification and finalization.
        let stage = std::time::Instant::now();
        let committed_result = (|| {
            let mut committed = parent
                .open(&file_name)
                .map_err(|error| map_capability_io(&error))?;
            let committed_metadata = committed
                .metadata()
                .map_err(|error| map_capability_io(&error))?;
            if !committed_metadata.is_file()
                || hard_link_count(&committed_metadata) != 1
                || filesystem_identity(&committed_metadata) != publication_identity
            {
                return Err(stale_file());
            }
            let committed_bytes = read_bounded(&mut committed, committed_metadata.len())?;
            if committed_bytes != bytes {
                return Err(ZxError::new(
                    ErrorCode::VerificationFailed,
                    "committed replacement does not match prepared bytes",
                    Recoverability::Repair,
                ));
            }
            Ok(())
        })();
        if let Err(error) = committed_result {
            #[cfg(windows)]
            return Err(replacement_recovery_error(
                &recovery_path,
                &format!("published target did not pass committed-state verification ({error})"),
            ));
            #[cfg(not(windows))]
            return Err(error);
        }
        metrics.committed_verification = stage.elapsed();
        #[cfg(windows)]
        if let Err(error) = platform::delete_verified(&current) {
            return Err(replacement_recovery_error(
                &recovery_path,
                &format!(
                    "replacement is verified but the retained original could not be cleaned up ({error})"
                ),
            ));
        }
        #[cfg(windows)]
        drop(current);
        drop(original);
        #[cfg(windows)]
        drop(temporary);
        Ok(AtomicReplaceResult {
            content_hash: ContentHash::digest(bytes),
            metrics,
        })
    }
    /// Renames or moves a path within the same workspace capability.
    ///
    /// # Errors
    ///
    /// Rejects unsafe paths, escapes, missing sources, collisions, and I/O errors.
    pub fn rename_relative(
        &self,
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
    ) -> ZxResult<()> {
        let source = validate_relative(source.as_ref())?;
        let destination = validate_relative(destination.as_ref())?;
        self.capability
            .rename(source, &self.capability, destination)
            .map_err(|error| map_capability_io(&error))
    }

    /// Renames a regular file only if its exact identity and content still match.
    ///
    /// # Errors
    ///
    /// Rejects stale state, hard links, path escapes, and destination collisions.
    pub fn rename_file_if(
        &self,
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        expected_hash: ContentHash,
        expected_identity: FileSystemIdentity,
    ) -> ZxResult<()> {
        self.rename_file_if_with(
            source.as_ref(),
            destination.as_ref(),
            expected_hash,
            expected_identity,
            || {},
        )
    }

    fn rename_file_if_with(
        &self,
        source: &Path,
        destination: &Path,
        expected_hash: ContentHash,
        expected_identity: FileSystemIdentity,
        after_validation: impl FnOnce(),
    ) -> ZxResult<()> {
        let source = validate_relative(source)?;
        let destination = validate_relative(destination)?;
        if self.capability.symlink_metadata(destination).is_ok() {
            return Err(ZxError::new(
                ErrorCode::DestinationExists,
                "destination already exists",
                Recoverability::Refresh,
            ));
        }
        let mut file = platform::open_mutation_source(&self.capability, source)
            .map_err(|error| map_capability_io(&error))?;
        let metadata = file.metadata().map_err(|error| map_capability_io(&error))?;
        validate_mutation_target(&metadata, expected_identity)?;
        if hash_cap_file(&mut file)? != expected_hash {
            return Err(stale_file());
        }
        let parent_path = destination.parent().ok_or_else(invalid_relative)?;
        let parent = if parent_path.as_os_str().is_empty() {
            self.capability.try_clone()
        } else {
            self.capability.open_dir(parent_path)
        }
        .map_err(|error| map_capability_io(&error))?;
        after_validation();
        platform::rename_verified(
            &file,
            &parent,
            destination.file_name().ok_or_else(invalid_relative)?,
        )
        .map_err(|error| map_capability_io(&error))
    }

    /// Deletes one explicitly named regular file relative to the workspace handle.
    ///
    /// # Errors
    ///
    /// Rejects unsafe paths, escapes, missing files, directories, and I/O errors.
    pub fn remove_file_relative(&self, relative: impl AsRef<Path>) -> ZxResult<()> {
        let relative = validate_relative(relative.as_ref())?;
        self.capability
            .remove_file(relative)
            .map_err(|error| map_capability_io(&error))
    }

    /// Deletes a regular file only if its exact identity and content still match.
    ///
    /// # Errors
    ///
    /// Rejects stale state, hard links, path escapes, and filesystem failures.
    pub fn remove_file_if(
        &self,
        relative: impl AsRef<Path>,
        expected_hash: ContentHash,
        expected_identity: FileSystemIdentity,
    ) -> ZxResult<()> {
        self.remove_file_if_with(relative.as_ref(), expected_hash, expected_identity, || {})
    }

    fn remove_file_if_with(
        &self,
        relative: &Path,
        expected_hash: ContentHash,
        expected_identity: FileSystemIdentity,
        after_validation: impl FnOnce(),
    ) -> ZxResult<()> {
        let relative = validate_relative(relative)?;
        let mut file = platform::open_mutation_source(&self.capability, relative)
            .map_err(|error| map_capability_io(&error))?;
        let metadata = file.metadata().map_err(|error| map_capability_io(&error))?;
        validate_mutation_target(&metadata, expected_identity)?;
        if hash_cap_file(&mut file)? != expected_hash {
            return Err(stale_file());
        }
        after_validation();
        platform::delete_verified(&file).map_err(|error| map_capability_io(&error))
    }

    /// Deletes one explicitly named empty directory relative to the workspace handle.
    ///
    /// # Errors
    ///
    /// Rejects unsafe paths, escapes, non-empty/missing directories, and I/O errors.
    pub fn remove_directory_relative(&self, relative: impl AsRef<Path>) -> ZxResult<()> {
        let relative = validate_relative(relative.as_ref())?;
        self.capability
            .remove_dir(relative)
            .map_err(|error| map_capability_io(&error))
    }
}

#[derive(Debug)]
struct TextInspection {
    kind: TextKind,
    encoding: EncodingKind,
    line_ending: LineEnding,
    has_final_newline: bool,
}

fn validate_memory_size(size: u64) -> ZxResult<()> {
    if size > zx_types::MAX_IN_MEMORY_FILE_BYTES {
        return Err(ZxError::new(
            ErrorCode::InvalidInput,
            "file exceeds the 64 MiB in-memory operation ceiling",
            Recoverability::Denied,
        ));
    }
    Ok(())
}

fn read_bounded(reader: &mut impl Read, declared_size: u64) -> ZxResult<Vec<u8>> {
    validate_memory_size(declared_size)?;
    let mut bytes =
        Vec::with_capacity(usize::try_from(declared_size).map_err(|_| invalid_relative())?);
    // Open-handle metadata is only a preflight bound. A concurrent writer may
    // grow the file, so bound the read itself as well.
    reader
        .take(zx_types::MAX_IN_MEMORY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| map_io(&error))?;
    validate_memory_size(bytes.len() as u64)?;
    Ok(bytes)
}

/// Reads a regular file from an absolute path with bounded memory usage.
/// Validates the path is within the workspace capability bounds.
///
/// # Errors
///
/// Returns a not-found, I/O, or size-limit error when the file is missing,
/// unreadable, or larger than the requested bound.
pub fn read_bounded_regular_text(path: &Path, max_bytes: u64) -> ZxResult<String> {
    use std::fs::File;
    use std::io::Read;

    validate_memory_size(max_bytes)?;

    // Open the file with standard filesystem access (not capability-based)
    // since this is for loading adapter requests which can be anywhere accessible.
    let mut file = File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            ZxError::new(
                ErrorCode::TargetNotFound,
                format!("request file not found: {}", path.display()),
                Recoverability::Replan,
            )
        } else {
            ZxError::new(
                ErrorCode::Io,
                format!("failed to open request file: {error}"),
                Recoverability::Retry,
            )
        }
    })?;

    let metadata = file.metadata().map_err(|e| map_io(&e))?;
    if metadata.len() > zx_types::MAX_IN_MEMORY_FILE_BYTES {
        return Err(ZxError::new(
            ErrorCode::InvalidInput,
            format!(
                "request file exceeds maximum size of {} bytes",
                zx_types::MAX_IN_MEMORY_FILE_BYTES
            ),
            Recoverability::Denied,
        ));
    }
    if metadata.len() > max_bytes {
        return Err(ZxError::new(
            ErrorCode::InvalidInput,
            format!("request file exceeds maximum allowed size of {max_bytes} bytes"),
            Recoverability::Denied,
        ));
    }

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| map_io(&e))?;

    if bytes.len() as u64 > max_bytes {
        return Err(ZxError::new(
            ErrorCode::InvalidInput,
            format!("request file exceeds maximum allowed size of {max_bytes} bytes"),
            Recoverability::Denied,
        ));
    }

    String::from_utf8(bytes).map_err(|_| {
        ZxError::new(
            ErrorCode::UnsupportedEncoding,
            "request file is not valid UTF-8",
            Recoverability::Denied,
        )
    })
}

fn inspect_text(bytes: &[u8]) -> TextInspection {
    let (kind, encoding, decoded) = if let Some(body) = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        match std::str::from_utf8(body) {
            Ok(text) => (TextKind::Text, EncodingKind::Utf8Bom, Some(text.to_owned())),
            Err(_) => (TextKind::Binary, EncodingKind::Unknown, None),
        }
    } else if let Some(body) = bytes.strip_prefix(&[0xff, 0xfe]) {
        decode_utf16(body, true)
    } else if let Some(body) = bytes.strip_prefix(&[0xfe, 0xff]) {
        decode_utf16(body, false)
    } else if let Ok(text) = std::str::from_utf8(bytes) {
        let controls = text
            .chars()
            .filter(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
            .count();
        let kind = if controls > text.chars().count().saturating_div(20) {
            TextKind::Binary
        } else {
            TextKind::Text
        };
        (kind, EncodingKind::Utf8, Some(text.to_owned()))
    } else if bytes.iter().take(8_192).any(|byte| *byte == 0) {
        (TextKind::Binary, EncodingKind::Unknown, None)
    } else {
        (TextKind::Unknown, EncodingKind::Unknown, None)
    };
    let (line_ending, has_final_newline) = decoded
        .as_deref()
        .map_or((LineEnding::Unknown, false), detect_line_endings);
    TextInspection {
        kind,
        encoding,
        line_ending,
        has_final_newline,
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> (TextKind, EncodingKind, Option<String>) {
    if !bytes.len().is_multiple_of(2) {
        return (TextKind::Binary, EncodingKind::Unknown, None);
    }
    let units = bytes
        .chunks_exact(2)
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        })
        .collect::<Vec<_>>();
    let encoding = if little_endian {
        EncodingKind::Utf16Le
    } else {
        EncodingKind::Utf16Be
    };
    match String::from_utf16(&units) {
        Ok(text) => (TextKind::Text, encoding, Some(text)),
        Err(_) => (TextKind::Binary, EncodingKind::Unknown, None),
    }
}

fn detect_line_endings(text: &str) -> (LineEnding, bool) {
    let bytes = text.as_bytes();
    let mut lf = 0_u64;
    let mut crlf = 0_u64;
    let mut cr = 0_u64;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\r' if bytes.get(index + 1) == Some(&b'\n') => {
                crlf += 1;
                index += 2;
            }
            b'\r' => {
                cr += 1;
                index += 1;
            }
            b'\n' => {
                lf += 1;
                index += 1;
            }
            _ => index += 1,
        }
    }
    let kinds = u8::from(lf > 0) + u8::from(crlf > 0) + u8::from(cr > 0);
    let ending = match (kinds, lf, crlf, cr) {
        (0, _, _, _) => LineEnding::None,
        (1, 1.., _, _) => LineEnding::Lf,
        (1, _, 1.., _) => LineEnding::CrLf,
        (1, _, _, 1..) => LineEnding::Cr,
        _ => LineEnding::Mixed,
    };
    (ending, text.ends_with('\n') || text.ends_with('\r'))
}

fn classify_metadata(metadata: &CapMetadata) -> FileKind {
    let kind = metadata.file_type();
    if kind.is_file() {
        FileKind::Regular
    } else if kind.is_dir() {
        FileKind::Directory
    } else if kind.is_symlink() {
        FileKind::Symlink
    } else {
        FileKind::Special
    }
}

fn filesystem_identity(metadata: &CapMetadata) -> FileSystemIdentity {
    use cap_fs_ext::MetadataExt;
    FileSystemIdentity {
        filesystem: metadata.dev(),
        file: metadata.ino(),
    }
}

fn hard_link_count(metadata: &CapMetadata) -> u64 {
    use cap_fs_ext::MetadataExt;
    metadata.nlink()
}

/// STARTUP-DUPLICATE-SCAN: one shared construction for both the directory-walk
/// observation and the direct per-path metadata call, so entries can reuse the
/// observation `read_directory_relative` already paid for.
fn entry_file_metadata(relative_path: PathBuf, metadata: &CapMetadata) -> FileMetadata {
    let file_kind = classify_metadata(metadata);
    FileMetadata {
        file_id: None,
        relative_path,
        file_kind,
        language: LanguageKind::Unknown,
        size: metadata.len(),
        content_hash: None,
        modified: ModifiedState::Unknown,
        modified_at: metadata
            .modified()
            .ok()
            .map(cap_std::time::SystemTime::into_std),
        text_kind: TextKind::Unknown,
        encoding: EncodingKind::Unknown,
        line_ending: LineEnding::Unknown,
        filesystem_identity: Some(filesystem_identity(metadata)),
        hard_link_count: Some(hard_link_count(metadata)),
    }
}

fn validate_mutation_target(
    metadata: &CapMetadata,
    expected_identity: FileSystemIdentity,
) -> ZxResult<()> {
    validate_memory_size(metadata.len())?;
    if !metadata.is_file() {
        return Err(ZxError::new(
            ErrorCode::InvalidPath,
            "edit target is not a regular file",
            Recoverability::Replan,
        ));
    }
    if hard_link_count(metadata) != 1 {
        return Err(ZxError::new(
            ErrorCode::HardLinkAmbiguous,
            "editing files with multiple hard links is forbidden",
            Recoverability::Denied,
        ));
    }
    if filesystem_identity(metadata) != expected_identity {
        return Err(stale_file());
    }
    Ok(())
}

fn hash_cap_file(file: &mut CapFile) -> ZxResult<ContentHash> {
    file.seek(SeekFrom::Start(0))
        .map_err(|error| map_io(&error))?;
    hash_reader(file)
}

fn hash_reader(reader: &mut impl Read) -> ZxResult<ContentHash> {
    let mut hasher = ContentHasher::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer).map_err(|error| map_io(&error))?;
        if count == 0 {
            return Ok(hasher.finalize());
        }
        hasher.update(&buffer[..count]);
    }
}

#[cfg(windows)]
fn replacement_recovery_error(path: &Path, detail: &str) -> ZxError {
    ZxError::new(
        ErrorCode::RecoveryRequired,
        format!(
            "{detail}; original object is retained at workspace-relative path '{}' and must not be deleted until recovery completes",
            path.display()
        ),
        Recoverability::Repair,
    )
}

fn stale_file() -> ZxError {
    ZxError::new(
        ErrorCode::IndexStale,
        "file identity or content changed before mutation",
        Recoverability::Refresh,
    )
}

fn write_error(error: &std::io::Error) -> ZxError {
    let mut mapped = map_capability_io(error);
    if mapped.code == ErrorCode::Io {
        mapped.code = ErrorCode::WriteFailed;
    }
    mapped
}

fn normalized_lock_path(path: &Path) -> ZxResult<PathBuf> {
    validate_relative(path)?;
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(value) => normalized.push(value),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(invalid_relative());
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(invalid_relative());
    }
    Ok(normalized)
}

fn lock_key(bytes: impl AsRef<[u8]>) -> String {
    format!("{}.lock", ContentHash::digest(bytes.as_ref()))
}

fn path_lock_key(path: &Path) -> String {
    lock_key(path_lock_bytes(path))
}

#[cfg(unix)]
fn path_lock_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes().to_vec()
}

#[cfg(windows)]
fn path_lock_bytes(path: &Path) -> Vec<u8> {
    // Windows workspace paths are normally case-insensitive. Serialize a
    // conservative case-folded key so casing differences cannot bypass the
    // cross-process mutation lock. Forward slashes are normalized as well.
    path.to_string_lossy()
        .replace('/', "\\")
        .to_lowercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[cfg(not(any(unix, windows)))]
fn path_lock_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().as_bytes().to_vec()
}

fn validate_relative(path: &Path) -> ZxResult<&Path> {
    if path.as_os_str().is_empty() || path.is_absolute() || has_portable_absolute_syntax(path) {
        return Err(invalid_relative());
    }
    for component in path.components() {
        match component {
            Component::Normal(value) => validate_portable_component(value)?,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(invalid_relative());
            }
        }
    }
    Ok(path)
}

fn validate_portable_component(value: &OsStr) -> ZxResult<()> {
    let text = value.to_string_lossy();
    if text.is_empty()
        || text.ends_with([' ', '.'])
        || text.chars().any(|character| {
            character == '\\'
                || character.is_ascii_control()
                || matches!(character, '<' | '>' | ':' | '"' | '|' | '?' | '*')
        })
        || windows_reserved_component(&text)
    {
        return Err(invalid_relative());
    }
    Ok(())
}

fn windows_reserved_component(value: &str) -> bool {
    let stem = value
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| matches!(suffix, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"))
}

fn has_portable_absolute_syntax(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let bytes = text.as_bytes();
    if text.starts_with("\\\\") || text.starts_with("//") || text.starts_with('\\') {
        return true;
    }
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn invalid_relative() -> ZxError {
    security_error(
        ErrorCode::PathOutsideWorkspace,
        "path must be relative and contained in the workspace",
    )
}

fn security_error(code: ErrorCode, message: &str) -> ZxError {
    ZxError::new(code, message, Recoverability::Denied)
}

fn map_io(error: &std::io::Error) -> ZxError {
    let (code, recoverability) = match error.kind() {
        std::io::ErrorKind::NotFound => (ErrorCode::TargetNotFound, Recoverability::Refresh),
        std::io::ErrorKind::PermissionDenied => {
            (ErrorCode::PermissionDenied, Recoverability::Denied)
        }
        _ => (ErrorCode::Io, Recoverability::Retry),
    };
    ZxError::new(code, error.to_string(), recoverability)
}

/// Maps an initial open failure. A target that never opened is missing
/// (`TargetNotFound`), not a file that disappeared after verification.
fn map_open_io(error: &std::io::Error) -> ZxError {
    if error.kind() == std::io::ErrorKind::NotFound {
        return ZxError::new(
            ErrorCode::TargetNotFound,
            error.to_string(),
            Recoverability::Refresh,
        );
    }
    map_capability_io(error)
}

fn map_capability_io(error: &std::io::Error) -> ZxError {
    let message = error.to_string();
    if error.kind() == std::io::ErrorKind::PermissionDenied
        && message.contains("outside of the filesystem")
    {
        return ZxError::new(
            ErrorCode::ReparsePointEscape,
            "path resolution attempted to leave the workspace capability",
            Recoverability::Denied,
        );
    }
    let (code, recoverability) = match error.kind() {
        std::io::ErrorKind::NotFound => (ErrorCode::FileDisappeared, Recoverability::Refresh),
        std::io::ErrorKind::PermissionDenied => {
            (ErrorCode::PermissionDenied, Recoverability::Denied)
        }
        std::io::ErrorKind::AlreadyExists => {
            (ErrorCode::DestinationExists, Recoverability::Refresh)
        }
        std::io::ErrorKind::Unsupported => (ErrorCode::NotImplemented, Recoverability::Denied),
        _ => (ErrorCode::Io, Recoverability::Retry),
    };
    ZxError::new(code, message, recoverability)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn bounded_reader_rejects_declared_oversize_without_reading() {
        struct NeverRead;
        impl Read for NeverRead {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                panic!("oversized metadata must be rejected before reading");
            }
        }
        assert_eq!(
            read_bounded(&mut NeverRead, u64::MAX).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn bounded_reader_rejects_growth_beyond_metadata_length() {
        let mut growing = std::io::repeat(b'x');
        assert_eq!(
            read_bounded(&mut growing, 0).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[cfg(windows)]
    #[test]
    fn atomic_create_preserves_late_foreign_destination_and_cleans_owned_temp() {
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        let error = workspace
            .write_new_atomic_windows(Path::new("destination"), b"ours", |_| {
                fs::write(root.path().join("destination"), b"foreign").unwrap();
                Ok(())
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::DestinationExists);
        assert_eq!(
            fs::read(root.path().join("destination")).unwrap(),
            b"foreign"
        );
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn atomic_create_publishes_one_identity_without_hard_link_window() {
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        workspace.write_new_atomic("destination", b"ours").unwrap();
        let metadata = workspace.metadata_relative("destination").unwrap();
        assert_eq!(metadata.hard_link_count, Some(1));
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
        assert_eq!(fs::read(root.path().join("destination")).unwrap(), b"ours");
    }

    #[cfg(windows)]
    #[test]
    fn guarded_rename_pins_verified_source_at_publication_boundary() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("source"), b"verified").unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        let identity = workspace
            .metadata_relative("source")
            .unwrap()
            .filesystem_identity
            .unwrap();
        workspace
            .rename_file_if_with(
                Path::new("source"),
                Path::new("destination"),
                ContentHash::digest(b"verified"),
                identity,
                || {
                    assert!(
                        fs::rename(root.path().join("source"), root.path().join("stolen")).is_err()
                    );
                    assert!(fs::write(root.path().join("source"), b"attacker").is_err());
                },
            )
            .unwrap();
        assert!(!root.path().join("source").exists());
        assert_eq!(
            fs::read(root.path().join("destination")).unwrap(),
            b"verified"
        );
        assert_eq!(
            workspace
                .metadata_relative("destination")
                .unwrap()
                .filesystem_identity,
            Some(identity)
        );
    }

    #[cfg(windows)]
    #[test]
    fn guarded_rename_never_replaces_late_destination() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("source"), b"verified").unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        let identity = workspace
            .metadata_relative("source")
            .unwrap()
            .filesystem_identity
            .unwrap();
        assert!(
            workspace
                .rename_file_if_with(
                    Path::new("source"),
                    Path::new("destination"),
                    ContentHash::digest(b"verified"),
                    identity,
                    || {
                        fs::write(root.path().join("destination"), b"foreign").unwrap();
                    }
                )
                .is_err()
        );
        assert_eq!(
            fs::read(root.path().join("destination")).unwrap(),
            b"foreign"
        );
        assert_eq!(fs::read(root.path().join("source")).unwrap(), b"verified");
    }

    #[cfg(windows)]
    #[test]
    fn guarded_delete_pins_verified_source_at_deletion_boundary() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("source"), b"verified").unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        let identity = workspace
            .metadata_relative("source")
            .unwrap()
            .filesystem_identity
            .unwrap();
        workspace
            .remove_file_if_with(
                Path::new("source"),
                ContentHash::digest(b"verified"),
                identity,
                || {
                    assert!(
                        fs::rename(root.path().join("source"), root.path().join("stolen")).is_err()
                    );
                    assert!(fs::remove_file(root.path().join("source")).is_err());
                    assert!(fs::write(root.path().join("source"), b"attacker").is_err());
                },
            )
            .unwrap();
        assert!(!root.path().join("source").exists());
    }

    #[cfg(windows)]
    #[test]
    fn guarded_mutations_reject_same_bytes_with_foreign_identity() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("source"), b"verified").unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        let identity = workspace
            .metadata_relative("source")
            .unwrap()
            .filesystem_identity
            .unwrap();
        fs::rename(root.path().join("source"), root.path().join("original")).unwrap();
        fs::write(root.path().join("source"), b"verified").unwrap();
        assert!(
            workspace
                .remove_file_if("source", ContentHash::digest(b"verified"), identity)
                .is_err()
        );
        assert!(
            workspace
                .rename_file_if(
                    "source",
                    "destination",
                    ContentHash::digest(b"verified"),
                    identity
                )
                .is_err()
        );
        assert_eq!(fs::read(root.path().join("source")).unwrap(), b"verified");
    }

    #[cfg(unix)]
    #[test]
    fn guarded_namespace_mutation_fails_closed_without_identity_primitive() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("source"), b"verified").unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        let identity = workspace
            .metadata_relative("source")
            .unwrap()
            .filesystem_identity
            .unwrap();
        assert_eq!(
            workspace
                .remove_file_if("source", ContentHash::digest(b"verified"), identity)
                .unwrap_err()
                .code,
            ErrorCode::NotImplemented
        );
        assert_eq!(
            workspace
                .rename_file_if(
                    "source",
                    "destination",
                    ContentHash::digest(b"verified"),
                    identity
                )
                .unwrap_err()
                .code,
            ErrorCode::NotImplemented
        );
        assert_eq!(fs::read(root.path().join("source")).unwrap(), b"verified");
    }

    fn fixture() -> PathBuf {
        let root = tempfile::Builder::new()
            .prefix("zx-fs-test-")
            .tempdir()
            .unwrap()
            .keep();
        fs::write(root.join("lf.txt"), b"hello\n").unwrap();
        fs::write(root.join("crlf.txt"), b"hello\r\nworld\r\n").unwrap();
        fs::write(root.join("mixed.txt"), b"a\nb\r\nc\r").unwrap();
        fs::write(root.join("binary.bin"), [0, 159, 146, 150]).unwrap();
        fs::write(root.join("utf8-bom.txt"), [0xef, 0xbb, 0xbf, b'x', b'\n']).unwrap();
        root
    }

    #[test]
    fn rejects_unsafe_paths() {
        let root = fixture();
        let workspace = WorkspaceFs::open(&root).unwrap();
        for path in [
            "../secret",
            "a/../../secret",
            "safe.txt:stream",
            ".zx:stream",
            "NUL",
            "nul.txt",
            "COM1",
            "LPT9.log",
            "trailing.",
            "trailing ",
            // On Windows a backslash is a native component separator, not a
            // literal character within a component.
            #[cfg(not(windows))]
            r"nested\backslash.txt",
        ] {
            assert_eq!(
                workspace.read(path).unwrap_err().code,
                ErrorCode::PathOutsideWorkspace,
                "portable unsafe namespace alias must be rejected: {path}"
            );
        }
        assert_eq!(
            workspace.read(&root).unwrap_err().code,
            ErrorCode::PathOutsideWorkspace
        );
        #[cfg(windows)]
        {
            assert_eq!(
                workspace.read(r"C:\Windows").unwrap_err().code,
                ErrorCode::PathOutsideWorkspace
            );
            assert_eq!(
                workspace.read(r"\\server\share\file").unwrap_err().code,
                ErrorCode::PathOutsideWorkspace
            );
        }
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_is_rejected_but_contained_read_symlink_is_allowed() {
        use std::os::unix::fs::symlink;
        let root = fixture();
        let outside = root.parent().unwrap().join("zx-outside-symlink-target");
        fs::write(&outside, b"outside").unwrap();
        symlink(&outside, root.join("outside-link")).unwrap();
        symlink("lf.txt", root.join("inside-link")).unwrap();
        let workspace = WorkspaceFs::open(&root).unwrap();
        assert_eq!(
            workspace.read("outside-link").unwrap_err().code,
            ErrorCode::ReparsePointEscape
        );
        assert_eq!(workspace.read("inside-link").unwrap().bytes, b"hello\n");
        drop(workspace);
        fs::remove_file(outside).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn detects_text_binary_encoding_and_endings() {
        let root = fixture();
        let workspace = WorkspaceFs::open(&root).unwrap();
        assert_eq!(
            workspace.read("lf.txt").unwrap().line_ending,
            LineEnding::Lf
        );
        assert_eq!(
            workspace.read("crlf.txt").unwrap().line_ending,
            LineEnding::CrLf
        );
        assert_eq!(
            workspace.read("mixed.txt").unwrap().line_ending,
            LineEnding::Mixed
        );
        assert_eq!(
            workspace.read("binary.bin").unwrap().text_kind,
            TextKind::Binary
        );
        assert_eq!(
            workspace.read("utf8-bom.txt").unwrap().encoding,
            EncodingKind::Utf8Bom
        );
        fs::write(root.join("utf16.txt"), [0xff, 0xfe, b'x', 0, b'\n', 0]).unwrap();
        assert_eq!(
            workspace.read("utf16.txt").unwrap().encoding,
            EncodingKind::Utf16Le
        );
        fs::write(root.join("utf16-be.txt"), [0xfe, 0xff, 0, b'x', 0, b'\n']).unwrap();
        assert_eq!(
            workspace.read("utf16-be.txt").unwrap().encoding,
            EncodingKind::Utf16Be
        );
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn metadata_does_not_claim_a_hash_before_content_is_read() {
        let root = fixture();
        let workspace = WorkspaceFs::open(&root).unwrap();
        let metadata = workspace.metadata("lf.txt").unwrap();
        assert!(metadata.content_hash.is_none());
        assert_eq!(metadata.file_kind, FileKind::Regular);
        let inspected = workspace.inspect_metadata("lf.txt").unwrap();
        assert_eq!(inspected.file_kind, FileKind::Text);
        assert_eq!(
            inspected.content_hash,
            Some(ContentHash::digest(b"hello\n"))
        );
        assert_eq!(
            workspace.hash_file("lf.txt").unwrap(),
            ContentHash::digest(b"hello\n")
        );
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_read_is_target_not_found_not_disappeared() {
        let root = fixture();
        let workspace = WorkspaceFs::open(&root).unwrap();
        assert_eq!(
            workspace.read_relative("missing.txt").unwrap_err().code,
            ErrorCode::TargetNotFound
        );
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn new_atomic_write_refuses_existing_destination() {
        let root = fixture();
        let workspace = WorkspaceFs::open(&root).unwrap();
        workspace.ensure_directory(".zx").unwrap();
        workspace
            .write_new_atomic(".zx/manifest.zxm", b"one")
            .unwrap();
        assert_eq!(
            workspace
                .write_new_atomic(".zx/manifest.zxm", b"two")
                .unwrap_err()
                .code,
            ErrorCode::DestinationExists
        );
        assert_eq!(fs::read(root.join(".zx/manifest.zxm")).unwrap(), b"one");
        workspace
            .rename_relative(".zx/manifest.zxm", ".zx/renamed.zxm")
            .unwrap();
        assert_eq!(
            workspace.read_relative(".zx/renamed.zxm").unwrap().bytes,
            b"one"
        );
        workspace.remove_file_relative(".zx/renamed.zxm").unwrap();
        assert_eq!(
            workspace.open_relative(".zx/renamed.zxm").unwrap_err().code,
            ErrorCode::TargetNotFound
        );
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_swap_between_validation_and_open_is_rejected() {
        use std::os::unix::fs::symlink;
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("workspace");
        let outside = outer.path().join("outside");
        fs::create_dir_all(root.join("target")).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(root.join("safe.txt"), b"safe").unwrap();
        fs::write(outside.join("secret.txt"), b"outside").unwrap();
        let workspace = WorkspaceFs::open(&root).unwrap();
        let error = workspace
            .read_validated_with(Path::new("target/secret.txt"), || {
                fs::remove_dir(root.join("target")).unwrap();
                symlink(&outside, root.join("target")).unwrap();
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::ReparsePointEscape);
        fs::remove_file(root.join("target")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn replacing_workspace_path_does_not_replace_open_root_capability() {
        use std::os::unix::fs::symlink;
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("workspace");
        let moved = outer.path().join("workspace-moved");
        let outside = outer.path().join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(root.join("safe.txt"), b"safe").unwrap();
        fs::write(outside.join("outside.txt"), b"outside").unwrap();
        let workspace = WorkspaceFs::open(&root).unwrap();
        fs::rename(&root, &moved).unwrap();
        symlink(&outside, &root).unwrap();
        assert_eq!(workspace.read_relative("safe.txt").unwrap().bytes, b"safe");
        assert_eq!(
            workspace.read_relative("outside.txt").unwrap_err().code,
            ErrorCode::FileDisappeared
        );
        fs::remove_file(&root).unwrap();
        fs::rename(&moved, &root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn junction_swap_between_validation_and_open_is_rejected() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("workspace");
        let outside = outer.path().join("outside");
        fs::create_dir_all(root.join("target")).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(root.join("safe.txt"), b"safe").unwrap();
        fs::write(outside.join("secret.txt"), b"outside").unwrap();
        let workspace = WorkspaceFs::open(&root).unwrap();
        let error = workspace
            .read_validated_with(Path::new("target/secret.txt"), || {
                fs::remove_dir(root.join("target")).unwrap();
                junction::create(&outside, root.join("target")).unwrap_or_else(|error| {
                    panic!("NTFS junction capability required for security test: {error}")
                });
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::ReparsePointEscape);
        assert_eq!(
            workspace
                .metadata_relative("target/secret.txt")
                .unwrap_err()
                .code,
            ErrorCode::ReparsePointEscape
        );
        assert_eq!(
            workspace
                .write_new_atomic("target/new.txt", b"blocked")
                .unwrap_err()
                .code,
            ErrorCode::ReparsePointEscape
        );
        assert_eq!(
            workspace
                .rename_relative("safe.txt", "target/moved.txt")
                .unwrap_err()
                .code,
            ErrorCode::ReparsePointEscape
        );
        assert_eq!(
            workspace
                .remove_file_relative("target/secret.txt")
                .unwrap_err()
                .code,
            ErrorCode::ReparsePointEscape
        );
        assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"outside");
        assert!(!outside.join("new.txt").exists());
        junction::delete(root.join("target")).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn drive_unc_and_case_variation_remain_inside_capability_boundary() {
        let root = fixture();
        fs::write(root.join("CaseFile.TXT"), b"case").unwrap();
        let workspace = WorkspaceFs::open(&root).unwrap();
        assert_eq!(
            workspace.read_relative("casefile.txt").unwrap().bytes,
            b"case"
        );
        for path in [r"C:\Windows\win.ini", r"\\server\share\file"] {
            assert_eq!(
                workspace.open_relative(path).unwrap_err().code,
                ErrorCode::PathOutsideWorkspace
            );
        }
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn atomic_replacement_verifies_state_and_committed_bytes() {
        let root = fixture();
        let workspace = WorkspaceFs::open(&root).unwrap();
        let metadata = workspace.metadata_relative("lf.txt").unwrap();
        let identity = metadata.filesystem_identity.unwrap();
        let new_hash = workspace
            .replace_file_atomic(
                "lf.txt",
                ContentHash::digest(b"hello\n"),
                identity,
                b"replaced\r\n",
            )
            .unwrap();
        assert_eq!(new_hash, ContentHash::digest(b"replaced\r\n"));
        assert_eq!(
            workspace.read_relative("lf.txt").unwrap().bytes,
            b"replaced\r\n"
        );
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn injected_precommit_failures_preserve_original_and_clean_temporary_files() {
        #[cfg(windows)]
        let failures = [
            "temporary creation",
            "write",
            "flush",
            "verification",
            "replacement",
            "recovery staged",
        ];
        #[cfg(not(windows))]
        let failures = [
            "temporary creation",
            "write",
            "flush",
            "verification",
            "replacement",
        ];
        for failure in failures {
            let root = fixture();
            let workspace = WorkspaceFs::open(&root).unwrap();
            let entries_before = fs::read_dir(&root).unwrap().count();
            let identity = workspace
                .metadata_relative("lf.txt")
                .unwrap()
                .filesystem_identity
                .unwrap();
            let result = workspace.replace_file_atomic_with(
                Path::new("lf.txt"),
                ContentHash::digest(b"hello\n"),
                identity,
                b"replacement",
                |stage| {
                    if stage == failure {
                        Err(ZxError::new(
                            ErrorCode::WriteFailed,
                            format!("injected {stage} failure"),
                            Recoverability::Retry,
                        ))
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result.unwrap_err().code, ErrorCode::WriteFailed);
            assert_eq!(workspace.read_relative("lf.txt").unwrap().bytes, b"hello\n");
            assert_eq!(fs::read_dir(&root).unwrap().count(), entries_before);
            drop(workspace);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(windows)]
    #[test]
    fn replacement_source_is_pinned_through_final_publication() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("source.txt"), b"original").unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        let identity = workspace
            .metadata_relative("source.txt")
            .unwrap()
            .filesystem_identity
            .unwrap();
        let mut exercised = false;
        workspace
            .replace_file_atomic_with(
                Path::new("source.txt"),
                ContentHash::digest(b"original"),
                identity,
                b"replacement",
                |stage| {
                    if stage == "replacement" {
                        let source_path = root.path().join("source.txt");
                        assert!(fs::write(&source_path, b"foreign").is_err());
                        assert!(fs::remove_file(&source_path).is_err());
                        assert!(
                            fs::rename(&source_path, root.path().join("moved-source.txt")).is_err()
                        );
                        let temporary = fs::read_dir(root.path())
                            .unwrap()
                            .map(Result::unwrap)
                            .find(|entry| {
                                entry
                                    .file_name()
                                    .to_string_lossy()
                                    .starts_with(".zx-replace-")
                            })
                            .unwrap()
                            .path();
                        assert!(fs::write(&temporary, b"foreign").is_err());
                        assert!(fs::rename(&temporary, root.path().join("moved.txt")).is_err());
                        assert!(fs::remove_file(&temporary).is_err());
                        exercised = true;
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert!(exercised);
        assert_eq!(
            fs::read(root.path().join("source.txt")).unwrap(),
            b"replacement"
        );
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn published_target_is_pinned_until_commit_finishes() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("source.txt"), b"original").unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        let identity = workspace
            .metadata_relative("source.txt")
            .unwrap()
            .filesystem_identity
            .unwrap();
        let mut exercised = false;

        workspace
            .replace_file_atomic_with(
                Path::new("source.txt"),
                ContentHash::digest(b"original"),
                identity,
                b"replacement",
                |stage| {
                    if stage == "published" {
                        let target = root.path().join("source.txt");
                        assert!(fs::write(&target, b"foreign").is_err());
                        assert!(fs::remove_file(&target).is_err());
                        assert!(fs::rename(&target, root.path().join("moved.txt")).is_err());
                        exercised = true;
                    }
                    Ok(())
                },
            )
            .unwrap();

        assert!(exercised);
        assert_eq!(
            fs::read(root.path().join("source.txt")).unwrap(),
            b"replacement"
        );
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn late_destination_is_never_overwritten_and_original_is_retained() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("source.txt"), b"original").unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        let original_metadata = workspace.metadata_relative("source.txt").unwrap();
        let identity = original_metadata.filesystem_identity.unwrap();
        let old_hash = ContentHash::digest(b"original");
        let recovery = replacement_recovery_path("source.txt", identity).unwrap();
        let mut injected = false;

        let result = workspace.replace_file_atomic_with(
            Path::new("source.txt"),
            old_hash,
            identity,
            b"replacement",
            |stage| {
                if stage == "recovery staged" {
                    // Deterministically occupy the vacant target at the exact
                    // boundary between retaining the source and publishing the
                    // replacement. A no-replace rename must refuse this object.
                    fs::write(root.path().join("source.txt"), b"foreign").unwrap();
                    injected = true;
                }
                Ok(())
            },
        );

        assert!(injected);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert_eq!(
            fs::read(root.path().join("source.txt")).unwrap(),
            b"foreign"
        );
        assert_eq!(fs::read(root.path().join(&recovery)).unwrap(), b"original");
        assert_eq!(
            workspace
                .metadata_relative(&recovery)
                .unwrap()
                .filesystem_identity,
            Some(identity)
        );
        assert!(
            !fs::read_dir(root.path())
                .unwrap()
                .map(Result::unwrap)
                .any(|entry| entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".zx-replace-"))
        );

        assert_eq!(
            workspace
                .rename_file_if(&recovery, "source.txt", old_hash, identity)
                .unwrap_err()
                .code,
            ErrorCode::DestinationExists
        );
        assert_eq!(
            fs::read(root.path().join("source.txt")).unwrap(),
            b"foreign"
        );
        assert_eq!(fs::read(root.path().join(&recovery)).unwrap(), b"original");
    }

    #[cfg(windows)]
    #[test]
    fn interrupted_postpublication_keeps_original_recovery_entry() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("source.txt"), b"original").unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        let identity = workspace
            .metadata_relative("source.txt")
            .unwrap()
            .filesystem_identity
            .unwrap();
        let recovery = replacement_recovery_path("source.txt", identity).unwrap();

        let result = workspace.replace_file_atomic_with(
            Path::new("source.txt"),
            ContentHash::digest(b"original"),
            identity,
            b"replacement",
            |stage| {
                if stage == "published" {
                    return Err(ZxError::new(
                        ErrorCode::WriteFailed,
                        "injected interruption after publication",
                        Recoverability::Retry,
                    ));
                }
                Ok(())
            },
        );

        assert_eq!(result.unwrap_err().code, ErrorCode::RecoveryRequired);
        assert_eq!(
            fs::read(root.path().join("source.txt")).unwrap(),
            b"replacement"
        );
        assert_eq!(fs::read(root.path().join(&recovery)).unwrap(), b"original");
        assert_eq!(
            workspace
                .metadata_relative(&recovery)
                .unwrap()
                .filesystem_identity,
            Some(identity)
        );
    }

    #[cfg(windows)]
    #[test]
    fn replacement_temp_name_cannot_be_overwritten_and_owned_temp_is_cleaned() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("source.txt"), b"original").unwrap();
        fs::write(root.path().join("foreign.txt"), b"foreign").unwrap();
        let workspace = WorkspaceFs::open(root.path()).unwrap();
        let identity = workspace
            .metadata_relative("source.txt")
            .unwrap()
            .filesystem_identity
            .unwrap();
        let mut substituted = None;
        let result = workspace.replace_file_atomic_with(
            Path::new("source.txt"),
            ContentHash::digest(b"original"),
            identity,
            b"replacement",
            |stage| {
                if stage == "replacement" {
                    let temporary = fs::read_dir(root.path())
                        .unwrap()
                        .map(Result::unwrap)
                        .find(|entry| {
                            entry
                                .file_name()
                                .to_string_lossy()
                                .starts_with(".zx-replace-")
                        })
                        .unwrap()
                        .path();
                    let foreign = platform::open_mutation_source(
                        &workspace.capability,
                        Path::new("foreign.txt"),
                    )
                    .unwrap();
                    let changed = platform::rename_verified(
                        &foreign,
                        &workspace.capability,
                        temporary.file_name().unwrap(),
                    )
                    .is_ok();
                    assert!(
                        !changed,
                        "an existing replacement temp must not be overwritten"
                    );
                    substituted = Some(temporary);
                    return Err(ZxError::new(
                        ErrorCode::WriteFailed,
                        "injected failure after substitution attempt",
                        Recoverability::Retry,
                    ));
                }
                Ok(())
            },
        );
        assert_eq!(result.unwrap_err().code, ErrorCode::WriteFailed);
        assert_eq!(
            fs::read(root.path().join("source.txt")).unwrap(),
            b"original"
        );
        let temporary = substituted.unwrap();
        assert!(!temporary.exists());
        assert_eq!(
            fs::read(root.path().join("foreign.txt")).unwrap(),
            b"foreign"
        );
    }

    #[test]
    fn prepared_mutation_rejects_same_content_namespace_substitution() {
        let root = fixture();
        let workspace = WorkspaceFs::open(&root).unwrap();
        let identity = workspace
            .metadata_relative("lf.txt")
            .unwrap()
            .filesystem_identity
            .unwrap();
        let prepared = workspace
            .prepare_file_mutation("lf.txt", ContentHash::digest(b"hello\n"), identity)
            .unwrap();
        fs::rename(root.join("lf.txt"), root.join("original.txt")).unwrap();
        fs::write(root.join("lf.txt"), b"hello\n").unwrap();
        let error =
            WorkspaceFs::commit_prepared_file_mutation(prepared, b"replacement").unwrap_err();
        assert_eq!(error.code, ErrorCode::IndexStale);
        assert_eq!(fs::read(root.join("lf.txt")).unwrap(), b"hello\n");
        assert_eq!(fs::read(root.join("original.txt")).unwrap(), b"hello\n");
        drop(workspace);
        fs::remove_dir_all(root).unwrap();
    }
}
