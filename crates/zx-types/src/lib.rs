//! Shared, I/O-free vocabulary for ZX Engine.

use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Absolute ceiling for APIs that materialize an entire file in memory.
pub const MAX_IN_MEMORY_FILE_BYTES: u64 = 64 * 1024 * 1024;

macro_rules! opaque_id {
    ($name:ident) => {
        #[derive(
            Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
        )]
        pub struct $name([u8; 16]);

        impl $name {
            #[must_use]
            pub fn new() -> Self {
                Self(*uuid::Uuid::new_v4().as_bytes())
            }

            #[must_use]
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", uuid::Uuid::from_bytes(self.0))
            }
        }
    };
}

opaque_id!(ProjectId);
opaque_id!(FileId);
opaque_id!(BlockId);
opaque_id!(SymbolId);
opaque_id!(AnchorId);
opaque_id!(TransactionId);
opaque_id!(OperationId);
opaque_id!(RequestId);
opaque_id!(VersionId);
opaque_id!(WorkspaceId);

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    #[must_use]
    pub fn digest(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(self) -> String {
        blake3::Hash::from_bytes(self.0).to_hex().to_string()
    }
}

/// Incremental BLAKE3 content hashing with the same result as [`ContentHash::digest`].
#[derive(Clone, Debug)]
pub struct ContentHasher(blake3::Hasher);

impl ContentHasher {
    #[must_use]
    pub fn new() -> Self {
        Self(blake3::Hasher::new())
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    #[must_use]
    pub fn finalize(self) -> ContentHash {
        ContentHash::from_bytes(*self.0.finalize().as_bytes())
    }
}

impl Default for ContentHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileVersion(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationType {
    Read,
    Insert,
    Replace,
    ReplaceAll,
    Delete,
    Create,
    Write,
    Move,
    Copy,
    Rename,
    Patch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileKind {
    Regular,
    Text,
    Binary,
    Directory,
    Symlink,
    Special,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TextKind {
    Text,
    Binary,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodingKind {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LineEnding {
    None,
    Lf,
    CrLf,
    Cr,
    Mixed,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModifiedState {
    Unmodified,
    Modified,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[repr(u8)]
pub enum LanguageKind {
    Generic = 0,
    Rust = 1,
    TypeScript = 2,
    JavaScript = 3,
    Python = 4,
    CSharp = 5,
    Cpp = 6,
    Unknown = 7,
    C = 8,
    Go = 9,
    Java = 10,
    Kotlin = 11,
    Swift = 12,
    ObjectiveC = 13,
    Php = 14,
    Ruby = 15,
    Dart = 16,
    Scala = 17,
    Lua = 18,
    Perl = 19,
    R = 20,
    Julia = 21,
    Shell = 22,
    PowerShell = 23,
    Batch = 24,
    Sql = 25,
    Html = 26,
    Css = 27,
    Json = 28,
    Yaml = 29,
    Toml = 30,
    Xml = 31,
    Hcl = 32,
    Dockerfile = 33,
    Make = 34,
    CMake = 35,
    Starlark = 36,
    Solidity = 37,
    Vyper = 38,
    Move = 39,
    Cobol = 40,
    Fortran = 41,
    Ada = 42,
    Pascal = 43,
    VisualBasic = 44,
    Vba = 45,
    Erlang = 46,
    Elixir = 47,
    Haskell = 48,
    Ocaml = 49,
    FSharp = 50,
    Clojure = 51,
    Groovy = 52,
    Abap = 53,
    Apex = 54,
    Assembly = 55,
    LlvmIr = 56,
    WebAssembly = 57,
    Ebpf = 58,
    JvmBytecode = 59,
    Cil = 60,
    Firmware = 61,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionState {
    Created,
    Validated,
    Prepared,
    Committing,
    Committed,
    Verifying,
    Verified,
    Failed,
    RolledBack,
    RecoveryRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationState {
    NotRun,
    Passed,
    Failed,
    Skipped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConflictKind {
    StaleVersion,
    HashMismatch,
    Overlap,
    DestinationExists,
    ExternalModification,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recoverability {
    Retry,
    Refresh,
    Replan,
    Repair,
    Denied,
    Fatal,
}

impl Recoverability {
    /// Stable lowercase token for agent-facing error payloads.
    #[must_use]
    pub fn as_token(self) -> &'static str {
        match self {
            Self::Retry => "retry",
            Self::Refresh => "refresh",
            Self::Replan => "replan",
            Self::Repair => "repair",
            Self::Denied => "denied",
            Self::Fatal => "fatal",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    InvalidInput,
    TargetNotFound,
    AmbiguousTarget,
    StaleVersion,
    HashMismatch,
    Conflict,
    PathOutsideWorkspace,
    SymlinkEscape,
    ReparsePointEscape,
    PathRaceDetected,
    FileDisappeared,
    InvalidPath,
    InvalidOperation,
    TransactionFailed,
    TransactionConflict,
    TransactionInvalid,
    TransactionStateInvalid,
    TransactionAlreadyCommitted,
    TransactionNotFound,
    RecoveryRequired,
    RecoveryConflict,
    RecoveryJournalCorrupt,
    RecoveryJournalIncomplete,
    RollbackFailed,
    IndexInconsistent,
    StagingFailed,
    CommitFailed,
    VerificationFailed,
    IndexStale,
    IndexCorrupted,
    PermissionDenied,
    BinaryFile,
    InvalidRange,
    OverlappingEdits,
    DuplicateEdit,
    UnsupportedEncoding,
    HardLinkAmbiguous,
    WriteFailed,
    IndexUpdateFailed,
    DestinationExists,
    InvalidConfiguration,
    NotImplemented,
    /// Cooperative cancellation: a deadline expired or an external cancel
    /// signal fired. Work stopped at a safe checkpoint; no partial publication.
    Canceled,
    Internal,
    Io,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCategory {
    UserInput,
    Filesystem,
    Security,
    Configuration,
    Internal,
    NotImplemented,
    Domain,
}

impl ErrorCode {
    #[must_use]
    pub const fn category(self) -> ErrorCategory {
        match self {
            Self::InvalidInput | Self::InvalidPath => ErrorCategory::UserInput,
            Self::Io | Self::PermissionDenied | Self::FileDisappeared => ErrorCategory::Filesystem,
            Self::PathOutsideWorkspace
            | Self::SymlinkEscape
            | Self::ReparsePointEscape
            | Self::PathRaceDetected => ErrorCategory::Security,
            Self::InvalidConfiguration => ErrorCategory::Configuration,
            Self::Internal | Self::IndexCorrupted => ErrorCategory::Internal,
            Self::NotImplemented => ErrorCategory::NotImplemented,
            _ => ErrorCategory::Domain,
        }
    }
}

#[derive(Debug)]
pub struct ZxError {
    pub code: ErrorCode,
    pub message: String,
    pub recoverability: Recoverability,
}

impl ZxError {
    #[must_use]
    pub fn new(
        code: ErrorCode,
        message: impl Into<String>,
        recoverability: Recoverability,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            recoverability,
        }
    }
}

impl fmt::Display for ZxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl Error for ZxError {}

pub type ZxResult<T> = Result<T, ZxError>;

/// Cooperative, checkpoint-based cancellation shared between a request
/// boundary and the engine loops doing the work.
///
/// The deadline is only honored at explicit checkpoint calls inside
/// long-running loops (per file, per operation, per transaction stage). It
/// can therefore never interrupt a filesystem mutation mid-flight, which
/// preserves atomic publication guarantees: a canceled transaction either
/// never started its filesystem stage or is recovered through its journal.
///
/// Cancellation is terminal for one request: because expiry is an immutable
/// instant and the external cancel flag is monotonic, `check()` latches once
/// satisfied. The standard strategy for a canceled request is `Replan`: the
/// agent may retry, but usually with narrower scope or a fresher budget.
#[derive(Clone, Debug)]
pub struct Deadline {
    canceled: Arc<AtomicBool>,
    expires_at: Option<Instant>,
}

impl Default for Deadline {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl Deadline {
    /// A deadline that never expires and is never externally canceled.
    #[must_use]
    pub fn unbounded() -> Self {
        Self {
            canceled: Arc::new(AtomicBool::new(false)),
            expires_at: None,
        }
    }

    /// A deadline that expires `period` after construction. A zero period
    /// already counts as expired.
    #[must_use]
    pub fn after(period: Duration) -> Self {
        Self::at(Instant::now() + period)
    }

    /// A deadline anchored at an absolute instant.
    #[must_use]
    pub fn at(when: Instant) -> Self {
        Self {
            canceled: Arc::new(AtomicBool::new(false)),
            expires_at: Some(when),
        }
    }

    /// Flags the deadline as canceled. Safe to call from any thread through a
    /// shared clone ([`Deadline::clone`] shares the cancel state).
    pub fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
    }

    /// `true` when an external cancel signal was received or the deadline
    /// already passed.
    #[must_use]
    pub fn is_canceled(&self) -> bool {
        self.canceled.load(Ordering::Acquire) || self.expired()
    }

    /// `true` when the anchored instant has already passed.
    #[must_use]
    pub fn expired(&self) -> bool {
        self.expires_at.is_some_and(|at| Instant::now() >= at)
    }

    /// Remaining time before expiry; [`Some`]`(`[`Duration::ZERO`]`)` once
    /// expired, [`None`] when unbounded.
    #[must_use]
    pub fn remaining(&self) -> Option<Duration> {
        if self.expired() {
            Some(Duration::ZERO)
        } else {
            self.expires_at
                .and_then(|at| at.checked_duration_since(Instant::now()))
        }
    }

    /// Cooperative checkpoint: [`Ok`] while the deadline still holds, a
    /// `Canceled` error once expired or externally canceled.
    ///
    /// # Errors
    ///
    /// Returns `ErrorCode::Canceled` with `Recoverability::Replan` when the
    /// deadline can no longer be honored.
    pub fn check(&self) -> ZxResult<()> {
        if self.canceled.load(Ordering::Acquire) {
            return Err(ZxError::new(
                ErrorCode::Canceled,
                "operation was canceled before completion",
                Recoverability::Replan,
            ));
        }
        if self.expired() {
            return Err(ZxError::new(
                ErrorCode::Canceled,
                "operation exceeded its deadline and stopped at a safe checkpoint",
                Recoverability::Replan,
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_bytes_produce_stable_hash() {
        assert_eq!(ContentHash::digest(b"zx"), ContentHash::digest(b"zx"));
        assert_ne!(ContentHash::digest(b"zx"), ContentHash::digest(b"ZX"));
    }

    #[test]
    fn incremental_hash_matches_one_shot_hash() {
        let mut hasher = ContentHasher::new();
        hasher.update(b"large ");
        hasher.update(b"content");
        assert_eq!(hasher.finalize(), ContentHash::digest(b"large content"));
        assert_eq!(ContentHash::digest(b"").to_hex().len(), 64);
    }

    #[test]
    fn generated_ids_are_distinct() {
        assert_ne!(FileId::new(), FileId::new());
    }

    #[test]
    fn unbounded_deadline_never_cancels() {
        let deadline = Deadline::unbounded();
        assert!(!deadline.is_canceled());
        assert!(!deadline.expired());
        assert_eq!(deadline.remaining(), None);
        deadline.check().unwrap();
    }

    #[test]
    fn zero_budget_deadline_is_expired() {
        let deadline = Deadline::after(Duration::ZERO);
        assert!(deadline.expired());
        assert!(deadline.is_canceled());
        assert_eq!(deadline.remaining(), Some(Duration::ZERO));
        let error = deadline.check().unwrap_err();
        assert_eq!(error.code, ErrorCode::Canceled);
        assert_eq!(error.recoverability, Recoverability::Replan);
    }

    #[test]
    fn external_cancel_latches_shared_flag() {
        let deadline = Deadline::after(Duration::from_hours(1));
        let shared = deadline.clone();
        assert!(deadline.check().is_ok());
        shared.cancel();
        assert!(deadline.is_canceled());
        assert_eq!(deadline.check().unwrap_err().code, ErrorCode::Canceled);
    }
}
