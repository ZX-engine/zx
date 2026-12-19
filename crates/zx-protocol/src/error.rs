use zx_types::{ErrorCode, Recoverability, ZxError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolErrorCode {
    InvalidProtocolVersion,
    MalformedRequest,
    UnknownOperation,
    InvalidArguments,
    RequestTooLarge,
    ResponseTooLarge,
    InvalidIdentifier,
    StaleIndex,
    StaleFile,
    EditConflict,
    TransactionFailure,
    VerificationFailure,
    FilesystemSecurityFailure,
    UnsupportedOperation,
    /// Cooperative cancellation: the request deadline expired or a cancel
    /// signal fired; the engine stopped at a safe checkpoint.
    Canceled,
    InternalEngineFailure,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolError {
    pub code: ProtocolErrorCode,
    pub engine_code: Option<ErrorCode>,
    pub recoverability: Recoverability,
    pub message: String,
}

impl ProtocolError {
    #[must_use]
    pub fn new(
        code: ProtocolErrorCode,
        message: impl Into<String>,
        recoverability: Recoverability,
    ) -> Self {
        Self {
            code,
            engine_code: None,
            recoverability,
            message: bounded_message(message.into()),
        }
    }

    #[must_use]
    pub fn from_engine(error: &ZxError) -> Self {
        let code = match error.code {
            ErrorCode::IndexStale | ErrorCode::IndexCorrupted => ProtocolErrorCode::StaleIndex,
            ErrorCode::StaleVersion | ErrorCode::HashMismatch | ErrorCode::FileDisappeared => {
                ProtocolErrorCode::StaleFile
            }
            ErrorCode::Conflict
            | ErrorCode::TransactionConflict
            | ErrorCode::OverlappingEdits
            | ErrorCode::DuplicateEdit
            | ErrorCode::DestinationExists
            | ErrorCode::HardLinkAmbiguous => ProtocolErrorCode::EditConflict,
            ErrorCode::TransactionFailed
            | ErrorCode::TransactionInvalid
            | ErrorCode::TransactionStateInvalid
            | ErrorCode::TransactionAlreadyCommitted
            | ErrorCode::TransactionNotFound
            | ErrorCode::RecoveryRequired
            | ErrorCode::RecoveryConflict
            | ErrorCode::RecoveryJournalCorrupt
            | ErrorCode::RecoveryJournalIncomplete
            | ErrorCode::RollbackFailed
            | ErrorCode::StagingFailed
            | ErrorCode::CommitFailed => ProtocolErrorCode::TransactionFailure,
            ErrorCode::VerificationFailed | ErrorCode::IndexInconsistent => {
                ProtocolErrorCode::VerificationFailure
            }
            ErrorCode::PathOutsideWorkspace
            | ErrorCode::SymlinkEscape
            | ErrorCode::ReparsePointEscape
            | ErrorCode::PathRaceDetected
            | ErrorCode::PermissionDenied => ProtocolErrorCode::FilesystemSecurityFailure,
            ErrorCode::NotImplemented => ProtocolErrorCode::UnsupportedOperation,
            ErrorCode::Canceled => ProtocolErrorCode::Canceled,
            ErrorCode::InvalidInput
            | ErrorCode::InvalidPath
            | ErrorCode::InvalidOperation
            | ErrorCode::InvalidRange
            | ErrorCode::UnsupportedEncoding
            | ErrorCode::BinaryFile
            | ErrorCode::TargetNotFound
            | ErrorCode::AmbiguousTarget
            | ErrorCode::InvalidConfiguration => ProtocolErrorCode::InvalidArguments,
            ErrorCode::Internal
            | ErrorCode::Io
            | ErrorCode::WriteFailed
            | ErrorCode::IndexUpdateFailed => ProtocolErrorCode::InternalEngineFailure,
        };
        Self {
            code,
            engine_code: Some(error.code),
            recoverability: error.recoverability,
            message: bounded_message(error.message.clone()),
        }
    }
}

fn bounded_message(mut message: String) -> String {
    const MAX_MESSAGE_BYTES: usize = 512;
    if message.len() <= MAX_MESSAGE_BYTES {
        return message;
    }
    let mut end = MAX_MESSAGE_BYTES;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
    message
}
