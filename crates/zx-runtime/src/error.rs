use std::{fmt, io};
use zx_protocol::ProtocolError;
use zx_types::ZxError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeErrorCode {
    InvalidConfiguration,
    InvalidStateTransition,
    WorkspaceUnavailable,
    AuthenticationFailed,
    ProtocolFailure,
    TransportFailure,
    ConnectionClosed,
    IdleTimeout,
    ShutdownTimeout,
    InternalFailure,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeError {
    pub code: RuntimeErrorCode,
    pub message: String,
}

impl RuntimeError {
    #[must_use]
    pub fn new(code: RuntimeErrorCode, message: impl Into<String>) -> Self {
        let mut message = message.into();
        if message.len() > 512 {
            let mut end = 512;
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            message.truncate(end);
        }
        Self { code, message }
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for RuntimeError {}

impl From<io::Error> for RuntimeError {
    fn from(error: io::Error) -> Self {
        Self::new(RuntimeErrorCode::TransportFailure, error.to_string())
    }
}

impl From<ZxError> for RuntimeError {
    fn from(error: ZxError) -> Self {
        Self::new(RuntimeErrorCode::WorkspaceUnavailable, error.to_string())
    }
}

impl From<ProtocolError> for RuntimeError {
    fn from(error: ProtocolError) -> Self {
        // Preserve the typed protocol failure instead of reducing it to a bare
        // string: the machine-readable class, the engine code and the
        // recoverability contract are all useful to operators and callers.
        let engine_code = error
            .engine_code
            .map(|code| format!(" engine={code:?}"))
            .unwrap_or_default();
        Self::new(
            RuntimeErrorCode::ProtocolFailure,
            format!(
                "{:?}: {}{} (recover: {})",
                error.code,
                error.message,
                engine_code,
                error.recoverability.as_token()
            ),
        )
    }
}

pub type RuntimeResult<T> = Result<T, RuntimeError>;

#[cfg(test)]
mod tests {
    use super::*;
    use zx_protocol::ProtocolErrorCode;
    use zx_types::{ErrorCode, Recoverability};

    #[test]
    fn protocol_failure_conversion_preserves_class_code_and_recoverability() {
        let error = RuntimeError::from(ProtocolError {
            code: ProtocolErrorCode::InternalEngineFailure,
            engine_code: Some(ErrorCode::WriteFailed),
            recoverability: Recoverability::Retry,
            message: "disk write failed".to_owned(),
        });
        assert_eq!(error.code, RuntimeErrorCode::ProtocolFailure);
        assert!(error.message.contains("InternalEngineFailure"));
        assert!(error.message.contains("engine=WriteFailed"));
        assert!(error.message.contains("(recover: retry)"));
        assert!(error.message.contains("disk write failed"));
    }
}
