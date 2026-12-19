use crate::{RuntimeError, RuntimeErrorCode, RuntimeResult};
use std::{fmt, path::PathBuf, time::Duration};
use zx_protocol::ProtocolLimits;
use zx_types::RequestId;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportSelection {
    Stdio,
    Ipc,
    Both,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AuthorizationToken([u8; 32]);

impl AuthorizationToken {
    #[must_use]
    pub fn generate() -> Self {
        let first = RequestId::new();
        let second = RequestId::new();
        let mut bytes = [0_u8; 32];
        bytes[..16].copy_from_slice(first.as_bytes());
        bytes[16..].copy_from_slice(second.as_bytes());
        Self(bytes)
    }

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses the fixed-size hexadecimal representation.
    ///
    /// # Errors
    ///
    /// Returns an invalid-configuration error when the value is not exactly 64
    /// hexadecimal characters.
    pub fn from_hex(value: &str) -> RuntimeResult<Self> {
        if value.len() != 64 || !value.is_ascii() {
            return Err(RuntimeError::new(
                RuntimeErrorCode::InvalidConfiguration,
                "IPC authorization token must be exactly 64 hexadecimal characters",
            ));
        }
        let mut bytes = [0_u8; 32];
        for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
            let pair = std::str::from_utf8(pair).map_err(|_| {
                RuntimeError::new(
                    RuntimeErrorCode::InvalidConfiguration,
                    "IPC authorization token is not ASCII hexadecimal",
                )
            })?;
            bytes[index] = u8::from_str_radix(pair, 16).map_err(|_| {
                RuntimeError::new(
                    RuntimeErrorCode::InvalidConfiguration,
                    "IPC authorization token contains a non-hexadecimal character",
                )
            })?;
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(64);
        for byte in self.0 {
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        output
    }

    #[must_use]
    pub fn matches(&self, candidate: &[u8; 32]) -> bool {
        self.0
            .iter()
            .zip(candidate)
            .fold(0_u8, |difference, (left, right)| {
                difference | (left ^ right)
            })
            == 0
    }
}

impl fmt::Debug for AuthorizationToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthorizationToken([REDACTED])")
    }
}

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub workspace: PathBuf,
    pub transports: TransportSelection,
    pub protocol_limits: ProtocolLimits,
    pub startup_timeout: Duration,
    pub request_timeout: Duration,
    pub idle_connection_timeout: Duration,
    pub shutdown_timeout: Duration,
    pub accept_poll_interval: Duration,
    pub max_connections: usize,
    pub diagnostic_logging: bool,
    pub ipc_token: AuthorizationToken,
}

impl RuntimeConfig {
    #[must_use]
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            transports: TransportSelection::Stdio,
            protocol_limits: ProtocolLimits::default(),
            startup_timeout: Duration::from_secs(30),
            request_timeout: Duration::from_mins(30),
            idle_connection_timeout: Duration::from_mins(15),
            shutdown_timeout: Duration::from_mins(5),
            accept_poll_interval: Duration::from_millis(10),
            max_connections: 64,
            diagnostic_logging: true,
            ipc_token: AuthorizationToken::generate(),
        }
    }

    /// Validates runtime resource and timeout bounds.
    ///
    /// # Errors
    ///
    /// Returns an invalid-configuration error for an empty workspace or an
    /// unsafe zero, oversized, or internally inconsistent limit.
    pub fn validate(&self) -> RuntimeResult<()> {
        if self.workspace.as_os_str().is_empty()
            || self.startup_timeout.is_zero()
            || self.request_timeout.is_zero()
            || self.idle_connection_timeout.is_zero()
            || self.shutdown_timeout.is_zero()
            || self.accept_poll_interval.is_zero()
            || self.max_connections == 0
            || self.max_connections > 1024
            || self.protocol_limits.max_request_bytes == 0
            || self.protocol_limits.max_response_bytes == 0
            || self.protocol_limits.max_frame_payload_bytes <= 20
        {
            return Err(RuntimeError::new(
                RuntimeErrorCode::InvalidConfiguration,
                "runtime workspace, limits, timeouts, and connection bounds must be valid",
            ));
        }
        Ok(())
    }
}
