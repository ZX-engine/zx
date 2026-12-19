//! Long-lived ZX runtime with stdio and native local IPC transports.

mod config;
mod connection;
mod diagnostics;
mod error;
mod ipc;
mod lifecycle;
mod metrics;
mod runtime;
mod stdio;

pub use config::{AuthorizationToken, RuntimeConfig, TransportSelection};
pub use diagnostics::record_event;
pub use error::{RuntimeError, RuntimeErrorCode, RuntimeResult};
pub use ipc::{IpcClient, IpcEndpoint, ipc_platform, serve_ipc};
pub use lifecycle::RuntimeState;
pub use metrics::RuntimeMetricsSnapshot;
pub use runtime::{Runtime, RuntimeHealth};
pub use stdio::{serve_stdio, serve_stdio_streams};

use connection::serve_stream;
use lifecycle::Lifecycle;
use metrics::RuntimeMetrics;
