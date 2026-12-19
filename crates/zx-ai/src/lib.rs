//! Agent-first, bounded deep bug-search foundation for ZX.
//!
//! This crate deliberately separates defect discovery from repair. It emits
//! compact, source-state-bound findings and evidence that an AI agent can
//! inspect before editing through ZX's transactional mutation layer.

use std::{
    io::{Read, Write},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    time::{Duration, Instant},
};
use zx_process::ManagedChild;
use zx_protocol::{
    FrameDecoder, PROTOCOL_VERSION, ProtocolLimits, ProtocolRequest, ResponseAssembler,
};

pub mod cli;
mod compact;
mod mcp;

pub use compact::{
    COMPACT_SCHEMA, CompactResponse, SessionState, execute_compact_json, validate_compact_json,
};
pub use mcp::{serve_mcp, serve_mcp_cancellable};

/// Error returned by the adapter layer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdapterError {
    pub code: String,
    pub message: String,
    pub phase: String,
}

impl AdapterError {
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            phase: "ADAPTER".to_string(),
        }
    }

    #[must_use]
    pub fn with_phase(mut self, phase: impl Into<String>) -> Self {
        self.phase = phase.into();
        self
    }
}

/// Maps a child-stdout transport failure (closed pipe, broken pipe, read
/// error) to a typed runtime-unavailable adapter error. This is deliberately
/// distinct from a protocol failure: the framing was never proven corrupt.
fn stream_closed_failure(detail: &str) -> AdapterError {
    AdapterError::new(
        "runtime_unavailable",
        format!("ZX runtime output stream closed before answering: {detail}"),
    )
    .with_phase("PROTOCOL")
}

/// Metrics collected during adapter execution.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdapterMetrics {
    pub requests: usize,
    pub zxwp_request_bytes: usize,
    pub zxwp_response_bytes: usize,
    pub elapsed_ns: u128,
    pub source_bytes: u64,
    pub duplicate_bytes: u64,
    pub tool_ns: u64,
    pub fs_ns: u64,
    pub zx_ns: u128,
}

impl AdapterMetrics {
    pub fn add_transport(&mut self, other: AdapterMetrics) {
        self.requests = self.requests.saturating_add(other.requests);
        self.zxwp_request_bytes = self
            .zxwp_request_bytes
            .saturating_add(other.zxwp_request_bytes);
        self.zxwp_response_bytes = self
            .zxwp_response_bytes
            .saturating_add(other.zxwp_response_bytes);
        self.elapsed_ns = self.elapsed_ns.saturating_add(other.elapsed_ns);
        self.source_bytes = self.source_bytes.saturating_add(other.source_bytes);
        self.duplicate_bytes = self.duplicate_bytes.saturating_add(other.duplicate_bytes);
        self.tool_ns = self.tool_ns.saturating_add(other.tool_ns);
        self.fs_ns = self.fs_ns.saturating_add(other.fs_ns);
        self.zx_ns = self.zx_ns.saturating_add(other.zx_ns);
    }
}

/// Transport trait for communicating with the ZX runtime.
pub trait ZxTransport {
    /// Sends one operation to the runtime.
    ///
    /// # Errors
    ///
    /// Returns a transport, protocol, or runtime error when the request cannot
    /// be delivered or answered.
    fn request(
        &mut self,
        operation: zx_protocol::RequestOperation,
    ) -> Result<TransportResponse, AdapterError>;

    fn indexed_files(&self) -> Option<Vec<IndexedFile>> {
        None
    }
}

/// Response from a transport request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportResponse {
    pub response: zx_protocol::ProtocolResponse,
    pub metrics: AdapterMetrics,
}

impl TransportResponse {
    #[must_use]
    pub fn metrics(&self) -> AdapterMetrics {
        self.metrics
    }
}

/// A file known to the runtime index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexedFile {
    pub id: zx_types::FileId,
    pub path: String,
    pub lines: Option<u64>,
    pub content_hash: zx_types::ContentHash,
}

/// Stdio transport to a child runtime process.
#[derive(Debug)]
pub struct StdioTransport {
    process: ManagedChild,
    failed: bool,
    cancellation_flag: Arc<AtomicBool>,
    /// A runtime termination problem that must never be silently discarded.
    /// A failed `TerminateJobObject` means the owned process tree may still
    /// be running, so the detail is carried into every error this transport
    /// reports afterwards.
    termination_failure: Option<String>,
    stdin: Option<std::process::ChildStdin>,
    outcomes: Receiver<StdioOutcome>,
    timeout: std::time::Duration,
    trace: bool,
    operation: String,
    diagnostics: Arc<Mutex<Vec<u8>>>,
}

/// One decoded outcome read from the child runtime stream.
#[derive(Debug)]
enum StdioOutcome {
    /// A complete protocol response and the bytes read to produce it.
    Response {
        /// The assembled response.
        response: zx_protocol::ProtocolResponse,
        /// Bytes read from the child stdout for this response.
        bytes_read: usize,
    },
    /// The stream failed before a response was assembled.
    Failure(String),
    /// The child's stdout pipe closed or failed at the transport level (for
    /// example a broken pipe); this is not a protocol error.
    StreamClosed(String),
    /// The child closed stdout without answering.
    Closed,
}

/// Maximum number of child stderr bytes retained for diagnostics.
const MAX_STDIO_DIAGNOSTIC_BYTES: usize = 8 * 1024;

/// Grace period given to the child runtime to exit after stdin is closed.
const STDOIO_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// Environment sentinel that marks a child runtime as an internal spawn.
///
/// The runtime additionally verifies the parent process image, so this
/// sentinel is necessary but never sufficient to unlock the transport.
const INTERNAL_RUNTIME_ENV: &str = "ZX_INTERNAL_RUNTIME";

impl StdioTransport {
    /// Creates a new `StdioTransport` builder.
    #[must_use]
    pub fn builder(
        zx_binary: std::path::PathBuf,
        workspace: std::path::PathBuf,
    ) -> StdioTransportBuilder {
        StdioTransportBuilder {
            zx_binary,
            workspace,
            timeout: std::time::Duration::from_mins(30),
            trace: false,
            operation: String::new(),
            cancellation_flag: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// Builder for a stdio transport to a child runtime process.
#[derive(Debug)]
pub struct StdioTransportBuilder {
    zx_binary: std::path::PathBuf,
    workspace: std::path::PathBuf,
    timeout: std::time::Duration,
    trace: bool,
    operation: String,
    cancellation_flag: Arc<AtomicBool>,
}

impl StdioTransportBuilder {
    /// Sets the per-request deadline for the child runtime.
    #[must_use]
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Enables runtime diagnostics capture for the named operation.
    #[must_use]
    pub fn with_diagnostics(mut self, trace: bool, operation: &str) -> Self {
        self.trace = trace;
        self.operation = operation.to_string();
        self
    }

    /// Shares the MCP request-cancellation flag with the owned runtime process.
    #[must_use]
    pub fn with_cancellation_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancellation_flag = flag;
        self
    }

    /// Spawns the child runtime and starts the protocol reader.
    ///
    /// # Errors
    ///
    /// Returns a spawn error when the runtime executable cannot be started, and
    /// a capture error when the child pipes cannot be taken over.
    pub fn build(self) -> Result<StdioTransport, AdapterError> {
        // Spawn the child process
        let mut cmd = std::process::Command::new(&self.zx_binary);
        cmd.arg("runtime")
            .arg("stdio")
            .arg("--workspace")
            .arg(&self.workspace)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        // The runtime refuses to serve a direct terminal invocation. It accepts a
        // spawn only when the environment sentinel is set AND the operating
        // system confirms the parent image is this same executable, so the
        // sentinel alone never unlocks the transport.
        cmd.env(INTERNAL_RUNTIME_ENV, "1");

        let mut process = ManagedChild::spawn(&mut cmd).map_err(|error| {
            AdapterError::new(
                "process_spawn_failed",
                format!(
                    "could not start ZX runtime executable '{}': {error}",
                    self.zx_binary.display()
                ),
            )
            .with_phase("SPAWN")
        })?;

        let stdin = process.stdin.take().ok_or_else(|| {
            AdapterError::new("stdin_capture_failed", "failed to capture child stdin")
                .with_phase("SPAWN")
        })?;
        let stdout = process.stdout.take().ok_or_else(|| {
            AdapterError::new("stdout_capture_failed", "failed to capture child stdout")
                .with_phase("SPAWN")
        })?;
        let stderr = process.stderr.take().ok_or_else(|| {
            AdapterError::new("stderr_capture_failed", "failed to capture child stderr")
                .with_phase("SPAWN")
        })?;

        let diagnostics = Arc::new(Mutex::new(Vec::new()));
        let (sender, outcomes) = mpsc::channel();
        spawn_stdio_reader(
            stdout,
            stderr,
            ProtocolLimits::default(),
            sender,
            Arc::clone(&diagnostics),
        );

        Ok(StdioTransport {
            process,
            failed: false,
            cancellation_flag: {
                zxdiag!(
                    "ZXDIAG StdioTransport cancellation flag ptr = {:?}",
                    Arc::as_ptr(&self.cancellation_flag)
                );
                self.cancellation_flag
            },
            stdin: Some(stdin),
            outcomes,
            timeout: self.timeout,
            trace: self.trace,
            operation: self.operation,
            diagnostics,
            termination_failure: None,
        })
    }
}

/// Reads the child runtime stdout protocol stream and the stderr diagnostics.
fn spawn_stdio_reader(
    stdout: std::process::ChildStdout,
    stderr: std::process::ChildStderr,
    limits: ProtocolLimits,
    sender: Sender<StdioOutcome>,
    diagnostics: Arc<Mutex<Vec<u8>>>,
) {
    std::thread::spawn(move || {
        // The child writes diagnostics to stderr. They are drained on a separate
        // thread so a chatty runtime can never fill the pipe and deadlock.
        std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(stderr);
            let mut chunk = [0_u8; 4096];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        let mut sink = diagnostics.lock().unwrap_or_else(PoisonError::into_inner);
                        if sink.len() < MAX_STDIO_DIAGNOSTIC_BYTES {
                            sink.extend_from_slice(&chunk[..count]);
                        }
                    }
                }
            }
        });

        let mut decoder = FrameDecoder::new(limits);
        let mut assembler = ResponseAssembler::new(limits);
        let mut reader = std::io::BufReader::new(stdout);
        let mut chunk = [0_u8; 16 * 1024];
        let mut total_bytes = 0_usize;
        let mut reported_bytes = 0_usize;
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => {
                    let _ = sender.send(StdioOutcome::Closed);
                    break;
                }
                Err(error) => {
                    let _ = sender.send(StdioOutcome::StreamClosed(error.to_string()));
                    break;
                }
                Ok(count) => {
                    total_bytes = total_bytes.saturating_add(count);
                    let frames = match decoder.push(&chunk[..count]) {
                        Ok(frames) => frames,
                        Err(error) => {
                            let _ = sender.send(StdioOutcome::Failure(format!("{error:?}")));
                            break;
                        }
                    };
                    for frame in frames {
                        match assembler.accept(frame) {
                            Ok(Some(response)) => {
                                let outcome = StdioOutcome::Response {
                                    response,
                                    bytes_read: total_bytes.saturating_sub(reported_bytes),
                                };
                                reported_bytes = total_bytes;
                                if sender.send(outcome).is_err() {
                                    return;
                                }
                            }
                            Ok(None) => {}
                            Err(error) => {
                                let _ = sender.send(StdioOutcome::Failure(format!("{error:?}")));
                                return;
                            }
                        }
                    }
                }
            }
        }
    });
}

impl ZxTransport for StdioTransport {
    // The transport lifecycle (spawn, write, wait, cancellation, timeout and
    // abort) is deliberately kept in one place so the ordering of those steps
    // stays reviewable. Splitting it would spread the cancellation ordering
    // across several functions.
    #[allow(clippy::too_many_lines)]
    fn request(
        &mut self,
        operation: zx_protocol::RequestOperation,
    ) -> Result<TransportResponse, AdapterError> {
        let started = Instant::now();
        let deadline = started + self.timeout;
        if self.failed {
            return Err(self.failure_error(
                "transport_unavailable",
                "ZX runtime transport was closed after a previous timeout or I/O failure",
            ));
        }
        if self.cancellation_flag.load(Ordering::Acquire) {
            self.abort_runtime();
            return Err(self.cancellation_error());
        }
        let request_id = zx_types::RequestId::new();
        let request = ProtocolRequest {
            version: PROTOCOL_VERSION,
            request_id,
            operation,
        };
        let limits = ProtocolLimits::default();
        let payload = zx_protocol::encode_request(&request, limits).map_err(|error| {
            AdapterError::new("protocol_failure", format!("{error:?}")).with_phase("ENCODE")
        })?;
        let payload_bytes = payload.len();

        let stdin = self.stdin.take().ok_or_else(|| {
            AdapterError::new("transport_failure", "ZX runtime stdin is closed")
                .with_phase("TRANSPORT")
        })?;
        let (writer_sender, writer_outcome) = mpsc::channel();
        let writer = std::thread::Builder::new()
            .name("zx-stdio-request-writer".into())
            .spawn(move || {
                let mut stdin = stdin;
                let result = stdin
                    .write_all(&payload)
                    .and_then(|()| stdin.flush())
                    .map_err(|error| error.to_string());
                let _ = writer_sender.send((stdin, result));
            });
        let writer = match writer {
            Ok(writer) => writer,
            Err(error) => {
                self.abort_runtime();
                return Err(self.failure_error(
                    "transport_failure",
                    &format!("failed to start bounded stdin writer: {error}"),
                ));
            }
        };

        let (stdin, write_result) = loop {
            if self.cancellation_flag.load(Ordering::Acquire) {
                self.abort_runtime();
                // The writer owns ChildStdin. Do not join it after abort: a
                // faulty descendant must never turn cancellation into a new
                // unbounded wait in the adapter thread.
                drop(writer);
                return Err(self.cancellation_error());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.abort_runtime();
                drop(writer);
                return Err(self.timeout_error(started.elapsed()));
            }
            match writer_outcome.recv_timeout(remaining.min(Duration::from_millis(25))) {
                Ok(result) => break result,
                // The `continue` keeps this arm diverging, which is what lets
                // the loop yield the `break result` value below. Replacing it
                // with an empty arm would make the match, and therefore the
                // loop body, type `()` and break the result type.
                Err(RecvTimeoutError::Timeout) => {
                    #[allow(clippy::needless_continue)]
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.abort_runtime();
                    drop(writer);
                    return Err(self.failure_error(
                        "transport_failure",
                        "ZX runtime request writer stopped before completing the write",
                    ));
                }
            }
        };
        let _ = writer.join();
        self.stdin = Some(stdin);
        if let Err(error) = write_result {
            self.abort_runtime();
            return Err(self.failure_error(
                "transport_failure",
                &format!("stdin write or flush failed: {error}"),
            ));
        }

        let outcome = loop {
            if self.cancellation_flag.load(Ordering::Acquire) {
                zxdiag!(
                    "ZXDIAG t={} transport: cancellation flag observed -> abort_runtime",
                    zxdiag_now_ms()
                );
                self.abort_runtime();
                return Err(self.cancellation_error());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.abort_runtime();
                return Err(self.timeout_error(started.elapsed()));
            }
            match self
                .outcomes
                .recv_timeout(remaining.min(Duration::from_millis(25)))
            {
                Ok(outcome) => break outcome,
                // See the writer loop above: the `continue` keeps this arm
                // diverging so the loop can yield the `break outcome` value.
                Err(RecvTimeoutError::Timeout) => {
                    #[allow(clippy::needless_continue)]
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.abort_runtime();
                    return Err(self.failure_error(
                        "runtime_unavailable",
                        "ZX runtime stream ended unexpectedly",
                    ));
                }
            }
        };
        // `recv_timeout` can observe a completed response at the same moment
        // the MCP input thread publishes cancellation. Re-check after the
        // receive so a cancellation already visible before response handling
        // wins instead of leaking a completed tool response to the caller.
        if self.cancellation_flag.load(Ordering::Acquire) {
            self.abort_runtime();
            return Err(self.cancellation_error());
        }
        match outcome {
            StdioOutcome::Response {
                response,
                bytes_read,
            } => {
                if response.request_id != request_id {
                    self.abort_runtime();
                    return Err(self.failure_error(
                        "protocol_failure",
                        &format!(
                            "ZX runtime response request_id mismatch: expected {request_id}, received {}",
                            response.request_id
                        ),
                    ));
                }
                Ok(TransportResponse {
                    response,
                    metrics: AdapterMetrics {
                        requests: 1,
                        zxwp_request_bytes: payload_bytes,
                        zxwp_response_bytes: bytes_read,
                        elapsed_ns: started.elapsed().as_nanos(),
                        ..AdapterMetrics::default()
                    },
                })
            }
            StdioOutcome::Failure(message) => {
                self.abort_runtime();
                Err(self.failure_error("protocol_failure", &message))
            }
            StdioOutcome::StreamClosed(detail) => {
                self.abort_runtime();
                Err(stream_closed_failure(&detail))
            }
            StdioOutcome::Closed => {
                self.abort_runtime();
                Err(self.failure_error(
                    "runtime_unavailable",
                    "ZX runtime closed the request stream before answering",
                ))
            }
        }
    }

    fn indexed_files(&self) -> Option<Vec<IndexedFile>> {
        None
    }
}

impl StdioTransport {
    /// Closes the transport and terminates the complete owned process scope.
    /// A timed-out transport is never reused because request/response framing
    /// may already be desynchronized.
    fn abort_runtime(&mut self) {
        zxdiag!(
            "ZXDIAG t={} abort_runtime: child_pid={}",
            zxdiag_now_ms(),
            self.process.id()
        );
        self.failed = true;
        self.stdin.take();
        // A failed job termination means the owned process tree may still be
        // running. The problem is recorded and carried into every error this
        // transport reports, so a Windows failure is never discarded.
        if let Some(detail) = self.process.stop_tree() {
            zxdiag!(
                "ZXDIAG t={} abort_runtime: termination reported an error: {detail}",
                zxdiag_now_ms()
            );
            self.termination_failure = Some(detail);
        }
        let _ = self.process.wait();
    }

    /// Builds the cancellation error for this transport.
    fn cancellation_error(&self) -> AdapterError {
        let mut message = String::from(
            "MCP request was cancelled; the owned ZX runtime process tree was stopped",
        );
        if let Some(detail) = &self.termination_failure {
            message.push_str("; runtime process tree termination reported an error: ");
            message.push_str(detail);
        }
        AdapterError::new("request_cancelled", message).with_phase("CANCEL")
    }

    /// Builds the timeout error for this transport.
    fn timeout_error(&self, elapsed: Duration) -> AdapterError {
        let mut message = format!(
            "ZX runtime did not answer operation {} within {} ms (waited {} ms)",
            if self.operation.is_empty() {
                "request"
            } else {
                self.operation.as_str()
            },
            self.timeout.as_millis(),
            elapsed.as_millis()
        );
        if let Some(detail) = &self.termination_failure {
            message.push_str("; runtime process tree termination reported an error: ");
            message.push_str(detail);
        }
        self.failure_error("runtime_timeout", &message)
    }

    /// Builds a transport error, attaching child diagnostics when tracing.
    fn failure_error(&self, code: &str, message: &str) -> AdapterError {
        let mut message = message.to_owned();
        if self.trace {
            let diagnostics = self
                .diagnostics
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !diagnostics.is_empty() {
                let tail = String::from_utf8_lossy(&diagnostics[..]);
                let tail = tail.trim();
                if !tail.is_empty() {
                    message.push_str("; runtime diagnostics: ");
                    message.push_str(tail);
                }
            }
        }
        if let Some(detail) = &self.termination_failure {
            message.push_str("; runtime process tree termination reported an error: ");
            message.push_str(detail);
        }
        AdapterError::new(code, message).with_phase("TRANSPORT")
    }
}

impl Drop for StdioTransport {
    fn drop(&mut self) {
        // Closing stdin lets the runtime observe EOF and shut down on its own.
        self.stdin.take();
        let deadline = Instant::now() + STDOIO_SHUTDOWN_GRACE;
        loop {
            match self.process.try_wait() {
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(Some(_) | None) | Err(_) => break,
            }
        }
        // The direct runtime may have exited while a helper still owns an
        // inherited stdio handle. Terminating the Job Object/process group
        // before the transport is dropped closes that entire remaining tree.
        let _ = self.process.stop_tree();
        let _ = self.process.wait();
    }
}

/// IPC transport to a running runtime.
#[derive(Debug)]
pub struct IpcTransport {
    client: zx_runtime::IpcClient,
}

impl IpcTransport {
    /// # Errors
    ///
    /// Returns a token or connection error when the runtime cannot be reached.
    pub fn connect(
        endpoint: &zx_runtime::IpcEndpoint,
        token_file: &std::path::Path,
    ) -> Result<Self, AdapterError> {
        let token = load_token(token_file)?;
        let client =
            zx_runtime::IpcClient::connect(endpoint, token, zx_protocol::ProtocolLimits::default())
                .map_err(|e| {
                    AdapterError::new("ipc_connect_failed", e.to_string()).with_phase("CONNECT")
                })?;
        Ok(Self { client })
    }
}

impl ZxTransport for IpcTransport {
    fn request(
        &mut self,
        operation: zx_protocol::RequestOperation,
    ) -> Result<TransportResponse, AdapterError> {
        let response = self.client.request(operation).map_err(|e| {
            AdapterError::new("ipc_request_failed", e.to_string()).with_phase("CONNECT")
        })?;
        Ok(TransportResponse {
            response,
            metrics: AdapterMetrics::default(),
        })
    }

    fn indexed_files(&self) -> Option<Vec<IndexedFile>> {
        None
    }
}

/// Whether the cancellation diagnostics are enabled.
///
/// The acceptance evidence needs the per-hop cancellation trace. It is
/// opt-in so that normal operation keeps stderr clean.
pub(crate) fn zxdiag_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("ZX_DIAGNOSTICS").is_some())
}

/// Emits one cancellation diagnostic line when diagnostics are enabled.
macro_rules! zxdiag {
    ($($arg:tt)*) => {
        if crate::zxdiag_enabled() {
            eprintln!($($arg)*);
        }
    };
}

pub(crate) use zxdiag;

/// Monotonic millisecond clock used only by the cancellation diagnostics.
pub(crate) fn zxdiag_now_ms() -> u128 {
    static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let origin = ORIGIN.get_or_init(std::time::Instant::now);
    origin.elapsed().as_millis()
}

/// Runtime transport for spawning a child runtime.
#[derive(Debug)]
pub struct RuntimeTransport {
    stdio_transport: StdioTransport,
}

impl RuntimeTransport {
    /// # Errors
    ///
    /// Returns a spawn error when the child runtime cannot be started.
    pub fn start(workspace: &std::path::Path) -> Result<Self, AdapterError> {
        Self::start_with_cancellation(workspace, Arc::new(AtomicBool::new(false)))
    }

    /// Starts a runtime that observes the MCP server's in-flight cancellation flag.
    ///
    /// # Errors
    ///
    /// Returns a spawn error when the runtime executable cannot be started.
    pub fn start_with_cancellation(
        workspace: &std::path::Path,
        cancellation_flag: Arc<AtomicBool>,
    ) -> Result<Self, AdapterError> {
        let zx_binary = std::env::current_exe().map_err(|e| {
            AdapterError::new("binary_not_found", e.to_string()).with_phase("START")
        })?;

        let builder = StdioTransport::builder(zx_binary, workspace.to_path_buf())
            .with_cancellation_flag(cancellation_flag);
        let stdio_transport = builder.build()?;
        Ok(Self { stdio_transport })
    }
}

impl ZxTransport for RuntimeTransport {
    fn request(
        &mut self,
        operation: zx_protocol::RequestOperation,
    ) -> Result<TransportResponse, AdapterError> {
        self.stdio_transport.request(operation)
    }

    fn indexed_files(&self) -> Option<Vec<IndexedFile>> {
        self.stdio_transport.indexed_files()
    }
}

/// Parses a file ID from a string reference.
///
/// The canonical form is the plain UUID rendered by [`zx_types::FileId`]. The
/// legacy `F#`-prefixed spelling is still accepted so references captured
/// from older transcripts keep resolving.
/// # Errors
///
/// Returns an `invalid_reference` error when the reference is not a UUID.
pub fn parse_file_id(reference: &str) -> Result<zx_types::FileId, AdapterError> {
    let uuid_str = reference.strip_prefix("F#").unwrap_or(reference);
    uuid::Uuid::parse_str(uuid_str)
        .map(|uuid| zx_types::FileId::from_bytes(*uuid.as_bytes()))
        .map_err(|_| {
            AdapterError::new("invalid_reference", "file ID must be a valid UUID")
                .with_phase("PARSE")
        })
}

/// Parses a content hash from a string reference.
///
/// The canonical form is the plain hex rendered by [`zx_types::ContentHash`].
/// The legacy `H#`-prefixed spelling is still accepted so references captured
/// from older transcripts keep resolving.
/// # Errors
///
/// Returns an `invalid_reference` error when the reference is not a hex digest.
pub fn parse_hash(reference: &str) -> Result<zx_types::ContentHash, AdapterError> {
    let hex_str = reference.strip_prefix("H#").unwrap_or(reference);
    let hash = blake3::Hash::from_hex(hex_str).map_err(|_| {
        AdapterError::new("invalid_reference", "hash must be a valid hex string")
            .with_phase("PARSE")
    })?;
    Ok(zx_types::ContentHash::from_bytes(*hash.as_bytes()))
}

/// Loads an authorization token from a file.
/// # Errors
///
/// Returns a token load or parse error when the file is unreadable or malformed.
pub fn load_token(path: &std::path::Path) -> Result<zx_runtime::AuthorizationToken, AdapterError> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| AdapterError::new("token_load_failed", e.to_string()).with_phase("TOKEN"))?;
    let hex_str = content.trim();
    zx_runtime::AuthorizationToken::from_hex(hex_str)
        .map_err(|e| AdapterError::new("token_parse_failed", e.to_string()).with_phase("TOKEN"))
}

/// Returns an actionable error hint for the given error.
///
/// The hint is a stable, machine-readable `ZX_<CONDITION>` code followed by the
/// remediation an agent should apply. Agents depend on the code staying
/// constant across releases, so the code is never reworded; only the trailing
/// guidance may grow.
#[must_use]
pub fn actionable_error_hint(error: &AdapterError) -> Option<&'static str> {
    Some(match error.code.as_str() {
        "malformed_tool_request" => {
            "ZX_MALFORMED_TOOL_REQUEST: check the request JSON against the compact schema and \
             ensure every required field is present."
        }
        "invalid_reference" => {
            "ZX_INVALID_REFERENCE: the reference has expired; re-run the search or read \
             operation to get a fresh reference."
        }
        "file_not_found" => {
            "ZX_FILE_NOT_FOUND: the requested file does not exist in the workspace."
        }
        "permission_denied" => {
            "ZX_PERMISSION_DENIED: access to the file was denied; check workspace permissions."
        }
        "runtime_failure" if error.message.contains("requires initialized") => {
            "ZX_WORKSPACE_NOT_INITIALIZED: the workspace is not initialized; run `zx init` in the \
             workspace before requesting operations."
        }
        "runtime_unavailable" | "runtime_failure" | "runtime_timeout" => {
            "ZX_RUNTIME_UNAVAILABLE: the ZX runtime is not available; check the workspace \
             configuration."
        }
        "transport_failure" | "protocol_failure" => {
            "ZX_TRANSPORT_FAILURE: transport or protocol error; check the connection to the \
             runtime."
        }
        "io_failure" => "ZX_IO_FAILURE: I/O error; check disk space and permissions.",
        _ => return None,
    })
}

/// Executes a JSON request directly on the transport.
/// # Errors
///
/// Always returns a `malformed_tool_request` error: the legacy JSON
/// operation format is not supported, and the compact schema is the contract.
pub fn execute_json(
    _transport: &mut dyn ZxTransport,
    _request_json: &str,
) -> Result<serde_json::Value, AdapterError> {
    // JSON protocol format not fully implemented; use compact format instead
    Err(AdapterError::new(
        "malformed_tool_request",
        "JSON protocol format not supported; use compact format (--json with compact schema)",
    )
    .with_phase("PARSE"))
}

/// The bug-search engine, its report types, and the shared evidence modules
/// are owned by `zx_analysis`, which in turn owns `zx_taint`. Re-exporting them
/// here keeps one implementation instead of a third copy that could drift away
/// from the other two without any signal.
pub use zx_analysis::*;

#[cfg(test)]
mod stream_classification_tests {
    use super::stream_closed_failure;

    #[test]
    fn broken_pipe_is_a_runtime_unavailable_transport_error_not_protocol_failure() {
        let error = stream_closed_failure("The pipe is being closed. (os error 232)");
        assert_eq!(error.code, "runtime_unavailable");
        assert_eq!(error.phase, "PROTOCOL");
        assert!(error.message.contains("closed before answering"));
        assert!(error.message.contains("os error 232"));
        assert_ne!(error.code, "protocol_failure");
    }
}
