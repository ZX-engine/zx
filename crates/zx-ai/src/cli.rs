use crate::{
    AdapterError, COMPACT_SCHEMA, IndexedFile, IpcTransport, RuntimeTransport, SessionState,
    StdioTransport, TransportResponse, ZxTransport, actionable_error_hint, execute_compact_json,
    execute_json, validate_compact_json,
};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{BufReader, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, atomic::AtomicBool},
    thread,
    time::{Duration, Instant},
};
use zx_protocol::RequestOperation;
use zx_runtime::AuthorizationToken;

#[derive(Debug, Parser)]
#[command(
    name = "zx",
    version,
    about = "ZX Engine local agent and transport commands"
)]
struct Cli {
    #[command(subcommand)]
    transport: Transport,
}

#[derive(Debug, Subcommand)]
enum Transport {
    /// Print the complete static logical tool schema without contacting a runtime.
    Schema,
    /// Expose the compact ZX operation as a native MCP tool over standard I/O.
    Mcp {
        #[arg(long)]
        workspace: PathBuf,
    },
    /// Submit one compact request to a persistent sandbox-compatible bridge.
    Mailbox {
        #[arg(long)]
        mailbox: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        request: Option<PathBuf>,
        #[arg(long, conflicts_with = "request")]
        json: Option<String>,
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
    },
    /// Own one authenticated IPC connection and service bounded mailbox requests.
    Bridge {
        #[arg(long)]
        endpoint: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        mailbox: PathBuf,
    },
    /// Start a one-request ZX stdio runtime.
    Stdio {
        #[arg(long)]
        workspace: PathBuf,
        /// Override the ZX executable used for the child runtime. By default
        /// the current executable is used, so this command works even when
        /// the installation directory is not on PATH.
        #[arg(long)]
        zx_binary: Option<PathBuf>,
        #[arg(long)]
        request: Option<PathBuf>,
        /// Inline one compact tool request without a shell pipeline.
        #[arg(long, conflicts_with = "request")]
        json: Option<String>,
        /// Bound the child runtime request and terminate its process tree on expiry.
        #[arg(long, default_value_t = 300_000)]
        timeout_ms: u64,
        /// Emit structured lifecycle diagnostics on stderr.
        #[arg(long)]
        trace: bool,
    },
    /// Connect to an existing authenticated local IPC runtime.
    Ipc {
        #[arg(long)]
        endpoint: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        request: Option<PathBuf>,
        /// Inline one compact tool request without a shell pipeline.
        #[arg(long, conflicts_with = "request")]
        json: Option<String>,
    },
}

#[derive(Debug)]
struct LazyRuntimeTransport {
    workspace: PathBuf,
    inner: Option<RuntimeTransport>,
    cancellation_flag: Arc<AtomicBool>,
}

impl LazyRuntimeTransport {
    fn new(workspace: PathBuf, cancellation_flag: Arc<AtomicBool>) -> Self {
        Self {
            workspace,
            inner: None,
            cancellation_flag,
        }
    }

    fn runtime(&mut self) -> Result<&mut RuntimeTransport, AdapterError> {
        if self.inner.is_none() {
            self.inner = Some(RuntimeTransport::start_with_cancellation(
                &self.workspace,
                Arc::clone(&self.cancellation_flag),
            )?);
        }
        self.inner
            .as_mut()
            .ok_or_else(|| AdapterError::new("runtime_unavailable", "runtime failed to start"))
    }
}

impl ZxTransport for LazyRuntimeTransport {
    fn request(&mut self, operation: RequestOperation) -> Result<TransportResponse, AdapterError> {
        let result = self.runtime()?.request(operation);
        if result.is_err() {
            // Never replay an operation whose response was lost: a mutation
            // may already have committed. Drop the unhealthy runtime now;
            // the next independent request may start a fresh child.
            self.inner.take();
        }
        result
    }

    fn indexed_files(&self) -> Option<Vec<IndexedFile>> {
        self.inner.as_ref().and_then(ZxTransport::indexed_files)
    }
}

#[must_use]
pub fn entrypoint() -> ExitCode {
    let code = run_arguments(std::env::args_os());
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

#[must_use]
pub fn run_subcommand(arguments: Vec<OsString>) -> i32 {
    let mut argv = vec![OsString::from("zx")];
    argv.extend(arguments);
    run_arguments(argv)
}

fn run_arguments<I, T>(arguments: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let started = Instant::now();
    let cli = match Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            let code = error.exit_code();
            let _ = error.print();
            return code;
        }
    };
    let operation = invocation_operation(&cli);
    let workspace = invocation_workspace(&cli);
    match run(cli) {
        Ok(json) => {
            if !json.is_empty() {
                println!("{json}");
            }
            0
        }
        Err(error) => {
            let code = diagnostic_code(&error);
            let fallback = serde_json::json!({
                "success": false,
                "ok": false,
                "error": compact_error(&error.code),
                "detail": actionable_error_hint(&error),
                "code": code,
                "operation": operation,
                "phase": error.phase.clone(),
                "elapsed_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "executable": std::env::current_exe().ok(),
                "workspace": workspace,
                "m": {"requests": 0, "request_bytes": 0, "response_bytes": 0,
                    "zx_ns": 0, "tool_ns": 0, "fs_ns": null,
                    "source_bytes": 0, "duplicate_bytes": 0}
            });
            println!("{fallback}");
            1
        }
    }
}

fn run(cli: Cli) -> Result<String, AdapterError> {
    let started = Instant::now();
    match cli.transport {
        Transport::Schema => Ok(COMPACT_SCHEMA.trim().to_owned()),
        Transport::Mcp { workspace } => run_mcp(workspace),
        Transport::Mailbox {
            mailbox,
            token_file,
            request,
            json,
            timeout_ms,
        } => {
            let input = load_request(request, json)?;
            mailbox_request(&mailbox, &token_file, &input, timeout_ms)
        }
        Transport::Bridge {
            endpoint,
            token_file,
            mailbox,
        } => serve_mailbox(&endpoint, &token_file, &mailbox),
        Transport::Stdio {
            workspace,
            zx_binary,
            request,
            json,
            timeout_ms,
            trace,
        } => {
            let zx_binary = match zx_binary {
                Some(path) => path,
                None => std::env::current_exe().map_err(|error| {
                    AdapterError::new(
                        "binary_not_found",
                        format!("cannot resolve the current ZX executable: {error}"),
                    )
                    .with_phase("SPAWN")
                })?,
            };
            let response = run_stdio(
                &workspace, zx_binary, request, json, timeout_ms, trace, started,
            )?;
            serialize_response(response, started)
        }
        Transport::Ipc {
            endpoint,
            token_file,
            request,
            json,
        } => {
            let response = run_ipc(&endpoint, &token_file, request, json)?;
            serialize_response(response, started)
        }
    }
}

fn run_mcp(workspace: PathBuf) -> Result<String, AdapterError> {
    let binding = format!("mcp:{}", workspace.display());
    let cancellation_flag = Arc::new(AtomicBool::new(false));
    let mut transport = LazyRuntimeTransport::new(workspace, Arc::clone(&cancellation_flag));
    let mut state = SessionState::for_binding(binding);
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    crate::mcp::serve_mcp_cancellable(
        BufReader::new(stdin),
        &mut stdout.lock(),
        &mut transport,
        &mut state,
        cancellation_flag,
    )?;
    Ok(String::new())
}

fn run_stdio(
    workspace: &Path,
    zx_binary: PathBuf,
    request: Option<PathBuf>,
    json: Option<String>,
    timeout_ms: u64,
    trace: bool,
    started: Instant,
) -> Result<serde_json::Value, AdapterError> {
    let input = load_request(request, json)?;
    if timeout_ms == 0 || timeout_ms > 300_000 {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "stdio timeout must be in 1..=300000 milliseconds",
        )
        .with_phase("INPUT_VALIDATION"));
    }
    let operation = compact_operation(&input);
    trace_main(trace, operation, "BEGIN", workspace, started);
    let mut transport = StdioTransport::builder(zx_binary, workspace.to_path_buf())
        .with_timeout(Duration::from_millis(timeout_ms))
        .with_diagnostics(trace, operation)
        .build()?;
    if !is_compact(&input) {
        return serde_json::to_value(execute_json(&mut transport, &input)?)
            .map_err(serialization_error);
    }

    validate_compact_json(&input).map_err(|error| error.with_phase("INPUT_VALIDATION"))?;
    trace_main(trace, operation, "INPUT_VALIDATED", workspace, started);
    let mut state = SessionState::for_binding("stdio-ephemeral");
    let response = execute_compact_json(&mut transport, &mut state, &input)?;
    trace_main(
        trace,
        operation,
        "RESPONSE_SERIALIZE_BEGIN",
        workspace,
        started,
    );
    let value = serde_json::to_value(response).map_err(serialization_error)?;
    trace_main(
        trace,
        operation,
        "RESPONSE_SERIALIZE_OK",
        workspace,
        started,
    );
    trace_main(trace, operation, "END", workspace, started);
    Ok(value)
}

fn run_ipc(
    endpoint: &Path,
    token_file: &Path,
    request: Option<PathBuf>,
    json: Option<String>,
) -> Result<serde_json::Value, AdapterError> {
    let input = load_request(request, json)?;
    let token_text = read_bounded_regular_text(token_file, MAX_AUTH_TOKEN_BYTES)?;
    let ipc_endpoint = zx_runtime::IpcEndpoint::new(endpoint).map_err(runtime_error)?;
    let mut transport = IpcTransport::connect(&ipc_endpoint, token_file)?;
    if !is_compact(&input) {
        return serde_json::to_value(execute_json(&mut transport, &input)?)
            .map_err(serialization_error);
    }

    let binding = zx_types::ContentHash::digest(
        format!("{}:{}", endpoint.display(), token_text.trim()).as_bytes(),
    )
    .to_hex();
    let state_path = token_file.with_file_name("ai-session.json");
    let mut state = load_state(&state_path)?;
    state.bind(&binding);
    let response = execute_compact_json(&mut transport, &mut state, &input)?;
    save_state(&state_path, &state)?;
    serde_json::to_value(response).map_err(serialization_error)
}

fn serialize_response(
    mut response: serde_json::Value,
    started: Instant,
) -> Result<String, AdapterError> {
    if let Some(metrics) = response
        .get_mut("m")
        .and_then(serde_json::Value::as_object_mut)
    {
        metrics.insert(
            "tool_ns".into(),
            serde_json::json!(started.elapsed().as_nanos()),
        );
        metrics.insert("fs_ns".into(), serde_json::Value::Null);
    }
    serde_json::to_string(&response).map_err(serialization_error)
}

fn is_compact(input: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(input)
        .ok()
        .and_then(|value| value.get("op").cloned())
        .is_some()
}

fn load_state(path: &Path) -> Result<SessionState, AdapterError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SessionState::default());
        }
        Err(error) => return Err(io_error(error)),
    };
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(AdapterError::new(
            "io_failure",
            "AI session state must be a regular non-symlink file",
        ));
    }
    if metadata.len() > MAX_SESSION_STATE_BYTES {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "AI session state exceeds bounded size",
        ));
    }
    let value = read_bounded_regular_text(path, MAX_SESSION_STATE_BYTES)?;
    Ok(serde_json::from_str(&value).unwrap_or_default())
}

fn save_state(path: &Path, state: &SessionState) -> Result<(), AdapterError> {
    let bytes = serde_json::to_vec(state).map_err(serialization_error)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_SESSION_STATE_BYTES {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "AI session state exceeds bounded size",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| AdapterError::new("io_failure", "AI session path has no parent"))?;
    let temporary = parent.join(format!(".ai-session-{}.tmp", zx_types::RequestId::new()));
    write_new_bounded_file(&temporary, &bytes, MAX_SESSION_STATE_BYTES)?;

    #[cfg(windows)]
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            let _ = fs::remove_file(&temporary);
            return Err(AdapterError::new(
                "io_failure",
                "AI session destination must be a regular non-symlink file",
            ));
        }
        if let Err(error) = fs::remove_file(path) {
            let _ = fs::remove_file(&temporary);
            return Err(io_error(error));
        }
    }

    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(io_error(error));
    }
    Ok(())
}

fn serialization_error(error: impl std::fmt::Display) -> AdapterError {
    AdapterError::new("serialization_failure", error.to_string())
}

fn compact_error(code: &str) -> &'static str {
    match code {
        "malformed_tool_request" => "MALFORMED",
        "invalid_reference" => "BAD_REF",
        "runtime_unavailable" | "runtime_failure" | "runtime_timeout" => "RUNTIME",
        "transport_failure" | "protocol_failure" => "PROTOCOL",
        "io_failure" => "IO",
        _ => "ADAPTER",
    }
}

fn diagnostic_code(error: &AdapterError) -> &'static str {
    match error.code.as_str() {
        "runtime_timeout" => "ZX_TIMEOUT",
        "runtime_unavailable" if error.phase == "ENGINE_CONNECT" => "ZX_STARTUP_FAILED",
        "runtime_unavailable" | "io_failure" => "ZX_UNAVAILABLE",
        "runtime_failure" => "ZX_ENGINE_ERROR",
        "transport_failure" | "protocol_failure" => "ZX_PROTOCOL_ERROR",
        "malformed_tool_request" | "missing_request" => "ZX_SCHEMA_ERROR",
        "serialization_failure" => "ZX_INVALID_RESPONSE",
        _ => "ZX_ADAPTER_ERROR",
    }
}

fn invocation_workspace(cli: &Cli) -> Option<PathBuf> {
    match &cli.transport {
        Transport::Mcp { workspace } | Transport::Stdio { workspace, .. } => {
            Some(workspace.clone())
        }
        _ => None,
    }
}

fn invocation_operation(cli: &Cli) -> &'static str {
    match &cli.transport {
        Transport::Schema => "schema",
        Transport::Mcp { .. } => "mcp",
        Transport::Stdio {
            json: Some(json), ..
        } => compact_operation(json),
        Transport::Stdio { .. } => "request",
        Transport::Ipc { .. } => "ipc",
        Transport::Mailbox { .. } => "mailbox",
        Transport::Bridge { .. } => "bridge",
    }
}

fn compact_operation(input: &str) -> &'static str {
    let operation = serde_json::from_str::<serde_json::Value>(input)
        .ok()
        .and_then(|value| {
            value
                .get("op")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        });
    match operation.as_deref() {
        Some("help") => "help",
        Some("project") => "project",
        Some("resolve_path") => "resolve_path",
        Some("search") => "search",
        Some("inspect") => "inspect",
        Some("bugs") => "bugs",
        Some("read") => "read",
        Some("read_many") => "read_many",
        Some("context") => "context",
        Some("edit") => "edit",
        Some("transaction") => "transaction",
        Some("create") => "create",
        Some("delete") => "delete",
        Some("rename") => "rename",
        Some("move") => "move",
        Some("verify") => "verify",
        Some("recover") => "recover",
        Some("batch") => "batch",
        _ => "request",
    }
}

fn trace_main(enabled: bool, operation: &str, phase: &str, workspace: &Path, started: Instant) {
    if enabled {
        eprintln!(
            "{}",
            serde_json::json!({
                "event": format!("{}_{}", operation.to_ascii_uppercase(), phase),
                "operation": operation,
                "phase": phase,
                "elapsed_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "workspace": workspace,
                "executable": std::env::current_exe().ok(),
                "process_id": std::process::id()
            })
        );
    }
}

const MAX_MAILBOX_MESSAGE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ADAPTER_REQUEST_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SESSION_STATE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_AUTH_TOKEN_BYTES: u64 = 256;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MailboxEnvelope {
    token: String,
    body: String,
}

fn mailbox_request(
    mailbox: &Path,
    token_file: &Path,
    input: &str,
    timeout_ms: u64,
) -> Result<String, AdapterError> {
    validate_compact_json(input)?;
    if timeout_ms == 0 || timeout_ms > 300_000 {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "mailbox timeout must be in 1..=300000 milliseconds",
        ));
    }
    let started = Instant::now();
    let mut filesystem_ns = 0_u128;
    let token = read_bounded_regular_text(token_file, MAX_AUTH_TOKEN_BYTES)?;
    fs::create_dir_all(mailbox).map_err(io_error)?;
    let request_id = zx_types::RequestId::new().to_string();
    let temporary = mailbox.join(format!("{request_id}.tmp"));
    let request = mailbox.join(format!("{request_id}.req"));
    let response = mailbox.join(format!("{request_id}.resp"));
    let envelope = serde_json::to_vec(&MailboxEnvelope {
        token: token.trim().to_owned(),
        body: input.to_owned(),
    })
    .map_err(serialization_error)?;
    let io_started = Instant::now();
    write_new_bounded_file(&temporary, &envelope, MAX_MAILBOX_MESSAGE_BYTES)?;
    fs::rename(&temporary, &request).map_err(io_error)?;
    filesystem_ns += io_started.elapsed().as_nanos();
    let timeout = Duration::from_millis(timeout_ms);
    while !response.exists() {
        if started.elapsed() >= timeout {
            let _ = fs::remove_file(&request);
            return Err(AdapterError::new(
                "runtime_unavailable",
                "adapter mailbox response timed out",
            ));
        }
        thread::sleep(Duration::from_millis(5));
    }
    let io_started = Instant::now();
    let value = read_bounded_regular_text(&response, MAX_MAILBOX_MESSAGE_BYTES)?;
    fs::remove_file(&response).map_err(io_error)?;
    filesystem_ns += io_started.elapsed().as_nanos();
    let mut value: serde_json::Value = serde_json::from_str(&value).map_err(serialization_error)?;
    if let Some(metrics) = value
        .get_mut("m")
        .and_then(serde_json::Value::as_object_mut)
    {
        metrics.insert(
            "client_ns".into(),
            serde_json::json!(started.elapsed().as_nanos()),
        );
        metrics.insert("mailbox_fs_ns".into(), serde_json::json!(filesystem_ns));
    }
    serde_json::to_string(&value).map_err(serialization_error)
}

/// Mailbox bridge transport that survives a runtime restart: a failed request
/// drops the dead client and the next request performs one lazy reconnect. The
/// failed request itself is never replayed.
struct ReconnectingTransport<T, C>
where
    C: FnMut() -> Result<T, AdapterError>,
{
    connect: C,
    inner: Option<T>,
}

impl<T, C> ReconnectingTransport<T, C>
where
    C: FnMut() -> Result<T, AdapterError>,
{
    fn new(connect: C) -> Self {
        Self {
            connect,
            inner: None,
        }
    }

    fn connection(&mut self) -> Result<&mut T, AdapterError> {
        if self.inner.is_none() {
            self.inner = Some((self.connect)()?);
        }
        Ok(self.inner.as_mut().expect("transport initialized above"))
    }
}

impl<T, C> ZxTransport for ReconnectingTransport<T, C>
where
    T: ZxTransport,
    C: FnMut() -> Result<T, AdapterError>,
{
    fn request(&mut self, operation: RequestOperation) -> Result<TransportResponse, AdapterError> {
        let result = self.connection()?.request(operation);
        if result.is_err() {
            // The client may be dead after a transport or protocol failure.
            // Drop it so a later request can reconnect lazily; this request is
            // reported as failed and is never silently replayed.
            self.inner = None;
        }
        result
    }

    fn indexed_files(&self) -> Option<Vec<IndexedFile>> {
        self.inner.as_ref().and_then(ZxTransport::indexed_files)
    }
}

fn serve_mailbox(
    endpoint: &Path,
    token_file: &Path,
    mailbox: &Path,
) -> Result<String, AdapterError> {
    let token_text = read_bounded_regular_text(token_file, MAX_AUTH_TOKEN_BYTES)?;
    let token = AuthorizationToken::from_hex(token_text.trim()).map_err(runtime_error)?;
    let endpoint_owned = endpoint.to_path_buf();
    let token_file_owned = token_file.to_path_buf();
    let mut transport = ReconnectingTransport::new(move || {
        let ipc_endpoint = zx_runtime::IpcEndpoint::new(&endpoint_owned).map_err(runtime_error)?;
        IpcTransport::connect(&ipc_endpoint, &token_file_owned)
    });
    // Connect eagerly so readiness is published only for a working IPC link.
    transport.connection()?;
    fs::create_dir_all(mailbox).map_err(io_error)?;
    cleanup_mailbox(mailbox)?;
    let binding = zx_types::ContentHash::digest(
        format!("{}:{}", endpoint.display(), token_text.trim()).as_bytes(),
    )
    .to_hex();
    let mut state = SessionState::for_binding(binding);
    // Publish readiness only after connecting and removing old-session mail.
    // Launchers must wait for this line before submitting their first request.
    writeln!(std::io::stdout(), "{{\"event\":\"zx_mailbox_ready\"}}").map_err(io_error)?;
    std::io::stdout().flush().map_err(io_error)?;
    loop {
        let mut requests = fs::read_dir(mailbox)
            .map_err(io_error)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "req"))
            .collect::<Vec<_>>();
        requests.sort();
        if requests.is_empty() {
            thread::sleep(Duration::from_millis(5));
            continue;
        }
        for request_path in requests {
            process_mailbox_request(&mut transport, &mut state, &token, mailbox, &request_path)?;
        }
    }
}

fn read_bounded_regular_text(path: &Path, max_bytes: u64) -> Result<String, AdapterError> {
    let metadata = fs::symlink_metadata(path).map_err(io_error)?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(AdapterError::new(
            "io_failure",
            "mailbox/token input must be a regular non-symlink file",
        ));
    }
    if metadata.len() > max_bytes {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "mailbox/token input exceeds bounded size",
        ));
    }
    let file = fs::File::open(path).map_err(io_error)?;
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "mailbox/token input exceeds bounded size",
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        AdapterError::new("malformed_tool_request", "mailbox/token input is not UTF-8")
    })
}

fn write_new_bounded_file(path: &Path, bytes: &[u8], max_bytes: u64) -> Result<(), AdapterError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "mailbox output exceeds bounded size",
        ));
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(io_error)?;
    file.write_all(bytes).map_err(io_error)?;
    file.sync_all().map_err(io_error)
}

fn cleanup_mailbox(mailbox: &Path) -> Result<(), AdapterError> {
    for entry in fs::read_dir(mailbox).map_err(io_error)? {
        let path = entry.map_err(io_error)?.path();
        if path.extension().is_some_and(|extension| {
            extension == "req" || extension == "resp" || extension == "tmp"
        }) {
            fs::remove_file(path).map_err(io_error)?;
        }
    }
    Ok(())
}

fn process_mailbox_request(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    token: &AuthorizationToken,
    mailbox: &Path,
    request_path: &Path,
) -> Result<(), AdapterError> {
    let started = Instant::now();
    let envelope =
        read_bounded_regular_text(request_path, MAX_MAILBOX_MESSAGE_BYTES).and_then(|value| {
            serde_json::from_str::<MailboxEnvelope>(&value).map_err(serialization_error)
        });
    let response = match envelope {
        Ok(envelope) => match AuthorizationToken::from_hex(&envelope.token) {
            Ok(candidate) if token.matches(candidate.as_bytes()) => {
                match execute_compact_json(transport, state, &envelope.body) {
                    Ok(response) => serde_json::to_value(response).map_err(serialization_error)?,
                    Err(error) => compact_failure_value(&error.code),
                }
            }
            _ => compact_failure_value("authorization_failed"),
        },
        Err(error) => compact_failure_value(&error.code),
    };
    let mut response = response;
    if let Some(metrics) = response
        .get_mut("m")
        .and_then(serde_json::Value::as_object_mut)
    {
        metrics.insert(
            "tool_ns".into(),
            serde_json::json!(started.elapsed().as_nanos()),
        );
        metrics.insert("fs_ns".into(), serde_json::Value::Null);
    }
    let stem = request_path
        .file_stem()
        .ok_or_else(|| AdapterError::new("io_failure", "mailbox request has no identifier"))?;
    let temporary = mailbox.join(format!("{}.tmp", stem.to_string_lossy()));
    let response_path = mailbox.join(format!("{}.resp", stem.to_string_lossy()));
    let response_bytes = serde_json::to_vec(&response).map_err(serialization_error)?;
    write_new_bounded_file(&temporary, &response_bytes, MAX_MAILBOX_MESSAGE_BYTES)?;
    fs::rename(&temporary, response_path).map_err(io_error)?;
    fs::remove_file(request_path).map_err(io_error)
}

fn compact_failure_value(code: &str) -> serde_json::Value {
    serde_json::json!({
        "ok": false,
        "error": compact_error(code),
        "m": {"requests": 0, "request_bytes": 0, "response_bytes": 0,
            "zx_ns": 0, "source_bytes": 0, "duplicate_bytes": 0}
    })
}

fn load_request(path: Option<PathBuf>, inline: Option<String>) -> Result<String, AdapterError> {
    let value = if let Some(value) = inline {
        if u64::try_from(value.len()).unwrap_or(u64::MAX) > MAX_ADAPTER_REQUEST_BYTES {
            return Err(AdapterError::new(
                "malformed_tool_request",
                "adapter request exceeds bounded size",
            ));
        }
        value
    } else if let Some(path) = path {
        read_bounded_regular_text(&path, MAX_ADAPTER_REQUEST_BYTES)?
    } else {
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(MAX_ADAPTER_REQUEST_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_ADAPTER_REQUEST_BYTES {
            return Err(AdapterError::new(
                "malformed_tool_request",
                "adapter request exceeds bounded size",
            ));
        }
        String::from_utf8(bytes).map_err(|_| {
            AdapterError::new("malformed_tool_request", "adapter request is not UTF-8")
        })?
    };
    if value.trim().is_empty() {
        return Err(AdapterError::new(
            "missing_request",
            "provide a request file or JSON on stdin",
        ));
    }
    Ok(value)
}

fn io_error(error: impl std::fmt::Display) -> AdapterError {
    AdapterError::new("io_failure", error.to_string())
}

fn runtime_error(error: impl std::fmt::Display) -> AdapterError {
    AdapterError::new("runtime_unavailable", error.to_string())
}

#[cfg(test)]
mod reconnect_tests {
    use super::ReconnectingTransport;
    use crate::{AdapterError, AdapterMetrics, IndexedFile, TransportResponse, ZxTransport};
    use zx_protocol::{
        PROTOCOL_VERSION, ProtocolResponse, RequestOperation, ResponseOutcome, ResponseResult,
    };
    use zx_types::RequestId;

    #[derive(Debug)]
    struct FakeTransport {
        fail_next: bool,
    }

    impl ZxTransport for FakeTransport {
        fn request(
            &mut self,
            _operation: RequestOperation,
        ) -> Result<TransportResponse, AdapterError> {
            if self.fail_next {
                self.fail_next = false;
                return Err(AdapterError::new("transport_failure", "pipe closed"));
            }
            Ok(TransportResponse {
                response: ProtocolResponse {
                    version: PROTOCOL_VERSION,
                    request_id: RequestId::new(),
                    outcome: ResponseOutcome::Success(ResponseResult::Ack),
                },
                metrics: AdapterMetrics::default(),
            })
        }

        fn indexed_files(&self) -> Option<Vec<IndexedFile>> {
            None
        }
    }

    #[test]
    fn failed_request_drops_the_transport_and_the_next_request_reconnects() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&attempts);
        let mut transport = ReconnectingTransport::new(move || {
            let attempt = counter.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(FakeTransport {
                fail_next: attempt == 1,
            })
        });
        let hello = RequestOperation::Hello;
        assert!(transport.request(hello.clone()).is_err());
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "first request used the first connection"
        );
        assert!(
            transport.request(hello).is_ok(),
            "the next request must reconnect and succeed"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "a new connection was established"
        );
    }

    #[test]
    fn non_failing_requests_reuse_the_same_connection() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&attempts);
        let mut transport = ReconnectingTransport::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(FakeTransport { fail_next: false })
        });
        let hello = RequestOperation::Hello;
        assert!(transport.request(hello.clone()).is_ok());
        assert!(transport.request(hello).is_ok());
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "healthy transport is reused"
        );
    }
}
