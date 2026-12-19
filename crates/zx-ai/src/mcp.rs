use crate::{
    AdapterError, COMPACT_SCHEMA, SessionState, ZxTransport, actionable_error_hint,
    execute_compact_json,
};
use serde_json::{Value, json};
use std::{
    io::{BufRead, Read, Write},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Instant,
};

const MAX_MCP_LINE_BYTES: u64 = 8 * 1024 * 1024;

const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

/// An event read from the MCP input stream while a tool request may be running.
#[derive(Debug)]
enum McpInputEvent {
    Request(Value),
    ParseError(String),
    TooLarge,
    Eof,
    IoError(String),
}

#[derive(Debug, Default)]
struct CancellationState {
    active_request_id: Option<Value>,
    queued_request_ids: Vec<Value>,
    pending_request_ids: Vec<Value>,
}

/// Correlates cancellation notifications with the single active stdio request.
#[derive(Debug)]
struct CancellationControl {
    state: Mutex<CancellationState>,
    flag: Arc<AtomicBool>,
}

impl CancellationControl {
    fn new(flag: Arc<AtomicBool>) -> Self {
        crate::zxdiag!(
            "ZXDIAG t={} CancellationControl flag ptr = {:?}",
            crate::zxdiag_now_ms(),
            Arc::as_ptr(&flag)
        );
        Self {
            state: Mutex::new(CancellationState::default()),
            flag,
        }
    }

    fn enqueue(&self, request_id: Value) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.queued_request_ids.len() >= 64 {
            state.queued_request_ids.remove(0);
        }
        state.queued_request_ids.push(request_id);
    }

    fn begin(&self, request_id: &Value) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .queued_request_ids
            .retain(|queued| queued != request_id);
        state.active_request_id = Some(request_id.clone());
        let cancelled = if let Some(position) = state
            .pending_request_ids
            .iter()
            .position(|pending| pending == request_id)
        {
            state.pending_request_ids.remove(position);
            true
        } else {
            false
        };
        self.flag.store(cancelled, Ordering::Release);
    }

    fn cancel(&self, request_id: Value) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.active_request_id.as_ref() == Some(&request_id) {
            crate::zxdiag!(
                "ZXDIAG t={} cancel: active={} requested={} -> flag=true",
                crate::zxdiag_now_ms(),
                state.active_request_id.as_ref().unwrap(),
                request_id
            );
            self.flag.store(true, Ordering::Release);
            return;
        }
        if !state.queued_request_ids.contains(&request_id) {
            crate::zxdiag!(
                "ZXDIAG t={} cancel: requested={request_id} is neither active nor queued -> IGNORED (active={:?})",
                crate::zxdiag_now_ms(),
                state.active_request_id
            );
            return;
        }
        crate::zxdiag!(
            "ZXDIAG t={} cancel: requested={request_id} is queued -> pending",
            crate::zxdiag_now_ms()
        );
        // Bound pending IDs even if the peer pipelines many requests.
        if state.pending_request_ids.len() >= 64 {
            state.pending_request_ids.remove(0);
        }
        if !state.pending_request_ids.contains(&request_id) {
            state.pending_request_ids.push(request_id);
        }
    }

    fn disconnect(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.active_request_id.is_some() {
            self.flag.store(true, Ordering::Release);
        }
        // Snapshot the queued IDs before touching `pending_request_ids`: both
        // fields live behind the same `MutexGuard`, so iterating one of them
        // while mutating the other is rejected as an overlapping borrow.
        let queued_request_ids = state.queued_request_ids.clone();
        for queued in queued_request_ids {
            if state.pending_request_ids.len() >= 64 {
                state.pending_request_ids.remove(0);
            }
            if !state.pending_request_ids.contains(&queued) {
                state.pending_request_ids.push(queued);
            }
        }
    }

    fn finish(&self, request_id: &Value) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let cancelled = self.flag.load(Ordering::Acquire);
        if state.active_request_id.as_ref() == Some(request_id) {
            state.active_request_id = None;
        }
        state
            .pending_request_ids
            .retain(|pending| pending != request_id);
        self.flag.store(false, Ordering::Release);
        cancelled
    }
}

fn spawn_mcp_input_reader<R>(
    mut input: R,
    sender: mpsc::SyncSender<McpInputEvent>,
    cancellation: Arc<CancellationControl>,
) where
    R: BufRead + Send + 'static,
{
    let spawn_error_sender = sender.clone();
    let reader = thread::Builder::new()
        .name("zx-mcp-stdin-reader".into())
        .spawn(move || {
            let mut line = String::new();
            loop {
                line.clear();
                let read = match Read::take(&mut input, MAX_MCP_LINE_BYTES + 1).read_line(&mut line)
                {
                    Ok(read) => read,
                    Err(error) => {
                        cancellation.disconnect();
                        let _ = sender.try_send(McpInputEvent::IoError(error.to_string()));
                        return;
                    }
                };
                if read == 0 {
                    // End of input is NOT a cancellation. A client that writes
                    // its requests and then closes stdin still expects the
                    // responses for those requests: the stdio transport must
                    // drain the queue and answer before the session ends.
                    // Treating EOF as a disconnect cancelled every queued
                    // request, so the client silently lost the reply to its
                    // final request. Only an actual I/O failure (the peer is
                    // gone) aborts in-flight work.
                    let _ = sender.try_send(McpInputEvent::Eof);
                    return;
                }
                if read as u64 > MAX_MCP_LINE_BYTES {
                    cancellation.disconnect();
                    let _ = sender.try_send(McpInputEvent::TooLarge);
                    return;
                }
                let request: Value = match serde_json::from_str(line.trim()) {
                    Ok(value) => value,
                    Err(error) => {
                        if sender
                            .try_send(McpInputEvent::ParseError(error.to_string()))
                            .is_err()
                        {
                            cancellation.disconnect();
                            return;
                        }
                        continue;
                    }
                };
                let method = request
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if method == "notifications/initialized" {
                    continue;
                }
                if method == "exit" {
                    cancellation.disconnect();
                    let _ = sender.try_send(McpInputEvent::Request(request));
                    return;
                }
                if method == "notifications/cancelled" {
                    if let Some(request_id) = request
                        .pointer("/params/requestId")
                        .filter(|value| !value.is_null())
                        .cloned()
                    {
                        cancellation.cancel(request_id);
                    }
                    continue;
                }
                if let Some(request_id) =
                    request.get("id").filter(|value| !value.is_null()).cloned()
                {
                    cancellation.enqueue(request_id);
                }
                if sender.try_send(McpInputEvent::Request(request)).is_err() {
                    // Do not allow an unbounded queue of pipelined requests to
                    // consume memory or hide a later cancellation notification.
                    cancellation.disconnect();
                    return;
                }
            }
        });
    if let Err(error) = reader {
        let _ = spawn_error_sender.try_send(McpInputEvent::IoError(error.to_string()));
    }
}

/// Serves MCP stdio while monitoring cancellation notifications concurrently.
///
/// The reader owns the input stream so a `notifications/cancelled` line can be
/// observed while the main thread waits for ZX. The supplied flag is shared
/// with the runtime transport; cancellation terminates the runtime process tree.
///
/// # Errors
///
/// Returns an I/O or schema error if the client stream cannot be processed.
#[allow(clippy::too_many_lines)]
pub fn serve_mcp_cancellable<R>(
    input: R,
    output: &mut dyn Write,
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    cancellation_flag: Arc<AtomicBool>,
) -> Result<(), AdapterError>
where
    R: BufRead + Send + 'static,
{
    let tool: Value = serde_json::from_str(COMPACT_SCHEMA)
        .map_err(|error| AdapterError::new("serialization_failure", error.to_string()))?;
    let published_tools = published_tools(&tool);
    let cancellation = Arc::new(CancellationControl::new(cancellation_flag));
    // Bound queued JSON-RPC requests. The reader uses try_send so it never
    // blocks behind a long-running tool and can still observe cancellation.
    let (sender, receiver) = mpsc::sync_channel(16);
    spawn_mcp_input_reader(input, sender, Arc::clone(&cancellation));

    while let Ok(event) = receiver.recv() {
        match event {
            McpInputEvent::Eof => return Ok(()),
            McpInputEvent::IoError(message) => {
                return Err(AdapterError::new("io_failure", message));
            }
            McpInputEvent::TooLarge => {
                write_response(
                    output,
                    &json!({
                        "jsonrpc": "2.0", "id": Value::Null,
                        "error": {"code": -32600, "message": "MCP request line exceeds 8 MiB"}
                    }),
                )?;
                return Ok(());
            }
            McpInputEvent::ParseError(message) => {
                write_response(
                    output,
                    &json!({
                        "jsonrpc": "2.0", "id": Value::Null,
                        "error": {"code": -32700, "message": message}
                    }),
                )?;
            }
            McpInputEvent::Request(request) => {
                let method = request
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if method == "exit" {
                    return Ok(());
                }
                let Some(id) = request.get("id").cloned() else {
                    continue;
                };
                cancellation.begin(&id);
                let request_started = Instant::now();
                let result = match method {
                    "initialize" => Ok(json!({
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": false}},
                        "serverInfo": {"name": "zx", "version": env!("CARGO_PKG_VERSION")}
                    })),
                    "ping" => Ok(json!({})),
                    "resources/list" => Ok(json!({"resources": []})),
                    "resources/templates/list" => Ok(json!({"resourceTemplates": []})),
                    "prompts/list" => Ok(json!({"prompts": []})),
                    "tools/list" => Ok(json!({"tools": published_tools.clone()})),
                    "tools/call" => call_tool(&request, transport, state, &tool),
                    _ => Err((-32601, format!("unknown MCP method `{method}`"))),
                };
                let transport_cancelled = matches!(&result, Err((code, _)) if *code == -32800);
                let requested_cancelled = cancellation.finish(&id);
                let cancelled =
                    method == "tools/call" && (requested_cancelled || transport_cancelled);
                let detail = if method == "tools/call" {
                    request
                        .get("params")
                        .and_then(Value::as_object)
                        .and_then(|params| params.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown_tool")
                } else {
                    method
                };
                let outcome = if cancelled {
                    "cancelled"
                } else {
                    match &result {
                        Err(_) => "error",
                        Ok(value)
                            if method == "tools/call"
                                && value["isError"].as_bool() == Some(true) =>
                        {
                            "tool_error"
                        }
                        Ok(_) => "success",
                    }
                };
                zx_runtime::record_event(
                    "mcp",
                    "rpc_request",
                    outcome,
                    Some(u64::try_from(request_started.elapsed().as_millis()).unwrap_or(u64::MAX)),
                    Some(detail),
                );
                if cancelled {
                    // MCP cancellation is a notification: the server must not
                    // send a response for the cancelled request.
                    continue;
                }
                let response = match result {
                    Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
                    Err((code, message)) => {
                        json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
                    }
                };
                write_response(output, &response)?;
            }
        }
    }
    Ok(())
}

/// Serves the compact ZX tool over MCP's newline-delimited stdio transport.
///
/// # Errors
///
/// Returns an I/O or schema error if the client stream cannot be processed.
pub fn serve_mcp(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
) -> Result<(), AdapterError> {
    let tool: Value = serde_json::from_str(COMPACT_SCHEMA)
        .map_err(|error| AdapterError::new("serialization_failure", error.to_string()))?;
    let published_tools = published_tools(&tool);
    let mut line = String::new();
    loop {
        line.clear();
        let read = Read::take(&mut *input, MAX_MCP_LINE_BYTES + 1)
            .read_line(&mut line)
            .map_err(|error| AdapterError::new("io_failure", error.to_string()))?;
        if read as u64 > MAX_MCP_LINE_BYTES {
            write_response(
                output,
                &json!({
                    "jsonrpc": "2.0", "id": Value::Null,
                    "error": {"code": -32600, "message": "MCP request line exceeds 8 MiB"}
                }),
            )?;
            // Close the session: draining an unbounded frame lets a peer hold
            // the adapter indefinitely, while parsing its tail loses framing.
            return Ok(());
        }
        if read == 0 {
            return Ok(());
        }
        let request: Value = match serde_json::from_str(line.trim()) {
            Ok(value) => value,
            Err(error) => {
                write_response(
                    output,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {"code": -32700, "message": error.to_string()}
                    }),
                )?;
                continue;
            }
        };
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if method == "notifications/initialized" || method == "notifications/cancelled" {
            continue;
        }
        if method == "exit" {
            return Ok(());
        }
        let Some(id) = request.get("id").cloned() else {
            continue;
        };

        let request_started = Instant::now();

        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "zx", "version": env!("CARGO_PKG_VERSION")}
            })),
            "ping" => Ok(json!({})),
            "resources/list" => Ok(json!({"resources": []})),
            "resources/templates/list" => Ok(json!({"resourceTemplates": []})),
            "prompts/list" => Ok(json!({"prompts": []})),
            "tools/list" => Ok(json!({"tools": published_tools.clone()})),
            "tools/call" => call_tool(&request, transport, state, &tool),
            _ => Err((-32601, format!("unknown MCP method `{method}`"))),
        };
        let detail = if method == "tools/call" {
            request
                .get("params")
                .and_then(Value::as_object)
                .and_then(|params| params.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("unknown_tool")
        } else {
            method
        };

        let outcome = match &result {
            Err(_) => "error",
            Ok(value) if method == "tools/call" && value["isError"].as_bool() == Some(true) => {
                "tool_error"
            }
            Ok(_) => "success",
        };

        zx_runtime::record_event(
            "mcp",
            "rpc_request",
            outcome,
            Some(u64::try_from(request_started.elapsed().as_millis()).unwrap_or(u64::MAX)),
            Some(detail),
        );
        let response = match result {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err((code, message)) => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
            }
        };
        write_response(output, &response)?;
    }
}

fn published_tools(schema: &Value) -> Vec<Value> {
    let profile = std::env::var("ZX_MCP_TOOL_PROFILE").unwrap_or_else(|_| "legacy".to_owned());

    if profile.eq_ignore_ascii_case("legacy") {
        return vec![json!({
            "name": schema["name"],
            "description": schema["description"],
            "inputSchema": schema["inputSchema"]
        })];
    }

    let descriptions = [
        ("help", "Show ZX agent workflow and operation guidance."),
        (
            "project",
            "List indexed project files and their stable references.",
        ),
        (
            "resolve_path",
            "Resolve a previously returned path reference.",
        ),
        ("search", "Search project source for exact literal text."),
        (
            "inspect",
            "Search and retrieve bounded source context in one call.",
        ),
        ("read", "Read a file or selected line/byte range."),
        (
            "read_many",
            "Read multiple known source ranges in one call.",
        ),
        (
            "context",
            "Read a bounded line range from a previously referenced file.",
        ),
        (
            "edit",
            "Apply exact, freshness-checked source edits. Whole-file replacement is refused unless every full-file change passes replace_file:true.",
        ),
        ("create", "Create a contained project file."),
        ("delete", "Delete a file only with its current reference."),
        ("rename", "Rename a file only with its current reference."),
        ("transaction", "Apply a bounded multi-file transaction."),
        ("batch", "Run a bounded batch of compact ZX operations."),
        ("verify", "Verify expected file states after edits."),
        ("recover", "Inspect and recover interrupted transactions."),
        (
            "bugs",
            "Run bounded defect discovery with evidence and residual-risk reporting.",
        ),
    ];

    let Some(branches) = schema
        .pointer("/inputSchema/oneOf")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };

    let mut tools = Vec::new();

    for (operation, description) in descriptions {
        let Some(branch) = branches.iter().find(|branch| {
            branch
                .pointer("/properties/op/const")
                .and_then(Value::as_str)
                == Some(operation)
        }) else {
            continue;
        };

        let input_schema = branch
            .pointer("/properties/args")
            .cloned()
            .unwrap_or_else(|| {
                json!({
                    "type": "object",
                    "properties": {},
                    "required": [],
                    "additionalProperties": false
                })
            });

        tools.push(json!({
            "name": format!("zx_{operation}"),
            "description": description,
            "inputSchema": input_schema
        }));
    }

    if profile.eq_ignore_ascii_case("both") || profile.eq_ignore_ascii_case("legacy-and-focused") {
        tools.push(json!({
            "name": schema["name"],
            "description": schema["description"],
            "inputSchema": schema["inputSchema"]
        }));
    }

    tools
}

fn call_tool(
    request: &Value,
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    schema: &Value,
) -> Result<Value, (i64, String)> {
    let params = request
        .get("params")
        .and_then(Value::as_object)
        .ok_or_else(|| (-32602, "tools/call requires params".to_owned()))?;
    let tool_name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "tools/call requires a tool name".to_owned()))?;

    let arguments = params
        .get("arguments")
        .cloned()
        .ok_or_else(|| (-32602, "tool arguments are required".to_owned()))?;

    let compact_arguments = if tool_name == "zx" {
        arguments
    } else if let Some(operation) = tool_name.strip_prefix("zx_") {
        let branch = schema
            .get("inputSchema")
            .and_then(|value| value.get("oneOf"))
            .and_then(Value::as_array)
            .and_then(|branches| {
                branches.iter().find(|branch| {
                    branch
                        .pointer("/properties/op/const")
                        .and_then(Value::as_str)
                        == Some(operation)
                })
            })
            .ok_or_else(|| (-32602, "unknown focused ZX tool".to_owned()))?;

        let has_args = branch.pointer("/properties/args").is_some();

        if has_args {
            json!({"op": operation, "args": arguments})
        } else {
            json!({"op": operation})
        }
    } else {
        return Err((-32602, "unknown tool name".to_owned()));
    };

    let encoded =
        serde_json::to_string(&compact_arguments).map_err(|error| (-32602, error.to_string()))?;

    let response = match execute_compact_json(transport, state, &encoded) {
        Ok(response) => response.value().clone(),
        Err(error) if error.code == "request_cancelled" => {
            return Err((-32800, error.message));
        }
        Err(error) => {
            // Adapter failures always carry their bounded raw message and an
            // actionable hint so agents receive a consistent
            // {"ok":false,"error","detail","hint"} shape.
            json!({
                "ok": false,
                "error": compact_adapter_error(&error.code),
                "detail": error.message,
                "hint": actionable_error_hint(&error),
                "phase": error.phase,
            })
        }
    };
    model_tool_result(&compact_arguments, response)
}

fn model_tool_result(arguments: &Value, mut response: Value) -> Result<Value, (i64, String)> {
    let is_error = response.get("ok").and_then(Value::as_bool) == Some(false);
    let metrics = response
        .as_object_mut()
        .and_then(|object| object.remove("m"));
    minimize_response(arguments, &mut response);
    let text = serde_json::to_string(&response).map_err(|error| (-32603, error.to_string()))?;
    let mut result = json!({
        "content": [{"type": "text", "text": text}],
        "isError": is_error
    });
    if let Some(metrics) = metrics {
        result["_meta"] = json!({"zx_metrics": metrics});
    }
    Ok(result)
}

fn minimize_response(arguments: &Value, response: &mut Value) {
    let Some(object) = response.as_object_mut() else {
        return;
    };
    object.remove("m");
    match arguments.get("op").and_then(Value::as_str) {
        Some("project") => {
            object.remove("changed");
            object.remove("generation");
            if let Some(entries) = object.get_mut("entries").and_then(Value::as_array_mut) {
                for entry in entries {
                    if let Some(entry) = entry.as_object_mut() {
                        entry.remove("bytes");
                    }
                }
            }
        }
        Some("search") => {
            if let Some(matches) = object.get_mut("matches").and_then(Value::as_array_mut) {
                for matched in matches {
                    if let Some(matched) = matched.as_object_mut() {
                        matched.remove("column");
                    }
                }
            }
        }
        Some("read" | "context") => {
            object.remove("start");
            object.remove("end");
        }
        Some("inspect") => {
            if let Some(contexts) = object.get_mut("contexts").and_then(Value::as_array_mut) {
                for context in contexts {
                    if let Some(context) = context.as_object_mut() {
                        context.remove("start");
                        context.remove("end");
                    }
                }
            }
        }
        Some("read_many") => {
            if let Some(results) = object.get_mut("results").and_then(Value::as_array_mut) {
                for result in results {
                    if let Some(result) = result.as_object_mut() {
                        result.remove("start");
                        result.remove("end");
                    }
                }
            }
        }
        Some("batch") => {
            let operations = arguments
                .pointer("/args/operations")
                .and_then(Value::as_array);
            let results = object.get_mut("results").and_then(Value::as_array_mut);
            if let (Some(operations), Some(results)) = (operations, results) {
                for (operation, result) in operations.iter().zip(results.iter_mut()) {
                    minimize_response(operation, result);
                }
            }
        }
        _ => {}
    }
}

fn compact_adapter_error(code: &str) -> &'static str {
    match code {
        "malformed_tool_request" => "MALFORMED",
        "invalid_reference" => "BAD_REF",
        "runtime_unavailable" | "runtime_failure" | "runtime_timeout" => "RUNTIME",
        "transport_failure" | "protocol_failure" => "PROTOCOL",
        "io_failure" => "IO",
        _ => "ADAPTER",
    }
}

fn write_response(output: &mut dyn Write, response: &Value) -> Result<(), AdapterError> {
    serde_json::to_writer(&mut *output, response)
        .map_err(|error| AdapterError::new("serialization_failure", error.to_string()))?;
    output
        .write_all(b"\n")
        .and_then(|()| output.flush())
        .map_err(|error| AdapterError::new("io_failure", error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TransportResponse;
    use std::{
        collections::VecDeque,
        io::{self, Cursor, Read},
        sync::mpsc as std_mpsc,
        time::Duration,
    };
    use zx_protocol::RequestOperation;

    struct ChannelReader {
        receiver: std_mpsc::Receiver<Vec<u8>>,
        pending: VecDeque<u8>,
    }

    impl Read for ChannelReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if buffer.is_empty() {
                return Ok(0);
            }
            while self.pending.is_empty() {
                match self.receiver.recv() {
                    Ok(chunk) => self.pending.extend(chunk),
                    Err(_) => return Ok(0),
                }
            }
            let count = buffer.len().min(self.pending.len());
            for destination in &mut buffer[..count] {
                *destination = self.pending.pop_front().unwrap();
            }
            Ok(count)
        }
    }

    #[derive(Debug)]
    struct WorkspaceUnavailableTransport;

    impl ZxTransport for WorkspaceUnavailableTransport {
        fn request(
            &mut self,
            _operation: RequestOperation,
        ) -> Result<TransportResponse, AdapterError> {
            Err(AdapterError::new(
                "runtime_failure",
                "error[Domain/InvalidOperation]: runtime WorkspaceUnavailable: runtime requires initialized, valid `.zx` workspace metadata",
            )
            .with_phase("ENGINE_EXECUTE"))
        }
    }

    #[derive(Debug)]
    struct NeverTransport;

    impl ZxTransport for NeverTransport {
        fn request(
            &mut self,
            _operation: RequestOperation,
        ) -> Result<TransportResponse, AdapterError> {
            panic!("malformed MCP tool calls must not reach ZX")
        }
    }

    #[derive(Debug)]
    struct CancellationAwareTransport {
        flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl ZxTransport for CancellationAwareTransport {
        fn request(
            &mut self,
            _operation: RequestOperation,
        ) -> Result<TransportResponse, AdapterError> {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while !self.flag.load(std::sync::atomic::Ordering::Acquire) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "cancellation was not delivered"
                );
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(AdapterError::new("request_cancelled", "cancelled in test"))
        }
    }

    #[derive(Debug)]
    struct ActiveCancellationTransport {
        flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
        started: std_mpsc::Sender<()>,
    }

    impl ZxTransport for ActiveCancellationTransport {
        fn request(
            &mut self,
            _operation: RequestOperation,
        ) -> Result<TransportResponse, AdapterError> {
            let _ = self.started.send(());
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while !self.flag.load(std::sync::atomic::Ordering::Acquire) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "active MCP cancellation was not delivered"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(AdapterError::new("request_cancelled", "cancelled in test"))
        }
    }

    #[test]
    fn mcp_end_of_input_still_answers_requests_that_were_already_received() {
        // Regression: closing stdin is the normal way a stdio MCP client ends
        // its session. It must not be treated as a cancellation, otherwise the
        // client silently loses the reply to its final request.
        let input = "{\"jsonrpc\":\"2.0\",\"id\":21,\"method\":\"tools/call\",\"params\":{\"name\":\"zx\",\"arguments\":{\"op\":\"bugs\"}}}\n";
        let cancellation_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut transport = WorkspaceUnavailableTransport;
        let mut state = SessionState::for_binding("eof-test");
        let mut output = Vec::new();
        serve_mcp_cancellable(
            Cursor::new(input.as_bytes().to_vec()),
            &mut output,
            &mut transport,
            &mut state,
            cancellation_flag,
        )
        .unwrap();
        let text = std::str::from_utf8(&output).expect("MCP response must be UTF-8");
        assert!(
            !text.trim().is_empty(),
            "a request received before end of input must still be answered"
        );
        let response: Value =
            serde_json::from_str(text.trim()).expect("MCP response must be one JSON object");
        assert_eq!(
            response["id"], 21,
            "the response must carry the id of the request received before end of input"
        );
    }

    #[test]
    fn mcp_cancellation_stops_the_active_tool_and_suppresses_its_response() {
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"zx\",\"arguments\":{\"op\":\"bugs\"}}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":11}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"exit\"}\n"
        );
        let cancellation_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut transport = CancellationAwareTransport {
            flag: std::sync::Arc::clone(&cancellation_flag),
        };
        let mut state = SessionState::for_binding("cancellation-test");
        let mut output = Vec::new();
        serve_mcp_cancellable(
            Cursor::new(input.as_bytes().to_vec()),
            &mut output,
            &mut transport,
            &mut state,
            cancellation_flag,
        )
        .unwrap();
        assert!(
            output.is_empty(),
            "cancelled MCP request must not receive a response"
        );
    }

    #[test]
    fn mcp_cancellation_is_observed_after_tool_execution_has_started() {
        let (input_sender, input_receiver) = std_mpsc::channel::<Vec<u8>>();
        let (started_sender, started_receiver) = std_mpsc::channel::<()>();
        let cancellation_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let transport = ActiveCancellationTransport {
            flag: std::sync::Arc::clone(&cancellation_flag),
            started: started_sender,
        };
        let input = io::BufReader::new(ChannelReader {
            receiver: input_receiver,
            pending: VecDeque::new(),
        });
        let server_flag = Arc::clone(&cancellation_flag);
        let server = thread::spawn(move || {
            let mut transport = transport;
            let mut state = SessionState::for_binding("active-cancellation-test");
            let mut output = Vec::new();
            let result =
                serve_mcp_cancellable(input, &mut output, &mut transport, &mut state, server_flag);
            (result, output)
        });

        input_sender
            .send(
                b"{\"jsonrpc\":\"2.0\",\"id\":\"active-17\",\"method\":\"tools/call\",\"params\":{\"name\":\"zx\",\"arguments\":{\"op\":\"bugs\"}}}\n".to_vec(),
            )
            .unwrap();
        // Deterministic start barrier.
        //
        // The property under test is "the request enters execution and the
        // cancellation is then observed", not "the request starts within N
        // milliseconds". The window below is therefore only a deadlock guard;
        // the assertion is that the transport is reached at all. Measured on
        // this host the transport is entered ~8 ms after the request is
        // written, so a 2 s window failed only when the whole machine was
        // starved (firmware CPU throttling plus a full disk), which says
        // nothing about the cancellation path. The failure message reports
        // the measured elapsed time so a real stall is diagnosable.
        let barrier_started = std::time::Instant::now();
        let started = started_receiver.recv_timeout(Duration::from_secs(15));
        let barrier_ms = barrier_started.elapsed().as_millis();
        assert!(
            started.is_ok(),
            "the request never reached the transport within {barrier_ms} ms \
             (server_thread_finished={})",
            server.is_finished()
        );
        input_sender
            .send(
                b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":\"active-17\"}}\n".to_vec(),
            )
            .unwrap();
        input_sender
            .send(b"{\"jsonrpc\":\"2.0\",\"method\":\"exit\"}\n".to_vec())
            .unwrap();

        let (result, output) = server.join().expect("MCP server thread panicked");
        result.unwrap();
        assert!(
            output.is_empty(),
            "an actively cancelled MCP request must not emit a response"
        );
    }

    #[test]
    fn mcp_publishes_machine_schema_and_preserves_malformed_failure() {
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/list\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"zx\",\"arguments\":{\"op\":\"search\",\"args\":{\"q\":3}}}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"exit\"}\n"
        );
        let mut reader = Cursor::new(input.as_bytes());
        let mut output = Vec::new();
        let mut transport = NeverTransport;
        let mut state = SessionState::for_binding("test");
        serve_mcp(&mut reader, &mut output, &mut transport, &mut state).unwrap();

        let responses = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(responses.len(), 4);
        let tools = responses[1]["result"]["tools"]
            .as_array()
            .expect("tools/list should return an array");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "zx");
        assert_eq!(responses[2]["result"]["resources"], json!([]));
        assert!(responses[3]["result"]["isError"].as_bool().unwrap());
        let visible: Value = serde_json::from_str(
            responses[3]["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(visible["error"], "MALFORMED");
        assert!(
            visible["detail"]
                .as_str()
                .unwrap()
                .contains("invalid type: integer `3`, expected a string"),
            "malformed failures must keep the bounded raw message"
        );
        assert!(visible["hint"].as_str().unwrap().starts_with("ZX_"));
    }

    #[test]
    fn mcp_classifies_runtime_and_protocol_failures_consistently() {
        assert_eq!(compact_adapter_error("runtime_timeout"), "RUNTIME");
        assert_eq!(compact_adapter_error("transport_failure"), "PROTOCOL");
        assert_eq!(compact_adapter_error("protocol_failure"), "PROTOCOL");
    }

    #[test]
    fn mcp_runtime_error_explains_missing_workspace_initialization() {
        let request = json!({
            "params": {
                "name": "zx",
                "arguments": {"op": "project"}
            }
        });
        let mut state = SessionState::for_binding("test");
        let schema: serde_json::Value = serde_json::from_str(COMPACT_SCHEMA).unwrap();
        let result = call_tool(
            &request,
            &mut WorkspaceUnavailableTransport,
            &mut state,
            &schema,
        )
        .unwrap();
        assert_eq!(result["isError"], true);
        let text = result["content"][0]["text"].as_str().unwrap();
        let visible: Value = serde_json::from_str(text).unwrap();
        assert_eq!(visible["error"], "RUNTIME");
        assert!(
            visible["detail"]
                .as_str()
                .unwrap()
                .contains("runtime requires initialized"),
            "detail keeps the bounded raw runtime message"
        );
        assert!(
            visible["hint"]
                .as_str()
                .unwrap()
                .contains("WORKSPACE_NOT_INITIALIZED")
        );
        assert!(visible["hint"].as_str().unwrap().contains("zx init"));
    }

    #[test]
    fn mcp_hides_metrics_and_unused_metadata_from_model_content() {
        let result = model_tool_result(
            &json!({"op": "batch", "args": {"operations": [
                {"op": "project"},
                {"op": "search", "args": {"q": "old"}},
                {"op": "read", "args": {"ref": "M1"}}
            ]}}),
            json!({
                "ok": true,
                "m": {"requests": 3, "source_bytes": 8},
                "results": [
                    {"ok": true, "files": 1, "changed": 1, "generation": 4,
                     "entries": [{"file": "a.rs", "bytes": 8, "ref": "M1"}]},
                    {"ok": true, "matches": [{"file": "a.rs", "line": 1,
                     "column": 2, "ref": "M2"}]},
                    {"ok": true, "file": "a.rs", "start": 0, "end": 8,
                     "content": "old", "ref": "R3"}
                ]
            }),
        )
        .unwrap();
        let visible: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(result["_meta"]["zx_metrics"]["requests"], 3);
        assert!(visible.get("m").is_none());
        assert!(visible["results"][0].get("generation").is_none());
        assert!(visible["results"][0]["entries"][0].get("bytes").is_none());
        assert!(visible["results"][1]["matches"][0].get("column").is_none());
        assert!(visible["results"][2].get("start").is_none());
    }
    #[test]
    fn oversized_mcp_frame_stops_before_consuming_the_tail() {
        let limit = usize::try_from(MAX_MCP_LINE_BYTES).unwrap();
        let mut input = Cursor::new(vec![b' '; limit + 4096]);
        let mut output = Vec::new();
        serve_mcp(
            &mut input,
            &mut output,
            &mut NeverTransport,
            &mut SessionState::for_binding("test"),
        )
        .unwrap();
        assert_eq!(input.position(), MAX_MCP_LINE_BYTES + 1);
        let response: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(response["error"]["code"], -32600);
    }

    #[test]
    fn exact_limit_mcp_frame_is_accepted() {
        let mut bytes = br#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#.to_vec();
        bytes.resize(usize::try_from(MAX_MCP_LINE_BYTES).unwrap() - 1, b' ');
        bytes.push(b'\n');
        let mut input = Cursor::new(bytes);
        let mut output = Vec::new();
        serve_mcp(
            &mut input,
            &mut output,
            &mut NeverTransport,
            &mut SessionState::for_binding("test"),
        )
        .unwrap();
        let response: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(response["id"], 7);
        assert_eq!(response["result"], json!({}));
    }
}
