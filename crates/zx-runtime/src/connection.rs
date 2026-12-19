use crate::{Runtime, RuntimeError, RuntimeErrorCode, RuntimeResult, record_event};
use std::{
    io::{self, Read, Write},
    time::Instant,
};
use zx_protocol::{
    DecodedFrame, FrameDecoder, PROTOCOL_VERSION, ProtocolError, ProtocolErrorCode,
    ProtocolRequest, ProtocolResponse, RequestOperation, ResponseOutcome, ResponseResult,
    encode_response_frames,
};
use zx_types::{Deadline, Recoverability};

pub(crate) fn serve_stream<R: Read, W: Write>(
    runtime: &Runtime,
    reader: &mut R,
    writer: &mut W,
    require_authentication: bool,
) -> RuntimeResult<()> {
    runtime.connection_opened();
    let result = serve_stream_inner(runtime, reader, writer, require_authentication);
    runtime.connection_closed();
    result
}

fn serve_stream_inner<R: Read, W: Write>(
    runtime: &Runtime,
    reader: &mut R,
    writer: &mut W,
    require_authentication: bool,
) -> RuntimeResult<()> {
    let limits = runtime.config().protocol_limits;
    let mut decoder = FrameDecoder::new(if require_authentication {
        authentication_limits(limits)
    } else {
        limits
    });
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    let mut authenticated = !require_authentication;
    loop {
        let Some(read) = read_stream_chunk(runtime, reader, &mut buffer, &decoder)? else {
            return Ok(());
        };
        let frames = decoder.push(&buffer[..read]).map_err(|error| {
            runtime.protocol_error();
            RuntimeError::from(error)
        })?;
        for frame in frames {
            let DecodedFrame::Request(request) = frame else {
                runtime.protocol_error();
                return Err(RuntimeError::new(
                    RuntimeErrorCode::ProtocolFailure,
                    "client sent a non-request ZXWP frame",
                ));
            };
            if !authenticated {
                let (response, accepted) = authenticate(runtime, &request);
                write_response(runtime, writer, &response)?;
                if !accepted {
                    runtime.authentication_failure();
                    return Err(RuntimeError::new(
                        RuntimeErrorCode::AuthenticationFailed,
                        "IPC authentication failed",
                    ));
                }
                authenticated = true;
                // Authentication is deliberately decoded under a much smaller
                // pre-authentication frame budget. Only an authenticated peer
                // receives the workspace's normal protocol limits.
                decoder = FrameDecoder::new(limits);
                continue;
            }
            let operation_name = operation_name(&request.operation);
            let started = Instant::now();

            // Every request runs under a cooperative deadline derived from the
            // configured request timeout. Engine loops share it at safe
            // checkpoints, so a hung or oversized request fails with a
            // structured `Canceled` failure instead of wedging the connection
            // forever. No connection state is consumed by cancellation: the
            // same connection continues to serve later requests.
            let deadline = Deadline::after(runtime.config().request_timeout);
            let reply = match runtime.dispatch_with_deadline(request, deadline) {
                Ok(reply) => {
                    let outcome = match &reply.response.outcome {
                        ResponseOutcome::Success(_) => "success",
                        ResponseOutcome::Failure(_) => "protocol_error",
                    };

                    record_event(
                        "runtime",
                        "request_complete",
                        outcome,
                        Some(elapsed_ms(started)),
                        Some(operation_name),
                    );

                    if let ResponseOutcome::Failure(error) = &reply.response.outcome
                        && error.code == ProtocolErrorCode::Canceled
                    {
                        runtime.request_timeout_observed();
                    }

                    reply
                }
                Err(error) => {
                    record_event(
                        "runtime",
                        "request_complete",
                        "error",
                        Some(elapsed_ms(started)),
                        Some(operation_name),
                    );

                    return Err(error);
                }
            };

            write_response(runtime, writer, &reply.response)?;

            if started.elapsed() > runtime.config().request_timeout {
                runtime.request_timeout_observed();
            }
            if reply.shutdown_requested {
                runtime.shutdown()?;
                return Ok(());
            }
        }
    }
}

fn read_stream_chunk<R: Read>(
    runtime: &Runtime,
    reader: &mut R,
    buffer: &mut [u8],
    decoder: &FrameDecoder,
) -> RuntimeResult<Option<usize>> {
    loop {
        match reader.read(buffer) {
            Ok(0) => {
                if decoder.has_pending_bytes() {
                    runtime.protocol_error();
                    return Err(RuntimeError::new(
                        RuntimeErrorCode::ProtocolFailure,
                        "connection ended inside a ZXWP frame",
                    ));
                }
                return Ok(None);
            }
            Ok(read) => return Ok(Some(read)),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(RuntimeError::new(
                    RuntimeErrorCode::IdleTimeout,
                    "IPC connection exceeded the configured idle timeout",
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::UnexpectedEof
                ) =>
            {
                return Err(RuntimeError::new(
                    RuntimeErrorCode::ConnectionClosed,
                    "transport peer disconnected",
                ));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn operation_name(operation: &RequestOperation) -> &'static str {
    match operation {
        RequestOperation::Hello => "hello",
        RequestOperation::Capabilities => "capabilities",
        RequestOperation::IndexScan => "index_scan",
        RequestOperation::Search(_) => "search",
        RequestOperation::Context { .. } => "context",
        RequestOperation::Read { .. } => "read",
        RequestOperation::Edit { .. } => "edit",
        RequestOperation::Create { .. } => "create",
        RequestOperation::Delete { .. } => "delete",
        RequestOperation::Rename { .. } => "rename",
        RequestOperation::Transaction { .. } => "transaction",
        RequestOperation::RecoverTransactions => "recover",
        RequestOperation::Verify { .. } => "verify",
        RequestOperation::Batch { .. } => "batch",
        RequestOperation::AgentBatch { .. } => "agent_batch",
        RequestOperation::SearchAndRead { .. } => "search_and_read",
        RequestOperation::BugSearch(_) => "bug_search",
        RequestOperation::Authenticate { .. } => "authenticate",
        RequestOperation::RuntimeShutdown => "runtime_shutdown",
    }
}

fn authentication_limits(mut limits: zx_protocol::ProtocolLimits) -> zx_protocol::ProtocolLimits {
    const MAX_AUTH_FRAME_BYTES: usize = 4 * 1024;
    limits.max_request_bytes = limits.max_request_bytes.min(MAX_AUTH_FRAME_BYTES);
    limits.max_response_bytes = limits.max_response_bytes.min(MAX_AUTH_FRAME_BYTES);
    limits.max_frame_payload_bytes = limits.max_frame_payload_bytes.min(MAX_AUTH_FRAME_BYTES);
    limits.max_operations = limits.max_operations.min(4);
    limits.max_result_items = limits.max_result_items.min(4);
    limits.max_context_bytes = limits.max_context_bytes.min(MAX_AUTH_FRAME_BYTES);
    limits
}

fn authenticate(runtime: &Runtime, request: &ProtocolRequest) -> (ProtocolResponse, bool) {
    let accepted = match &request.operation {
        RequestOperation::Authenticate { token } => runtime.config().ipc_token.matches(token),
        _ => false,
    };
    let outcome = if accepted {
        ResponseOutcome::Success(ResponseResult::Ack)
    } else {
        ResponseOutcome::Failure(ProtocolError::new(
            ProtocolErrorCode::FilesystemSecurityFailure,
            "IPC connection authorization failed",
            Recoverability::Denied,
        ))
    };
    (
        ProtocolResponse {
            version: PROTOCOL_VERSION,
            request_id: request.request_id,
            outcome,
        },
        accepted,
    )
}

pub(crate) fn write_response<W: Write>(
    runtime: &Runtime,
    writer: &mut W,
    response: &ProtocolResponse,
) -> RuntimeResult<()> {
    let frames = encode_response_frames(response, runtime.config().protocol_limits)?;
    for frame in frames {
        writer.write_all(&frame).map_err(|error| {
            RuntimeError::new(
                if matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                ) {
                    RuntimeErrorCode::ConnectionClosed
                } else {
                    RuntimeErrorCode::TransportFailure
                },
                error.to_string(),
            )
        })?;
        runtime.response_bytes(frame.len());
    }
    writer.flush()?;
    Ok(())
}
