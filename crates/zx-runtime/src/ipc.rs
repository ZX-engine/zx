use crate::{
    AuthorizationToken, Runtime, RuntimeError, RuntimeErrorCode, RuntimeResult, serve_stream,
};
#[cfg(unix)]
use interprocess::local_socket::GenericFilePath;
#[cfg(windows)]
use interprocess::local_socket::GenericNamespaced;
use interprocess::local_socket::{
    ListenerNonblockingMode, ListenerOptions, Name, Stream, prelude::*,
};
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    thread,
};
use zx_protocol::{
    FrameDecoder, PROTOCOL_VERSION, ProtocolRequest, ProtocolResponse, RequestOperation,
    ResponseAssembler, ResponseOutcome, ResponseResult, encode_request,
};
use zx_types::RequestId;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IpcEndpoint {
    value: PathBuf,
}

impl IpcEndpoint {
    /// Creates and validates a platform-local endpoint name.
    ///
    /// # Errors
    ///
    /// Returns an invalid-configuration error when the Windows pipe identifier
    /// or Unix absolute socket path is malformed.
    pub fn new(value: impl Into<PathBuf>) -> RuntimeResult<Self> {
        let value = value.into();
        if value.as_os_str().is_empty() {
            return Err(invalid_endpoint("IPC endpoint cannot be empty"));
        }
        #[cfg(windows)]
        {
            let text = value
                .to_str()
                .ok_or_else(|| invalid_endpoint("Windows IPC endpoint must be lossless Unicode"))?;
            if text.len() > 128 || text.contains(['\\', '/', ':']) || text == "." || text == ".." {
                return Err(invalid_endpoint(
                    "Windows IPC endpoint must be a short local named-pipe identifier",
                ));
            }
        }
        #[cfg(unix)]
        {
            if !value.is_absolute() || value.file_name().is_none() {
                return Err(invalid_endpoint(
                    "Unix IPC endpoint must be an absolute filesystem socket path",
                ));
            }
        }
        Ok(Self { value })
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.value
    }

    fn name(&self) -> RuntimeResult<Name<'_>> {
        #[cfg(windows)]
        {
            self.value
                .as_os_str()
                .to_ns_name::<GenericNamespaced>()
                .map_err(RuntimeError::from)
        }
        #[cfg(unix)]
        {
            self.value
                .as_os_str()
                .to_fs_name::<GenericFilePath>()
                .map_err(RuntimeError::from)
        }
    }
}

#[must_use]
pub const fn ipc_platform() -> &'static str {
    if cfg!(windows) {
        "Windows named pipe (local-only)"
    } else {
        "Unix domain socket"
    }
}

/// Serves authenticated ZXWP connections on the local IPC endpoint.
///
/// # Errors
///
/// Returns an error when the endpoint cannot be secured or bound, a listener
/// fails, a worker panics, or runtime shutdown fails.
pub fn serve_ipc(runtime: &Runtime, endpoint: &IpcEndpoint) -> RuntimeResult<()> {
    #[cfg(unix)]
    prepare_endpoint(endpoint)?;
    #[cfg(windows)]
    prepare_endpoint(endpoint);
    let name = endpoint.name()?;
    let base_options = ListenerOptions::new()
        .name(name)
        .nonblocking(ListenerNonblockingMode::Accept)
        .reclaim_name(true);
    // Pre-bind socket modes are only supported by some Unix kernels (Linux,
    // newer BSDs). macOS returns `Unsupported` from `mode()`, so use the
    // private parent directory (0700) as the access gate there and tighten the
    // socket inode immediately after binding.
    #[cfg(target_os = "linux")]
    let options = {
        use interprocess::os::unix::local_socket::ListenerOptionsExt;
        base_options.mode(0o600)
    };
    #[cfg(not(target_os = "linux"))]
    let options = base_options;
    let listener = options.create_sync()?;
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(endpoint.as_path(), std::fs::Permissions::from_mode(0o600))?;
    }
    if runtime.config().diagnostic_logging {
        eprintln!(
            "ZX runtime ready on {} at {}",
            ipc_platform(),
            endpoint.as_path().display()
        );
    }
    let mut workers = Vec::new();
    while runtime.is_accepting() {
        reap_finished(&mut workers)?;
        match listener.accept() {
            Ok(stream) if workers.len() < runtime.config().max_connections => {
                configure_stream(runtime, &stream)?;
                let worker_runtime = runtime.clone();
                workers.push(thread::spawn(move || {
                    let mut reader = &stream;
                    let mut writer = &stream;
                    let result = serve_stream(&worker_runtime, &mut reader, &mut writer, true);
                    if let Err(error) = &result
                        && worker_runtime.config().diagnostic_logging
                        && !matches!(
                            error.code,
                            RuntimeErrorCode::ConnectionClosed
                                | RuntimeErrorCode::IdleTimeout
                                | RuntimeErrorCode::AuthenticationFailed
                        )
                    {
                        eprintln!("ZX IPC connection closed with error: {error}");
                    }
                    result
                }));
            }
            Ok(_stream) => {
                // The bounded connection pool rejects excess peers without reading commands.
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(runtime.config().accept_poll_interval);
            }
            Err(error) => return Err(error.into()),
        }
    }
    for worker in workers {
        handle_worker(worker)?;
    }
    Ok(())
}

fn reap_finished(workers: &mut Vec<thread::JoinHandle<RuntimeResult<()>>>) -> RuntimeResult<()> {
    let mut index = 0;
    while index < workers.len() {
        if workers[index].is_finished() {
            let worker = workers.swap_remove(index);
            handle_worker(worker)?;
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn handle_worker(worker: thread::JoinHandle<RuntimeResult<()>>) -> RuntimeResult<()> {
    match worker.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error))
            if matches!(
                error.code,
                RuntimeErrorCode::ConnectionClosed
                    | RuntimeErrorCode::IdleTimeout
                    | RuntimeErrorCode::AuthenticationFailed
                    | RuntimeErrorCode::ProtocolFailure
            ) =>
        {
            Ok(())
        }
        Ok(Err(error)) => Err(error),
        Err(_) => Err(RuntimeError::new(
            RuntimeErrorCode::InternalFailure,
            "IPC connection worker panicked",
        )),
    }
}

#[cfg(unix)]
fn prepare_endpoint(endpoint: &IpcEndpoint) -> RuntimeResult<()> {
    use std::os::unix::fs::PermissionsExt;

    let parent = endpoint.as_path().parent().ok_or_else(|| {
        invalid_endpoint("Unix IPC endpoint must have a private parent directory")
    })?;
    match std::fs::symlink_metadata(parent) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(invalid_endpoint(
                    "Unix IPC endpoint parent must be a real directory, not a symlink",
                ));
            }
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(invalid_endpoint(
                    "Unix IPC endpoint parent already exists but is not private (0700 or stricter)",
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(parent)?;
            let metadata = std::fs::symlink_metadata(parent)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(invalid_endpoint(
                    "Unix IPC endpoint parent changed during secure creation",
                ));
            }
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(windows)]
fn prepare_endpoint(_endpoint: &IpcEndpoint) {}

fn configure_stream(runtime: &Runtime, stream: &Stream) -> RuntimeResult<()> {
    #[cfg(unix)]
    {
        stream.set_recv_timeout(Some(runtime.config().idle_connection_timeout))?;
        stream.set_send_timeout(Some(runtime.config().request_timeout))?;
    }
    #[cfg(windows)]
    let _ = runtime;
    let _peer = stream.peer_creds()?;
    Ok(())
}

fn invalid_endpoint(message: &str) -> RuntimeError {
    RuntimeError::new(RuntimeErrorCode::InvalidConfiguration, message)
}

#[derive(Debug)]
pub struct IpcClient {
    stream: Stream,
    decoder: FrameDecoder,
    assembler: ResponseAssembler,
    limits: zx_protocol::ProtocolLimits,
}

impl IpcClient {
    /// Connects and performs the mandatory first-message authentication.
    ///
    /// # Errors
    ///
    /// Returns a transport, protocol, or authentication error if the local
    /// endpoint cannot establish an authorized ZXWP connection.
    pub fn connect(
        endpoint: &IpcEndpoint,
        token: AuthorizationToken,
        limits: zx_protocol::ProtocolLimits,
    ) -> RuntimeResult<Self> {
        let name = endpoint.name()?;
        let stream = Stream::connect(name)?;
        #[cfg(unix)]
        {
            stream.set_recv_timeout(Some(std::time::Duration::from_secs(30)))?;
            stream.set_send_timeout(Some(std::time::Duration::from_secs(30)))?;
        }
        let mut client = Self {
            stream,
            decoder: FrameDecoder::new(limits),
            assembler: ResponseAssembler::new(limits),
            limits,
        };
        let response = client.request(RequestOperation::Authenticate {
            token: *token.as_bytes(),
        })?;
        if !matches!(
            response.outcome,
            ResponseOutcome::Success(ResponseResult::Ack)
        ) {
            return Err(RuntimeError::new(
                RuntimeErrorCode::AuthenticationFailed,
                "IPC server rejected authorization token",
            ));
        }
        Ok(client)
    }

    /// Sends one correlated request and assembles its bounded response stream.
    ///
    /// # Errors
    ///
    /// Returns a transport or protocol error for disconnects, malformed frames,
    /// response-limit violations, or request-ID mismatch.
    pub fn request(&mut self, operation: RequestOperation) -> RuntimeResult<ProtocolResponse> {
        let request = ProtocolRequest {
            version: PROTOCOL_VERSION,
            request_id: RequestId::new(),
            operation,
        };
        let frame = encode_request(&request, self.limits)?;
        self.stream.write_all(&frame)?;
        self.stream.flush()?;
        let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
        loop {
            let read = self.stream.read(&mut buffer)?;
            if read == 0 {
                return Err(RuntimeError::new(
                    RuntimeErrorCode::ConnectionClosed,
                    "IPC server closed before sending a complete response",
                ));
            }
            for frame in self.decoder.push(&buffer[..read])? {
                if let Some(response) = self.assembler.accept(frame)? {
                    if response.request_id != request.request_id {
                        return Err(RuntimeError::new(
                            RuntimeErrorCode::ProtocolFailure,
                            "IPC response request ID mismatch",
                        ));
                    }
                    return Ok(response);
                }
            }
        }
    }

    /// Sends a request without waiting for its response.
    ///
    /// # Errors
    ///
    /// Returns a protocol encoding or transport write error.
    pub fn send_without_waiting(&mut self, operation: RequestOperation) -> RuntimeResult<()> {
        let request = ProtocolRequest {
            version: PROTOCOL_VERSION,
            request_id: RequestId::new(),
            operation,
        };
        let frame = encode_request(&request, self.limits)?;
        self.stream.write_all(&frame)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Requests graceful runtime shutdown.
    ///
    /// # Errors
    ///
    /// Returns a transport or protocol error if shutdown cannot be acknowledged.
    pub fn shutdown(&mut self) -> RuntimeResult<ProtocolResponse> {
        self.request(RequestOperation::RuntimeShutdown)
    }
}
