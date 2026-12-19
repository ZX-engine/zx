#[cfg(unix)]
use interprocess::local_socket::GenericFilePath;
#[cfg(windows)]
use interprocess::local_socket::GenericNamespaced;
use interprocess::local_socket::{Name, Stream, prelude::*};
use std::{
    fs,
    io::{self, Read, Write},
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use zx_core::{ByteEdit, EditOperation, SearchRequest, TransactionOperation, ZXEngine};
use zx_protocol::{
    FrameDecoder, PROTOCOL_VERSION, ProtocolErrorCode, ProtocolRequest, ProtocolResponse,
    ReadShape, RequestOperation, ResponseAssembler, ResponseOutcome, ResponseResult,
    encode_request,
};
use zx_runtime::{
    AuthorizationToken, IpcClient, IpcEndpoint, Runtime, RuntimeConfig, RuntimeErrorCode,
    RuntimeHealth, RuntimeState, serve_ipc, serve_stdio_streams,
};
use zx_types::{ContentHash, FileId, RequestId};

struct Fixture {
    temporary: TempDir,
    runtime: Runtime,
}

impl Fixture {
    fn new(files: &[(&str, &[u8])]) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        fs::write(
            temporary.path().join("Cargo.toml"),
            "[package]\nname='runtime-fixture'\nversion='0.1.0'\n",
        )
        .unwrap();
        for (path, bytes) in files {
            let path = temporary.path().join(path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, bytes).unwrap();
        }
        let engine = ZXEngine::default();
        let session = engine.init_workspace(temporary.path()).unwrap();
        session.scan_index().unwrap();
        engine.shutdown();
        let mut config = RuntimeConfig::new(temporary.path());
        config.diagnostic_logging = false;
        config.idle_connection_timeout = Duration::from_secs(5);
        config.request_timeout = Duration::from_secs(30);
        let runtime = Runtime::start(config).unwrap();
        Self { temporary, runtime }
    }

    fn record(&self, path: &str) -> zx_core::FileRecord {
        self.runtime
            .index()
            .snapshot()
            .file_by_path(path)
            .unwrap()
            .clone()
    }
}

fn assert_concurrent_response(response: &ProtocolResponse, may_observe_concurrent_edit: bool) {
    assert!(
        matches!(response.outcome, ResponseOutcome::Success(_))
            || (may_observe_concurrent_edit
                && matches!(
                    failure_code(response),
                    ProtocolErrorCode::StaleFile | ProtocolErrorCode::StaleIndex
                )),
        "concurrent operation returned an unexpected response: {response:?}"
    );
}

#[test]
fn runtime_startup_health_metrics_and_shutdown_are_explicit() {
    let fixture = Fixture::new(&[("src/main.rs", b"fn main() {}\n")]);
    assert_eq!(fixture.runtime.state(), RuntimeState::Ready);
    assert_eq!(fixture.runtime.health(), RuntimeHealth::Ready);
    assert_eq!(fixture.runtime.metrics().recovery_events, 0);
    assert_eq!(
        fixture.runtime.workspace_id(),
        ZXEngine::default()
            .open_workspace(fixture.temporary.path())
            .unwrap()
            .id()
    );
    fixture.runtime.shutdown().unwrap();
    assert_eq!(fixture.runtime.state(), RuntimeState::Stopped);
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn startup_requires_initialized_metadata_and_valid_configuration() {
    let temporary = tempfile::tempdir().unwrap();
    fs::write(temporary.path().join("Cargo.toml"), "[workspace]\n").unwrap();
    let error = Runtime::start(RuntimeConfig::new(temporary.path())).unwrap_err();
    assert_eq!(error.code, RuntimeErrorCode::WorkspaceUnavailable);
    let fixture = Fixture::new(&[]);
    let mut config = fixture.runtime.config().clone();
    config.max_connections = 0;
    assert_eq!(
        Runtime::start(config).unwrap_err().code,
        RuntimeErrorCode::InvalidConfiguration
    );
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn stdio_handles_many_fragmented_requests_errors_large_stream_and_shutdown() {
    let large = vec![b'x'; 1024 * 1024];
    let fixture = Fixture::new(&[("large.txt", &large)]);
    let record = fixture.record("large.txt");
    let operations = [
        RequestOperation::Hello,
        RequestOperation::Capabilities,
        RequestOperation::Create {
            relative_path: "../escape.txt".into(),
            content: b"bad".to_vec(),
            mkdir_parents: false,
        },
        RequestOperation::Read {
            file_id: record.id,
            expected_hash: record.content_hash,
            shape: ReadShape::Full,
        },
        RequestOperation::RuntimeShutdown,
    ];
    let input = operations
        .into_iter()
        .map(request)
        .flat_map(|request| {
            encode_request(&request, fixture.runtime.config().protocol_limits).unwrap()
        })
        .collect::<Vec<_>>();
    let mut fragmented = FragmentedReader::new(input, 3);
    let mut output = FragmentedWriter::new(7);
    serve_stdio_streams(&fixture.runtime, &mut fragmented, &mut output).unwrap();
    let responses = decode_responses(&output.bytes, fixture.runtime.config().protocol_limits);
    assert_eq!(responses.len(), 5);
    assert!(matches!(responses[0].outcome, ResponseOutcome::Success(_)));
    assert!(matches!(responses[1].outcome, ResponseOutcome::Success(_)));
    assert_eq!(
        failure_code(&responses[2]),
        ProtocolErrorCode::FilesystemSecurityFailure
    );
    let ResponseOutcome::Success(ResponseResult::Read(read)) = &responses[3].outcome else {
        panic!("expected streamed read");
    };
    assert_eq!(read.bytes, large);
    assert!(matches!(
        responses[4].outcome,
        ResponseOutcome::Success(ResponseResult::Ack)
    ));
    assert_eq!(fixture.runtime.state(), RuntimeState::Stopped);
    assert!(
        !fixture
            .temporary
            .path()
            .parent()
            .unwrap()
            .join("escape.txt")
            .exists()
    );
}

#[test]
fn malformed_truncated_and_oversized_stdio_connections_do_not_kill_runtime() {
    let fixture = Fixture::new(&[]);
    let valid = encode_request(
        &request(RequestOperation::Hello),
        fixture.runtime.config().protocol_limits,
    )
    .unwrap();
    let mut corrupt = valid.clone();
    corrupt[20] ^= 0xff;
    assert_eq!(
        serve_stdio_streams(&fixture.runtime, &mut corrupt.as_slice(), &mut Vec::new())
            .unwrap_err()
            .code,
        RuntimeErrorCode::ProtocolFailure
    );
    assert_eq!(fixture.runtime.state(), RuntimeState::Ready);
    let mut partial = &valid[..valid.len() - 1];
    assert_eq!(
        serve_stdio_streams(&fixture.runtime, &mut partial, &mut Vec::new())
            .unwrap_err()
            .code,
        RuntimeErrorCode::ProtocolFailure
    );
    let mut oversized = Vec::from(b"ZXWP".as_slice());
    oversized.extend_from_slice(&1_u16.to_le_bytes());
    oversized.extend_from_slice(&0_u16.to_le_bytes());
    oversized.extend_from_slice(&[1, 0, 0, 0]);
    oversized.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        serve_stdio_streams(&fixture.runtime, &mut oversized.as_slice(), &mut Vec::new())
            .unwrap_err()
            .code,
        RuntimeErrorCode::ProtocolFailure
    );
    let mut output = Vec::new();
    serve_stdio_streams(&fixture.runtime, &mut valid.as_slice(), &mut output).unwrap();
    assert_eq!(
        decode_responses(&output, fixture.runtime.config().protocol_limits).len(),
        1
    );
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn generated_fragment_boundaries_and_arbitrary_inputs_never_panic() {
    let fixture = Fixture::new(&[]);
    let frame = encode_request(
        &request(RequestOperation::Capabilities),
        fixture.runtime.config().protocol_limits,
    )
    .unwrap();
    for size in 1..=frame.len() {
        let mut reader = FragmentedReader::new(frame.clone(), size);
        let mut output = Vec::new();
        serve_stdio_streams(&fixture.runtime, &mut reader, &mut output).unwrap();
        assert_eq!(
            decode_responses(&output, fixture.runtime.config().protocol_limits).len(),
            1
        );
    }
    let mut seed = 0x1020_3040_5060_7080_u64;
    for length in 1..=256 {
        let mut bytes = vec![0_u8; length];
        for byte in &mut bytes {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            *byte = seed.to_le_bytes()[3];
        }
        let _ = serve_stdio_streams(&fixture.runtime, &mut bytes.as_slice(), &mut Vec::new());
        assert_eq!(fixture.runtime.state(), RuntimeState::Ready);
    }
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn direct_concurrent_reads_searches_and_edits_preserve_engine_locking() {
    let fixture = Fixture::new(&[("a.txt", b"target aaa"), ("b.txt", b"target bbb")]);
    let runtime = Arc::new(fixture.runtime.clone());
    let a = fixture.record("a.txt");
    let b = fixture.record("b.txt");
    let barrier = Arc::new(Barrier::new(6));
    let mut workers = Vec::new();
    for (operation, may_observe_concurrent_edit) in [
        (
            RequestOperation::Search(SearchRequest::exact("target")),
            true,
        ),
        (
            RequestOperation::Read {
                file_id: a.id,
                expected_hash: a.content_hash,
                shape: ReadShape::Full,
            },
            true,
        ),
        (
            RequestOperation::Read {
                file_id: b.id,
                expected_hash: b.content_hash,
                shape: ReadShape::Bytes { start: 0, end: 6 },
            },
            true,
        ),
        (edit(a.id, a.content_hash, 7, 10, b"AAA"), false),
        (edit(b.id, b.content_hash, 7, 10, b"BBB"), false),
    ] {
        let runtime = Arc::clone(&runtime);
        let barrier = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            barrier.wait();
            (
                runtime.execute(request(operation)).unwrap(),
                may_observe_concurrent_edit,
            )
        }));
    }
    barrier.wait();
    for worker in workers {
        let (response, may_observe_concurrent_edit) = worker.join().unwrap();
        assert_concurrent_response(&response, may_observe_concurrent_edit);
    }
    assert_eq!(
        fs::read(fixture.temporary.path().join("a.txt")).unwrap(),
        b"target AAA"
    );
    assert_eq!(
        fs::read(fixture.temporary.path().join("b.txt")).unwrap(),
        b"target BBB"
    );

    assert_same_file_concurrency(&runtime, &fixture);
    runtime.shutdown().unwrap();
}

fn assert_same_file_concurrency(runtime: &Arc<Runtime>, fixture: &Fixture) {
    let current = fixture.record("a.txt");
    let barrier = Arc::new(Barrier::new(3));
    let mut same_file = Vec::new();
    for replacement in [b'1', b'2'] {
        let runtime = Arc::clone(runtime);
        let barrier = Arc::clone(&barrier);
        same_file.push(thread::spawn(move || {
            barrier.wait();
            runtime
                .execute(request(edit(
                    current.id,
                    current.content_hash,
                    7,
                    10,
                    &[replacement; 3],
                )))
                .unwrap()
        }));
    }
    barrier.wait();
    let results = same_file
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        results
            .iter()
            .filter(|response| matches!(response.outcome, ResponseOutcome::Success(_)))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|response| {
                matches!(
                    failure_code(response),
                    ProtocolErrorCode::StaleFile
                        | ProtocolErrorCode::StaleIndex
                        | ProtocolErrorCode::EditConflict
                )
            })
            .count(),
        1
    );
}

#[test]
fn concurrent_transactions_on_different_files_succeed() {
    let fixture = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb")]);
    let runtime = Arc::new(fixture.runtime.clone());
    let records = [fixture.record("a.txt"), fixture.record("b.txt")];
    let barrier = Arc::new(Barrier::new(3));
    let workers = records.map(|record| {
        let runtime = Arc::clone(&runtime);
        let barrier = Arc::clone(&barrier);
        thread::spawn(move || {
            barrier.wait();
            runtime
                .execute(request(RequestOperation::Transaction {
                    operations: vec![TransactionOperation::Edit {
                        file_id: record.id,
                        expected_hash: record.content_hash,
                        edits: vec![ByteEdit {
                            start_byte: 0,
                            end_byte: 1,
                            replacement: b"X".to_vec(),
                        }],
                    }],
                }))
                .unwrap()
        })
    });
    barrier.wait();
    let responses = workers.map(|worker| worker.join().unwrap());
    assert!(
        responses
            .iter()
            .any(|response| matches!(response.outcome, ResponseOutcome::Success(_)))
    );
    assert!(responses.iter().all(|response| {
        matches!(response.outcome, ResponseOutcome::Success(_))
            || matches!(
                failure_code(response),
                ProtocolErrorCode::StaleFile
                    | ProtocolErrorCode::StaleIndex
                    | ProtocolErrorCode::EditConflict
                    | ProtocolErrorCode::TransactionFailure
            )
    }));
    runtime.shutdown().unwrap();
}

#[test]
fn shutdown_waits_for_an_in_flight_search_and_rejects_new_work() {
    let content = vec![b'a'; 4 * 1024 * 1024];
    let files = (0..12)
        .map(|number| (format!("src/{number}.txt"), content.clone()))
        .collect::<Vec<_>>();
    let borrowed = files
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect::<Vec<_>>();
    let fixture = Fixture::new(&borrowed);
    let runtime = fixture.runtime.clone();
    let worker_runtime = runtime.clone();
    let worker = thread::spawn(move || {
        worker_runtime.execute(request(RequestOperation::Search(SearchRequest::exact("z"))))
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while runtime.metrics().in_flight == 0 {
        assert!(Instant::now() < deadline, "search never entered runtime");
        thread::yield_now();
    }
    runtime.shutdown().unwrap();
    assert!(worker.join().unwrap().is_ok());
    assert_eq!(runtime.state(), RuntimeState::Stopped);
    assert_eq!(
        runtime
            .execute(request(RequestOperation::Hello))
            .unwrap_err()
            .code,
        RuntimeErrorCode::InvalidStateTransition
    );
}

#[test]
fn execute_with_deadline_cancels_expired_requests_and_stays_ready() {
    let fixture = Fixture::new(&[("src/main.rs", b"fn main() {}\n")]);

    // An already-expired budget fails closed with a structured cancellation.
    let response = fixture
        .runtime
        .execute_with_deadline(
            request(RequestOperation::Search(SearchRequest::exact("main"))),
            zx_types::Deadline::after(Duration::ZERO),
        )
        .unwrap();
    assert_eq!(failure_code(&response), ProtocolErrorCode::Canceled);

    // Cancellation consumes no runtime state: the request equivalent stays
    // Ready, metrics record the failure, and the next request succeeds.
    let metrics = fixture.runtime.metrics();
    assert_eq!(metrics.requests_failed, 1);
    assert_eq!(metrics.requests_completed, 1);
    assert_eq!(fixture.runtime.health(), RuntimeHealth::Ready);

    let follow_up = fixture
        .runtime
        .execute_with_deadline(
            request(RequestOperation::Search(SearchRequest::exact("main"))),
            zx_types::Deadline::after(Duration::from_secs(5)),
        )
        .unwrap();
    assert!(matches!(follow_up.outcome, ResponseOutcome::Success(_)));
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn ipc_auth_requests_concurrent_clients_disconnect_reconnect_and_shutdown() {
    let fixture = Fixture::new(&[("a.txt", b"safe")]);
    let endpoint = endpoint(&fixture.temporary);
    let token = fixture.runtime.config().ipc_token;
    let limits = fixture.runtime.config().protocol_limits;
    let server_runtime = fixture.runtime.clone();
    let server_endpoint = endpoint.clone();
    let server = thread::spawn(move || serve_ipc(&server_runtime, &server_endpoint));

    assert_eq!(
        connect_retry(&endpoint, AuthorizationToken::from_bytes([0; 32]), limits)
            .unwrap_err()
            .code,
        RuntimeErrorCode::AuthenticationFailed
    );
    let mut malformed = raw_connect(&endpoint);
    malformed.write_all(b"truncated ZXWP").unwrap();
    drop(malformed);
    thread::sleep(Duration::from_millis(25));
    let mut client = connect_retry(&endpoint, token, limits).unwrap();
    assert!(matches!(
        client.request(RequestOperation::Hello).unwrap().outcome,
        ResponseOutcome::Success(_)
    ));
    let traversal = client
        .request(RequestOperation::Create {
            relative_path: "../outside.txt".into(),
            content: b"bad".to_vec(),
            mkdir_parents: false,
        })
        .unwrap();
    assert_eq!(
        failure_code(&traversal),
        ProtocolErrorCode::FilesystemSecurityFailure
    );
    drop(client);

    let mut clients = Vec::new();
    for _ in 0..4 {
        let endpoint = endpoint.clone();
        clients.push(thread::spawn(move || {
            let mut client = connect_retry(&endpoint, token, limits).unwrap();
            client.request(RequestOperation::Capabilities).unwrap()
        }));
    }
    for client in clients {
        assert!(matches!(
            client.join().unwrap().outcome,
            ResponseOutcome::Success(_)
        ));
    }
    let mut reconnected = connect_retry(&endpoint, token, limits).unwrap();
    assert!(matches!(
        reconnected.shutdown().unwrap().outcome,
        ResponseOutcome::Success(ResponseResult::Ack)
    ));
    assert!(server.join().unwrap().is_ok());
    assert_eq!(fixture.runtime.state(), RuntimeState::Stopped);
    assert!(
        !fixture
            .temporary
            .path()
            .parent()
            .unwrap()
            .join("outside.txt")
            .exists()
    );
}

#[test]
fn ipc_disconnect_after_mutation_request_does_not_cancel_safe_commit() {
    let fixture = Fixture::new(&[("a.txt", b"abc")]);
    let endpoint = endpoint(&fixture.temporary);
    let token = fixture.runtime.config().ipc_token;
    let limits = fixture.runtime.config().protocol_limits;
    let original = fixture.record("a.txt");
    let server_runtime = fixture.runtime.clone();
    let server_endpoint = endpoint.clone();
    let server = thread::spawn(move || serve_ipc(&server_runtime, &server_endpoint));
    let mut client = connect_retry(&endpoint, token, limits).unwrap();
    client
        .send_without_waiting(edit(original.id, original.content_hash, 0, 1, b"A"))
        .unwrap();
    drop(client);
    let target = fixture.temporary.path().join("a.txt");
    let deadline = Instant::now() + Duration::from_secs(5);

    loop {
        match fs::read(&target) {
            Ok(contents) if contents == b"Abc" => break,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let retained_original = fs::read_dir(fixture.temporary.path())
                    .unwrap()
                    .filter_map(std::result::Result::ok)
                    .any(|entry| {
                        entry
                            .file_name()
                            .to_string_lossy()
                            .starts_with(".zx-recovery-")
                    });

                assert!(
                    retained_original,
                    "target disappeared without a visible ZX recovery entry"
                );
            }
            Err(error) => {
                panic!("could not read target while awaiting safe commit: {error}")
            }
        }

        assert!(
            Instant::now() < deadline,
            "edit did not reach a safe commit"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let mut client = connect_retry(&endpoint, token, limits).unwrap();
    client.shutdown().unwrap();
    assert!(server.join().unwrap().is_ok());
}

fn request(operation: RequestOperation) -> ProtocolRequest {
    ProtocolRequest {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        operation,
    }
}

fn edit(
    file_id: FileId,
    hash: ContentHash,
    start: u64,
    end: u64,
    replacement: &[u8],
) -> RequestOperation {
    RequestOperation::Edit {
        operations: vec![EditOperation {
            file_id,
            expected_content_hash: hash,
            start_byte: start,
            end_byte: end,
            replacement: replacement.to_vec(),
            replace_file: false,
        }],
    }
}

fn failure_code(response: &ProtocolResponse) -> ProtocolErrorCode {
    match &response.outcome {
        ResponseOutcome::Failure(error) => error.code,
        ResponseOutcome::Success(_) => ProtocolErrorCode::InternalEngineFailure,
    }
}

fn decode_responses(bytes: &[u8], limits: zx_protocol::ProtocolLimits) -> Vec<ProtocolResponse> {
    let frames = FrameDecoder::new(limits).push(bytes).unwrap();
    let mut assembler = ResponseAssembler::new(limits);
    let mut responses = Vec::new();
    for frame in frames {
        if let Some(response) = assembler.accept(frame).unwrap() {
            responses.push(response);
        }
    }
    responses
}

fn endpoint(temporary: &TempDir) -> IpcEndpoint {
    #[cfg(windows)]
    let _ = temporary;
    #[cfg(windows)]
    let value = format!("zx-runtime-test-{}", RequestId::new());
    #[cfg(unix)]
    let value = temporary.path().join("ipc").join("runtime.sock");
    IpcEndpoint::new(value).unwrap()
}

fn connect_retry(
    endpoint: &IpcEndpoint,
    token: AuthorizationToken,
    limits: zx_protocol::ProtocolLimits,
) -> Result<IpcClient, zx_runtime::RuntimeError> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match IpcClient::connect(endpoint, token, limits) {
            Ok(client) => return Ok(client),
            Err(error)
                if error.code == RuntimeErrorCode::TransportFailure
                    && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

fn raw_connect(endpoint: &IpcEndpoint) -> Stream {
    fn name(endpoint: &IpcEndpoint) -> Name<'_> {
        #[cfg(windows)]
        {
            endpoint
                .as_path()
                .as_os_str()
                .to_ns_name::<GenericNamespaced>()
                .unwrap()
        }
        #[cfg(unix)]
        {
            endpoint
                .as_path()
                .as_os_str()
                .to_fs_name::<GenericFilePath>()
                .unwrap()
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match Stream::connect(name(endpoint)) {
            Ok(stream) => return stream,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Err(error) => panic!("raw IPC connection failed: {error}"),
        }
    }
}

struct FragmentedReader {
    bytes: Vec<u8>,
    position: usize,
    maximum: usize,
}

impl FragmentedReader {
    fn new(bytes: Vec<u8>, maximum: usize) -> Self {
        Self {
            bytes,
            position: 0,
            maximum,
        }
    }
}

impl Read for FragmentedReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.position == self.bytes.len() {
            return Ok(0);
        }
        let count = output
            .len()
            .min(self.maximum)
            .min(self.bytes.len() - self.position);
        output[..count].copy_from_slice(&self.bytes[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

struct FragmentedWriter {
    bytes: Vec<u8>,
    maximum: usize,
}

impl FragmentedWriter {
    const fn new(maximum: usize) -> Self {
        Self {
            bytes: Vec::new(),
            maximum,
        }
    }
}

impl Write for FragmentedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len().min(self.maximum);
        self.bytes.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
