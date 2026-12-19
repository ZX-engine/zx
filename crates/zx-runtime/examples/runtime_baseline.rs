use std::{
    env, fs,
    hint::black_box,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use zx_core::ZXEngine;
use zx_protocol::{
    PROTOCOL_VERSION, ProtocolLimits, ProtocolRequest, RequestOperation, encode_request,
    encode_response_frames,
};
use zx_runtime::{
    AuthorizationToken, IpcClient, IpcEndpoint, Runtime, RuntimeConfig, serve_ipc, serve_stdio,
};
use zx_types::RequestId;

fn main() {
    let arguments = env::args().collect::<Vec<_>>();
    if arguments
        .get(1)
        .is_some_and(|value| value == "--child-stdio")
    {
        child_stdio(Path::new(arguments.get(2).unwrap()));
        return;
    }
    if arguments.get(1).is_some_and(|value| value == "--child-ipc") {
        child_ipc(
            Path::new(arguments.get(2).unwrap()),
            PathBuf::from(arguments.get(3).unwrap()),
        );
        return;
    }
    baseline();
}

fn baseline() {
    let temporary = fixture();
    let workspace = temporary.path();
    let limits = ProtocolLimits::default();

    let (cold_total, ()) = measured(|| {
        for _ in 0..3 {
            let runtime = Runtime::start(quiet_config(workspace)).unwrap();
            black_box(runtime.execute(request(RequestOperation::Hello)).unwrap());
            runtime.shutdown().unwrap();
        }
    });
    println!(
        "cold start + one request + shutdown: samples=3 total_ms={:.3} average_ms={:.3}",
        millis(cold_total),
        millis(cold_total) / 3.0
    );

    let (startup, runtime) = measured(|| Runtime::start(quiet_config(workspace)).unwrap());
    let (first, first_response) =
        measured(|| runtime.execute(request(RequestOperation::Hello)).unwrap());
    let (repeated, responses) = measured(|| {
        (0..100)
            .map(|_| {
                runtime
                    .execute(request(RequestOperation::Capabilities))
                    .unwrap()
            })
            .collect::<Vec<_>>()
    });
    let request_bytes = encode_request(&request(RequestOperation::Capabilities), limits)
        .unwrap()
        .len();
    let response_bytes = encode_response_frames(&responses[0], limits)
        .unwrap()
        .iter()
        .map(Vec::len)
        .sum::<usize>();
    black_box(first_response);
    println!(
        "persistent runtime: startup_ms={:.3} first_request_us={:.3} requests=100 total_ms={:.3} average_us={:.3} throughput_per_s={:.0}",
        millis(startup),
        micros(first),
        millis(repeated),
        micros(repeated) / 100.0,
        100.0 / repeated.as_secs_f64()
    );
    println!(
        "protocol: request_bytes={request_bytes} response_bytes={response_bytes} total_100_bytes={}",
        (request_bytes + response_bytes) * 100
    );
    println!(
        "persistent state: indexed_files={} working_set_bytes={}",
        runtime.index().snapshot().files().count(),
        working_set_bytes().map_or_else(|| "unavailable".into(), |value| value.to_string())
    );
    runtime.shutdown().unwrap();

    let stdio = benchmark_stdio(workspace, limits);
    let ipc = benchmark_ipc(workspace, limits, temporary.path());
    println!(
        "stdio transport: requests=100 end_to_end_ms={:.3} throughput_per_s={:.0}",
        millis(stdio),
        100.0 / stdio.as_secs_f64()
    );
    println!(
        "local IPC transport: requests=100 steady_state_ms={:.3} throughput_per_s={:.0}",
        millis(ipc),
        100.0 / ipc.as_secs_f64()
    );

    let sample = request(RequestOperation::Hello);
    let (serialization, ()) = measured(|| {
        for _ in 0..10_000 {
            black_box(encode_request(black_box(&sample), limits).unwrap());
        }
    });
    println!(
        "serialization only: iterations=10000 total_ms={:.3} average_ns={:.0}",
        millis(serialization),
        micros(serialization) * 1_000.0 / 10_000.0
    );
}

fn benchmark_stdio(workspace: &Path, limits: ProtocolLimits) -> Duration {
    let executable = env::current_exe().unwrap();
    let mut child = Command::new(executable)
        .arg("--child-stdio")
        .arg(workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    input
        .write_all(&encode_request(&request(RequestOperation::Hello), limits).unwrap())
        .unwrap();
    input.flush().unwrap();
    black_box(read_one_frame(&mut output));

    let mut bytes = Vec::new();
    for _ in 0..100 {
        bytes.extend_from_slice(
            &encode_request(&request(RequestOperation::Capabilities), limits).unwrap(),
        );
    }
    let started = Instant::now();
    input.write_all(&bytes).unwrap();
    input.flush().unwrap();
    for _ in 0..100 {
        black_box(read_one_frame(&mut output));
    }
    let elapsed = started.elapsed();
    input
        .write_all(&encode_request(&request(RequestOperation::RuntimeShutdown), limits).unwrap())
        .unwrap();
    input.flush().unwrap();
    black_box(read_one_frame(&mut output));
    drop(input);
    assert!(child.wait().unwrap().success());
    elapsed
}

fn read_one_frame(reader: &mut impl Read) -> Vec<u8> {
    const HEADER_BYTES: usize = 16;
    const CHECKSUM_BYTES: usize = 16;
    let mut header = [0_u8; HEADER_BYTES];
    reader.read_exact(&mut header).unwrap();
    assert_eq!(&header[..4], b"ZXWP");
    let payload_bytes = u32::from_le_bytes(header[12..16].try_into().unwrap());
    let remainder_len = usize::try_from(payload_bytes).unwrap() + CHECKSUM_BYTES;
    let mut frame = Vec::with_capacity(HEADER_BYTES + remainder_len);
    frame.extend_from_slice(&header);
    frame.resize(HEADER_BYTES + remainder_len, 0);
    reader.read_exact(&mut frame[HEADER_BYTES..]).unwrap();
    frame
}

fn benchmark_ipc(workspace: &Path, limits: ProtocolLimits, temporary: &Path) -> Duration {
    let executable = env::current_exe().unwrap();
    let endpoint = endpoint(temporary);
    let token = AuthorizationToken::generate();
    let mut child = Command::new(executable)
        .arg("--child-ipc")
        .arg(workspace)
        .arg(endpoint.as_path())
        .env("ZX_RUNTIME_BENCH_TOKEN", token.to_hex())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut client = loop {
        match IpcClient::connect(&endpoint, token, limits) {
            Ok(client) => break client,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Err(error) => panic!("IPC benchmark child did not start: {error}"),
        }
    };
    let started = Instant::now();
    for _ in 0..100 {
        black_box(client.request(RequestOperation::Capabilities).unwrap());
    }
    let elapsed = started.elapsed();
    client.shutdown().unwrap();
    assert!(child.wait().unwrap().success());
    elapsed
}

fn child_stdio(workspace: &Path) {
    let runtime = Runtime::start(quiet_config(workspace)).unwrap();
    serve_stdio(&runtime).unwrap();
}

fn child_ipc(workspace: &Path, endpoint: PathBuf) {
    let mut config = quiet_config(workspace);
    config.ipc_token =
        AuthorizationToken::from_hex(&env::var("ZX_RUNTIME_BENCH_TOKEN").expect("benchmark token"))
            .unwrap();
    let runtime = Runtime::start(config).unwrap();
    serve_ipc(&runtime, &IpcEndpoint::new(endpoint).unwrap()).unwrap();
}

fn fixture() -> TempDir {
    let temporary = tempfile::tempdir().unwrap();
    fs::write(
        temporary.path().join("Cargo.toml"),
        "[package]\nname='runtime-benchmark'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::create_dir(temporary.path().join("src")).unwrap();
    for number in 0..500 {
        fs::write(
            temporary
                .path()
                .join("src")
                .join(format!("file-{number:04}.rs")),
            format!("pub fn item_{number}() {{}}\n"),
        )
        .unwrap();
    }
    let engine = ZXEngine::default();
    let session = engine.init_workspace(temporary.path()).unwrap();
    session.scan_index().unwrap();
    engine.shutdown();
    temporary
}

fn quiet_config(workspace: &Path) -> RuntimeConfig {
    let mut config = RuntimeConfig::new(workspace);
    config.diagnostic_logging = false;
    config
}

fn request(operation: RequestOperation) -> ProtocolRequest {
    ProtocolRequest {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        operation,
    }
}

fn endpoint(temporary: &Path) -> IpcEndpoint {
    #[cfg(windows)]
    let value = {
        let _ = temporary;
        format!("zx-runtime-benchmark-{}", RequestId::new())
    };
    #[cfg(unix)]
    let value = temporary.join("ipc").join("benchmark.sock");
    IpcEndpoint::new(value).unwrap()
}

fn measured<T>(operation: impl FnOnce() -> T) -> (Duration, T) {
    let started = Instant::now();
    let value = operation();
    (started.elapsed(), value)
}

fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

fn micros(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000_000.0
}

#[cfg(windows)]
fn working_set_bytes() -> Option<u64> {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!("(Get-Process -Id {}).WorkingSet64", std::process::id()),
        ])
        .output()
        .ok()?;
    String::from_utf8(output.stdout).ok()?.trim().parse().ok()
}

#[cfg(target_os = "linux")]
fn working_set_bytes() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let kibibytes = status
        .lines()
        .find(|line| line.starts_with("VmRSS:"))?
        .split_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()?;
    kibibytes.checked_mul(1024)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn working_set_bytes() -> Option<u64> {
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    output.status.success().then(|| {
        String::from_utf8(output.stdout)
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?
            .checked_mul(1024)
    })?
}
