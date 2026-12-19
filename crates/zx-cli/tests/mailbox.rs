use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use zx_core::ZXEngine;
use zx_protocol::ProtocolLimits;
use zx_runtime::{IpcClient, IpcEndpoint, Runtime, RuntimeConfig, RuntimeErrorCode, serve_ipc};
#[cfg(windows)]
use zx_types::RequestId;

#[test]
fn mailbox_bridge_persists_refs_rejects_malformed_and_expires_on_restart() {
    let temporary = tempfile::tempdir().unwrap();
    fs::write(
        temporary.path().join("Cargo.toml"),
        "[package]\nname='mailbox-test'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::write(temporary.path().join("sample.txt"), "old value\n").unwrap();
    let engine = ZXEngine::default();
    let session = engine.init_workspace(temporary.path()).unwrap();
    session.scan_index().unwrap();
    engine.shutdown();

    let runtime = Runtime::start(RuntimeConfig::new(temporary.path())).unwrap();
    let endpoint = endpoint(&temporary);
    let token = runtime.config().ipc_token;
    let limits = runtime.config().protocol_limits;
    let runtime_directory = temporary.path().join(".zx").join("runtime");
    fs::create_dir_all(&runtime_directory).unwrap();
    let token_file = runtime_directory.join("token.txt");
    let mailbox = runtime_directory.join("mailbox");
    fs::write(&token_file, token.to_hex()).unwrap();
    let server_runtime = runtime.clone();
    let server_endpoint = endpoint.clone();
    let server = thread::spawn(move || serve_ipc(&server_runtime, &server_endpoint));
    wait_for_runtime(&endpoint, token, limits);

    let mut bridge = start_bridge(&endpoint, &token_file, &mailbox);
    let malformed = mailbox_call(&mailbox, &token_file, r#"{"op":"search","args":{"q":3}}"#);
    assert!(!malformed.status.success());
    assert_eq!(mailbox_entries(&mailbox), 0);

    let project = call_json(&mailbox, &token_file, r#"{"op":"project"}"#);
    assert!(project["ok"].as_bool().unwrap());
    let search = call_json(
        &mailbox,
        &token_file,
        r#"{"op":"search","args":{"q":"old"}}"#,
    );
    let reference = search["matches"][0]["ref"]
        .as_str()
        .unwrap_or_else(|| panic!("unexpected search response: {search}"));
    assert!(reference.starts_with('M'));
    let read = call_json(
        &mailbox,
        &token_file,
        &format!(r#"{{"op":"read","args":{{"ref":"{reference}","full":true}}}}"#),
    );
    assert!(read["content"].as_str().unwrap().contains("old value"));
    let escape = call_json(
        &mailbox,
        &token_file,
        r#"{"op":"create","args":{"path":"../escape.txt","content":"bad"}}"#,
    );
    assert_eq!(escape["error"], "SECURITY");
    assert!(
        !temporary
            .path()
            .parent()
            .unwrap()
            .join("escape.txt")
            .exists()
    );

    bridge.stop();
    bridge = start_bridge(&endpoint, &token_file, &mailbox);
    let expired = call_json(
        &mailbox,
        &token_file,
        &format!(r#"{{"op":"read","args":{{"ref":"{reference}"}}}}"#),
    );
    assert_eq!(expired["error"], "BAD_REF");

    bridge.stop();
    let mut client = IpcClient::connect(&endpoint, token, limits).unwrap();
    client.shutdown().unwrap();
    assert!(server.join().unwrap().is_ok());
}

struct Bridge(Child);

impl Bridge {
    fn stop(&mut self) {
        let _ = self.0.kill();
        self.0.wait().unwrap();
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_bridge(
    endpoint: &IpcEndpoint,
    token_file: &std::path::Path,
    mailbox: &std::path::Path,
) -> Bridge {
    let child = Command::new(env!("CARGO_BIN_EXE_zx"))
        .args(["bridge", "--endpoint"])
        .arg(endpoint.as_path())
        .arg("--token-file")
        .arg(token_file)
        .arg("--mailbox")
        .arg(mailbox)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut bridge = Bridge(child);
    let stdout = bridge.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout).read_line(&mut line).map(|_| line);
        let _ = sender.send(result);
    });
    let readiness = receiver.recv_timeout(Duration::from_secs(15));
    if readiness.is_err() {
        bridge.stop();
    }
    reader.join().unwrap();
    let line = readiness
        .expect("bridge did not announce readiness")
        .unwrap();
    assert_eq!(line.trim(), r#"{"event":"zx_mailbox_ready"}"#);
    bridge
}

fn mailbox_call(mailbox: &std::path::Path, token_file: &std::path::Path, json: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zx"))
        .arg("mailbox")
        .arg("--mailbox")
        .arg(mailbox)
        .arg("--token-file")
        .arg(token_file)
        .arg("--timeout-ms")
        .arg("5000")
        .arg("--json")
        .arg(json)
        .output()
        .unwrap()
}

fn call_json(mailbox: &std::path::Path, token_file: &std::path::Path, json: &str) -> Value {
    let output = mailbox_call(mailbox, token_file, json);
    assert!(
        output.status.success(),
        "status={}; stderr={}; stdout={}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn mailbox_entries(mailbox: &std::path::Path) -> usize {
    match fs::read_dir(mailbox) {
        Ok(entries) => entries.count(),
        Err(_) => 0,
    }
}

fn wait_for_runtime(
    endpoint: &IpcEndpoint,
    token: zx_runtime::AuthorizationToken,
    limits: ProtocolLimits,
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match IpcClient::connect(endpoint, token, limits) {
            Ok(client) => {
                drop(client);
                return;
            }
            Err(error)
                if error.code == RuntimeErrorCode::TransportFailure
                    && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("runtime did not become ready: {error}"),
        }
    }
}

fn endpoint(temporary: &TempDir) -> IpcEndpoint {
    #[cfg(windows)]
    let _ = temporary;
    #[cfg(windows)]
    let value = format!("zx-ai-mailbox-test-{}", RequestId::new());
    #[cfg(unix)]
    let value = temporary.path().join("ipc").join("runtime.sock");
    IpcEndpoint::new(value).unwrap()
}
