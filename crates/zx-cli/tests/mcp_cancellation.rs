//! End-to-end regression test for MCP cancellation (ZX-002).
//!
//! The test drives the real `zx mcp-engine` over stdio and proves that a
//! cancelled request actually stops the owned Runtime process tree, rather
//! than only suppressing the JSON-RPC response.
//!
//! Liveness comes from the operating system (`zx_process::process_is_running`),
//! never from "does this PID still resolve": a terminated process whose
//! handles are still open still resolves by PID, and treating it as alive
//! reports a false failure.
//!
//! Identity is carried by (PID, creation time) so a reused PID can never be
//! mistaken for the original process.

#![cfg(windows)]

use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

const STOP_BUDGET: Duration = Duration::from_millis(100);
const OVERSHOOT_GRACE: Duration = Duration::from_secs(5);

/// A process identity: a PID is only meaningful together with its creation
/// time, because PIDs are reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    pid: u32,
    creation: Option<u64>,
}

impl Identity {
    /// Captures the identity of a process.
    fn of(pid: u32) -> Self {
        Self {
            pid,
            creation: zx_process::process_creation_time(pid),
        }
    }

    /// True when the original process is no longer running.
    ///
    /// A PID that still resolves may belong to a *different* process, so the
    /// creation time is compared as well.
    fn has_exited(&self) -> bool {
        if !zx_process::process_is_running(self.pid) {
            return true;
        }
        match (self.creation, zx_process::process_creation_time(self.pid)) {
            (Some(before), Some(now)) => before != now,
            _ => false,
        }
    }
}

fn workspace_with_sources(root: &Path, files: usize) {
    let src = root.join("src");
    std::fs::create_dir_all(&src).expect("fixture directory");
    std::fs::write(root.join("Cargo.toml"), "[workspace]\n").expect("fixture manifest");
    for index in 0..files {
        let name = format!("fixture_{index:04}.js");
        let body = format!(
            "function fixture_{index}(value) {{\n  \
                 const marker = 'ZX_CANCEL_FIXTURE_{index}';\n  \
                 let divisor = value ? value : 1;\n  \
                 if (divisor === 0) {{ return marker; }}\n  \
                 return (value + {index}) / divisor;\n}}\n"
        );
        std::fs::write(src.join(name), body).expect("fixture file");
    }
}

struct Session {
    child: Child,
    stdin: ChildStdin,
    responses: std::sync::mpsc::Receiver<Value>,
    stderr_path: PathBuf,
}

impl Session {
    fn start(binary: &Path, workspace: &Path, stderr_path: PathBuf) -> Self {
        let stderr = std::fs::File::create(&stderr_path).expect("stderr capture file");
        let mut child = Command::new(binary)
            .arg("mcp-engine")
            .arg("--workspace")
            .arg(workspace)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("the MCP engine must start");
        let stdin = child.stdin.take().expect("stdin pipe");
        let stdout = child.stdout.take().expect("stdout pipe");

        // Responses are read on a dedicated thread. A blocking read on the
        // main thread can never time out, and "a cancelled request must not
        // receive a response" is exactly the assertion that needs a timeout.
        let (sender, responses) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if let Ok(value) = serde_json::from_str::<Value>(line.trim())
                            && value.get("id").is_some()
                            && sender.send(value).is_err()
                        {
                            return;
                        }
                    }
                }
            }
        });

        Self {
            child,
            stdin,
            responses,
            stderr_path,
        }
    }

    /// The engine's diagnostics, so a failure explains itself.
    fn diagnostics(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    fn send(&mut self, message: &Value) {
        writeln!(self.stdin, "{message}").expect("the request must be written");
        self.stdin.flush().expect("the request must be flushed");
    }

    fn read_response(&self, timeout: Duration) -> Option<Value> {
        self.responses.recv_timeout(timeout).ok()
    }
}

#[test]
// The scenario is deliberately linear: start, dispatch, cancel, observe. Each
// step depends on the previous one, so splitting it would only hide the order.
#[allow(clippy::too_many_lines)]
fn mcp_cancellation_stops_the_owned_runtime_process_tree() {
    let binary: PathBuf = PathBuf::from(env!("CARGO_BIN_EXE_zx"));
    let fixture = tempfile::tempdir().expect("temporary workspace");
    let workspace = fixture.path();
    workspace_with_sources(workspace, 400);

    let init = Command::new(&binary)
        .arg("init")
        .arg(workspace)
        .output()
        .expect("zx init must run");
    assert!(
        init.status.success(),
        "zx init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let index = Command::new(&binary)
        .arg("index")
        .arg("--path")
        .arg(workspace)
        .output()
        .expect("zx index must run");
    assert!(
        index.status.success(),
        "zx index failed: {}",
        String::from_utf8_lossy(&index.stderr)
    );

    let stderr_path = workspace.join("mcp-stderr.log");
    let mut session = Session::start(&binary, workspace, stderr_path);
    session.send(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "zx-cancel-test", "version": "1"}}
    }));
    assert!(
        session.read_response(Duration::from_mins(1)).is_some(),
        "the MCP engine must answer initialize; diagnostics: {}",
        session.diagnostics()
    );

    // The request under test: a long scan over the fixture workspace.
    session.send(&json!({
        "jsonrpc": "2.0", "id": 4242, "method": "tools/call",
        "params": {"name": "zx", "arguments": {"op": "bugs", "args": {"depth": "exhaustive"}}}
    }));

    // Wait until the internal Runtime child exists. This is a deterministic
    // start barrier: the runtime is only spawned when the request is
    // dispatched.
    let mut runtime_pid = None;
    let deadline = Instant::now() + Duration::from_mins(2);
    while Instant::now() < deadline && runtime_pid.is_none() {
        for child in zx_process::direct_child_process_ids(session.child.id()) {
            if child != session.child.id() {
                runtime_pid = Some(child);
                break;
            }
        }
        if runtime_pid.is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let runtime_pid = runtime_pid.unwrap_or_else(|| {
        panic!(
            "the runtime child must appear; engine diagnostics: {}",
            session.diagnostics()
        )
    });

    // Capture the owned tree before cancelling, then cancel immediately: the
    // request must still be in flight for the cancellation to be meaningful.
    let runtime_identity = Identity::of(runtime_pid);
    let mut owned = vec![runtime_identity];
    for child in zx_process::direct_child_process_ids(runtime_pid) {
        let child_identity = Identity::of(child);
        // Only a process created AFTER its parent belongs to the owned tree.
        // A stale parent link (PID reuse) would attribute an unrelated,
        // long-running system process to the tree; it was never inside the
        // Job Object, so it correctly survives the termination and must not
        // be treated as a survivor.
        if let (Some(parent_started), Some(child_started)) =
            (runtime_identity.creation, child_identity.creation)
            && child_started <= parent_started
        {
            continue;
        }
        owned.push(child_identity);
    }

    let started = Instant::now();
    session.send(&json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": {"requestId": 4242}
    }));

    let deadline = started + STOP_BUDGET + OVERSHOOT_GRACE;
    let mut elapsed = None;
    while Instant::now() < deadline {
        if owned.iter().all(Identity::has_exited) {
            elapsed = Some(started.elapsed());
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let elapsed = elapsed.unwrap_or_else(|| started.elapsed());

    // The cancelled request must not produce a response.
    let response = session.read_response(Duration::from_millis(500));
    assert!(
        !matches!(&response, Some(value) if value["id"] == 4242),
        "a cancelled request must not receive a response"
    );

    // The MCP parent must survive and still serve the next request.
    assert!(
        session.child.try_wait().expect("parent state").is_none(),
        "the MCP parent must survive the cancellation"
    );
    session.send(&json!({
        "jsonrpc": "2.0", "id": 99001, "method": "tools/call",
        "params": {"name": "zx", "arguments": {"op": "project"}}
    }));
    let next = session.read_response(Duration::from_mins(2));
    assert!(
        next.as_ref()
            .is_some_and(|value| value["id"] == 99001 && value.get("result").is_some()),
        "the request after a cancellation must succeed"
    );

    // Every process of the owned tree must be gone.
    for identity in &owned {
        assert!(
            identity.has_exited(),
            "the owned process {} must be stopped after the cancellation",
            identity.pid
        );
    }
    // The tree must stop promptly. This is a regression guard for the
    // mechanism, not the acceptance budget: the 100 ms criterion is measured
    // on the release binary (`zx002_measure.py`, 40 attempts), because an
    // unoptimised test build adds latency that the shipped product does not
    // have. The bound below is loose enough to tolerate a debug build and
    // tight enough to catch a cancellation that stopped working.
    assert!(
        elapsed <= Duration::from_secs(2),
        "the runtime tree must stop promptly, took {elapsed:?}"
    );

    let _ = session.child.kill();
}
