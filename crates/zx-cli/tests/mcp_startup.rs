use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn mcp_lists_tools_before_workspace_runtime_initialization() {
    let missing =
        std::env::temp_dir().join(format!("zx-ai-missing-workspace-{}", std::process::id()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_zx"))
        .args(["mcp", "--workspace"])
        .arg(missing)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            concat!(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n",
                "{\"jsonrpc\":\"2.0\",\"method\":\"exit\"}\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let responses = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[1]["result"]["tools"][0]["name"], "zx");
}

#[test]
fn oversized_mcp_request_is_rejected_by_real_process() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zx"))
        .args(["mcp", "--workspace"])
        .arg(std::env::temp_dir().join("zx-mcp-frame-test-missing-workspace"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(&vec![b' '; 8 * 1024 * 1024 + 1]).unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["error"]["code"], -32600);
}
