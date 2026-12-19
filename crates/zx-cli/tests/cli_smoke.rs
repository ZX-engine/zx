use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
use zx_runtime::{AuthorizationToken, IpcEndpoint};
#[cfg(windows)]
use zx_types::RequestId;

#[test]
fn init_targets_requested_child_without_initializing_ancestor_project() {
    let fixture = tempfile::tempdir().unwrap();
    fs::write(fixture.path().join("Cargo.toml"), "[workspace]\n").unwrap();
    let child = fixture.path().join("child");
    fs::create_dir(&child).unwrap();
    run(env!("CARGO_BIN_EXE_zx"), &["init", child.to_str().unwrap()]);
    assert!(child.join(".zx").is_dir());
    assert!(!fixture.path().join(".zx").exists());
}

#[test]
fn integrated_zx_mcp_engine_serves_project_tool_without_external_adapter() {
    let fixture = tempfile::tempdir().unwrap();
    fs::write(
        fixture.path().join("Cargo.toml"),
        "[package]\nname='mcp-smoke'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::write(fixture.path().join("main.rs"), "fn main() {}\n").unwrap();

    let binary = env!("CARGO_BIN_EXE_zx");
    run(binary, &["init", fixture.path().to_str().unwrap()]);

    let mut child = Command::new(binary)
        .args([
            "mcp-engine",
            "--workspace",
            fixture.path().to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18","capabilities":{{}},"clientInfo":{{"name":"zx-cli-smoke","version":"1.0"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"zx","arguments":{{"op":"project"}}}}}}"#
        )
        .unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    let responses = stdout
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    let initialize = responses.iter().find(|value| value["id"] == 1).unwrap();
    assert_eq!(initialize["result"]["serverInfo"]["name"], "zx");
    let tool_call = responses.iter().find(|value| value["id"] == 2).unwrap();
    assert_eq!(tool_call["result"]["isError"], false);
    let content = tool_call["result"]["content"][0]["text"].as_str().unwrap();
    let project: serde_json::Value = serde_json::from_str(content).unwrap();
    assert_eq!(project["ok"], true);
    assert_eq!(project["files"], 2);
}

#[test]
fn adapter_commands_are_available_from_single_zx_executable() {
    let binary = env!("CARGO_BIN_EXE_zx");

    let schema = run(binary, &["schema"]);
    let schema: serde_json::Value = serde_json::from_str(&schema).unwrap();
    assert_eq!(schema["name"], "zx");

    let help = run(binary, &["help"]);
    for command in ["schema", "mcp", "mailbox", "bridge", "stdio", "ipc", "help"] {
        assert!(
            help.contains(command),
            "missing command {command} from help: {help}"
        );
    }

    let forwarded_help = run(binary, &["help", "mcp"]);
    assert!(
        (forwarded_help.contains("Usage: zx mcp") || forwarded_help.contains("Usage: zx.exe mcp")),
        "unexpected forwarded MCP help: {forwarded_help}"
    );

    // Every transport command must be reachable through the unified help path,
    // not only directly via its subcommand parser.
    for command in ["schema", "mcp", "mailbox", "bridge", "stdio", "ipc"] {
        let output = run(binary, &["help", command]);
        assert!(
            (output.contains(&format!("Usage: zx {command}"))
                || output.contains(&format!("Usage: zx.exe {command}"))),
            "unexpected help output for {command}: {output}"
        );
    }

    for args in [
        &["mailbox", "--help"][..],
        &["bridge", "--help"][..],
        &["stdio", "--help"][..],
        &["ipc", "--help"][..],
        &["mcp", "--help"][..],
    ] {
        let output = run(binary, args);
        assert!(
            output.contains("Usage: zx"),
            "unexpected help output: {output}"
        );
    }
}

#[test]
fn foundation_commands_work_in_temporary_workspace() {
    let fixture = tempfile::tempdir().unwrap();
    fs::create_dir(fixture.path().join("src")).unwrap();
    fs::write(
        fixture.path().join("Cargo.toml"),
        "[package]\nname='smoke'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::write(fixture.path().join("src/main.rs"), "fn main() {}\n").unwrap();
    let binary = env!("CARGO_BIN_EXE_zx");

    run(binary, &["--version"]);
    run(binary, &["info", fixture.path().to_str().unwrap()]);
    run(binary, &["status", fixture.path().to_str().unwrap()]);
    run(binary, &["doctor", fixture.path().to_str().unwrap()]);
    let first = run(binary, &["init", fixture.path().to_str().unwrap()]);
    let second = run(binary, &["init", fixture.path().to_str().unwrap()]);
    assert_eq!(
        identity_line(&first, "project id:"),
        identity_line(&second, "project id:")
    );
    assert_eq!(
        identity_line(&first, "workspace id:"),
        identity_line(&second, "workspace id:")
    );
    let status = run(binary, &["status", fixture.path().to_str().unwrap()]);
    assert!(status.contains("metadata: valid"));
    let indexed = run(
        binary,
        &["index", "--path", fixture.path().to_str().unwrap()],
    );
    assert!(indexed.contains("files: 2"));
    let index_status = run(
        binary,
        &["index", "status", fixture.path().to_str().unwrap()],
    );
    assert!(index_status.contains("ready (generation 1, 2 files)"));
    let rebuilt = run(
        binary,
        &["index", "rebuild", fixture.path().to_str().unwrap()],
    );
    assert!(rebuilt.contains("index generation: 2"));
    let search = run(
        binary,
        &[
            "search",
            "fn main",
            "--workspace",
            fixture.path().to_str().unwrap(),
            "--limit",
            "10",
        ],
    );
    assert!(search.contains("match\t"));
    assert!(search.contains("src/main.rs") || search.contains("src\\main.rs"));
    let read = run(
        binary,
        &[
            "read",
            "src/main.rs",
            "--workspace",
            fixture.path().to_str().unwrap(),
        ],
    );
    assert!(read.contains("kind: Text"));
}

#[test]
fn internal_runtime_spawn_chain_serves_requests_without_stdout_pollution() {
    let fixture = tempfile::tempdir().unwrap();
    fs::write(
        fixture.path().join("Cargo.toml"),
        "[package]\nname='runtime-smoke'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::write(fixture.path().join("main.rs"), "fn main() {}\n").unwrap();
    let binary = env!("CARGO_BIN_EXE_zx");
    run(binary, &["init", fixture.path().to_str().unwrap()]);
    run(
        binary,
        &["index", "--path", fixture.path().to_str().unwrap()],
    );

    // The supported internal runtime spawn chain: the adapter transport runs
    // the runtime as a child of the trusted ZX executable (environment
    // sentinel plus an OS-verified parent image). A direct terminal
    // invocation of the same transport is refused by the rejection test.
    let output = Command::new(binary)
        .args([
            "stdio",
            "--workspace",
            fixture.path().to_str().unwrap(),
            "--zx-binary",
            binary,
            "--json",
            r#"{"op":"project"}"#,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("adapter transport must emit one JSON response");
    assert_eq!(value["ok"], serde_json::Value::Bool(true));

    // Runtime transport diagnostics stay off stdout, and the internal
    // runtime banner or credential flags never leak through the chain.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("ZX runtime ready"));
    assert!(!stderr.contains("ZX runtime ready"));
    assert!(!stdout.contains("--endpoint"));
    assert!(!stdout.contains("--token-file"));

    // An unavailable endpoint fails with a typed adapter error, not a crash.
    let token = AuthorizationToken::generate();
    let token_file = fixture.path().join("runtime.token");
    fs::write(&token_file, token.to_hex()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let endpoint = ipc_endpoint(&fixture);
    let output = Command::new(binary)
        .args([
            "ipc",
            "--endpoint",
            endpoint.as_path().to_str().unwrap(),
            "--token-file",
            token_file.to_str().unwrap(),
            "--json",
            r#"{"op":"project"}"#,
        ])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "connecting to an unavailable endpoint must fail"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim())
        .expect("unavailable endpoint must still emit one JSON error");
    assert_eq!(value["success"], serde_json::Value::Bool(false));
}

#[test]
fn runtime_is_hidden_and_direct_terminal_invocation_is_rejected() {
    let binary = env!("CARGO_BIN_EXE_zx");
    let help = Command::new(binary).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(
        !help
            .lines()
            .any(|line| line.trim_start().starts_with("runtime")),
        "runtime must not be advertised as a terminal command:\n{help}"
    );

    let fixture = tempfile::tempdir().unwrap();
    for arguments in [
        vec!["runtime"],
        vec![
            "runtime",
            "stdio",
            "--workspace",
            fixture.path().to_str().unwrap(),
        ],
        vec!["runtime", "--help"],
        vec!["help", "runtime"],
    ] {
        // The adapter's environment sentinel must not become a bypass when a
        // terminal user sets it manually, and empty or unexpected values are
        // equally rejected. Only a ZX-spawned child passes the gate.
        for sentinel in [
            None,
            Some("1"),
            Some(""),
            Some("0"),
            Some("true"),
            Some("unexpected"),
        ] {
            let mut invocation = Command::new(binary);
            invocation.args(&arguments);
            if let Some(value) = sentinel {
                invocation.env("ZX_INTERNAL_RUNTIME", value);
            } else {
                invocation.env_remove("ZX_INTERNAL_RUNTIME");
            }
            let direct = invocation.output().unwrap();
            assert!(
                !direct.status.success(),
                "{arguments:?} with sentinel {sentinel:?} must fail"
            );
            assert!(
                direct.stdout.is_empty(),
                "runtime must not start or emit frames for {arguments:?} with sentinel {sentinel:?}"
            );
            let stderr = String::from_utf8_lossy(&direct.stderr);
            assert!(
                stderr.contains("internal MCP transport"),
                "unexpected error for {arguments:?} with sentinel {sentinel:?}: {stderr}"
            );
            assert!(!stderr.contains("ZX runtime ready"));
            assert!(!stderr.contains("--endpoint"));
            assert!(!stderr.contains("--token-file"));
        }
    }
}

#[test]
fn index_status_corruption_is_a_nonzero_failure() {
    let fixture = tempfile::tempdir().unwrap();
    fs::write(fixture.path().join("a.txt"), "alpha beta\n").unwrap();
    let binary = env!("CARGO_BIN_EXE_zx");
    run(binary, &["init", fixture.path().to_str().unwrap()]);
    run(
        binary,
        &["index", "rebuild", fixture.path().to_str().unwrap()],
    );
    let index_directory = fixture.path().join(".zx").join("index");
    let newest = fs::read_dir(&index_directory)
        .unwrap()
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "zxi"))
        .max()
        .unwrap();
    fs::write(&newest, [0_u8, 1, 2, 3, 4, 5]).unwrap();
    let output = Command::new(binary)
        .args(["index", "status", fixture.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success(), "corrupt index must not exit 0");
    assert!(String::from_utf8_lossy(&output.stdout).contains("corrupt"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("corrupt"));
}

#[test]
fn missing_file_is_target_not_found_not_disappeared() {
    let fixture = tempfile::tempdir().unwrap();
    let binary = env!("CARGO_BIN_EXE_zx");
    run(binary, &["init", fixture.path().to_str().unwrap()]);
    let output = Command::new(binary)
        .args([
            "read",
            "nope.txt",
            "--workspace",
            fixture.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("TargetNotFound"), "unexpected: {stderr}");
    assert!(!stderr.contains("FileDisappeared"));
}

#[test]
fn index_help_matches_the_supported_path_syntax() {
    let binary = env!("CARGO_BIN_EXE_zx");
    let output = Command::new(binary)
        .args(["index", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--path"));
    assert!(help.contains("zx index --path ."));
    assert!(help.contains("zx index rebuild ."));
}

fn run(binary: &str, arguments: &[&str]) -> String {
    let output = Command::new(binary).args(arguments).output().unwrap();
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn identity_line<'a>(output: &'a str, prefix: &str) -> &'a str {
    output
        .lines()
        .find(|line| line.starts_with(prefix))
        .expect("identity line")
}

fn ipc_endpoint(temporary: &tempfile::TempDir) -> IpcEndpoint {
    #[cfg(windows)]
    let _ = temporary;
    #[cfg(windows)]
    let value = format!("zx-cli-runtime-{}", RequestId::new());
    #[cfg(unix)]
    let value = temporary.path().join("ipc").join("runtime.sock");
    IpcEndpoint::new(value).unwrap()
}
