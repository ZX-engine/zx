use serde_json::Value;
use std::{fs, path::Path, time::Duration};
use tempfile::TempDir;
use zx_ai::{
    AdapterError, AdapterMetrics, IndexedFile, SessionState, TransportResponse, ZxTransport,
    execute_compact_json, execute_json,
};
use zx_core::{
    SearchFilters, SearchMode, SearchRequest, SearchScope, TransactionOperation, ZXEngine,
};
use zx_protocol::{
    BugSearchBudget, BugSearchDepth, BugSearchRequest, BugSearchScope, FrameDecoder,
    PROTOCOL_VERSION, ProtocolErrorCode, ProtocolRequest, ProtocolResponse, RequestOperation,
    ResponseAssembler, ResponseOutcome, ResponseResult, SemanticMode, encode_request,
};
use zx_runtime::{Runtime, RuntimeConfig, serve_stdio_streams};
use zx_types::RequestId;

#[derive(Debug)]
struct Fixture {
    temporary: TempDir,
    runtime: Runtime,
}

impl Fixture {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        fs::write(
            temporary.path().join("Cargo.toml"),
            "[package]\nname='adapter-fixture'\nversion='0.1.0'\n",
        )
        .unwrap();
        fs::create_dir(temporary.path().join("src")).unwrap();
        fs::write(
            temporary.path().join("src/main.rs"),
            "fn main() { println!(\"old\"); }\n",
        )
        .unwrap();
        fs::write(temporary.path().join("notes.txt"), "alpha beta alpha\n").unwrap();
        let engine = ZXEngine::default();
        let session = engine.init_workspace(temporary.path()).unwrap();
        session.scan_index().unwrap();
        engine.shutdown();
        let mut config = RuntimeConfig::new(temporary.path());
        config.diagnostic_logging = false;
        config.request_timeout = Duration::from_secs(5);
        let runtime = Runtime::start(config).unwrap();
        Self { temporary, runtime }
    }

    /// A fixture whose `src/main.rs` has several lines, so a line-range
    /// (partial) read can be requested.
    fn with_multiline() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        fs::write(
            temporary.path().join("Cargo.toml"),
            "[package]\nname='adapter-fixture'\nversion='0.1.0'\n",
        )
        .unwrap();
        fs::create_dir(temporary.path().join("src")).unwrap();
        fs::write(
            temporary.path().join("src/main.rs"),
            "fn main() {\n    println!(\"alpha\");\n    println!(\"beta\");\n    println!(\"gamma\");\n}\n",
        )
        .unwrap();
        let engine = ZXEngine::default();
        let session = engine.init_workspace(temporary.path()).unwrap();
        session.scan_index().unwrap();
        engine.shutdown();
        let mut config = RuntimeConfig::new(temporary.path());
        config.diagnostic_logging = false;
        config.request_timeout = Duration::from_secs(5);
        let runtime = Runtime::start(config).unwrap();
        Self { temporary, runtime }
    }

    fn transport(&self) -> MemoryZxwpTransport<'_> {
        MemoryZxwpTransport {
            runtime: &self.runtime,
        }
    }
}

#[derive(Debug)]
struct MemoryZxwpTransport<'a> {
    runtime: &'a Runtime,
}

#[derive(Debug)]
struct CountingTransport<'a> {
    inner: MemoryZxwpTransport<'a>,
    calls: usize,
}

impl ZxTransport for CountingTransport<'_> {
    fn request(&mut self, operation: RequestOperation) -> Result<TransportResponse, AdapterError> {
        self.calls += 1;
        self.inner.request(operation)
    }

    fn indexed_files(&self) -> Option<Vec<IndexedFile>> {
        self.inner.indexed_files()
    }
}

#[derive(Debug)]
struct CanceledTransport;

impl ZxTransport for CanceledTransport {
    fn request(&mut self, _operation: RequestOperation) -> Result<TransportResponse, AdapterError> {
        let response = ProtocolResponse {
            version: PROTOCOL_VERSION,
            request_id: zx_types::RequestId::new(),
            outcome: ResponseOutcome::Failure(zx_protocol::ProtocolError::new(
                zx_protocol::ProtocolErrorCode::Canceled,
                "search exceeded its deadline and stopped at a safe checkpoint",
                zx_types::Recoverability::Replan,
            )),
        };
        Ok(TransportResponse {
            response,
            metrics: zx_ai::AdapterMetrics::default(),
        })
    }
}

#[derive(Debug)]
struct RetryableEngineFailureTransport;

impl ZxTransport for RetryableEngineFailureTransport {
    fn request(&mut self, _operation: RequestOperation) -> Result<TransportResponse, AdapterError> {
        let response = ProtocolResponse {
            version: PROTOCOL_VERSION,
            request_id: zx_types::RequestId::new(),
            outcome: ResponseOutcome::Failure(zx_protocol::ProtocolError {
                code: zx_protocol::ProtocolErrorCode::InternalEngineFailure,
                engine_code: Some(zx_types::ErrorCode::WriteFailed),
                recoverability: zx_types::Recoverability::Retry,
                message: "write failed".to_owned(),
            }),
        };
        Ok(TransportResponse {
            response,
            metrics: zx_ai::AdapterMetrics::default(),
        })
    }
}

impl ZxTransport for MemoryZxwpTransport<'_> {
    fn request(&mut self, operation: RequestOperation) -> Result<TransportResponse, AdapterError> {
        let request = ProtocolRequest {
            version: PROTOCOL_VERSION,
            request_id: RequestId::new(),
            operation,
        };
        let limits = self.runtime.config().protocol_limits;
        let input = encode_request(&request, limits)
            .map_err(|error| AdapterError::new("protocol_failure", format!("{error:?}")))?;
        let mut output = Vec::new();
        serve_stdio_streams(self.runtime, &mut input.as_slice(), &mut output)
            .map_err(|error| AdapterError::new("runtime_failure", error.to_string()))?;
        let mut decoder = FrameDecoder::new(limits);
        let mut assembler = ResponseAssembler::new(limits);
        for frame in decoder
            .push(&output)
            .map_err(|error| AdapterError::new("protocol_failure", format!("{error:?}")))?
        {
            if let Some(response) = assembler
                .accept(frame)
                .map_err(|error| AdapterError::new("protocol_failure", format!("{error:?}")))?
            {
                return Ok(TransportResponse {
                    response,
                    metrics: AdapterMetrics {
                        requests: 1,
                        zxwp_request_bytes: input.len(),
                        zxwp_response_bytes: output.len(),
                        elapsed_ns: 0,
                        ..AdapterMetrics::default()
                    },
                });
            }
        }
        Err(AdapterError::new("protocol_failure", "missing response"))
    }

    fn indexed_files(&self) -> Option<Vec<IndexedFile>> {
        Some(
            self.runtime
                .index()
                .snapshot()
                .files()
                .map(|record| IndexedFile {
                    id: record.id,
                    path: record.relative_path.to_string_lossy().into_owned(),
                    lines: Some(u64::try_from(record.line_starts.len()).unwrap_or(u64::MAX)),
                    content_hash: record.content_hash,
                })
                .collect(),
        )
    }
}

#[test]
fn adapter_end_to_end_search_edit_and_verify_reach_the_filesystem() {
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-a");

    let project = execute_compact_json(&mut transport, &mut state, r#"{"op":"project"}"#).unwrap();
    assert!(project.value()["ok"].as_bool().unwrap());

    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"old"}}"#,
    )
    .unwrap();
    let match_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let read = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{match_ref}","full":true}}}}"#),
    )
    .unwrap();
    let read_ref = read.value()["ref"].as_str().unwrap().to_owned();

    let edit = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"edit","args":{{"changes":[{{"ref":"{read_ref}","old":"old","text":"new"}}]}}}}"#
        ),
    )
    .unwrap();
    let edit_ref = edit.value()["ref"].as_str().unwrap().to_owned();
    assert_eq!(edit.value()["changed"], 1);

    let verified = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"verify","args":{{"refs":["{edit_ref}"]}}}}"#),
    )
    .unwrap();
    assert_eq!(verified.value()["verified"], 1);

    assert_eq!(
        fs::read_to_string(fixture.temporary.path().join("src/main.rs")).unwrap(),
        "fn main() { println!(\"new\"); }\n"
    );

    let recovered =
        execute_compact_json(&mut transport, &mut state, r#"{"op":"recover"}"#).unwrap();
    assert!(recovered.value()["ok"].as_bool().unwrap());
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn adapter_failures_are_structured_and_cannot_escape_or_repeat_a_stale_edit() {
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-a");

    let escape = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"create","args":{"path":"../escape.txt","content":"bad"}}"#,
    )
    .expect("the adapter must answer with an envelope, not panic");
    assert_eq!(
        escape.value()["ok"].as_bool(),
        Some(false),
        "a path outside the workspace must be rejected: {escape:?}"
    );
    assert_eq!(escape.value()["error"], "SECURITY");
    assert!(
        !fixture
            .temporary
            .path()
            .parent()
            .unwrap()
            .join("escape.txt")
            .exists(),
        "nothing may be written outside the workspace"
    );

    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"old"}}"#,
    )
    .unwrap();
    let match_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let read = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{match_ref}","full":true}}}}"#),
    )
    .unwrap();
    let read_ref = read.value()["ref"].as_str().unwrap().to_owned();
    let request = format!(
        r#"{{"op":"edit","args":{{"changes":[{{"ref":"{read_ref}","old":"old","text":"new"}}]}}}}"#
    );
    execute_compact_json(&mut transport, &mut state, &request).unwrap();
    let repeated = execute_compact_json(&mut transport, &mut state, &request);
    match repeated {
        Err(error) => assert_eq!(error.code, "invalid_reference"),
        Ok(response) => assert_eq!(
            response.value()["ok"].as_bool(),
            Some(false),
            "a repeated edit against a stale reference must fail: {response:?}"
        ),
    }
    assert_eq!(
        fs::read_to_string(fixture.temporary.path().join("src/main.rs")).unwrap(),
        "fn main() { println!(\"new\"); }\n"
    );
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn hostile_paths_from_a_client_are_rejected_at_every_tool_surface() {
    // Regression (workspace/path protection from inside the engine): the MCP
    // tool surface accepts client-controlled path strings (`create.path`,
    // `search.dir`, `inspect.dir`, `bugs.dir`, and the transaction create
    // path). Every one of them must reject the reserved `.zx` namespace and any
    // workspace escape, including normalized and Windows-equivalent spellings.
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-hostile");
    let workspace = fixture.temporary.path().to_path_buf();
    let outside = workspace.parent().unwrap().join("zx-hostile-escape.txt");

    let absolute = if cfg!(windows) {
        "C:\\Windows\\Temp\\zx-hostile-escape.txt".to_owned()
    } else {
        "/tmp/zx-hostile-escape.txt".to_owned()
    };
    let verbatim = if cfg!(windows) {
        "\\\\?\\C:\\Windows\\Temp\\zx-hostile-escape.txt".to_owned()
    } else {
        "//server/share/zx-hostile-escape.txt".to_owned()
    };
    let unc = "\\\\server\\share\\zx-hostile-escape.txt".to_owned();

    let hostile_files = vec![
        "../zx-hostile-escape.txt".to_owned(),
        "sub/../../zx-hostile-escape.txt".to_owned(),
        "..\\zx-hostile-escape.txt".to_owned(),
        ".zx/zx-hostile-escape.txt".to_owned(),
        ".zx\\zx-hostile-escape.txt".to_owned(),
        ".ZX/zx-hostile-escape.txt".to_owned(),
        "./.zx/zx-hostile-escape.txt".to_owned(),
        ".zx/index/zx-hostile-escape.txt".to_owned(),
        ".zx:stream".to_owned(),
        ".zx.".to_owned(),
        ".zx /zx-hostile-escape.txt".to_owned(),
        absolute.clone(),
        verbatim.clone(),
        unc.clone(),
    ];

    for path in &hostile_files {
        for op in ["create", "transaction"] {
            let request = if op == "create" {
                serde_json::json!({
                    "op": "create",
                    "args": { "path": path, "content": "bad" }
                })
            } else {
                serde_json::json!({
                    "op": "transaction",
                    "args": { "operations": [
                        { "kind": "create", "path": path, "content": "bad" }
                    ] }
                })
            };
            let response = execute_compact_json(&mut transport, &mut state, &request.to_string())
                .expect("the adapter must answer with an envelope, not panic");
            assert_eq!(
                response.value()["ok"].as_bool(),
                Some(false),
                "a hostile {op} path must be rejected: {path} -> {response:?}"
            );
        }
    }

    let mut hostile_dirs = vec![
        "..".to_owned(),
        "../..".to_owned(),
        ".zx".to_owned(),
        ".ZX".to_owned(),
        "./.zx".to_owned(),
        ".zx/sub".to_owned(),
        ".zx:stream".to_owned(),
        ".zx.".to_owned(),
        absolute.clone(),
        verbatim.clone(),
        unc.clone(),
    ];
    if cfg!(windows) {
        hostile_dirs.push("..\\..".to_owned());
        hostile_dirs.push(".zx\\sub".to_owned());
    }

    for dir in &hostile_dirs {
        for op in ["search", "inspect", "bugs"] {
            let args = if op == "bugs" {
                serde_json::json!({ "dir": dir })
            } else {
                serde_json::json!({ "q": "old", "dir": dir })
            };
            let request = serde_json::json!({ "op": op, "args": args }).to_string();
            let response = execute_compact_json(&mut transport, &mut state, &request)
                .expect("the adapter must answer with an envelope, not panic");
            assert_eq!(
                response.value()["ok"].as_bool(),
                Some(false),
                "a hostile directory scope must be rejected: {op} dir={dir} -> {response:?}"
            );
        }
    }

    assert!(
        !outside.exists(),
        "nothing may be written outside the workspace: {}",
        outside.display()
    );
    assert!(
        !workspace.join(".zx").join("zx-hostile-escape.txt").exists(),
        "the engine metadata directory must stay unreachable"
    );

    fixture.runtime.shutdown().unwrap();
}

#[test]
fn hostile_destinations_cannot_rename_or_move_a_file_out_of_the_workspace() {
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-hostile-destination");

    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"alpha"}}"#,
    )
    .unwrap();
    let match_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let outside = fixture
        .temporary
        .path()
        .parent()
        .unwrap()
        .join("zx-hostile-escape.txt");
    let destinations = [
        "../zx-hostile-escape.txt".to_owned(),
        "..\\zx-hostile-escape.txt".to_owned(),
        ".zx/zx-hostile-escape.txt".to_owned(),
        ".zx\\zx-hostile-escape.txt".to_owned(),
        ".ZX/zx-hostile-escape.txt".to_owned(),
        "./.zx/zx-hostile-escape.txt".to_owned(),
        ".zx:stream".to_owned(),
        ".zx.".to_owned(),
    ];

    for destination in &destinations {
        for op in ["rename", "move"] {
            let request = serde_json::json!({
                "op": op,
                "args": { "ref": match_ref, "to": destination }
            })
            .to_string();
            let response = execute_compact_json(&mut transport, &mut state, &request)
                .expect("the adapter must answer with an envelope, not panic");
            assert_eq!(
                response.value()["ok"].as_bool(),
                Some(false),
                "a hostile destination must be rejected: {op} -> {destination} => {response:?}"
            );
        }
        let request = serde_json::json!({
            "op": "transaction",
            "args": { "operations": [
                { "kind": "rename", "ref": match_ref, "to": destination }
            ] }
        })
        .to_string();
        let response = execute_compact_json(&mut transport, &mut state, &request)
            .expect("the adapter must answer with an envelope, not panic");
        assert_eq!(
            response.value()["ok"].as_bool(),
            Some(false),
            "a hostile transaction rename must be rejected: {destination} => {response:?}"
        );
    }

    assert!(
        !outside.exists(),
        "nothing may be moved outside the workspace: {}",
        outside.display()
    );

    fixture.runtime.shutdown().unwrap();
}

#[test]
fn legitimate_lookalikes_and_nested_paths_stay_accessible() {
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-lookalike");
    let workspace = fixture.temporary.path().to_path_buf();

    for path in [
        "my.zx",
        "project.zx",
        "src/nested/deep.txt",
        "docs/zx/guide.txt",
    ] {
        let request = serde_json::json!({
            "op": "create",
            "args": { "path": path, "content": "lookalike", "mkdir_parents": true }
        })
        .to_string();
        let response = execute_compact_json(&mut transport, &mut state, &request).unwrap();
        assert_eq!(
            response.value()["ok"].as_bool(),
            Some(true),
            "a legitimate path must stay creatable: {path} -> {response:?}"
        );
        assert!(
            workspace.join(path).is_file(),
            "the legitimate file must exist: {path}"
        );
    }

    for dir in ["my.zx", "project.zx", "src/nested", "docs/zx"] {
        for op in ["search", "inspect"] {
            let args = serde_json::json!({ "q": "lookalike", "dir": dir });
            let request = serde_json::json!({ "op": op, "args": args }).to_string();
            let response = execute_compact_json(&mut transport, &mut state, &request).unwrap();
            assert_eq!(
                response.value()["ok"].as_bool(),
                Some(true),
                "a lookalike scope must stay searchable: {op} dir={dir} -> {response:?}"
            );
        }
        let request = serde_json::json!({ "op": "bugs", "args": { "dir": dir } }).to_string();
        let response = execute_compact_json(&mut transport, &mut state, &request).unwrap();
        assert_eq!(
            response.value()["ok"].as_bool(),
            Some(true),
            "a lookalike scope must stay analysable: bugs dir={dir} -> {response:?}"
        );
    }

    // `.zxfoo` is hidden from the project index by the ordinary hidden-path
    // policy; that refusal must not be produced by the reserved-namespace guard.
    let request = serde_json::json!({
        "op": "create",
        "args": { "path": ".zxfoo/lookalike.txt", "content": "lookalike" }
    })
    .to_string();
    let response = execute_compact_json(&mut transport, &mut state, &request).unwrap();
    assert_eq!(response.value()["ok"].as_bool(), Some(false));
    assert_ne!(
        response.value()["error"].as_str(),
        Some("SECURITY"),
        ".zxfoo must not be treated as the reserved namespace: {response:?}"
    );

    let request = serde_json::json!({
        "op": "search",
        "args": { "q": "lookalike", "dir": ".zxfoo" }
    })
    .to_string();
    let response = execute_compact_json(&mut transport, &mut state, &request).unwrap();
    assert_eq!(
        response.value()["ok"].as_bool(),
        Some(true),
        "the lookalike scope .zxfoo must not be rejected: {response:?}"
    );

    fixture.runtime.shutdown().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn reserved_namespace_is_enforced_at_the_engine_boundary_not_only_in_the_adapter() {
    fn scope_search(query: &str, scope: &str) -> RequestOperation {
        RequestOperation::Search(SearchRequest {
            query: query.to_owned(),
            mode: SearchMode::Exact,
            scope: SearchScope::Directory(Path::new(scope).to_path_buf()),
            filters: SearchFilters::default(),
            limit: 5,
            offset: 0,
        })
    }

    let fixture = Fixture::new();
    let mut transport = fixture.transport();

    // Raw engine requests bypass the compact adapter's client-side guard. The
    // engine search entry must reject the namespace on its own.
    for scope in [".zx", "./.zx", ".ZX", ".zx:stream", ".zx.", ".zx/index"] {
        let response = transport.request(scope_search("alpha", scope)).unwrap();
        match response.response.outcome {
            ResponseOutcome::Failure(error) => assert_eq!(
                error.code,
                ProtocolErrorCode::FilesystemSecurityFailure,
                "the engine search entry must reject {scope}: {error:?}"
            ),
            other @ ResponseOutcome::Success(_) => {
                panic!("the engine accepted a reserved search scope {scope}: {other:?}")
            }
        }
    }

    // The inspect engine entry is the same search engine (`SearchAndRead`).
    let inspected = RequestOperation::SearchAndRead {
        search: SearchRequest {
            query: "alpha".to_owned(),
            mode: SearchMode::Exact,
            scope: SearchScope::Directory(Path::new("./.zx").to_path_buf()),
            filters: SearchFilters::default(),
            limit: 5,
            offset: 0,
        },
        context_before: 0,
        context_after: 0,
        max_reads: 1,
        max_bytes: 4096,
    };
    match transport.request(inspected).unwrap().response.outcome {
        ResponseOutcome::Failure(error) => assert_eq!(
            error.code,
            ProtocolErrorCode::FilesystemSecurityFailure,
            "the engine inspect entry must reject a normalized reserved scope: {error:?}"
        ),
        other @ ResponseOutcome::Success(_) => {
            panic!("the engine accepted a normalized reserved inspect scope: {other:?}")
        }
    }

    // The bug-search engine entry must reject the same namespace.
    for scope in [".zx", "./.zx"] {
        let request = RequestOperation::BugSearch(BugSearchRequest {
            scope: BugSearchScope::Directory(Path::new(scope).to_path_buf()),
            depth: BugSearchDepth::Fast,
            budget: BugSearchBudget::for_depth(BugSearchDepth::Fast),
            include_low_confidence: false,
            semantic_mode: SemanticMode::StaticSafe,
        });
        match transport.request(request).unwrap().response.outcome {
            ResponseOutcome::Failure(error) => assert!(
                error.message.contains("metadata namespace"),
                "the engine bug search must reject {scope} with the namespace error: {error:?}"
            ),
            other @ ResponseOutcome::Success(_) => {
                panic!("the engine accepted a reserved bug-search scope {scope}: {other:?}")
            }
        }
    }

    // Mutation engine entries keep their original engine-side protection.
    let create = RequestOperation::Create {
        relative_path: ".zx/zx-hostile-escape.txt".to_owned(),
        content: b"bad".to_vec(),
        mkdir_parents: false,
    };
    match transport.request(create).unwrap().response.outcome {
        ResponseOutcome::Failure(error) => assert_eq!(
            error.code,
            ProtocolErrorCode::FilesystemSecurityFailure,
            "the engine create entry must reject .zx: {error:?}"
        ),
        other @ ResponseOutcome::Success(_) => {
            panic!("the engine accepted a reserved create path: {other:?}")
        }
    }
    let normalized_create = RequestOperation::Create {
        relative_path: "./.zx/zx-hostile-escape.txt".to_owned(),
        content: b"bad".to_vec(),
        mkdir_parents: true,
    };
    match transport
        .request(normalized_create)
        .unwrap()
        .response
        .outcome
    {
        ResponseOutcome::Failure(error) => assert_eq!(
            error.code,
            ProtocolErrorCode::InvalidArguments,
            "the engine create entry must refuse a normalized reserved path through the index policy: {error:?}"
        ),
        other @ ResponseOutcome::Success(_) => {
            panic!("the engine accepted a normalized reserved create path: {other:?}")
        }
    }

    // Obtain a real file identity, then attempt a raw rename that bypasses the
    // adapter guard.
    let response = transport.request(scope_search("old", "src")).unwrap();
    let ResponseOutcome::Success(ResponseResult::Search(result)) = response.response.outcome else {
        panic!("the fixture search must succeed");
    };
    let matched = result
        .matches
        .first()
        .expect("the fixture must index source");
    let file_id = matched.file_id;
    let expected_hash = matched.content_hash;
    for (destination, expected) in [
        (
            ".zx/zx-hostile-escape.txt",
            ProtocolErrorCode::FilesystemSecurityFailure,
        ),
        (
            "./.zx/zx-hostile-escape.txt",
            ProtocolErrorCode::InvalidArguments,
        ),
    ] {
        let rename = RequestOperation::Rename {
            file_id,
            expected_hash,
            destination: destination.to_owned(),
        };
        match transport.request(rename).unwrap().response.outcome {
            ResponseOutcome::Failure(error) => assert_eq!(
                error.code, expected,
                "the engine rename entry must reject {destination}: {error:?}"
            ),
            other @ ResponseOutcome::Success(_) => {
                panic!("the engine accepted a reserved rename destination {destination}: {other:?}")
            }
        }
    }

    // A lookalike scope is a legitimate engine scope.
    match transport
        .request(scope_search("alpha", ".zxfoo"))
        .unwrap()
        .response
        .outcome
    {
        ResponseOutcome::Success(ResponseResult::Search(_)) => {}
        ResponseOutcome::Failure(error) => {
            panic!("a lookalike engine scope must stay searchable: {error:?}")
        }
        other @ ResponseOutcome::Success(_) => {
            panic!("a lookalike engine scope must stay searchable: {other:?}")
        }
    }

    assert!(
        !fixture
            .temporary
            .path()
            .join(".zx")
            .join("zx-hostile-escape.txt")
            .exists(),
        "the engine metadata directory must stay unreachable"
    );

    fixture.runtime.shutdown().unwrap();
}

#[test]
fn transaction_engine_rejects_reserved_namespace_and_normalized_variants() {
    // Regression: `zx-transaction::validate_transaction_path` checked only the
    // first path component, so a normalized `./.zx/...` (or a nested `.zx`)
    // create/rename could reach the transaction engine. Raw protocol requests
    // bypass the compact adapter's client guard, so this exercises the engine
    // boundary itself.
    fn scope_search(query: &str, scope: &str) -> RequestOperation {
        RequestOperation::Search(SearchRequest {
            query: query.to_owned(),
            mode: SearchMode::Exact,
            scope: SearchScope::Directory(Path::new(scope).to_path_buf()),
            filters: SearchFilters::default(),
            limit: 5,
            offset: 0,
        })
    }

    let fixture = Fixture::new();
    let mut transport = fixture.transport();

    for path in [
        ".zx/zx-hostile-escape.txt",
        "./.zx/zx-hostile-escape.txt",
        ".ZX/zx-hostile-escape.txt",
        ".zx\\zx-hostile-escape.txt",
        ".zx/index/zx-hostile-escape.txt",
        "src/.zx/zx-hostile-escape.txt",
        ".zx:stream",
        "sub/../.zx/zx-hostile-escape.txt",
    ] {
        let request = RequestOperation::Transaction {
            operations: vec![TransactionOperation::Create {
                relative_path: Path::new(path).to_path_buf(),
                content: b"bad".to_vec(),
                mkdir_parents: true,
            }],
        };
        match transport.request(request).unwrap().response.outcome {
            ResponseOutcome::Failure(_) => {}
            other @ ResponseOutcome::Success(_) => {
                panic!("the transaction engine accepted a reserved create path {path}: {other:?}")
            }
        }
    }

    let response = transport.request(scope_search("old", "src")).unwrap();
    let ResponseOutcome::Success(ResponseResult::Search(result)) = response.response.outcome else {
        panic!("the fixture search must succeed");
    };
    let matched = result
        .matches
        .first()
        .expect("the fixture must index source");
    let file_id = matched.file_id;
    let expected_hash = matched.content_hash;
    for destination in [
        ".zx/zx-hostile-escape.txt",
        "./.zx/zx-hostile-escape.txt",
        ".ZX/zx-hostile-escape.txt",
        ".zx\\zx-hostile-escape.txt",
    ] {
        let request = RequestOperation::Transaction {
            operations: vec![TransactionOperation::Rename {
                file_id,
                expected_hash,
                destination: Path::new(destination).to_path_buf(),
            }],
        };
        match transport.request(request).unwrap().response.outcome {
            ResponseOutcome::Failure(_) => {}
            other @ ResponseOutcome::Success(_) => panic!(
                "the transaction engine accepted a reserved rename destination {destination}: {other:?}"
            ),
        }
    }

    // Positive control: a lookalike path remains a valid transaction target.
    // Identity-recorded namespace mutation is only implemented on Windows in
    // this release; Unix builds reject the transaction before reaching disk.
    #[cfg(windows)]
    {
        let request = RequestOperation::Transaction {
            operations: vec![TransactionOperation::Create {
                relative_path: "project.zx.tx.txt".into(),
                content: b"lookalike".to_vec(),
                mkdir_parents: false,
            }],
        };
        match transport.request(request).unwrap().response.outcome {
            ResponseOutcome::Success(ResponseResult::Transaction(_)) => {}
            other => panic!("the transaction engine rejected a legitimate path: {other:?}"),
        }
        assert!(
            fixture.temporary.path().join("project.zx.tx.txt").is_file(),
            "the legitimate transaction create must reach the filesystem"
        );
    }
    assert!(
        !fixture
            .temporary
            .path()
            .join(".zx")
            .join("zx-hostile-escape.txt")
            .exists(),
        "the transaction engine metadata directory must stay unreachable"
    );

    fixture.runtime.shutdown().unwrap();
}

#[test]
fn missing_runtime_is_a_deterministic_adapter_error() {
    let fixture = Fixture::new();
    let error = zx_ai::StdioTransport::builder(
        fixture.temporary.path().join("missing-zx-binary"),
        fixture.temporary.path().to_path_buf(),
    )
    .build()
    .expect_err("spawning a missing runtime binary must fail deterministically");
    assert_eq!(error.code, "process_spawn_failed");
    assert_eq!(error.phase, "SPAWN");
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn legacy_json_operation_format_is_rejected_with_an_actionable_error() {
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let error = execute_json(&mut transport, r#"{"operation":"project_info"}"#)
        .expect_err("the legacy JSON operation format is not supported");
    assert_eq!(error.code, "malformed_tool_request");
    assert!(
        error.message.contains("compact"),
        "the rejection must point the agent at the supported format: {error:?}"
    );
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_search_read_edit_and_verify_reuse_safe_session_references() {
    let fixture = Fixture::new();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");

    let project = execute_compact_json(&mut transport, &mut state, r#"{"op":"project"}"#).unwrap();
    assert!(project.value()["ok"].as_bool().unwrap());
    assert_eq!(project.value()["m"]["requests"], 1);
    assert_eq!(project.value()["entries"].as_array().unwrap().len(), 3);
    assert!(
        project.value()["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["ref"].as_str().unwrap().starts_with('M'))
    );

    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"old"}}"#,
    )
    .unwrap();
    let match_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(match_ref.starts_with('M'));
    assert!(search.value()["matches"][0].get("file_id").is_none());
    assert!(search.value()["matches"][0].get("hash").is_none());

    let context = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"context","args":{{"ref":"{match_ref}","before":100,"after":100}}}}"#),
    )
    .unwrap();
    let context_ref = context.value()["ref"].as_str().unwrap().to_owned();
    assert!(context_ref.starts_with('R'));
    assert!(context.value()["content"].as_str().unwrap().contains("old"));

    let read = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{match_ref}","full":true}}}}"#),
    )
    .unwrap();
    let read_ref = read.value()["ref"].as_str().unwrap().to_owned();
    assert_eq!(
        read_ref, context_ref,
        "identical verified ranges should reuse one reference"
    );
    assert!(read.value()["reused"].as_bool().unwrap());
    assert!(read.value().get("content").is_none());

    let edit = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"edit","args":{{"changes":[{{"ref":"{read_ref}","old":"old","text":"new"}}]}}}}"#
        ),
    )
    .unwrap();
    let edit_ref = edit.value()["ref"].as_str().unwrap().to_owned();
    assert_eq!(edit.value()["changed"], 1);
    assert_eq!(edit.value()["verified"], 1);
    let verified = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"verify","args":{{"refs":["{edit_ref}"]}}}}"#),
    )
    .unwrap();
    assert_eq!(verified.value()["verified"], 1);
    assert_eq!(verified.value()["scope"], "filesystem_and_index");
    assert!(
        verified.value()["bytes_read"].as_u64().unwrap_or(0) > 0,
        "verification must report the bytes it actually read"
    );
    assert!(
        verified.value()["index_generation"].as_u64().is_some(),
        "verification must report the index generation it checked against"
    );
    assert_eq!(
        fs::read_to_string(fixture.temporary.path().join("src/main.rs")).unwrap(),
        "fn main() { println!(\"new\"); }\n"
    );
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_stale_and_runtime_bound_references_fail_before_engine_execution() {
    let fixture = Fixture::new();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");
    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"old"}}"#,
    )
    .unwrap();
    let reference = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"edit","args":{{"changes":[{{"ref":"{reference}","old":"old","text":"new"}}]}}}}"#),
    )
    .unwrap();
    let calls_after_edit = transport.calls;
    let expired = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{reference}"}}}}"#),
    )
    .unwrap_err();
    assert_eq!(expired.code, "invalid_reference");
    assert_eq!(transport.calls, calls_after_edit);

    let refreshed = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"new"}}"#,
    )
    .unwrap();
    let runtime_ref = refreshed.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    state.bind("runtime-b");
    let calls_before_rebind_read = transport.calls;
    assert_eq!(
        execute_compact_json(
            &mut transport,
            &mut state,
            &format!(r#"{{"op":"read","args":{{"ref":"{runtime_ref}"}}}}"#),
        )
        .unwrap_err()
        .code,
        "invalid_reference"
    );
    assert_eq!(transport.calls, calls_before_rebind_read);
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_transaction_replaces_an_exact_reference_without_retyped_offsets() {
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("transaction-runtime");
    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"old"}}"#,
    )
    .unwrap();
    let reference = search.value()["matches"][0]["ref"].as_str().unwrap();
    let second_search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"println!"}}"#,
    )
    .unwrap();
    let second_reference = second_search.value()["matches"][0]["ref"].as_str().unwrap();
    let transaction = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"transaction","args":{{"operations":[{{"kind":"edit","ref":"{reference}","text":"new"}},{{"kind":"edit","ref":"{second_reference}","text":"print"}}]}}}}"#
        ),
    )
    .unwrap();
    assert_eq!(transaction.value()["changed"], 1);
    assert_eq!(
        fs::read_to_string(fixture.temporary.path().join("src/main.rs")).unwrap(),
        "fn main() { print(\"new\"); }\n"
    );
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_help_and_zero_config_bug_skill_are_agent_native() {
    let fixture = Fixture::new();
    fs::write(
        fixture.temporary.path().join("src/main.rs"),
        "fn unfinished() { todo!(); }\n",
    )
    .unwrap();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("skills-test");

    let help = execute_compact_json(&mut transport, &mut state, r#"{"op":"help"}"#).unwrap();
    assert_eq!(transport.calls, 0);
    assert_eq!(help.value()["ok"], true);
    assert_eq!(help.value()["agent_first"], true);
    assert_eq!(help.value()["default"]["call"]["op"], "bugs");
    assert!(
        help.value()["skills"]
            .as_array()
            .is_some_and(|skills| !skills.is_empty())
    );

    // BUGS-DEFAULT-CACHE: an omitted depth is now the bounded fast survey.
    // The fast survey reports coverage and residual risk; heavy detectors that
    // catch unfinished behavior remain explicit opt-in (asserted below).
    let bugs = execute_compact_json(&mut transport, &mut state, r#"{"op":"bugs"}"#).unwrap();
    assert_eq!(transport.calls, 1);
    assert_eq!(bugs.value()["ok"], true);
    assert_eq!(bugs.value()["depth"], "fast");
    assert!(bugs.value()["findings"].is_array());
    assert!(bugs.value()["residual_risk"].is_boolean());

    let heavy = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"bugs","args":{"depth":"deep"}}"#,
    )
    .unwrap();
    assert_eq!(transport.calls, 2);
    assert_eq!(heavy.value()["ok"], true);
    assert_eq!(heavy.value()["depth"], "deep");
    assert!(
        heavy.value()["findings"]
            .as_array()
            .is_some_and(|findings| !findings.is_empty()),
        "explicit deep analysis must still catch the unfinished behavior"
    );
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_malformed_and_invalid_batches_never_reach_the_engine() {
    let fixture = Fixture::new();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");
    for request in [
        r#"{"op":"unknown"}"#,
        r#"{"op":"search","args":{"q":3}}"#,
        r#"{"op":"search","args":{"q":"x","unknown":true}}"#,
        r#"{"op":"bugs","args":{"max_findings":0}}"#,
        r#"{"op":"bugs","args":{"depth":"impossible"}}"#,
        r#"{"op":"batch","args":{"operations":[{"op":"project"},{"op":"search","args":{"q":"x","unknown":true}}]}}"#,
        r#"{"op":"batch","args":{"operations":[{"op":"batch","args":{"operations":[{"op":"project"}]}}]}}"#,
    ] {
        assert_eq!(
            execute_compact_json(&mut transport, &mut state, request)
                .unwrap_err()
                .code,
            "malformed_tool_request"
        );
        assert_eq!(transport.calls, 0);
    }
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_batch_reduces_process_round_trips_without_inventing_actions() {
    let fixture = Fixture::new();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");
    let response = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"batch","args":{"operations":[{"op":"project"},{"op":"search","args":{"q":"alpha"}}]}}"#,
    )
    .unwrap();
    assert!(response.value()["ok"].as_bool().unwrap());
    assert_eq!(response.value()["results"].as_array().unwrap().len(), 2);
    assert_eq!(response.value()["m"]["requests"], 2);
    assert_eq!(transport.calls, 2);
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_batch_keeps_per_item_outcomes_after_an_adapter_failure() {
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-batch-adapter-failure");
    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"alpha"}}"#,
    )
    .unwrap();
    let known_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let request = format!(
        r#"{{"op":"batch","args":{{"operations":[
            {{"op":"search","args":{{"q":"alpha"}}}},
            {{"op":"read","args":{{"ref":"{known_ref}"}}}},
            {{"op":"read","args":{{"ref":"M999999"}}}},
            {{"op":"search","args":{{"q":"old"}}}}
        ]}}}}"#
    );
    let response = execute_compact_json(&mut transport, &mut state, &request).unwrap();
    assert_eq!(response.value()["ok"].as_bool(), Some(true));
    let results = response.value()["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        4,
        "every submitted operation keeps an outcome"
    );
    assert_eq!(
        results[0]["ok"].as_bool(),
        Some(true),
        "earlier success kept"
    );
    assert_eq!(results[1]["ok"].as_bool(), Some(true), "read success kept");
    assert_eq!(results[2]["ok"].as_bool(), Some(false));
    assert_eq!(results[2]["error"].as_str(), Some("INVALID_REFERENCE"));
    assert_eq!(results[3]["ok"].as_bool(), Some(false));
    assert_eq!(results[3]["error"].as_str(), Some("NOT_EXECUTED"));
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_batch_marks_unexecuted_items_after_an_engine_failure() {
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-batch-engine-failure");
    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"old"}}"#,
    )
    .unwrap();
    let match_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    // Change the file on disk so the verified read fails inside the engine.
    fs::write(
        fixture.temporary.path().join("src/main.rs"),
        "fn main() { println!(\"changed\"); }\n",
    )
    .unwrap();
    let request = format!(
        r#"{{"op":"batch","args":{{"operations":[
            {{"op":"recover"}},
            {{"op":"read","args":{{"ref":"{match_ref}","fresh":true}}}},
            {{"op":"search","args":{{"q":"alpha"}}}}
        ]}}}}"#
    );
    let response = execute_compact_json(&mut transport, &mut state, &request).unwrap();
    assert_eq!(response.value()["ok"].as_bool(), Some(true));
    let results = response.value()["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(
        results[0]["ok"].as_bool(),
        Some(true),
        "recover success kept"
    );
    assert_eq!(results[1]["ok"].as_bool(), Some(false));
    assert!(
        matches!(results[1]["error"].as_str(), Some("STALE" | "STALE_INDEX")),
        "engine failure must stay a typed stale error: {:?}",
        results[1]["error"]
    );
    assert_eq!(results[2]["ok"].as_bool(), Some(false));
    assert_eq!(results[2]["error"].as_str(), Some("NOT_EXECUTED"));
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_independent_read_only_batch_uses_one_transport_request() {
    let fixture = Fixture::new();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");
    let response = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"batch","args":{"operations":[{"op":"search","args":{"q":"alpha"}},{"op":"search","args":{"q":"old"}}]}}"#,
    )
    .unwrap();
    assert!(response.value()["ok"].as_bool().unwrap());
    assert_eq!(response.value()["results"].as_array().unwrap().len(), 2);
    assert_eq!(response.value()["m"]["requests"], 1);
    assert_eq!(transport.calls, 1);
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_native_batch_verify_reports_scope_and_bytes() {
    let fixture = Fixture::new();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");
    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"old"}}"#,
    )
    .unwrap();
    let match_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let edit = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"edit","args":{{"changes":[{{"ref":"{match_ref}","old":"old","text":"new"}}]}}}}"#
        ),
    )
    .unwrap();
    let edit_ref = edit.value()["ref"].as_str().unwrap().to_owned();
    let batch = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"batch","args":{{"operations":[{{"op":"verify","args":{{"refs":["{edit_ref}"]}}}},{{"op":"search","args":{{"q":"alpha"}}}}]}}}}"#
        ),
    )
    .unwrap();
    assert!(batch.value()["ok"].as_bool().unwrap());
    assert_eq!(batch.value()["results"].as_array().unwrap().len(), 2);
    assert_eq!(batch.value()["m"]["requests"], 1);
    let verified = &batch.value()["results"][0];
    assert_eq!(verified["verified"], 1);
    assert_eq!(verified["scope"], "filesystem_and_index");
    assert!(verified["bytes_read"].as_u64().unwrap_or(0) > 0);
    assert!(verified["index_generation"].as_u64().is_some());
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_inspect_searches_and_reads_in_one_transport_request() {
    let fixture = Fixture::new();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");
    // Stage D2: the postings pre-filter opens only the files an exact search
    // cannot rule out from their scan-derived trigram postings; `source_bytes`
    // accounts exactly the bytes of the files the inspect actually verifies.
    // Text records whose Known postings lack one of the needle's windows are
    // never read (and non-text records are skipped, as before).
    let expected_source_bytes = fixture
        .runtime
        .index()
        .snapshot()
        .files()
        .filter(|record| record.file_kind == zx_core::FileKind::Text)
        .filter(|record| {
            !record.trigram_postings.is_known()
                || record.trigram_postings.has_all_windows("alpha".as_bytes())
        })
        .map(|record| record.size)
        .sum::<u64>();
    let response = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"inspect","args":{"q":"alpha","limit":4,"before":1,"after":1}}"#,
    )
    .unwrap();
    assert!(response.value()["ok"].as_bool().unwrap());
    assert_eq!(response.value()["m"]["requests"], 1);
    assert_eq!(
        response.value()["m"]["source_bytes"].as_u64().unwrap(),
        expected_source_bytes
    );
    assert_eq!(transport.calls, 1);
    let contexts = response.value()["contexts"].as_array().unwrap();
    assert!(!contexts.is_empty());
    assert!(contexts[0]["ref"].as_str().unwrap().starts_with('R'));
    assert!(contexts[0]["content"].as_str().unwrap().contains("alpha"));
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_inspect_honors_explicit_byte_budget_with_one_transport_request() {
    let fixture = Fixture::new();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");
    let response = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"inspect","args":{"q":"alpha","limit":4,"before":1,"after":1,"max_bytes":4}}"#,
    )
    .unwrap();
    assert!(response.value()["ok"].as_bool().unwrap());
    assert_eq!(response.value()["m"]["requests"], 1);
    assert_eq!(transport.calls, 1);
    assert!(response.value()["truncated"].as_bool().unwrap());
    assert_eq!(response.value()["next_offset"], 0);
    assert!(response.value()["contexts"].as_array().unwrap().is_empty());
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_read_many_reuses_one_transport_request_and_preserves_order() {
    let fixture = Fixture::new();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");
    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"alpha"}}"#,
    )
    .unwrap();
    let reference = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let calls_before = transport.calls;
    let response = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"read_many","args":{{"items":[{{"ref":"{reference}"}},{{"ref":"{reference}"}}]}}}}"#
        ),
    )
    .unwrap();
    assert!(response.value()["ok"].as_bool().unwrap());
    assert_eq!(response.value()["m"]["requests"], 1);
    assert_eq!(transport.calls, calls_before + 1);
    let results = response.value()["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert!(results[0]["content"].as_str().unwrap().contains("alpha"));
    assert_eq!(results[1]["ref"], results[0]["ref"]);
    assert!(results[1]["reused"].as_bool().unwrap());
    assert!(results[1].get("content").is_none());
    assert_eq!(
        response.value()["m"]["duplicate_bytes"],
        u64::try_from(results[0]["content"].as_str().unwrap().len()).unwrap(),
    );
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn compact_path_refs_publish_once_resolve_without_transport_and_expire_on_mutation() {
    let fixture = Fixture::new();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");

    let project = execute_compact_json(&mut transport, &mut state, r#"{"op":"project"}"#).unwrap();
    let calls_after_project = transport.calls;
    let mut path_ref = None;
    for entry in project.value()["entries"].as_array().unwrap() {
        let reference = entry["path_ref"].as_str().unwrap();
        let resolved = execute_compact_json(
            &mut transport,
            &mut state,
            &format!(r#"{{"op":"resolve_path","args":{{"ref":"{reference}"}}}}"#),
        )
        .unwrap();
        if resolved.value()["file"]
            .as_str()
            .is_some_and(|path| Path::new(path).ends_with(Path::new("src/main.rs")))
        {
            path_ref = Some(reference.to_owned());
            break;
        }
    }
    let path_ref = path_ref.expect("project should publish a path ref for src/main.rs");
    assert!(path_ref.starts_with('P'));
    assert_eq!(
        transport.calls, calls_after_project,
        "resolving path refs must stay session-local"
    );

    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"old"}}"#,
    )
    .unwrap();
    let matched = &search.value()["matches"][0];
    assert_eq!(matched["path_ref"], path_ref);
    assert!(
        matched.get("file").is_some_and(
            |path| Path::new(path.as_str().unwrap()).ends_with(Path::new("src/main.rs"))
        ),
        "search results always publish the relative path alongside path_ref"
    );
    let match_ref = matched["ref"].as_str().unwrap().to_owned();

    let calls_before_resolve = transport.calls;
    let resolved = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"resolve_path","args":{{"ref":"{path_ref}"}}}}"#),
    )
    .unwrap();
    assert_eq!(resolved.value()["path_ref"], path_ref);
    assert!(
        resolved.value()["file"]
            .as_str()
            .is_some_and(|path| Path::new(path).ends_with(Path::new("src/main.rs")))
    );
    assert_eq!(resolved.value()["m"]["requests"], 0);
    assert_eq!(transport.calls, calls_before_resolve);

    execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"edit","args":{{"changes":[{{"ref":"{match_ref}","text":"new"}}]}}}}"#),
    )
    .unwrap();
    let calls_after_edit = transport.calls;
    assert_eq!(
        execute_compact_json(
            &mut transport,
            &mut state,
            &format!(r#"{{"op":"resolve_path","args":{{"ref":"{path_ref}"}}}}"#),
        )
        .unwrap_err()
        .code,
        "invalid_reference"
    );
    assert_eq!(transport.calls, calls_after_edit);
    fixture.runtime.shutdown().unwrap();
}

#[test]
fn session_state_repairs_oversized_persisted_reference_tables_to_hard_bounds() {
    let references = (1..=2_200)
        .map(|index| {
            (
                format!("M{index}"),
                serde_json::json!({
                    "kind": "match",
                    "path": format!("src/{index}.rs"),
                    "start": 0,
                    "end": 1
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let mut state: SessionState = serde_json::from_value(serde_json::json!({
        "binding": "runtime-a",
        "generation": 1,
        "next_reference": 2200,
        "references": references
    }))
    .unwrap();
    state.bind("runtime-a");
    let usage = state.usage();
    assert!(usage.references <= 2_048);
    assert!(usage.stored_content_bytes <= 8 * 1024 * 1024);
    assert!(usage.seen_reads <= 4_096);
    assert!(usage.path_references <= 2_048);
}

#[test]
fn compact_bugs_uses_one_transport_request_and_returns_reusable_evidence_refs() {
    let fixture = Fixture::new();
    fs::write(
        fixture.temporary.path().join("src/main.rs"),
        "#[allow(dead_code)]\nfn unfinished() { todo!(); }\n",
    )
    .unwrap();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("bugs-test");
    let response = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"bugs","args":{"depth":"deep","max_findings":8}}"#,
    )
    .unwrap();
    assert_eq!(transport.calls, 1);
    assert_eq!(response.value()["ok"], true);
    assert!(response.value()["findings"].as_array().unwrap().len() >= 2);
    let evidence_ref = response.value()["findings"][0]["evidence"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(evidence_ref.starts_with('M'));

    let read = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{evidence_ref}"}}}}"#),
    )
    .unwrap();
    assert_eq!(read.value()["ok"], true);
    assert!(read.value()["content"].as_str().is_some());
}

#[test]
fn compact_bug_search_returns_agent_evidence_and_residual_frontier_in_one_call() {
    let fixture = Fixture::new();
    fs::write(
        fixture.temporary.path().join("src/main.rs"),
        "#[allow(dead_code)]\nfn unfinished() { todo!(); }\n",
    )
    .unwrap();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");

    let response = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"bugs","args":{"depth":"deep","max_findings":8}}"#,
    )
    .unwrap();

    assert_eq!(transport.calls, 1);
    assert!(response.value()["ok"].as_bool().unwrap());
    let findings = response.value()["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert!(findings.iter().all(|finding| {
        finding["bug"].is_string()
            && finding["rule"].is_string()
            && finding["summary"].is_string()
            && finding["invariant"].is_string()
            && finding["evidence"].is_array()
    }));
    assert!(response.value()["residual_risk"].as_bool().unwrap());
    assert!(
        !response.value()["unexplored"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    fixture.runtime.shutdown().unwrap();
}

#[test]
// Composite taxonomy test: covers empty-content, fresh, reused, conflict,
// and typed-stale item phases in one session to prove payload stability.
#[allow(clippy::too_many_lines)]
fn compact_typed_error_taxonomy_and_content_state_are_agent_stable() {
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-a");

    // Empty content must be explicitly distinguishable from reused/omitted content.
    let create = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"create","args":{"path":"empty.bin","content":""}}"#,
    )
    .unwrap();
    assert!(create.value()["ok"].as_bool().unwrap());

    let project = execute_compact_json(&mut transport, &mut state, r#"{"op":"project"}"#).unwrap();
    let empty_ref = project
        .value()
        .pointer("/entries")
        .and_then(serde_json::Value::as_array)
        .unwrap()
        .iter()
        .find(|entry| entry["file"].as_str() == Some("empty.bin"))
        .and_then(|entry| entry["ref"].as_str())
        .map(str::to_owned)
        .expect("project must publish an entry for empty.bin");

    let empty_read = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{empty_ref}","full":true}}}}"#),
    )
    .unwrap();
    assert_eq!(empty_read.value()["content_state"], "fresh_empty");
    assert_eq!(empty_read.value()["content"], "");
    assert_eq!(empty_read.value()["file"], "empty.bin");
    let empty_read_ref = empty_read.value()["ref"].as_str().unwrap().to_owned();

    // A non-empty read is "fresh"; an identical repeated read is "reused" and
    // carries no `content` key.
    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"alpha"}}"#,
    )
    .unwrap();
    let notes_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let fresh = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"read","args":{{"ref":"{notes_ref}","lines":{{"first":1,"last":1}}}}}}"#
        ),
    )
    .unwrap();
    assert_eq!(fresh.value()["content_state"], "fresh");
    assert!(
        fresh.value()["content"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );
    assert_eq!(fresh.value()["file"], "notes.txt");
    let fresh_read_ref = fresh.value()["ref"].as_str().unwrap().to_owned();

    let again = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"read","args":{{"ref":"{fresh_read_ref}","lines":{{"first":1,"last":1}}}}}}"#
        ),
    )
    .unwrap();
    assert_eq!(again.value()["content_state"], "reused");
    assert_eq!(again.value()["reused"], true);
    assert!(again.value().get("content").is_none());

    // Existing destination must surface as CONFLICT with a bounded detail, not ENGINE.
    let conflict = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"rename","args":{{"ref":"{notes_ref}","to":"src/main.rs"}}}}"#),
    )
    .unwrap();
    assert_eq!(conflict.value()["ok"].as_bool(), Some(false));
    assert_eq!(conflict.value()["error"], "CONFLICT");
    assert_eq!(conflict.value()["retryable"].as_bool(), Some(false));
    assert_eq!(conflict.value()["fs_changed"].as_bool(), Some(false));
    assert!(
        !conflict.value()["detail"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );

    // A read_many item whose file changed externally fails as a typed STALE
    // item instead of a generic ENGINE tag.
    fs::write(
        fixture.temporary.path().join("notes.txt"),
        "alpha beta gamma\n",
    )
    .unwrap();
    let mixed = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"read_many","args":{{"items":[{{"ref":"{empty_read_ref}","full":true}},{{"ref":"{fresh_read_ref}","lines":{{"first":1,"last":1}}}}]}}}}"#
        ),
    )
    .unwrap();
    assert!(mixed.value()["ok"].as_bool().unwrap());
    let results = mixed.value()["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    // The unchanged empty file repeats its session read: reused, no content.
    assert_eq!(results[0]["content_state"], "reused");
    assert_eq!(results[0]["reused"], true);
    assert!(
        matches!(results[1]["error"].as_str(), Some("STALE" | "STALE_INDEX")),
        "stale item must be a typed stale error, got {:?}",
        results[1]["error"]
    );
    assert_eq!(results[1]["retryable"], true);
    assert!(!results[1]["detail"].as_str().unwrap_or_default().is_empty());
    assert!(results[1].get("recover").is_some());

    fixture.runtime.shutdown().unwrap();
}

#[test]
fn canceled_engine_failures_surface_as_typed_canceled_with_replan() {
    let mut state = SessionState::for_binding("canceled-session");
    let mut transport = CanceledTransport;

    let compact = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"alpha"}}"#,
    )
    .unwrap();
    let value = compact.value();
    assert_eq!(value["ok"], false, "{value}");
    assert_eq!(value["error"], "CANCELED");
    assert_eq!(value["retryable"], false);
    assert_eq!(value["fs_changed"], false);
    assert_eq!(value["recover"], "replan");
    assert_eq!(
        value["detail"],
        "search exceeded its deadline and stopped at a safe checkpoint"
    );
}

#[test]
fn engine_error_code_and_retryability_are_preserved_in_adapter_payloads() {
    let mut state = SessionState::for_binding("engine-code-session");
    let mut transport = RetryableEngineFailureTransport;
    let compact = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"alpha"}}"#,
    )
    .unwrap();
    let value = compact.value();
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"], "ENGINE");
    assert_eq!(
        value["engine_code"], "WriteFailed",
        "the engine code must survive to the agent payload"
    );
    assert_eq!(
        value["retryable"], true,
        "retryable must agree with recover: {value}"
    );
    assert_eq!(value["recover"], "retry");
    assert!(value["fs_changed"].is_null());
}

#[test]
fn compact_mutation_expires_only_mutated_file_references() {
    let fixture = Fixture::new();
    let mut transport = CountingTransport {
        inner: fixture.transport(),
        calls: 0,
    };
    let mut state = SessionState::for_binding("runtime-a");

    // Establish read references for both files.
    let project = execute_compact_json(&mut transport, &mut state, r#"{"op":"project"}"#).unwrap();
    let ident = |project: &zx_ai::CompactResponse, path: &str| -> String {
        project
            .value()
            .pointer("/entries")
            .and_then(serde_json::Value::as_array)
            .unwrap()
            .iter()
            .find(|entry| {
                entry["file"]
                    .as_str()
                    .is_some_and(|file| Path::new(file).ends_with(Path::new(path)))
            })
            .and_then(|entry| entry["ref"].as_str())
            .map_or_else(|| panic!("missing project entry for {path}"), str::to_owned)
    };
    let a_ref = ident(&project, "src/main.rs");
    let b_ref = ident(&project, "notes.txt");
    let a_read = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{a_ref}","full":true}}}}"#),
    )
    .unwrap();
    let a_read_ref = a_read.value()["ref"].as_str().unwrap().to_owned();
    let b_read = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{b_ref}","full":true}}}}"#),
    )
    .unwrap();
    let b_read_ref = b_read.value()["ref"].as_str().unwrap().to_owned();

    // Mutate file B (notes.txt) through a read-reference edit.
    let edit = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"edit","args":{{"changes":[{{"ref":"{b_read_ref}","old":"beta","text":"omega"}}]}}}}"#
        ),
    )
    .unwrap();
    assert_eq!(edit.value()["changed"], 1);

    // A read reference to the unrelated file A survives the mutation of B and
    // reuses the session content without a new engine read; engine-side
    // identity+hash validation guards freshness for every dispatch.
    let calls_before_a = transport.calls;
    let reused = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{a_read_ref}","full":true}}}}"#),
    )
    .unwrap();
    assert_eq!(reused.value()["content_state"], "reused");

    // The mutated file's own references are expired before the engine and
    // return an adapter-level invalid_reference instead of an engine round trip.
    let expired = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{b_read_ref}","full":true}}}}"#),
    )
    .unwrap_err();
    assert_eq!(expired.code, "invalid_reference");
    assert_eq!(
        transport.calls, calls_before_a,
        "both checks must stay session-local"
    );

    fixture.runtime.shutdown().unwrap();
}

#[test]
fn fresh_read_repeat_returns_engine_verified_content_not_reuse() {
    // D1 regression: a `fresh: true` re-read of an already-seen range must
    // round-trip the engine and answer with byte content (content_state
    // fresh/fresh_empty), never with `reused: true` — strict re-verification
    // is the point of the flag.
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-a");

    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"old"}}"#,
    )
    .unwrap();
    let match_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();

    // Default re-read of the now-seen range prefers the session answer.
    let first = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{match_ref}","full":true}}}}"#),
    )
    .unwrap();
    assert_eq!(first.value()["content_state"], "fresh");
    let reused = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{match_ref}","full":true}}}}"#),
    )
    .unwrap();
    assert_eq!(reused.value()["content_state"], "reused");
    assert!(reused.value()["reused"].as_bool().unwrap());

    // The identical request with fresh: true re-reads the disk instead.
    let fresh = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{match_ref}","full":true,"fresh":true}}}}"#),
    )
    .unwrap();
    assert_eq!(fresh.value()["content_state"], "fresh");
    assert!(
        fresh.value()["content"].as_str().unwrap().contains("old"),
        "fresh read must carry fresh content"
    );
    assert!(fresh.value().get("reused").is_none());

    // read_many honors the same per-item semantics.
    let many = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"read_many","args":{{"items":[
                {{"ref":"{match_ref}","full":true}},
                {{"ref":"{match_ref}","full":true,"fresh":true}}
            ]}}}}"#
        ),
    )
    .unwrap();
    let items = many.value()["reads"]
        .as_array()
        .cloned()
        .unwrap_or_else(|| {
            many.value()["results"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        });
    let reuse_ok = items
        .iter()
        .any(|item| item.get("content_state").and_then(Value::as_str) == Some("reused"));
    let fresh_ok = items
        .iter()
        .any(|item| item.get("content_state").and_then(Value::as_str) == Some("fresh"));
    assert!(
        reuse_ok && fresh_ok,
        "read_many must keep reuse and fresh distinct per item: {items:?}"
    );

    fixture.runtime.shutdown().unwrap();
}

#[test]
fn whole_file_edit_requires_explicit_replace_file_intent() {
    // D2 regression: an edit whose span provably covers the entire file
    // (full read reference, no old selector) is refused before any bytes move,
    // unless the caller passes replace_file: true.
    let fixture = Fixture::new();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-a");

    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"old"}}"#,
    )
    .unwrap();
    let match_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let full_read = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{match_ref}","full":true}}}}"#),
    )
    .unwrap();
    let read_ref = full_read.value()["ref"].as_str().unwrap().to_owned();

    // replace_file combined with old or offsets is malformed (request-shape
    // validation fires before any session resolution, so a nominal ref is
    // enough here).
    let malformed = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"edit","args":{"changes":[{"ref":"M1","old":"x","text":"y","replace_file":true}]}}"#,
    )
    .unwrap_err();
    assert_eq!(
        malformed.code, "malformed_tool_request",
        "replace_file must combine with neither old nor start/end"
    );

    // Implicit whole-file replacement is refused at the adapter.
    let refused = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"edit","args":{{"changes":[{{"ref":"{read_ref}","text":"temporary replacement"}}]}}}}"#
        ),
    )
    .unwrap_err();
    assert_eq!(refused.code, "invalid_reference");
    assert!(
        refused.message.contains("replace_file"),
        "the refusal must explain the explicit intent contract: {}",
        refused.message
    );
    assert_eq!(
        fs::read_to_string(fixture.temporary.path().join("src/main.rs")).unwrap(),
        "fn main() { println!(\"old\"); }\n",
        "the refused edit must leave the source bytes identical"
    );

    // replace_file: true is the explicit opt-in and replaces on purpose.
    let replaced = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"edit","args":{{"changes":[{{"ref":"{read_ref}","text":"fn replaced() {{}}\n","replace_file":true}}]}}}}"#
        ),
    )
    .unwrap();
    assert_eq!(replaced.value()["changed"], 1);
    assert_eq!(replaced.value()["verified"], 1);
    assert_eq!(
        fs::read_to_string(fixture.temporary.path().join("src/main.rs")).unwrap(),
        "fn replaced() {}\n",
        "explicit replace_file intent must replace the file content"
    );

    fixture.runtime.shutdown().unwrap();
}

#[test]
fn a_partial_read_is_never_reused_for_a_later_full_read() {
    // A cached partial read holds only the requested range. Serving a later
    // full read from that entry would answer with a truncated body and a hash
    // of the wrong scope, so the full read must round-trip the engine and
    // report the whole file.
    let fixture = Fixture::with_multiline();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-a");

    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"alpha"}}"#,
    )
    .unwrap();
    let file_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();

    // Partial read: only the first two lines.
    let partial = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{file_ref}","lines":{{"first":1,"last":2}}}}}}"#),
    )
    .unwrap();
    let partial_text = partial.value()["content"].as_str().unwrap_or_default();
    assert!(
        partial_text.contains("alpha"),
        "the partial read must return the requested lines: {partial_text:?}"
    );
    assert!(
        !partial_text.contains("gamma"),
        "the partial read must not return the whole file: {partial_text:?}"
    );
    let partial_hash = partial.value()["hash"].as_str().unwrap_or_default();

    // The full read must be answered by the engine with the whole file.
    let full = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{file_ref}","full":true}}}}"#),
    )
    .unwrap();
    assert_eq!(
        full.value()["content_state"],
        "fresh",
        "a full read must not be served from a partial cache entry"
    );
    let full_text = full.value()["content"].as_str().unwrap_or_default();
    assert!(
        full_text.contains("gamma"),
        "the full read must carry the whole file: {full_text:?}"
    );
    assert_eq!(
        full.value()["hash"].as_str().unwrap_or_default(),
        partial_hash,
        "the hash identifies the file, so both scopes carry the same file hash"
    );
    assert!(
        full.value()["end"].as_u64().unwrap_or(0) > partial.value()["end"].as_u64().unwrap_or(0),
        "the full read must cover more bytes than the partial read"
    );

    // Reading the same partial range again is still served from the session,
    // so the cache is not lost by the stricter full read.
    let partial_again = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{file_ref}","lines":{{"first":1,"last":2}}}}}}"#),
    )
    .unwrap();
    assert_eq!(
        partial_again.value()["content_state"],
        "reused",
        "an identical partial read must still be served from the session cache"
    );
}

#[test]
fn a_read_reports_one_coherent_file_identity_and_the_range_it_carries() {
    // Inline read identity: the file identity and the returned byte range must
    // never disagree. A partial read and a full read describe the same file,
    // and the body always matches the advertised range.
    let fixture = Fixture::with_multiline();
    let mut transport = fixture.transport();
    let mut state = SessionState::for_binding("runtime-a");

    let search = execute_compact_json(
        &mut transport,
        &mut state,
        r#"{"op":"search","args":{"q":"alpha"}}"#,
    )
    .unwrap();
    let match_ref = search.value()["matches"][0]["ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let partial = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(
            r#"{{"op":"read","args":{{"ref":"{match_ref}","lines":{{"first":1,"last":2}}}}}}"#
        ),
    )
    .unwrap();

    let full = execute_compact_json(
        &mut transport,
        &mut state,
        &format!(r#"{{"op":"read","args":{{"ref":"{match_ref}","full":true}}}}"#),
    )
    .unwrap();

    for (label, response) in [("partial", &partial), ("full", &full)] {
        let file_id = response.value()["file_id"].as_str();
        let hash = response.value()["hash"].as_str();
        let path = response.value()["file"].as_str();
        let start = response.value()["start"].as_u64();
        let end = response.value()["end"].as_u64();
        let content = response.value()["content"].as_str();

        assert!(
            file_id.is_some_and(|id| !id.is_empty()),
            "{label}: file_id missing"
        );
        assert!(
            hash.is_some_and(|value| !value.is_empty()),
            "{label}: hash missing"
        );
        assert!(
            path.is_some_and(|value| !value.is_empty()),
            "{label}: path missing"
        );
        assert!(start.is_some(), "{label}: start missing");
        assert!(end.is_some(), "{label}: end missing");

        // The body must match the advertised range exactly.
        let (start, end) = (start.unwrap(), end.unwrap());
        let content = content.unwrap_or_default();
        assert_eq!(
            content.len() as u64,
            end - start,
            "{label}: the body length must match the advertised range"
        );
    }

    // Both scopes describe the same file, so the identity is stable.
    assert_eq!(partial.value()["file_id"], full.value()["file_id"]);
    assert_eq!(partial.value()["hash"], full.value()["hash"]);
    assert_eq!(partial.value()["file"], full.value()["file"]);

    // The full read covers strictly more bytes than the partial one.
    assert!(
        full.value()["end"].as_u64().unwrap() > partial.value()["end"].as_u64().unwrap(),
        "the full read must cover more bytes than the partial read"
    );
    assert!(
        full.value()["content"].as_str().unwrap().contains("gamma"),
        "the full read must carry the whole file"
    );
}
