use std::{fmt::Write as _, fs, sync::Arc};
use tempfile::TempDir;
use zx_core::SearchRequest;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_protocol::{
    PROTOCOL_VERSION, ProtocolDispatcher, ProtocolLimits, ProtocolRequest, ReadShape,
    RequestOperation, ResponseOutcome, ResponseResult, encode_request, encode_response_frames,
};
use zx_types::RequestId;

const SOURCE_LINES: usize = 40_000;
const MATCHES: usize = 8;

fn main() {
    let temporary = fixture();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap(),
    );
    index.scan().unwrap();
    let record = index.snapshot().file_by_path("large.rs").unwrap().clone();
    let dispatcher = ProtocolDispatcher::new(index);
    let limits = ProtocolLimits::default();

    let full = envelope(RequestOperation::Read {
        file_id: record.id,
        expected_hash: record.content_hash,
        shape: ReadShape::Full,
    });
    let full_response = dispatcher.dispatch(full.clone());
    assert!(matches!(
        full_response.outcome,
        ResponseOutcome::Success(ResponseResult::Read(_))
    ));

    let mut search = SearchRequest::exact("ZX_TARGET_MARKER");
    search.limit = MATCHES;
    let inspect = envelope(RequestOperation::SearchAndRead {
        search,
        context_before: 2,
        context_after: 2,
        max_reads: MATCHES,
        max_bytes: 32 * 1024,
    });
    let inspect_response = dispatcher.dispatch(inspect.clone());
    assert!(matches!(
        inspect_response.outcome,
        ResponseOutcome::Success(ResponseResult::SearchAndRead(_))
    ));

    let full_request_bytes = encode_request(&full, limits).unwrap().len();
    let inspect_request_bytes = encode_request(&inspect, limits).unwrap().len();
    let full_response_bytes = wire_bytes(&encode_response_frames(&full_response, limits).unwrap());
    let inspect_response_bytes =
        wire_bytes(&encode_response_frames(&inspect_response, limits).unwrap());
    let full_total = full_request_bytes + full_response_bytes;
    let inspect_total = inspect_request_bytes + inspect_response_bytes;
    let reduction = format_percent_reduction(full_total, inspect_total);

    println!("naive_full_request_bytes={full_request_bytes}");
    println!("naive_full_response_bytes={full_response_bytes}");
    println!("naive_full_total_bytes={full_total}");
    println!("bounded_inspect_request_bytes={inspect_request_bytes}");
    println!("bounded_inspect_response_bytes={inspect_response_bytes}");
    println!("bounded_inspect_total_bytes={inspect_total}");
    println!("wire_byte_reduction_pct={reduction}");
    println!("tool_calls_naive=1");
    println!("tool_calls_inspect=1");
    println!("matches_requested={MATCHES}");
}

fn fixture() -> TempDir {
    let temporary = tempfile::tempdir().unwrap();
    let mut source = String::with_capacity(3 * 1024 * 1024);
    for line in 0..SOURCE_LINES {
        if line % 5_000 == 123 {
            writeln!(&mut source, "fn target_{line}() {{ ZX_TARGET_MARKER(); }}").unwrap();
        } else {
            writeln!(&mut source, "fn ordinary_{line}() {{ let x = {line}; }}").unwrap();
        }
    }
    fs::write(temporary.path().join("large.rs"), source).unwrap();
    temporary
}

fn envelope(operation: RequestOperation) -> ProtocolRequest {
    ProtocolRequest {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        operation,
    }
}

fn format_percent_reduction(before: usize, after: usize) -> String {
    if before == 0 {
        return "0.00".into();
    }
    let saved = before.saturating_sub(after);
    let basis_points = saved.saturating_mul(10_000) / before;
    format!("{}.{:02}", basis_points / 100, basis_points % 100)
}

fn wire_bytes(frames: &[Vec<u8>]) -> usize {
    frames.iter().map(Vec::len).sum()
}
