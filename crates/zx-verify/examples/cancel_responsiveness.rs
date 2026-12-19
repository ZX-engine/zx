//! Measures cooperative-cancellation responsiveness on large files.
//!
//! Contract (docs/protocol/errors.md): cancellation is honored at safe
//! checkpoints only; a synchronous unit (one file's read+hash) is never cut
//! mid-byte. This example measures wall time between a deadline whose budget
//! expires and the call returning, to demonstrate:
//!
//! 1. Single-state verify: expiry in flight is caught by the final
//!    post-loop checkpoint; the in-flight unit completes, then Canceled.
//! 2. Multi-state verify: expiry while a file unit is in flight returns at
//!    the NEXT per-file boundary; the in-flight unit completes first.
//! 3. Single-file scan: in-flight expiry returns Canceled at the
//!    pre-publication checkpoint and the index is NOT published.
//!
//! Output is CSV: `part,budget_ms,wall_ms,baseline_ms,note`.

use std::{fs, path::Path, sync::Arc, time::Duration, time::Instant};
use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_types::{Deadline, EncodingKind, ErrorCode, FileKind, LineEnding};
use zx_verify::{ExpectedFileState, VerificationEngine};

const UNIT_BYTES: usize = 8 * 1024 * 1024;
const MULTI_STATES: usize = 8;
const SCAN_FILE_BYTES: usize = 64 * 1024 * 1024;
const BUDGET_MS: u64 = 15;

fn main() {
    println!("part,budget_ms,wall_ms,baseline_ms,note");

    // Part 1: one 64 MiB verify state; only checkpoints are the entry (line)
    // checkpoint and the final post-loop one, so the file unit completes
    // before Canceled is reported.
    let root = fixture(1, SCAN_FILE_BYTES);
    let states = vec![expected_state(&root.index, Path::new("f00.txt"))];
    let single_baseline = wall_ms(|| {
        engine(&root)
            .verify_with_deadline(&states, &Deadline::unbounded())
            .unwrap();
    });
    let single_cancel = wall_ms(|| {
        assert_canceled(
            engine(&root)
                .verify_with_deadline(&states, &Deadline::after(Duration::from_millis(BUDGET_MS))),
        );
    });
    println!(
        "single-state-verify-inflight-expiry,{BUDGET_MS},{single_cancel},{single_baseline},canceled after the unit completes"
    );

    // Part 2: eight 8 MiB states; expiry lands while a file unit is in
    // flight, and the call returns at the next per-file boundary. The wall
    // time must exceed the budget itself (cancellation is never immediate).
    let multi = fixture(MULTI_STATES, UNIT_BYTES);
    let states: Vec<ExpectedFileState> = (0..MULTI_STATES)
        .map(|number| expected_state(&multi.index, Path::new(&format!("f{number:02}.txt"))))
        .collect();
    let multi_baseline = wall_ms(|| {
        engine(&multi)
            .verify_with_deadline(&states, &Deadline::unbounded())
            .unwrap();
    });
    let multi_cancel = wall_ms(|| {
        assert_canceled(
            engine(&multi)
                .verify_with_deadline(&states, &Deadline::after(Duration::from_millis(BUDGET_MS))),
        );
    });
    println!(
        "multi-state-verify-next-boundary,{BUDGET_MS},{multi_cancel},{multi_baseline},returns at the next per-file boundary after {multi_baseline}/{MULTI_STATES} ms average units"
    );
    assert!(
        multi_cancel > BUDGET_MS,
        "cancellation latency must exceed the budget: no immediate interruption"
    );

    // Part 3: publish one 64 MiB file normally, then add another 64 MiB
    // file and scan with a budget that expires during its read+hash; the
    // pre-publication checkpoint must reject WITHOUT publishing the new
    // record (no incomplete publication) while the earlier generation stays.
    let scan = fixture(0, 0);
    fs::write(
        scan.temporary.path().join("f00.txt"),
        make_payload(SCAN_FILE_BYTES).as_slice(),
    )
    .unwrap();
    let generation_before = scan.index.snapshot().generation();
    let scan_baseline = wall_ms(|| {
        scan.index.scan().unwrap();
    });
    assert_ne!(
        scan.index.snapshot().generation(),
        generation_before,
        "baseline scan must publish"
    );
    let published_generation = scan.index.snapshot().generation();
    let canceled_generation = published_generation;
    fs::write(
        scan.temporary.path().join("f01.txt"),
        make_payload(SCAN_FILE_BYTES).as_slice(),
    )
    .unwrap();
    let scan_cancel = wall_ms(|| {
        assert_canceled(
            scan.index
                .scan_with_deadline(&Deadline::after(Duration::from_millis(BUDGET_MS))),
        );
    });
    assert_eq!(
        scan.index.snapshot().generation(),
        canceled_generation,
        "a canceled scan must not publish"
    );
    assert!(
        scan.index.snapshot().file_by_path("f01.txt").is_none(),
        "no partially published record may survive a canceled scan"
    );
    println!(
        "single-file-scan-no-publication,{BUDGET_MS},{scan_cancel},{scan_baseline},canceled before publication"
    );
    drop((root.temporary, multi.temporary, scan.temporary));
}

fn make_payload(bytes: usize) -> Vec<u8> {
    let payload = b"cancel-response-unit-line-0123456789\n";
    let mut payload_bytes = Vec::with_capacity(bytes);
    while payload_bytes.len() < bytes {
        let take = (bytes - payload_bytes.len()).min(payload.len());
        payload_bytes.extend_from_slice(&payload[..take]);
    }
    payload_bytes
}

struct Fixture {
    temporary: TempDir,
    index: Arc<ProjectIndex>,
}

fn engine(fixture: &Fixture) -> VerificationEngine {
    VerificationEngine::new(Arc::clone(&fixture.index))
}

fn expected_state(index: &Arc<ProjectIndex>, relative: &Path) -> ExpectedFileState {
    let record = index
        .snapshot()
        .file_by_path(relative.to_str().unwrap())
        .unwrap()
        .clone();
    assert_eq!(record.file_kind, FileKind::Text);
    assert_eq!(record.encoding, EncodingKind::Utf8);
    ExpectedFileState {
        file_id: Some(record.id),
        relative_path: record.relative_path.clone(),
        content_hash: Some(record.content_hash),
        size: Some(record.size),
        encoding: Some(EncodingKind::Utf8),
        line_ending: Some(LineEnding::Lf),
    }
}

fn wall_ms(operation: impl FnOnce()) -> u64 {
    let started = Instant::now();
    operation();
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn assert_canceled<T>(result: zx_types::ZxResult<T>) {
    match result {
        Ok(_) => panic!("expired budget must reject as canceled"),
        Err(error) => assert_eq!(
            error.code,
            ErrorCode::Canceled,
            "unexpected error class: {}",
            error.message
        ),
    }
}

fn fixture(files: usize, bytes_per_file: usize) -> Fixture {
    let temporary = tempfile::tempdir().unwrap();
    let payload = make_payload(bytes_per_file);
    for number in 0..files {
        fs::write(
            temporary.path().join(format!("f{number:02}.txt")),
            payload.as_slice(),
        )
        .unwrap();
    }
    let filesystem: Arc<WorkspaceFs> = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(
            Arc::clone(&filesystem),
            IgnoreRules::default(),
            IndexOptions::default(),
        )
        .unwrap(),
    );
    index.scan().unwrap();
    Fixture { temporary, index }
}
