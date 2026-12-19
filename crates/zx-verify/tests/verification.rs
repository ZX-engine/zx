use std::{fs, sync::Arc};
use zx_fs::{WorkspaceFs, inspect_bytes};
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_types::{ContentHash, ErrorCode};
use zx_verify::{ExpectedFileState, VerificationEngine};

fn fixture(content: &[u8]) -> (tempfile::TempDir, Arc<ProjectIndex>) {
    let temporary = tempfile::tempdir().unwrap();
    fs::write(temporary.path().join("file.txt"), content).unwrap();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap(),
    );
    index.scan().unwrap();
    (temporary, index)
}

#[test]
fn verification_reads_actual_filesystem_bytes() {
    let (temporary, index) = fixture(b"original\n");
    let record = index.snapshot().file_by_path("file.txt").unwrap().clone();
    fs::write(temporary.path().join("file.txt"), b"changed\n").unwrap();
    let state = ExpectedFileState {
        file_id: Some(record.id),
        relative_path: "file.txt".into(),
        content_hash: Some(record.content_hash),
        size: Some(record.size),
        encoding: Some(record.encoding),
        line_ending: Some(record.line_ending),
    };
    assert_eq!(
        VerificationEngine::new(index)
            .verify(&[state])
            .unwrap_err()
            .code,
        ErrorCode::VerificationFailed
    );
}

#[test]
fn verify_with_deadline_cancels_expired_budget() {
    let (temporary, index) = fixture(b"original\n");
    let record = index.snapshot().file_by_path("file.txt").unwrap().clone();
    let state = ExpectedFileState {
        file_id: Some(record.id),
        relative_path: "file.txt".into(),
        content_hash: Some(record.content_hash),
        size: Some(record.size),
        encoding: Some(record.encoding),
        line_ending: Some(record.line_ending),
    };
    let engine = VerificationEngine::new(Arc::clone(&index));

    let error = engine
        .verify_with_deadline(
            std::slice::from_ref(&state),
            &zx_types::Deadline::after(std::time::Duration::ZERO),
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Canceled);

    // The workspace is untouched by the canceled verification; a live budget
    // verifies the same state successfully.
    assert_eq!(
        fs::read(temporary.path().join("file.txt")).unwrap(),
        b"original\n"
    );
    let report = engine
        .verify_with_deadline(&[state], &zx_types::Deadline::unbounded())
        .unwrap();
    assert_eq!(report.files_verified, 1);
}

#[test]
fn matching_filesystem_with_stale_index_is_inconsistent() {
    let (temporary, index) = fixture(b"original\n");
    let record = index.snapshot().file_by_path("file.txt").unwrap().clone();
    let changed = b"changed\r\n";
    fs::write(temporary.path().join("file.txt"), changed).unwrap();
    let inspected = inspect_bytes(changed);
    let state = ExpectedFileState {
        file_id: Some(record.id),
        relative_path: "file.txt".into(),
        content_hash: Some(ContentHash::digest(changed)),
        size: Some(changed.len() as u64),
        encoding: Some(inspected.encoding),
        line_ending: Some(inspected.line_ending),
    };
    assert_eq!(
        VerificationEngine::new(index)
            .verify(&[state])
            .unwrap_err()
            .code,
        ErrorCode::IndexInconsistent
    );
}
