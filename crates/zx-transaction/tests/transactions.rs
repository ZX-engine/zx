use std::{fs, process::Command, sync::Arc, thread};
use tempfile::TempDir;
use zx_edit::ByteEdit;
use zx_fs::WorkspaceFs;
#[cfg(windows)]
use zx_fs::replacement_recovery_path;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_transaction::{FailureInjection, FailurePoint, TransactionEngine, TransactionOperation};
use zx_types::{ContentHash, ErrorCode, TransactionId, TransactionState};

struct Fixture {
    temporary: TempDir,
    index: Arc<ProjectIndex>,
    engine: TransactionEngine,
}
impl Fixture {
    fn new(files: &[(&str, &[u8])]) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        for (name, bytes) in files {
            let path = temporary.path().join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, bytes).unwrap();
        }
        let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
        filesystem.ensure_directory(".zx").unwrap();
        let index = Arc::new(
            ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default())
                .unwrap(),
        );
        index.scan().unwrap();
        let engine = TransactionEngine::new(Arc::clone(&index));
        Self {
            temporary,
            index,
            engine,
        }
    }
    fn record(&self, path: &str) -> zx_index::FileRecord {
        self.index.snapshot().file_by_path(path).unwrap().clone()
    }
    fn bytes(&self, path: &str) -> Vec<u8> {
        fs::read(self.temporary.path().join(path)).unwrap()
    }
}
fn edit(f: &Fixture, path: &str, start: u64, end: u64, replacement: &[u8]) -> TransactionOperation {
    let r = f.record(path);
    TransactionOperation::Edit {
        file_id: r.id,
        expected_hash: r.content_hash,
        edits: vec![ByteEdit {
            start_byte: start,
            end_byte: end,
            replacement: replacement.to_vec(),
        }],
    }
}

#[test]
fn explicit_lifecycle_and_invalid_transition() {
    let f = Fixture::new(&[("a.txt", b"abc")]);
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    assert_eq!(tx.state(), TransactionState::Created);
    assert_eq!(
        tx.prepare().unwrap_err().code,
        ErrorCode::TransactionStateInvalid
    );
    assert_eq!(tx.state(), TransactionState::Failed);
}

#[test]
fn transaction_deadline_cancels_validation_without_artifacts() {
    let f = Fixture::new(&[("a.txt", b"abc\n")]);

    // Expired budget: validate reports Canceled and the transaction is Failed.
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 0, b"X")]);
    tx.set_deadline(zx_types::Deadline::after(std::time::Duration::ZERO));
    let error = tx.validate().unwrap_err();
    assert_eq!(error.code, ErrorCode::Canceled);
    assert_eq!(tx.state(), TransactionState::Failed);
    assert!(
        !f.temporary.path().join(".zx/transactions").exists(),
        "canceled validate must not leave staging artifacts"
    );

    // External cancel signal via a shared clone: identical behavior.
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 0, b"X")]);
    let deadline = zx_types::Deadline::after(std::time::Duration::from_hours(1));
    let signal = deadline.clone();
    tx.set_deadline(deadline);
    signal.cancel();
    let error = tx.validate().unwrap_err();
    assert_eq!(error.code, ErrorCode::Canceled);

    // Zero-work recovery honors the deadline checkups without inventing work.
    let recovery = f
        .engine
        .recover_all_with_deadline(&zx_types::Deadline::after(std::time::Duration::ZERO))
        .unwrap();
    assert!(recovery.is_empty());

    // A fresh transaction without any deadline proceeds end to end.
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 0, b"X")]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    let result = tx.commit_and_verify().unwrap();
    assert_eq!(result.state, TransactionState::Verified);
    assert_eq!(
        result.verification_state,
        zx_types::VerificationState::Passed
    );
    assert_eq!(f.bytes("a.txt"), b"Xabc\n");
}

// Namespace mutation (create/delete/rename) in transactions is implemented
// only by the identity-bound Windows backend; Unix fails closed.
#[cfg(windows)]
#[test]
fn mixed_multi_file_transaction_commits_and_verifies() {
    let f = Fixture::new(&[
        ("a.txt", b"abc\n"),
        ("delete.txt", b"gone\n"),
        ("rename.txt", b"move\n"),
    ]);
    let delete = f.record("delete.txt");
    let rename = f.record("rename.txt");
    let mut tx = f.engine.create(vec![
        edit(&f, "a.txt", 0, 1, b"A"),
        TransactionOperation::Create {
            relative_path: "created.txt".into(),
            content: b"new\r\n".to_vec(),
            mkdir_parents: false,
        },
        TransactionOperation::Delete {
            file_id: delete.id,
            expected_hash: delete.content_hash,
        },
        TransactionOperation::Rename {
            file_id: rename.id,
            expected_hash: rename.content_hash,
            destination: "moved.txt".into(),
        },
    ]);
    tx.validate().unwrap();
    assert_eq!(tx.state(), TransactionState::Validated);
    tx.prepare().unwrap();
    assert_eq!(tx.state(), TransactionState::Prepared);
    let result = tx.commit_and_verify().unwrap();
    assert_eq!(result.state, TransactionState::Verified);
    assert_eq!(f.bytes("a.txt"), b"Abc\n");
    assert_eq!(f.bytes("created.txt"), b"new\r\n");
    assert!(!f.temporary.path().join("delete.txt").exists());
    assert_eq!(f.bytes("moved.txt"), b"move\n");
    assert_eq!(
        f.index.snapshot().file(rename.id).unwrap().relative_path,
        std::path::Path::new("moved.txt")
    );
}

#[test]
fn later_invalid_operation_prevents_every_mutation() {
    let f = Fixture::new(&[("a.txt", b"abc")]);
    let mut tx = f.engine.create(vec![
        edit(&f, "a.txt", 0, 1, b"A"),
        TransactionOperation::Create {
            relative_path: "a.txt".into(),
            content: b"collision".to_vec(),
            mkdir_parents: false,
        },
    ]);
    assert_eq!(
        tx.validate().unwrap_err().code,
        ErrorCode::TransactionConflict
    );
    assert_eq!(tx.state(), TransactionState::Failed);
    assert_eq!(f.bytes("a.txt"), b"abc");
}

#[test]
fn transaction_paths_reject_traversal_and_platform_absolute_forms() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let mut paths = vec![
        "../outside.txt",
        "nested/../../outside.txt",
        ".zx/forged.zxt",
        ".zx-recovery-0000000000000001-0000000000000002",
        "nested/.ZX-RECOVERY-0000000000000001-0000000000000002",
    ];
    #[cfg(windows)]
    paths.extend([r"C:\outside.txt", r"\\server\share\outside.txt"]);
    #[cfg(unix)]
    paths.push("/outside.txt");
    for path in paths {
        let mut tx = f.engine.create(vec![TransactionOperation::Create {
            relative_path: path.into(),
            content: b"outside".to_vec(),
            mkdir_parents: false,
        }]);
        assert!(matches!(
            tx.validate().unwrap_err().code,
            ErrorCode::InvalidPath | ErrorCode::PathOutsideWorkspace
        ));
        assert_eq!(f.bytes("a.txt"), b"aaa");
    }
}

#[test]
fn middle_commit_failure_rolls_back_all_completed_steps() {
    let f = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb")]);
    let engine = f.engine.clone().with_failure_injection(FailureInjection {
        point: Some(FailurePoint::CommitOperation(1)),
    });
    let mut tx = engine.create(vec![
        edit(&f, "a.txt", 0, 1, b"A"),
        edit(&f, "b.txt", 0, 1, b"B"),
    ]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    assert_eq!(
        tx.commit_and_verify().unwrap_err().code,
        ErrorCode::CommitFailed
    );
    assert_eq!(tx.state(), TransactionState::RolledBack);
    assert_eq!(f.bytes("a.txt"), b"aaa");
    assert_eq!(f.bytes("b.txt"), b"bbb");
}

#[test]
fn first_and_last_commit_failures_restore_every_original() {
    for failing_operation in [0, 2] {
        let f = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb"), ("c.txt", b"ccc")]);
        let engine = f.engine.clone().with_failure_injection(FailureInjection {
            point: Some(FailurePoint::CommitOperation(failing_operation)),
        });
        let mut tx = engine.create(vec![
            edit(&f, "a.txt", 0, 1, b"A"),
            edit(&f, "b.txt", 0, 1, b"B"),
            edit(&f, "c.txt", 0, 1, b"C"),
        ]);
        tx.validate().unwrap();
        tx.prepare().unwrap();
        assert_eq!(
            tx.commit_and_verify().unwrap_err().code,
            ErrorCode::CommitFailed
        );
        assert_eq!(f.bytes("a.txt"), b"aaa");
        assert_eq!(f.bytes("b.txt"), b"bbb");
        assert_eq!(f.bytes("c.txt"), b"ccc");
    }
}

#[test]
fn interrupted_prefix_is_recovered_after_restart() {
    let f = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb")]);
    let mut tx = f.engine.create(vec![
        edit(&f, "a.txt", 0, 1, b"A"),
        edit(&f, "b.txt", 0, 1, b"B"),
    ]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    tx.interrupt_after(1).unwrap();
    assert_eq!(f.bytes("a.txt"), b"Aaa");
    let restarted = TransactionEngine::new(Arc::clone(&f.index));
    let reports = restarted.recover_all().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].state, TransactionState::RolledBack);
    assert_eq!(f.bytes("a.txt"), b"aaa");
    assert_eq!(f.bytes("b.txt"), b"bbb");
}

#[test]
fn externally_modified_edit_source_rejects_at_prepare_without_staging() {
    let f = Fixture::new(&[("a.txt", b"original\n")]);
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 0, b">")]);
    tx.validate().unwrap();
    // Tamper strictly between validate() and prepare(): the plan references
    // bytes that no longer exist on disk.
    fs::write(f.temporary.path().join("a.txt"), b"tampered\n").unwrap();
    let error = tx.prepare().unwrap_err();
    assert_eq!(error.code, ErrorCode::TransactionConflict);
    assert!(error.message.contains("changed after validation"));
    assert_eq!(error.recoverability, zx_types::Recoverability::Refresh);
    // Nothing was staged: the transaction's own directory was removed by the
    // failed prepare (the container directory may legitimately remain).
    assert!(
        !f.temporary
            .path()
            .join(".zx/transactions")
            .join(tx.id().to_string())
            .exists()
    );
    assert_eq!(f.bytes("a.txt"), b"tampered\n");
    // After a rescan the fresh plan is re-runnable end to end.
    f.index.rebuild().unwrap();
    assert_eq!(
        f.record("a.txt").content_hash,
        ContentHash::digest(b"tampered\n")
    );
    let mut retry = f.engine.create(vec![edit(&f, "a.txt", 0, 0, b">")]);
    retry.validate().unwrap();
    retry.prepare().unwrap();
    let result = retry.commit_and_verify().unwrap();
    assert_eq!(result.state, TransactionState::Verified);
    assert_eq!(f.bytes("a.txt"), b">tampered\n");
}

#[cfg(windows)]
#[test]
fn externally_modified_delete_and_rename_sources_reject_at_prepare() {
    // Delete case: tampering between validate() and prepare() must abort the
    // deletion and leave the (tampered) file on disk.
    let f = Fixture::new(&[("gone.txt", b"delete-me\n")]);
    let record = f.record("gone.txt");
    let mut tx = f.engine.create(vec![TransactionOperation::Delete {
        file_id: record.id,
        expected_hash: record.content_hash,
    }]);
    tx.validate().unwrap();
    fs::write(f.temporary.path().join("gone.txt"), b"tampered\n").unwrap();
    let error = tx.prepare().unwrap_err();
    assert_eq!(error.code, ErrorCode::TransactionConflict);
    assert_eq!(f.bytes("gone.txt"), b"tampered\n");
    assert!(
        !f.temporary
            .path()
            .join(".zx/transactions")
            .join(tx.id().to_string())
            .exists()
    );
    f.index.rebuild().unwrap();
    let refreshed = f.record("gone.txt");
    let mut retry = f.engine.create(vec![TransactionOperation::Delete {
        file_id: refreshed.id,
        expected_hash: refreshed.content_hash,
    }]);
    retry.validate().unwrap();
    retry.prepare().unwrap();
    retry.commit_and_verify().unwrap();
    assert!(!f.temporary.path().join("gone.txt").exists());

    // Rename case: the same tamper contract applies to the rename source.
    let f = Fixture::new(&[("src.txt", b"rename-me\n")]);
    let record = f.record("src.txt");
    let mut tx = f.engine.create(vec![TransactionOperation::Rename {
        file_id: record.id,
        expected_hash: record.content_hash,
        destination: "moved.txt".into(),
    }]);
    tx.validate().unwrap();
    fs::write(f.temporary.path().join("src.txt"), b"tampered\n").unwrap();
    let error = tx.prepare().unwrap_err();
    assert_eq!(error.code, ErrorCode::TransactionConflict);
    assert!(!f.temporary.path().join("moved.txt").exists());
    assert_eq!(f.bytes("src.txt"), b"tampered\n");
    assert!(
        !f.temporary
            .path()
            .join(".zx/transactions")
            .join(tx.id().to_string())
            .exists()
    );
}

#[test]
fn deadline_cancel_during_commit_rolls_back_or_recovers_to_original_state() {
    let count = 24_usize;
    let mut files = Vec::with_capacity(count);
    let mut originals = Vec::with_capacity(count);
    for index in 0..count {
        let name = format!("c{index:02}.txt");
        let payload: Vec<u8> = format!("payload-{index:02}-").repeat(256).into_bytes();
        files.push((name.clone(), payload.clone()));
        originals.push((name, payload));
    }
    let borrowed: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    let f = Fixture::new(&borrowed);
    let operations: Vec<TransactionOperation> = (0..count)
        .map(|index| edit(&f, format!("c{index:02}.txt").as_str(), 0, 1, b"X"))
        .collect();
    let deadline = zx_types::Deadline::after(std::time::Duration::from_hours(1));
    let signal = deadline.clone();
    let mut tx = f.engine.create(operations);
    tx.set_deadline(deadline);
    tx.validate().unwrap();
    tx.prepare().unwrap();

    // Watch until the commit actively writes beyond preparation (journal
    // sequence 2 = the Committing record), then raise the cancel signal.
    let root = f.temporary.path().join(".zx/transactions");
    let watcher = thread::spawn(move || {
        for _ in 0..30_000 {
            if let Ok(entries) = fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if name
                        .to_string_lossy()
                        .starts_with("journal-00000000000000000002")
                    {
                        signal.cancel();
                        return;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    });
    let outcome = tx.commit_and_verify();
    watcher.join().unwrap();
    match outcome {
        Ok(result) => assert_eq!(result.state, TransactionState::Verified),
        Err(error) => {
            if error.code == ErrorCode::Canceled {
                // Rollback completion, not failure: workspace equals originals.
                assert_eq!(tx.state(), TransactionState::RolledBack);
                for (name, original) in &originals {
                    assert_eq!(f.bytes(name).as_slice(), original.as_slice());
                }
                assert!(f.engine.recover_all().unwrap().is_empty());
            } else if error.code == ErrorCode::RecoveryRequired {
                // Rollback could not be proven in-flight; recovery finishes it
                // and the original content is proven again.
                let restarted = TransactionEngine::new(Arc::clone(&f.index));
                let reports = restarted.recover_all().unwrap();
                assert_eq!(reports.len(), 1);
                assert_eq!(reports[0].state, TransactionState::RolledBack);
                for (name, original) in &originals {
                    assert_eq!(f.bytes(name).as_slice(), original.as_slice());
                }
            } else {
                panic!("unexpected commit/cancel outcome: {}", error.message);
            }
        }
    }
    // The runtime stays usable after the canceled request: a fresh
    // transaction (with the current snapshot hashes) commits and verifies.
    let mut fresh = f.engine.create(vec![edit(&f, "c00.txt", 0, 1, b"Q")]);
    fresh.validate().unwrap();
    fresh.prepare().unwrap();
    assert_eq!(
        fresh.commit_and_verify().unwrap().state,
        TransactionState::Verified
    );
}

#[cfg(windows)]
#[test]
fn recovery_restores_original_moved_before_publication() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let record = f.record("a.txt");
    let identity = record.filesystem_identity.unwrap();
    let recovery = replacement_recovery_path("a.txt", identity).unwrap();
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    drop(tx); // Simulate loss of the live process and its OS locks.

    // Reproduce the exact interruption point after the original is moved away
    // and before the replacement is published.
    fs::rename(
        f.temporary.path().join("a.txt"),
        f.temporary.path().join(&recovery),
    )
    .unwrap();
    assert!(!f.temporary.path().join("a.txt").exists());
    assert_eq!(f.bytes(recovery.to_str().unwrap()), b"aaa");

    let restarted = TransactionEngine::new(Arc::clone(&f.index));
    let reports = restarted.recover_all().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].state, TransactionState::RolledBack);
    assert_eq!(f.bytes("a.txt"), b"aaa");
    assert!(!f.temporary.path().join(recovery).exists());
}

#[cfg(windows)]
#[test]
fn recovery_finishes_rollback_when_published_object_is_in_recovery_name() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    tx.interrupt_after_unjournaled_operation().unwrap();
    drop(tx); // Simulate process termination after the journaled publication.

    let filesystem = WorkspaceFs::open(f.temporary.path()).unwrap();
    let current = filesystem.metadata_relative("a.txt").unwrap();
    let published_identity = current.filesystem_identity.unwrap();
    let recovery = replacement_recovery_path("a.txt", published_identity).unwrap();
    filesystem
        .rename_file_if(
            "a.txt",
            &recovery,
            ContentHash::digest(b"Aaa"),
            published_identity,
        )
        .unwrap();
    assert!(!f.temporary.path().join("a.txt").exists());
    assert_eq!(f.bytes(recovery.to_str().unwrap()), b"Aaa");

    let restarted = TransactionEngine::new(Arc::clone(&f.index));
    let reports = restarted.recover_all().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].state, TransactionState::RolledBack);
    assert_eq!(f.bytes("a.txt"), b"aaa");
    assert!(!f.temporary.path().join(recovery).exists());
}

#[test]
fn external_change_during_recovery_is_preserved_as_conflict() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    tx.interrupt_after(1).unwrap();
    fs::write(f.temporary.path().join("a.txt"), b"external").unwrap();
    let error = TransactionEngine::new(Arc::clone(&f.index))
        .recover_all()
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::RecoveryConflict);
    assert_eq!(f.bytes("a.txt"), b"external");
}

#[test]
fn same_content_edit_substitution_after_unjournaled_publication_is_preserved() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    tx.interrupt_after_unjournaled_operation().unwrap();
    fs::rename(
        f.temporary.path().join("a.txt"),
        f.temporary.path().join("published.txt"),
    )
    .unwrap();
    fs::write(f.temporary.path().join("a.txt"), b"Aaa").unwrap();
    for _ in 0..2 {
        let error = TransactionEngine::new(Arc::clone(&f.index))
            .recover_all()
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryConflict);
        assert_eq!(f.bytes("a.txt"), b"Aaa");
        assert_eq!(f.bytes("published.txt"), b"Aaa");
    }
}

#[cfg(windows)]
#[test]
fn same_content_create_substitution_after_unjournaled_publication_is_preserved() {
    let f = Fixture::new(&[]);
    let mut tx = f.engine.create(vec![TransactionOperation::Create {
        relative_path: "created.txt".into(),
        content: b"same bytes".to_vec(),
        mkdir_parents: false,
    }]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    tx.interrupt_after_unjournaled_operation().unwrap();
    fs::rename(
        f.temporary.path().join("created.txt"),
        f.temporary.path().join("original.txt"),
    )
    .unwrap();
    fs::write(f.temporary.path().join("created.txt"), b"same bytes").unwrap();
    for _ in 0..2 {
        let error = TransactionEngine::new(Arc::clone(&f.index))
            .recover_all()
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryConflict);
        assert_eq!(f.bytes("created.txt"), b"same bytes");
        assert_eq!(f.bytes("original.txt"), b"same bytes");
    }
}

#[cfg(windows)]
#[test]
fn unjournaled_create_recovery_uses_prepublication_identity() {
    let f = Fixture::new(&[]);
    let mut tx = f.engine.create(vec![TransactionOperation::Create {
        relative_path: "created.txt".into(),
        content: b"new bytes".to_vec(),
        mkdir_parents: false,
    }]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    tx.interrupt_after_unjournaled_operation().unwrap();
    assert_eq!(f.bytes("created.txt"), b"new bytes");
    let restarted = TransactionEngine::new(Arc::clone(&f.index));
    assert_eq!(
        restarted.recover_all().unwrap()[0].state,
        TransactionState::RolledBack
    );
    assert!(!f.temporary.path().join("created.txt").exists());
    assert!(restarted.recover_all().unwrap().is_empty());
}

#[cfg(windows)]
#[test]
fn same_content_rename_substitution_after_publication_is_preserved() {
    let f = Fixture::new(&[("source.txt", b"same bytes")]);
    let record = f.record("source.txt");
    let mut tx = f.engine.create(vec![TransactionOperation::Rename {
        file_id: record.id,
        expected_hash: record.content_hash,
        destination: "destination.txt".into(),
    }]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    tx.interrupt_after_unjournaled_operation().unwrap();
    fs::rename(
        f.temporary.path().join("destination.txt"),
        f.temporary.path().join("published.txt"),
    )
    .unwrap();
    fs::write(f.temporary.path().join("destination.txt"), b"same bytes").unwrap();
    assert_eq!(
        TransactionEngine::new(Arc::clone(&f.index))
            .recover_all()
            .unwrap_err()
            .code,
        ErrorCode::RecoveryConflict
    );
    assert_eq!(f.bytes("destination.txt"), b"same bytes");
    assert!(!f.temporary.path().join("source.txt").exists());
}

#[test]
fn previous_journal_version_is_rejected_even_with_valid_checksum() {
    for version in [1_u16, 2] {
        let f = Fixture::new(&[("a.txt", b"aaa")]);
        let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
        tx.validate().unwrap();
        tx.prepare().unwrap();
        let root = f
            .temporary
            .path()
            .join(".zx/transactions")
            .join(tx.id().to_string());
        let journal = fs::read_dir(root)
            .unwrap()
            .map(Result::unwrap)
            .find(|entry| entry.file_name().to_string_lossy().starts_with("journal-"))
            .unwrap()
            .path();
        let mut bytes = fs::read(&journal).unwrap();
        bytes[4..6].copy_from_slice(&version.to_le_bytes());
        let data_length = bytes.len() - 32;
        let checksum = ContentHash::digest(&bytes[..data_length]);
        bytes[data_length..].copy_from_slice(checksum.as_bytes());
        fs::write(journal, bytes).unwrap();
        drop(tx);
        assert_eq!(
            TransactionEngine::new(Arc::clone(&f.index))
                .recover_all()
                .unwrap_err()
                .code,
            ErrorCode::RecoveryJournalCorrupt
        );
        assert_eq!(f.bytes("a.txt"), b"aaa");
    }
}

#[test]
fn external_change_after_prepare_is_never_overwritten() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    fs::write(f.temporary.path().join("a.txt"), b"external").unwrap();
    assert_eq!(
        tx.commit_and_verify().unwrap_err().code,
        ErrorCode::RecoveryRequired
    );
    assert_eq!(f.bytes("a.txt"), b"external");
}

#[test]
fn substituted_create_and_rename_destinations_are_preserved() {
    let f = Fixture::new(&[("rename.txt", b"rename")]);
    let renamed = f.record("rename.txt");
    let mut create = f.engine.create(vec![TransactionOperation::Create {
        relative_path: "created.txt".into(),
        content: b"ZX".to_vec(),
        mkdir_parents: false,
    }]);
    create.validate().unwrap();
    create.prepare().unwrap();
    fs::write(f.temporary.path().join("created.txt"), b"external-create").unwrap();
    assert_eq!(
        create.commit_and_verify().unwrap_err().code,
        ErrorCode::RecoveryRequired
    );
    assert_eq!(f.bytes("created.txt"), b"external-create");

    let mut rename = f.engine.create(vec![TransactionOperation::Rename {
        file_id: renamed.id,
        expected_hash: renamed.content_hash,
        destination: "destination.txt".into(),
    }]);
    rename.validate().unwrap();
    rename.prepare().unwrap();
    fs::write(
        f.temporary.path().join("destination.txt"),
        b"external-rename",
    )
    .unwrap();
    assert_eq!(
        rename.commit_and_verify().unwrap_err().code,
        ErrorCode::RecoveryRequired
    );
    assert_eq!(f.bytes("rename.txt"), b"rename");
    assert_eq!(f.bytes("destination.txt"), b"external-rename");
}

#[test]
fn corrupted_staged_bytes_are_rejected_before_final_mutation() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    let stage = f
        .temporary
        .path()
        .join(".zx/transactions")
        .join(tx.id().to_string())
        .join("stage/00000000.bin");
    fs::write(stage, b"corrupt").unwrap();
    let error = tx.commit_and_verify().unwrap_err();
    assert_eq!(error.code, ErrorCode::CommitFailed);
    assert!(error.message.contains("StagingFailed"));
    assert_eq!(f.bytes("a.txt"), b"aaa");
}

#[test]
fn corrupt_and_truncated_journals_are_rejected() {
    for truncate in [false, true] {
        let f = Fixture::new(&[("a.txt", b"aaa")]);
        let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
        tx.validate().unwrap();
        tx.prepare().unwrap();
        let root = f
            .temporary
            .path()
            .join(".zx/transactions")
            .join(tx.id().to_string());
        let journal = fs::read_dir(root)
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| e.file_name().to_string_lossy().starts_with("journal-"))
            .unwrap()
            .path();
        let mut bytes = fs::read(&journal).unwrap();
        if truncate {
            bytes.truncate(bytes.len() / 2);
        } else {
            bytes[10] ^= 0xff;
        }
        fs::write(journal, bytes).unwrap();
        // Recovery deliberately skips live transactions. Simulate the owner
        // exiting before asking another engine to inspect its journal.
        drop(tx);
        assert_eq!(
            TransactionEngine::new(Arc::clone(&f.index))
                .recover_all()
                .unwrap_err()
                .code,
            ErrorCode::RecoveryJournalCorrupt
        );
    }
}

#[test]
fn journal_directory_identity_mismatch_is_rejected() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    let transactions = f.temporary.path().join(".zx/transactions");
    fs::rename(
        transactions.join(tx.id().to_string()),
        transactions.join("00000000-0000-0000-0000-000000000000"),
    )
    .unwrap();
    assert_eq!(
        TransactionEngine::new(Arc::clone(&f.index))
            .recover_all()
            .unwrap_err()
            .code,
        ErrorCode::RecoveryJournalCorrupt
    );
    assert_eq!(f.bytes("a.txt"), b"aaa");
}

#[test]
fn orphan_unjournaled_transaction_directory_does_not_block_recovery() {
    let f = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb")]);
    let mut tx = f.engine.create(vec![
        edit(&f, "a.txt", 0, 1, b"A"),
        edit(&f, "b.txt", 0, 1, b"B"),
    ]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    tx.interrupt_after(1).unwrap();
    drop(tx);
    assert_eq!(f.bytes("a.txt"), b"Aaa");

    // Crash window before the first journal publication: the transaction
    // directory exists with its internal staging shell but no journal.
    let orphan = TransactionId::new();
    let root = f
        .temporary
        .path()
        .join(".zx/transactions")
        .join(orphan.to_string());
    fs::create_dir_all(root.join("stage")).unwrap();
    fs::create_dir_all(root.join("undo")).unwrap();
    fs::write(root.join("stage/00000000.bin"), b"staged").unwrap();
    fs::write(root.join("undo/00000000.bin"), b"undo").unwrap();

    let restarted = TransactionEngine::new(Arc::clone(&f.index));
    let reports = restarted.recover_all().unwrap();
    assert_eq!(reports.len(), 1, "unrelated valid transaction must recover");
    assert_eq!(reports[0].state, TransactionState::RolledBack);
    assert!(!root.exists(), "orphan staging shell must be cleaned");
    assert_eq!(f.bytes("a.txt"), b"aaa");
    assert_eq!(f.bytes("b.txt"), b"bbb");
    assert!(
        restarted.recover_all().unwrap().is_empty(),
        "recovery must stay idempotent"
    );

    // An orphan directory with unrecognized content must be reported, never
    // deleted: a missing journal is not proof that arbitrary data is garbage.
    let suspicious = f
        .temporary
        .path()
        .join(".zx/transactions")
        .join(TransactionId::new().to_string());
    fs::create_dir_all(suspicious.join("stage")).unwrap();
    fs::write(suspicious.join("stage/00000000.bin"), b"staged").unwrap();
    fs::write(suspicious.join("unexpected.txt"), b"keep").unwrap();
    let error = TransactionEngine::new(Arc::clone(&f.index))
        .recover_all()
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::RecoveryJournalIncomplete);
    assert!(
        suspicious.exists(),
        "unrecognized transaction data must never be deleted"
    );
}

#[test]
fn corrupt_journal_does_not_block_recovery_of_unrelated_transactions() {
    let f = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb")]);

    // One prepared transaction whose journal is corrupted.
    let mut corrupt = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    corrupt.validate().unwrap();
    corrupt.prepare().unwrap();
    let corrupt_root = f
        .temporary
        .path()
        .join(".zx/transactions")
        .join(corrupt.id().to_string());
    let journal = fs::read_dir(&corrupt_root)
        .unwrap()
        .filter_map(Result::ok)
        .find(|entry| entry.file_name().to_string_lossy().starts_with("journal-"))
        .unwrap()
        .path();
    let mut bytes = fs::read(&journal).unwrap();
    bytes[10] ^= 0xff;
    fs::write(&journal, bytes).unwrap();
    drop(corrupt);

    // A second, valid interrupted transaction that must still be recovered.
    let mut valid = f.engine.create(vec![
        edit(&f, "a.txt", 0, 1, b"X"),
        edit(&f, "b.txt", 0, 1, b"Y"),
    ]);
    valid.validate().unwrap();
    valid.prepare().unwrap();
    valid.interrupt_after(1).unwrap();
    drop(valid);
    assert_eq!(f.bytes("a.txt"), b"Xaa");

    let restarted = TransactionEngine::new(Arc::clone(&f.index));
    let error = restarted.recover_all().unwrap_err();
    assert_eq!(error.code, ErrorCode::RecoveryJournalCorrupt);
    assert_eq!(
        f.bytes("a.txt"),
        b"aaa",
        "valid transaction must be restored"
    );
    assert_eq!(f.bytes("b.txt"), b"bbb");
    assert!(
        corrupt_root.exists(),
        "the corrupt journal directory must be preserved as evidence"
    );
    // The error is reported again on the next pass instead of being hidden.
    assert_eq!(
        restarted.recover_all().unwrap_err().code,
        ErrorCode::RecoveryJournalCorrupt
    );
}

#[test]
fn recovery_deadline_stops_before_pending_journals_and_preserves_recoverability() {
    let f = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb")]);
    let mut tx = f.engine.create(vec![
        edit(&f, "a.txt", 0, 1, b"A"),
        edit(&f, "b.txt", 0, 1, b"B"),
    ]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    tx.interrupt_after(1).unwrap();
    drop(tx);
    assert_eq!(f.bytes("a.txt"), b"Aaa");

    let interrupted = TransactionEngine::new(Arc::clone(&f.index));
    let error = interrupted
        .recover_all_with_deadline(&zx_types::Deadline::after(std::time::Duration::ZERO))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Canceled);
    assert_eq!(
        f.bytes("a.txt"),
        b"Aaa",
        "a canceled recovery must not partially repair the filesystem"
    );

    let reports = interrupted.recover_all().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(f.bytes("a.txt"), b"aaa");
    assert_eq!(f.bytes("b.txt"), b"bbb");
}

#[cfg(windows)]
#[test]
fn transaction_create_rejects_parent_directory_creation_atomically() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let mut tx = f.engine.create(vec![
        TransactionOperation::Create {
            relative_path: "nested/new.txt".into(),
            content: b"new".to_vec(),
            mkdir_parents: true,
        },
        edit(&f, "a.txt", 0, 1, b"A"),
    ]);
    let error = tx.validate().unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidOperation);
    assert!(
        !f.temporary.path().join("nested").exists(),
        "validation must not create parent directories"
    );
    assert_eq!(f.bytes("a.txt"), b"aaa");

    // Existing parents keep the flag usable without mutating during validation.
    fs::create_dir(f.temporary.path().join("existing")).unwrap();
    let mut accepted = f.engine.create(vec![
        TransactionOperation::Create {
            relative_path: "existing/new.txt".into(),
            content: b"new".to_vec(),
            mkdir_parents: true,
        },
        edit(&f, "a.txt", 0, 1, b"B"),
    ]);
    accepted.validate().unwrap();
    accepted.prepare().unwrap();
    accepted.commit_and_verify().unwrap();
    assert_eq!(f.bytes("existing/new.txt"), b"new");
    assert_eq!(f.bytes("a.txt"), b"Baa");
}

#[test]
fn applied_rename_is_rolled_back_when_a_later_operation_fails() {
    let f = Fixture::new(&[("a.txt", b"aaa"), ("rename.txt", b"move\n")]);
    let rename = f.record("rename.txt");
    let engine = f.engine.clone().with_failure_injection(FailureInjection {
        point: Some(FailurePoint::CommitOperation(1)),
    });
    let mut tx = engine.create(vec![
        TransactionOperation::Rename {
            file_id: rename.id,
            expected_hash: rename.content_hash,
            destination: "moved.txt".into(),
        },
        edit(&f, "a.txt", 0, 1, b"A"),
    ]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    assert_eq!(
        tx.commit_and_verify().unwrap_err().code,
        ErrorCode::CommitFailed
    );
    assert_eq!(tx.state(), TransactionState::RolledBack);
    assert!(
        f.temporary.path().join("rename.txt").exists(),
        "the applied rename must be undone"
    );
    assert!(
        !f.temporary.path().join("moved.txt").exists(),
        "the rename destination must not survive rollback"
    );
    assert_eq!(f.bytes("rename.txt"), b"move\n");
    assert_eq!(f.bytes("a.txt"), b"aaa");
}

#[test]
fn stale_and_hard_link_transactions_reject() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let record = f.record("a.txt");
    fs::write(f.temporary.path().join("a.txt"), b"changed").unwrap();
    let mut stale = f.engine.create(vec![TransactionOperation::Delete {
        file_id: record.id,
        expected_hash: record.content_hash,
    }]);
    assert_eq!(stale.validate().unwrap_err().code, ErrorCode::IndexStale);
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    fs::hard_link(
        f.temporary.path().join("a.txt"),
        f.temporary.path().join("alias.txt"),
    )
    .unwrap();
    f.index.scan().unwrap();
    let r = f.record("a.txt");
    let mut linked = f.engine.create(vec![TransactionOperation::Delete {
        file_id: r.id,
        expected_hash: r.content_hash,
    }]);
    assert_eq!(
        linked.validate().unwrap_err().code,
        ErrorCode::HardLinkAmbiguous
    );
}

#[test]
fn concurrent_prepared_transactions_have_one_stale_loser() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let mut first = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    let mut second = f.engine.create(vec![edit(&f, "a.txt", 2, 3, b"Z")]);
    first.validate().unwrap();
    second.validate().unwrap();
    // Preparing holds the path lock until commit; preparing both sequentially
    // on this thread would deadlock before either commit could start.
    let a = thread::spawn(move || {
        first.prepare()?;
        first.commit_and_verify()
    });
    let b = thread::spawn(move || {
        second.prepare()?;
        second.commit_and_verify()
    });
    let results = [a.join().unwrap(), b.join().unwrap()];
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(
        results
            .iter()
            .filter_map(|r| r.as_ref().err())
            .any(|e| matches!(
                e.code,
                ErrorCode::CommitFailed
                    | ErrorCode::RecoveryRequired
                    | ErrorCode::TransactionConflict
            ))
    );
}

#[test]
fn generated_transactions_match_independent_model() {
    for seed in 0..24_u8 {
        let original = b"abcdefghijklmnopqrstuvwxyz".to_vec();
        let f = Fixture::new(&[("a.txt", &original)]);
        let start = usize::from(seed % 10);
        let replacement = vec![b'0' + seed % 10; b'1' as usize % 3 + 1];
        let mut expected = original.clone();
        expected.splice(start..start + 2, replacement.clone());
        let mut tx = f.engine.create(vec![edit(
            &f,
            "a.txt",
            start as u64,
            (start + 2) as u64,
            &replacement,
        )]);
        tx.validate().unwrap();
        tx.prepare().unwrap();
        tx.commit_and_verify().unwrap();
        assert_eq!(f.bytes("a.txt"), expected);
        assert_eq!(
            f.record("a.txt").content_hash,
            ContentHash::digest(&expected)
        );
    }
}

#[cfg(windows)]
#[test]
fn generated_mixed_transactions_match_namespace_model() {
    for seed in 0..12_u8 {
        let editable = format!("alpha-{seed}");
        let deleted = format!("delete-{seed}");
        let renamed = format!("rename-{seed}");
        let f = Fixture::new(&[
            ("edit.txt", editable.as_bytes()),
            ("delete.txt", deleted.as_bytes()),
            ("rename.txt", renamed.as_bytes()),
        ]);
        let edit_record = f.record("edit.txt");
        let delete_record = f.record("delete.txt");
        let rename_record = f.record("rename.txt");
        let byte_edit = match seed % 3 {
            0 => ByteEdit {
                start_byte: 0,
                end_byte: 0,
                replacement: b"I".to_vec(),
            },
            1 => ByteEdit {
                start_byte: 0,
                end_byte: 1,
                replacement: b"R".to_vec(),
            },
            _ => ByteEdit {
                start_byte: 0,
                end_byte: 1,
                replacement: Vec::new(),
            },
        };
        let mut expected_edit = editable.into_bytes();
        let start = usize::try_from(byte_edit.start_byte).unwrap();
        let end = usize::try_from(byte_edit.end_byte).unwrap();
        expected_edit.splice(start..end, byte_edit.replacement.clone());
        let created = format!("created-{seed}");
        let mut tx = f.engine.create(vec![
            TransactionOperation::Edit {
                file_id: edit_record.id,
                expected_hash: edit_record.content_hash,
                edits: vec![byte_edit],
            },
            TransactionOperation::Create {
                relative_path: "created.txt".into(),
                content: created.as_bytes().to_vec(),
                mkdir_parents: false,
            },
            TransactionOperation::Delete {
                file_id: delete_record.id,
                expected_hash: delete_record.content_hash,
            },
            TransactionOperation::Rename {
                file_id: rename_record.id,
                expected_hash: rename_record.content_hash,
                destination: "moved.txt".into(),
            },
        ]);
        tx.validate().unwrap();
        tx.prepare().unwrap();
        tx.commit_and_verify().unwrap();
        assert_eq!(f.bytes("edit.txt"), expected_edit);
        assert_eq!(f.bytes("created.txt"), created.as_bytes());
        assert!(!f.temporary.path().join("delete.txt").exists());
        assert!(!f.temporary.path().join("rename.txt").exists());
        assert_eq!(f.bytes("moved.txt"), renamed.as_bytes());
    }
}

#[test]
fn failure_injection_classifies_journal_staging_rollback_index_and_verification() {
    for point in [FailurePoint::JournalWrite, FailurePoint::StagingWrite] {
        let f = Fixture::new(&[("a.txt", b"aaa")]);
        let engine = f
            .engine
            .clone()
            .with_failure_injection(FailureInjection { point: Some(point) });
        let mut tx = engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
        tx.validate().unwrap();
        assert!(tx.prepare().is_err());
        assert_eq!(f.bytes("a.txt"), b"aaa");
    }
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let engine = f.engine.clone().with_failure_injection(FailureInjection {
        point: Some(FailurePoint::RollbackOperation(0)),
    });
    let mut tx = engine.create(vec![
        edit(&f, "a.txt", 0, 1, b"A"),
        TransactionOperation::Create {
            relative_path: "collision.txt".into(),
            content: b"x".to_vec(),
            mkdir_parents: false,
        },
    ]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    fs::write(f.temporary.path().join("collision.txt"), b"external").unwrap();
    assert_eq!(
        tx.commit_and_verify().unwrap_err().code,
        ErrorCode::RecoveryRequired
    );
    assert_eq!(tx.state(), TransactionState::RecoveryRequired);
    for point in [FailurePoint::IndexPublication, FailurePoint::Verification] {
        let f = Fixture::new(&[("a.txt", b"aaa")]);
        let engine = f
            .engine
            .clone()
            .with_failure_injection(FailureInjection { point: Some(point) });
        let mut tx = engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
        tx.validate().unwrap();
        tx.prepare().unwrap();
        assert_eq!(
            tx.commit_and_verify().unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        assert_eq!(tx.state(), TransactionState::RecoveryRequired);
    }
}

#[test]
fn journal_write_and_flush_failures_after_mutation_trigger_rollback() {
    for point in [
        FailurePoint::JournalWriteSequence(3),
        FailurePoint::JournalFlushSequence(3),
    ] {
        let f = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb")]);
        let engine = f
            .engine
            .clone()
            .with_failure_injection(FailureInjection { point: Some(point) });
        let mut tx = engine.create(vec![
            edit(&f, "a.txt", 0, 1, b"A"),
            edit(&f, "b.txt", 0, 1, b"B"),
        ]);
        tx.validate().unwrap();
        tx.prepare().unwrap();
        assert_eq!(
            tx.commit_and_verify().unwrap_err().code,
            ErrorCode::CommitFailed
        );
        assert_eq!(tx.state(), TransactionState::RolledBack);
        assert_eq!(f.bytes("a.txt"), b"aaa");
        assert_eq!(f.bytes("b.txt"), b"bbb");
    }
}

#[test]
fn cleanup_failure_leaves_a_verified_journal_that_restart_removes() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let engine = f.engine.clone().with_failure_injection(FailureInjection {
        point: Some(FailurePoint::Cleanup),
    });
    let mut tx = engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    assert!(tx.commit_and_verify().is_err());
    assert_eq!(tx.state(), TransactionState::Verified);
    assert_eq!(f.bytes("a.txt"), b"Aaa");
    let reports = TransactionEngine::new(Arc::clone(&f.index))
        .recover_all()
        .unwrap();
    assert!(reports.is_empty());
    assert!(
        fs::read_dir(f.temporary.path().join(".zx/transactions"))
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn subprocess_termination_is_recovered_on_restart() {
    if let Ok(root) = std::env::var("ZX_TRANSACTION_CRASH_CHILD") {
        let filesystem = Arc::new(WorkspaceFs::open(&root).unwrap());
        let index = Arc::new(
            ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default())
                .unwrap(),
        );
        let engine = TransactionEngine::new(Arc::clone(&index));
        let record = index.snapshot().file_by_path("a.txt").unwrap().clone();
        let mut tx = engine.create(vec![TransactionOperation::Edit {
            file_id: record.id,
            expected_hash: record.content_hash,
            edits: vec![ByteEdit {
                start_byte: 0,
                end_byte: 1,
                replacement: b"A".to_vec(),
            }],
        }]);
        tx.validate().unwrap();
        tx.prepare().unwrap();
        tx.interrupt_after_unjournaled_operation().unwrap();
        std::process::abort();
    }
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let status = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("subprocess_termination_is_recovered_on_restart")
        .arg("--nocapture")
        .env("ZX_TRANSACTION_CRASH_CHILD", f.temporary.path())
        .status()
        .unwrap();
    assert!(!status.success());
    assert_eq!(f.bytes("a.txt"), b"Aaa");
    let reports = TransactionEngine::new(Arc::clone(&f.index))
        .recover_all()
        .unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(f.bytes("a.txt"), b"aaa");
}

#[cfg(unix)]
#[test]
fn symlink_staging_escape_is_rejected() {
    use std::os::unix::fs::symlink;

    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let outside = f.temporary.path().join("outside");
    fs::create_dir(&outside).unwrap();
    f.index
        .filesystem()
        .ensure_directory(".zx/transactions")
        .unwrap();
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    tx.validate().unwrap();
    let root = f
        .temporary
        .path()
        .join(".zx/transactions")
        .join(tx.id().to_string());
    symlink(&outside, &root).unwrap();
    assert_eq!(tx.prepare().unwrap_err().code, ErrorCode::SymlinkEscape);
    assert_eq!(f.bytes("a.txt"), b"aaa");
    assert!(fs::read_dir(outside).unwrap().next().is_none());
}

#[cfg(windows)]
#[test]
fn junction_staging_escape_is_rejected() {
    let f = Fixture::new(&[("a.txt", b"aaa")]);
    let outside = f.temporary.path().join("outside");
    fs::create_dir(&outside).unwrap();
    f.index
        .filesystem()
        .ensure_directory(".zx/transactions")
        .unwrap();
    let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A")]);
    tx.validate().unwrap();
    let root = f
        .temporary
        .path()
        .join(".zx/transactions")
        .join(tx.id().to_string());
    junction::create(&outside, &root).unwrap();
    assert!(matches!(
        tx.prepare().unwrap_err().code,
        ErrorCode::ReparsePointEscape | ErrorCode::SymlinkEscape
    ));
    assert_eq!(f.bytes("a.txt"), b"aaa");
    assert!(fs::read_dir(outside).unwrap().next().is_none());
}

fn scale_fixture(count: usize) -> Fixture {
    let temporary = tempfile::tempdir().unwrap();
    for index in 0..count {
        fs::write(
            temporary.path().join(format!("file-{index:03}.txt")),
            format!("old-{index:03}\n").as_bytes(),
        )
        .unwrap();
    }
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap(),
    );
    index.scan().unwrap();
    let engine = TransactionEngine::new(Arc::clone(&index));
    Fixture {
        temporary,
        index,
        engine,
    }
}

fn scale_edit_operations(fixture: &Fixture, count: usize) -> Vec<TransactionOperation> {
    (0..count)
        .map(|index| {
            let path = format!("file-{index:03}.txt");
            let record = fixture.record(&path);
            TransactionOperation::Edit {
                file_id: record.id,
                expected_hash: record.content_hash,
                edits: vec![ByteEdit {
                    start_byte: 0,
                    end_byte: 3,
                    replacement: b"new".to_vec(),
                }],
            }
        })
        .collect()
}

#[test]
fn declared_20_50_100_file_transactions_commit_atomically_at_publication() {
    for count in [20_usize, 50, 100] {
        let fixture = scale_fixture(count);
        let before = fixture.index.snapshot();
        let before_generation = before.generation();
        let mut transaction = fixture
            .engine
            .create(scale_edit_operations(&fixture, count));
        transaction.validate().unwrap();
        transaction.prepare().unwrap();
        let result = transaction.commit_and_verify().unwrap();
        assert_eq!(result.operations, count);
        assert_eq!(result.state, TransactionState::Verified);

        let after = fixture.index.snapshot();
        assert!(after.generation() > before_generation);
        assert_eq!(after.len(), before.len());
        // An already-published reader snapshot remains immutable and coherent;
        // publication swaps the whole successor generation rather than mutating
        // records in place.
        for index in 0..count {
            let path = format!("file-{index:03}.txt");
            let old_record = before.file_by_path(&path).unwrap();
            let new_record = after.file_by_path(&path).unwrap();
            assert_ne!(old_record.content_hash, new_record.content_hash);
            assert_eq!(fixture.bytes(&path), format!("new-{index:03}\n").as_bytes());
        }
    }
}

#[test]
fn interrupted_100_file_commit_never_publishes_a_partial_index_generation() {
    let fixture = scale_fixture(100);
    let before = fixture.index.snapshot();
    let before_generation = before.generation();
    let before_hashes = (0..100)
        .map(|index| {
            let path = format!("file-{index:03}.txt");
            (
                path.clone(),
                before.file_by_path(&path).unwrap().content_hash,
            )
        })
        .collect::<Vec<_>>();

    let mut transaction = fixture.engine.create(scale_edit_operations(&fixture, 100));
    transaction.validate().unwrap();
    transaction.prepare().unwrap();
    transaction.interrupt_after(50).unwrap();

    let during = fixture.index.snapshot();
    assert_eq!(during.generation(), before_generation);
    for (path, expected_hash) in &before_hashes {
        assert_eq!(
            during.file_by_path(path).unwrap().content_hash,
            *expected_hash
        );
    }

    let reports = TransactionEngine::new(Arc::clone(&fixture.index))
        .recover_all()
        .unwrap();
    assert_eq!(reports.len(), 1);
    let recovered = fixture.index.snapshot();
    assert!(recovered.generation() > before_generation);
    for (path, expected_hash) in &before_hashes {
        assert_eq!(
            recovered.file_by_path(path).unwrap().content_hash,
            *expected_hash
        );
    }
    for index in 0..100 {
        let path = format!("file-{index:03}.txt");
        assert_eq!(fixture.bytes(&path), format!("old-{index:03}\n").as_bytes());
    }
}

#[cfg(windows)]
#[test]
fn interrupted_rollback_restoration_can_resume_for_edits_and_deletes() {
    for delete_second in [false, true] {
        let f = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb")]);
        let b = f.record("b.txt");
        let second = if delete_second {
            TransactionOperation::Delete {
                file_id: b.id,
                expected_hash: b.content_hash,
            }
        } else {
            edit(&f, "b.txt", 0, 1, b"B")
        };
        let mut tx = f.engine.create(vec![edit(&f, "a.txt", 0, 1, b"A"), second]);
        tx.validate().unwrap();
        tx.prepare().unwrap();
        tx.interrupt_after(2).unwrap();
        drop(tx);
        let interrupted =
            TransactionEngine::new(Arc::clone(&f.index)).with_failure_injection(FailureInjection {
                point: Some(FailurePoint::RollbackOperation(1)),
            });
        assert_eq!(
            interrupted.recover_all().unwrap_err().code,
            ErrorCode::RollbackFailed
        );
        assert_eq!(f.bytes("a.txt"), b"Aaa");
        assert_eq!(f.bytes("b.txt"), b"bbb");
        let restarted = TransactionEngine::new(Arc::clone(&f.index));
        assert_eq!(restarted.recover_all().unwrap().len(), 1);
        assert_eq!(f.bytes("a.txt"), b"aaa");
        assert_eq!(f.bytes("b.txt"), b"bbb");
        assert!(restarted.recover_all().unwrap().is_empty());
        for name in ["a.txt", "b.txt"] {
            assert_eq!(
                f.record(name).content_hash,
                ContentHash::digest(&f.bytes(name))
            );
        }
    }
}

#[test]
fn foreign_same_content_substitution_of_restored_file_is_preserved() {
    let f = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb")]);
    let mut tx = f.engine.create(vec![
        edit(&f, "a.txt", 0, 1, b"A"),
        edit(&f, "b.txt", 0, 1, b"B"),
    ]);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    tx.interrupt_after(2).unwrap();
    drop(tx);
    let interrupted =
        TransactionEngine::new(Arc::clone(&f.index)).with_failure_injection(FailureInjection {
            point: Some(FailurePoint::RollbackOperation(1)),
        });
    assert!(interrupted.recover_all().is_err());
    let root = f.temporary.path();
    fs::rename(root.join("b.txt"), root.join("retained-original.txt")).unwrap();
    fs::write(root.join("b.txt"), b"bbb").unwrap();
    let identity = WorkspaceFs::open(f.temporary.path())
        .unwrap()
        .metadata_relative("b.txt")
        .unwrap()
        .filesystem_identity;
    let restarted = TransactionEngine::new(Arc::clone(&f.index));
    assert_eq!(
        restarted.recover_all().unwrap_err().code,
        ErrorCode::RecoveryConflict
    );
    assert_eq!(f.bytes("a.txt"), b"Aaa");
    assert_eq!(f.bytes("b.txt"), b"bbb");
    assert_eq!(
        WorkspaceFs::open(f.temporary.path())
            .unwrap()
            .metadata_relative("b.txt")
            .unwrap()
            .filesystem_identity,
        identity
    );
}
