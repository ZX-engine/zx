//! Measures transaction validate/prepare/commit latency on a mixed workload
//! (edits + creates + deletes + renames) so the removed redundant staging
//! reads are visible in `TransactionMetrics` timings.

use std::{fs, sync::Arc, time::Duration};
use tempfile::TempDir;
use zx_edit::ByteEdit;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_transaction::TransactionOperation;

const FILE_BYTES: usize = 256 * 1024;
const EDITS: usize = 12;
const CREATES: usize = 6;
const DELETES: usize = 6;
const RENAMES: usize = 4;

fn main() {
    let (temporary, index, engine) = fixture();
    let payload = small_payload();

    let mut operations = Vec::new();
    for number in 0..EDITS {
        let record = index
            .snapshot()
            .file_by_path(format!("n/edit-{number:02}.txt").as_str())
            .unwrap()
            .clone();
        operations.push(TransactionOperation::Edit {
            file_id: record.id,
            expected_hash: record.content_hash,
            edits: vec![ByteEdit {
                start_byte: 0,
                end_byte: 4,
                replacement: b"XXYY".to_vec(),
            }],
        });
    }
    for number in 0..CREATES {
        operations.push(TransactionOperation::Create {
            relative_path: format!("n/new-{number:02}.txt").into(),
            content: payload.clone(),
            mkdir_parents: false,
        });
    }
    for number in 0..DELETES {
        let record = index
            .snapshot()
            .file_by_path(format!("n/gone-{number:02}.txt").as_str())
            .unwrap()
            .clone();
        operations.push(TransactionOperation::Delete {
            file_id: record.id,
            expected_hash: record.content_hash,
        });
    }
    for number in 0..RENAMES {
        let record = index
            .snapshot()
            .file_by_path(format!("n/move-{number:02}.txt").as_str())
            .unwrap()
            .clone();
        operations.push(TransactionOperation::Rename {
            file_id: record.id,
            expected_hash: record.content_hash,
            destination: format!("n/moved-{number:02}.txt").into(),
        });
    }

    let mut tx = engine.create(operations);
    tx.validate().unwrap();
    tx.prepare().unwrap();
    let result = tx.commit_and_verify().unwrap();
    let metrics = result.metrics;
    let elapsed = |value: Duration| value.as_micros();
    println!("txnscen,ops,edit_us,prep_us,commit_us,verify_us,total_us");
    println!(
        "mixed-txn,{},{},{},{},{},{}",
        result.operations,
        elapsed(metrics.validation_time),
        elapsed(metrics.preparation_time),
        elapsed(metrics.commit_time),
        elapsed(metrics.verification_time),
        elapsed(metrics.total_time),
    );
    drop((engine, index, temporary));
}

fn small_payload() -> Vec<u8> {
    let chunk = b"transaction-line-0123456789-abcdefg\n";
    let mut bytes = Vec::with_capacity(FILE_BYTES);
    while bytes.len() < FILE_BYTES {
        let take = (FILE_BYTES - bytes.len()).min(chunk.len());
        bytes.extend_from_slice(&chunk[..take]);
    }
    bytes
}

fn fixture() -> (
    TempDir,
    Arc<ProjectIndex>,
    zx_transaction::TransactionEngine,
) {
    let temporary = tempfile::tempdir().unwrap();
    fs::create_dir_all(temporary.path().join("n")).unwrap();
    let payload = small_payload();
    for number in 0..EDITS {
        fs::write(
            temporary
                .path()
                .join("n")
                .join(format!("edit-{number:02}.txt")),
            payload.as_slice(),
        )
        .unwrap();
    }
    for number in 0..DELETES {
        fs::write(
            temporary
                .path()
                .join("n")
                .join(format!("gone-{number:02}.txt")),
            payload.as_slice(),
        )
        .unwrap();
    }
    for number in 0..RENAMES {
        fs::write(
            temporary
                .path()
                .join("n")
                .join(format!("move-{number:02}.txt")),
            payload.as_slice(),
        )
        .unwrap();
    }
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap(),
    );
    index.scan().unwrap();
    let engine = zx_transaction::TransactionEngine::new(Arc::clone(&index));
    (temporary, index, engine)
}
