use std::{fs, sync::Arc, time::Instant};
use tempfile::TempDir;
use zx_edit::{ByteEdit, EditEngine};
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_transaction::{TransactionEngine, TransactionOperation};

const SAMPLES: usize = 5;
const FILE_BYTES: usize = 8 * 1024;

fn main() {
    println!(
        "files,transaction_p50_us,sequential_p50_us,speedup,atomic_verified,index_update_p50_us"
    );
    for count in [20_usize, 50, 100] {
        benchmark(count);
    }
}

fn benchmark(count: usize) {
    let mut transaction_samples = Vec::with_capacity(SAMPLES);
    let mut sequential_samples = Vec::with_capacity(SAMPLES);
    let mut index_samples = Vec::with_capacity(SAMPLES);
    let mut atomic_verified = true;
    for _ in 0..SAMPLES {
        let (temporary, index) = fixture(count);
        let operations = transaction_operations(&index, count);
        let engine = TransactionEngine::new(Arc::clone(&index));
        let mut transaction = engine.create(operations);
        transaction.validate().unwrap();
        transaction.prepare().unwrap();
        let started = Instant::now();
        let result = transaction.commit_and_verify().unwrap();
        transaction_samples.push(started.elapsed().as_micros());
        index_samples.push(result.metrics.index_update_time.as_micros());
        atomic_verified &= verify_all(temporary.path(), count, b'Z');
        drop((engine, index, temporary));

        let (temporary, index) = fixture(count);
        let editor = EditEngine::new(Arc::clone(&index));
        let started = Instant::now();
        for number in 0..count {
            let path = format!("file-{number:03}.txt");
            let record = index.snapshot().file_by_path(&path).unwrap().clone();
            editor
                .apply_ranges(
                    record.id,
                    record.content_hash,
                    &[ByteEdit {
                        start_byte: 100,
                        end_byte: 101,
                        replacement: b"Z".to_vec(),
                    }],
                )
                .unwrap();
        }
        sequential_samples.push(started.elapsed().as_micros());
        atomic_verified &= verify_all(temporary.path(), count, b'Z');
        drop((editor, index, temporary));
    }
    transaction_samples.sort_unstable();
    sequential_samples.sort_unstable();
    index_samples.sort_unstable();
    let tx = percentile(&transaction_samples, 50);
    let seq = percentile(&sequential_samples, 50);
    let speedup = format_ratio(seq, tx);
    println!(
        "{count},{tx},{seq},{speedup},{atomic_verified},{}",
        percentile(&index_samples, 50)
    );
}

fn fixture(count: usize) -> (TempDir, Arc<ProjectIndex>) {
    let temporary = tempfile::tempdir().unwrap();
    for number in 0..count {
        fs::write(
            temporary.path().join(format!("file-{number:03}.txt")),
            text_bytes(FILE_BYTES),
        )
        .unwrap();
    }
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap(),
    );
    index.scan().unwrap();
    (temporary, index)
}

fn transaction_operations(index: &ProjectIndex, count: usize) -> Vec<TransactionOperation> {
    let snapshot = index.snapshot();
    (0..count)
        .map(|number| {
            let path = format!("file-{number:03}.txt");
            let record = snapshot.file_by_path(&path).unwrap();
            TransactionOperation::Edit {
                file_id: record.id,
                expected_hash: record.content_hash,
                edits: vec![ByteEdit {
                    start_byte: 100,
                    end_byte: 101,
                    replacement: b"Z".to_vec(),
                }],
            }
        })
        .collect()
}

fn verify_all(root: &std::path::Path, count: usize, expected: u8) -> bool {
    (0..count).all(|number| {
        fs::read(root.join(format!("file-{number:03}.txt")))
            .ok()
            .and_then(|bytes| bytes.get(100).copied())
            == Some(expected)
    })
}

fn text_bytes(size: usize) -> Vec<u8> {
    let mut bytes = vec![b'a'; size];
    for offset in (79..size).step_by(80) {
        bytes[offset] = b'\n';
    }
    bytes
}

fn format_ratio(numerator: u128, denominator: u128) -> String {
    if denominator == 0 {
        return "0.000".into();
    }
    let whole = numerator / denominator;
    let thousandths = numerator % denominator * 1_000 / denominator;
    format!("{whole}.{thousandths:03}")
}

fn percentile(values: &[u128], percentile: usize) -> u128 {
    let index = values.len().saturating_sub(1) * percentile / 100;
    values[index]
}
