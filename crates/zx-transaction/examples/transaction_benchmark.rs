use std::{fs, sync::Arc, time::Instant};
use tempfile::TempDir;
use zx_edit::{ByteEdit, EditEngine};
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_transaction::{TransactionEngine, TransactionOperation};

fn main() {
    println!(
        "mode,case,files,edits,file_bytes,total_us,validation_us,preparation_us,commit_us,verification_us,index_us,bytes_read,bytes_written,temporary_bytes"
    );
    compare_edits("one_edit", 1, 1, 4 * 1024);
    compare_edits("hundred_edits", 1, 100, 512 * 1024);
    compare_edits("ten_files", 10, 10, 32 * 1024);
    compare_edits("twenty_files", 20, 20, 32 * 1024);
    compare_edits("fifty_files", 50, 50, 16 * 1024);
    compare_edits("hundred_files", 100, 100, 8 * 1024);
    compare_edits("large_file", 1, 1, 16 * 1024 * 1024);
    compare_mixed();
}

fn compare_edits(label: &str, file_count: usize, edit_count: usize, file_size: usize) {
    let files = (0..file_count)
        .map(|number| (format!("file-{number:03}.txt"), text_bytes(file_size)))
        .collect::<Vec<_>>();
    let (temporary, index) = fixture(&files);
    let editor = EditEngine::new(Arc::clone(&index));
    let started = Instant::now();
    let mut validation_us = 0_u128;
    let mut index_us = 0_u128;
    let mut bytes_read = 0_u64;
    let mut bytes_written = 0_u64;
    for file_number in 0..file_count {
        let name = format!("file-{file_number:03}.txt");
        let record = index.snapshot().file_by_path(&name).unwrap().clone();
        let edits = edits_for_file(file_size, if file_count == 1 { edit_count } else { 1 });
        let result = editor
            .apply_ranges(record.id, record.content_hash, &edits)
            .unwrap();
        validation_us += result.validation_time.as_micros();
        index_us += result.index_update_time.as_micros();
        bytes_read += result.bytes_read;
        bytes_written += result.bytes_written;
    }
    println!(
        "direct,{label},{file_count},{edit_count},{file_size},{},{validation_us},0,0,0,{index_us},{bytes_read},{bytes_written},0",
        started.elapsed().as_micros(),
    );
    drop((editor, index, temporary));

    let (temporary, index) = fixture(&files);
    let operations = (0..file_count)
        .map(|file_number| {
            let name = format!("file-{file_number:03}.txt");
            let record = index.snapshot().file_by_path(&name).unwrap().clone();
            TransactionOperation::Edit {
                file_id: record.id,
                expected_hash: record.content_hash,
                edits: edits_for_file(file_size, if file_count == 1 { edit_count } else { 1 }),
            }
        })
        .collect();
    let engine = TransactionEngine::new(Arc::clone(&index));
    let mut transaction = engine.create(operations);
    transaction.validate().unwrap();
    transaction.prepare().unwrap();
    let result = transaction.commit_and_verify().unwrap();
    print_transaction(label, file_count, edit_count, file_size, &result.metrics);
    drop((engine, index, temporary));
}

fn compare_mixed() {
    let files = vec![
        ("edit.txt".to_owned(), text_bytes(32 * 1024)),
        ("delete.txt".to_owned(), text_bytes(32 * 1024)),
    ];
    let (temporary, index) = fixture(&files);
    let editor = EditEngine::new(Arc::clone(&index));
    let started = Instant::now();
    let edited = index.snapshot().file_by_path("edit.txt").unwrap().clone();
    let edit_result = editor
        .apply_ranges(
            edited.id,
            edited.content_hash,
            &[ByteEdit {
                start_byte: 100,
                end_byte: 101,
                replacement: b"Z".to_vec(),
            }],
        )
        .unwrap();
    editor
        .create_file("created.txt", b"created\n", false)
        .unwrap();
    let deleted = index.snapshot().file_by_path("delete.txt").unwrap().clone();
    editor
        .delete_file(deleted.id, deleted.content_hash)
        .unwrap();
    println!(
        "direct,mixed_create_edit_delete,3,3,32768,{},{},0,0,0,{},{},{},0",
        started.elapsed().as_micros(),
        edit_result.validation_time.as_micros(),
        edit_result.index_update_time.as_micros(),
        edit_result.bytes_read,
        edit_result.bytes_written,
    );
    drop((editor, index, temporary));

    let (temporary, index) = fixture(&files);
    let edited = index.snapshot().file_by_path("edit.txt").unwrap().clone();
    let deleted = index.snapshot().file_by_path("delete.txt").unwrap().clone();
    let engine = TransactionEngine::new(Arc::clone(&index));
    let mut transaction = engine.create(vec![
        TransactionOperation::Edit {
            file_id: edited.id,
            expected_hash: edited.content_hash,
            edits: vec![ByteEdit {
                start_byte: 100,
                end_byte: 101,
                replacement: b"Z".to_vec(),
            }],
        },
        TransactionOperation::Create {
            relative_path: "created.txt".into(),
            content: b"created\n".to_vec(),
            mkdir_parents: false,
        },
        TransactionOperation::Delete {
            file_id: deleted.id,
            expected_hash: deleted.content_hash,
        },
    ]);
    transaction.validate().unwrap();
    transaction.prepare().unwrap();
    let result = transaction.commit_and_verify().unwrap();
    print_transaction("mixed_create_edit_delete", 3, 3, 32 * 1024, &result.metrics);
    drop((engine, index, temporary));
}

fn fixture(files: &[(String, Vec<u8>)]) -> (TempDir, Arc<ProjectIndex>) {
    let temporary = tempfile::tempdir().unwrap();
    for (name, bytes) in files {
        fs::write(temporary.path().join(name), bytes).unwrap();
    }
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap(),
    );
    index.scan().unwrap();
    (temporary, index)
}

fn edits_for_file(size: usize, count: usize) -> Vec<ByteEdit> {
    let stride = size / (count + 1);
    (0..count)
        .map(|number| {
            let start = (number + 1) * stride;
            ByteEdit {
                start_byte: start as u64,
                end_byte: (start + 1) as u64,
                replacement: b"Z".to_vec(),
            }
        })
        .collect()
}

fn text_bytes(size: usize) -> Vec<u8> {
    let mut bytes = vec![b'a'; size];
    for offset in (79..size).step_by(80) {
        bytes[offset] = b'\n';
    }
    bytes
}

fn print_transaction(
    label: &str,
    files: usize,
    edits: usize,
    size: usize,
    metrics: &zx_transaction::TransactionMetrics,
) {
    println!(
        "transaction,{label},{files},{edits},{size},{},{},{},{},{},{},{},{},{}",
        metrics.total_time.as_micros(),
        metrics.validation_time.as_micros(),
        metrics.preparation_time.as_micros(),
        metrics.commit_time.as_micros(),
        metrics.verification_time.as_micros(),
        metrics.index_update_time.as_micros(),
        metrics.bytes_read,
        metrics.bytes_written,
        metrics.temporary_bytes
    );
}
