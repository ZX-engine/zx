use std::{fs, sync::Arc, time::Instant};
use tempfile::TempDir;
use zx_edit::{ByteEdit, EditEngine};
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;

fn main() {
    println!(
        "case,edits,file_bytes,latency_us,validation_us,index_us,bytes_read,bytes_written,routing_us,source_validation_us,construction_us,temp_write_us,temp_verify_us,precommit_us,replace_us,committed_verify_us"
    );
    benchmark_case("small_replace", 4 * 1024, 1, EditKind::Replace);
    benchmark_case("small_insert", 4 * 1024, 1, EditKind::Insert);
    benchmark_case("small_delete", 4 * 1024, 1, EditKind::Delete);
    benchmark_case("batch_10", 64 * 1024, 10, EditKind::Replace);
    benchmark_case("batch_100", 512 * 1024, 100, EditKind::Replace);
    benchmark_case("batch_1000", 8 * 1024 * 1024, 1_000, EditKind::Replace);
    benchmark_case("large_replace", 16 * 1024 * 1024, 1, EditKind::Replace);
    benchmark_sequential_100();
    benchmark_multiple_files();
}

#[derive(Clone, Copy)]
enum EditKind {
    Replace,
    Insert,
    Delete,
}

fn benchmark_case(label: &str, file_size: usize, edit_count: usize, kind: EditKind) {
    let mut totals = [0_u128; 14];
    for _ in 0..5 {
        let (temporary, index, editor) = fixture(&[("bench.txt", text_bytes(file_size))]);
        let record = index.snapshot().file_by_path("bench.txt").unwrap().clone();
        let stride = file_size / (edit_count + 1);
        let edits = (0..edit_count)
            .map(|number| {
                let start = (number + 1) * stride;
                let (end, replacement) = match kind {
                    EditKind::Replace => (start + 1, b"Z".to_vec()),
                    EditKind::Insert => (start, b"ZX".to_vec()),
                    EditKind::Delete => (start + 1, Vec::new()),
                };
                ByteEdit {
                    start_byte: start as u64,
                    end_byte: end as u64,
                    replacement,
                }
            })
            .collect::<Vec<_>>();
        let started = Instant::now();
        let result = editor
            .apply_ranges(record.id, record.content_hash, &edits)
            .unwrap();
        totals[0] += started.elapsed().as_micros();
        totals[1] += result.validation_time.as_micros();
        totals[2] += result.index_update_time.as_micros();
        totals[3] += u128::from(result.bytes_read);
        totals[4] += u128::from(result.bytes_written);
        totals[5] += result.metrics.routing_and_record_validation.as_micros();
        totals[6] += result.metrics.source_validation.as_micros();
        totals[7] += result.metrics.edit_construction.as_micros();
        totals[8] += result.metrics.temporary_write.as_micros();
        totals[9] += result.metrics.temporary_verification.as_micros();
        totals[10] += result.metrics.precommit_validation.as_micros();
        totals[11] += result.metrics.replacement.as_micros();
        totals[12] += result.metrics.committed_verification.as_micros();
        totals[13] += 1;
        drop((editor, index, temporary));
    }
    print_result(label, edit_count, file_size, totals);
}

fn benchmark_sequential_100() {
    let file_size = 512 * 1024;
    let stride = file_size / 101;
    let (temporary, index, editor) = fixture(&[("bench.txt", text_bytes(file_size))]);
    let started = Instant::now();
    let mut validation = 0_u128;
    let mut index_time = 0_u128;
    let mut read = 0_u128;
    let mut written = 0_u128;
    for number in 0..100 {
        let record = index.snapshot().file_by_path("bench.txt").unwrap().clone();
        let offset = (number + 1) * stride;
        let result = editor
            .apply_ranges(
                record.id,
                record.content_hash,
                &[ByteEdit {
                    start_byte: u64::try_from(offset).unwrap(),
                    end_byte: u64::try_from(offset + 1).unwrap(),
                    replacement: b"Z".to_vec(),
                }],
            )
            .unwrap();
        validation += result.validation_time.as_micros();
        index_time += result.index_update_time.as_micros();
        read += u128::from(result.bytes_read);
        written += u128::from(result.bytes_written);
    }
    let mut totals = [0_u128; 14];
    totals[0] = started.elapsed().as_micros();
    totals[1] = validation;
    totals[2] = index_time;
    totals[3] = read;
    totals[4] = written;
    totals[13] = 1;
    print_result("sequential_100", 100, file_size, totals);
    drop((editor, index, temporary));
}

fn benchmark_multiple_files() {
    let files = (0..20)
        .map(|number| (format!("file-{number:02}.txt"), text_bytes(32 * 1024)))
        .collect::<Vec<_>>();
    let borrowed = files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.clone()))
        .collect::<Vec<_>>();
    let (temporary, index, editor) = fixture(&borrowed);
    let started = Instant::now();
    let mut totals = [0_u128; 14];
    for (name, _) in &borrowed {
        let record = index.snapshot().file_by_path(name).unwrap().clone();
        let result = editor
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
        totals[1] += result.validation_time.as_micros();
        totals[2] += result.index_update_time.as_micros();
        totals[3] += u128::from(result.bytes_read);
        totals[4] += u128::from(result.bytes_written);
        totals[5] += result.metrics.routing_and_record_validation.as_micros();
        totals[6] += result.metrics.source_validation.as_micros();
        totals[7] += result.metrics.edit_construction.as_micros();
        totals[8] += result.metrics.temporary_write.as_micros();
        totals[9] += result.metrics.temporary_verification.as_micros();
        totals[10] += result.metrics.precommit_validation.as_micros();
        totals[11] += result.metrics.replacement.as_micros();
        totals[12] += result.metrics.committed_verification.as_micros();
    }
    totals[0] = started.elapsed().as_micros();
    totals[13] = 1;
    print_result("multiple_files_20", 20, 32 * 1024, totals);
    drop((editor, index, temporary));
}

fn fixture(files: &[(&str, Vec<u8>)]) -> (TempDir, Arc<ProjectIndex>, EditEngine) {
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
    let editor = EditEngine::new(Arc::clone(&index));
    (temporary, index, editor)
}

fn text_bytes(size: usize) -> Vec<u8> {
    let mut bytes = vec![b'a'; size];
    for offset in (79..size).step_by(80) {
        bytes[offset] = b'\n';
    }
    bytes
}

fn print_result(label: &str, edits: usize, size: usize, totals: [u128; 14]) {
    let samples = totals[13];
    println!(
        "{label},{edits},{size},{},{},{},{},{},{},{},{},{},{},{},{},{}",
        totals[0] / samples,
        totals[1] / samples,
        totals[2] / samples,
        totals[3] / samples,
        totals[4] / samples,
        totals[5] / samples,
        totals[6] / samples,
        totals[7] / samples,
        totals[8] / samples,
        totals[9] / samples,
        totals[10] / samples,
        totals[11] / samples,
        totals[12] / samples
    );
}
