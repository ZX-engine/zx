use std::{fs, sync::Arc, time::Instant};
use tempfile::TempDir;
use zx_edit::{ByteEdit, EditEngine};
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;

const FILE_BYTES: usize = 64 * 1024;
const REPETITIONS: usize = 3;

fn main() {
    println!("edits,file_bytes,separate_median_us,fused_median_us,speedup,identical_final");
    for edits in [1, 2, 4, 8, 16, 32] {
        benchmark(edits);
    }
}

fn benchmark(edit_count: usize) {
    let mut separate_samples = Vec::with_capacity(REPETITIONS);
    let mut fused_samples = Vec::with_capacity(REPETITIONS);
    let mut identical = true;
    for _ in 0..REPETITIONS {
        let (separate_time, separate_bytes) = run_separate(edit_count);
        let (fused_time, fused_bytes) = run_fused(edit_count);
        separate_samples.push(separate_time);
        fused_samples.push(fused_time);
        identical &= separate_bytes == fused_bytes;
    }
    let separate = median(&mut separate_samples);
    let fused = median(&mut fused_samples);
    let (speedup, fraction) = fixed_ratio(separate, fused);
    println!("{edit_count},{FILE_BYTES},{separate},{fused},{speedup}.{fraction:04},{identical}");
}

fn run_separate(edit_count: usize) -> (u128, Vec<u8>) {
    let (temporary, index, editor) = fixture();
    let offsets = offsets(edit_count);
    let started = Instant::now();
    for offset in offsets {
        let record = index.snapshot().file_by_path("bench.txt").unwrap().clone();
        editor
            .apply_ranges(
                record.id,
                record.content_hash,
                &[ByteEdit {
                    start_byte: offset,
                    end_byte: offset + 1,
                    replacement: b"Z".to_vec(),
                }],
            )
            .unwrap();
    }
    let elapsed = started.elapsed().as_micros();
    let bytes = fs::read(temporary.path().join("bench.txt")).unwrap();
    (elapsed, bytes)
}

fn run_fused(edit_count: usize) -> (u128, Vec<u8>) {
    let (temporary, index, editor) = fixture();
    let record = index.snapshot().file_by_path("bench.txt").unwrap().clone();
    let edits = offsets(edit_count)
        .into_iter()
        .map(|offset| ByteEdit {
            start_byte: offset,
            end_byte: offset + 1,
            replacement: b"Z".to_vec(),
        })
        .collect::<Vec<_>>();
    let started = Instant::now();
    editor
        .apply_ranges(record.id, record.content_hash, &edits)
        .unwrap();
    let elapsed = started.elapsed().as_micros();
    let bytes = fs::read(temporary.path().join("bench.txt")).unwrap();
    (elapsed, bytes)
}

fn fixture() -> (TempDir, Arc<ProjectIndex>, EditEngine) {
    let temporary = tempfile::tempdir().unwrap();
    let mut bytes = vec![b'a'; FILE_BYTES];
    for offset in (79..FILE_BYTES).step_by(80) {
        bytes[offset] = b'\n';
    }
    fs::write(temporary.path().join("bench.txt"), bytes).unwrap();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap(),
    );
    index.scan().unwrap();
    let editor = EditEngine::new(Arc::clone(&index));
    (temporary, index, editor)
}

fn offsets(count: usize) -> Vec<u64> {
    let stride = FILE_BYTES / (count + 1);
    (1..=count)
        .map(|number| u64::try_from(number * stride).unwrap())
        .collect()
}

fn median(samples: &mut [u128]) -> u128 {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn fixed_ratio(numerator: u128, denominator: u128) -> (u128, u128) {
    let scaled = numerator.saturating_mul(10_000) / denominator;
    (scaled / 10_000, scaled % 10_000)
}
