use std::{fs, sync::Arc, time::Instant};
use tempfile::TempDir;
use zx_edit::{ByteEdit, EditEngine};
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;

const REPETITIONS: usize = 7;

fn main() {
    println!(
        "case,edits,file_bytes,former_median_us,adaptive_median_us,speedup,identical_final,former_samples_us,adaptive_samples_us"
    );
    for case in [
        Case::new("small_replace", 4 * 1024, 1),
        Case::new("batch_10", 64 * 1024, 10),
        Case::new("batch_100", 512 * 1024, 100),
        Case::new("batch_1000", 8 * 1024 * 1024, 1_000),
        Case::new("large_replace", 16 * 1024 * 1024, 1),
    ] {
        compare(case);
    }
}

#[derive(Clone, Copy)]
struct Case {
    label: &'static str,
    file_bytes: usize,
    edits: usize,
}

impl Case {
    const fn new(label: &'static str, file_bytes: usize, edits: usize) -> Self {
        Self {
            label,
            file_bytes,
            edits,
        }
    }
}

fn compare(case: Case) {
    let mut former_samples = Vec::with_capacity(REPETITIONS);
    let mut adaptive_samples = Vec::with_capacity(REPETITIONS);
    let mut identical = true;
    for repetition in 0..REPETITIONS {
        let ((former, former_bytes), (adaptive, adaptive_bytes)) = if repetition % 2 == 0 {
            (run(case, false), run(case, true))
        } else {
            let adaptive = run(case, true);
            let former = run(case, false);
            (former, adaptive)
        };
        former_samples.push(former);
        adaptive_samples.push(adaptive);
        identical &= former_bytes == adaptive_bytes;
    }
    let former = median(&mut former_samples);
    let adaptive = median(&mut adaptive_samples);
    let former_raw = joined(&former_samples);
    let adaptive_raw = joined(&adaptive_samples);
    let (speedup, fraction) = fixed_ratio(former, adaptive);
    println!(
        "{},{},{},{former},{adaptive},{speedup}.{fraction:04},{identical},{former_raw},{adaptive_raw}",
        case.label, case.edits, case.file_bytes
    );
}

fn run(case: Case, adaptive: bool) -> (u128, Vec<u8>) {
    let (temporary, index, editor) = fixture(case.file_bytes);
    let record = index.snapshot().file_by_path("bench.txt").unwrap().clone();
    let edits = edits(case);
    let started = Instant::now();
    if adaptive {
        editor
            .apply_ranges(record.id, record.content_hash, &edits)
            .unwrap();
    } else {
        let prepared = editor
            .prepare_ranges(record.id, record.content_hash, &edits)
            .unwrap();
        let hash = index
            .filesystem()
            .replace_file_atomic(
                &prepared.relative_path,
                record.content_hash,
                prepared.filesystem_identity,
                &prepared.result_bytes,
            )
            .unwrap();
        index
            .publish_edited_file(
                record.id,
                &prepared.relative_path,
                record.content_hash,
                hash,
            )
            .unwrap();
    }
    let elapsed = started.elapsed().as_micros();
    let bytes = fs::read(temporary.path().join("bench.txt")).unwrap();
    (elapsed, bytes)
}

fn fixture(size: usize) -> (TempDir, Arc<ProjectIndex>, EditEngine) {
    let temporary = tempfile::tempdir().unwrap();
    fs::write(temporary.path().join("bench.txt"), text_bytes(size)).unwrap();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap(),
    );
    index.scan().unwrap();
    let editor = EditEngine::new(Arc::clone(&index));
    (temporary, index, editor)
}

fn edits(case: Case) -> Vec<ByteEdit> {
    let stride = case.file_bytes / (case.edits + 1);
    (1..=case.edits)
        .map(|number| {
            let offset = u64::try_from(number * stride).unwrap();
            ByteEdit {
                start_byte: offset,
                end_byte: offset + 1,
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

fn median(samples: &mut [u128]) -> u128 {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn joined(samples: &[u128]) -> String {
    samples
        .iter()
        .map(u128::to_string)
        .collect::<Vec<_>>()
        .join(";")
}

fn fixed_ratio(numerator: u128, denominator: u128) -> (u128, u128) {
    let scaled = numerator.saturating_mul(10_000) / denominator;
    (scaled / 10_000, scaled % 10_000)
}
