//! Measures delete/rename latency while isolating the cost of the redundant
//! pre-mutation full-file read. Each scenario reports p50/p95 microseconds so
//! before/after runs are directly comparable on identical fixtures.

use std::{fs, sync::Arc, time::Instant};
use tempfile::TempDir;
use zx_edit::EditEngine;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;

const LARGE_BYTES: usize = 8 * 1024 * 1024;
const SMALL_BYTES: usize = 16 * 1024;
const SMALLS: usize = 64;
const TRIALS: usize = 12;

fn main() {
    let (temporary, index, editor) = fixture();

    let big = vec![b'x'; LARGE_BYTES];
    editor.create_file("big.txt", &big, false).unwrap();
    for _ in 0..2 {
        // Warmup outside measurement.
        let record = current(&index, "big.txt");
        editor.delete_file(record.id, record.content_hash).unwrap();
        editor.create_file("big.txt", &big, false).unwrap();
    }

    // Big file: repeated delete + recreate on the same large path.
    let mut large_delete = Vec::new();
    for _ in 0..TRIALS {
        let record = current(&index, "big.txt");
        let started = Instant::now();
        editor.delete_file(record.id, record.content_hash).unwrap();
        large_delete.push(started.elapsed().as_micros());
        editor.create_file("big.txt", &big, false).unwrap();
    }

    // Big file: alternating rename between two names.
    let mut source = String::from("big.txt");
    let mut destination = String::from("big-swap.txt");
    let mut large_rename = Vec::new();
    for _ in 0..TRIALS {
        let record = current(&index, source.as_str());
        let started = Instant::now();
        editor
            .rename_file(record.id, record.content_hash, destination.as_str())
            .unwrap();
        large_rename.push(started.elapsed().as_micros());
        std::mem::swap(&mut source, &mut destination);
    }

    // Many small files: one delete per file.
    let mut small_delete = Vec::new();
    for number in 0..SMALLS {
        let path = format!("d/small-{number:02}.txt");
        let record = current(&index, path.as_str());
        let started = Instant::now();
        editor.delete_file(record.id, record.content_hash).unwrap();
        small_delete.push(started.elapsed().as_micros());
    }

    // Many small files: one rename per file.
    let mut small_rename = Vec::new();
    for number in 0..SMALLS {
        let source_path = format!("r/small-{number:02}.txt");
        let record = current(&index, source_path.as_str());
        let destination_path = format!("r/renamed-{number:02}.txt");
        let started = Instant::now();
        editor
            .rename_file(record.id, record.content_hash, destination_path.as_str())
            .unwrap();
        small_rename.push(started.elapsed().as_micros());
    }

    println!("scenario,p50_us,p95_us,samples,fixture_bytes");
    report("large-delete", &mut large_delete, LARGE_BYTES);
    report("large-rename", &mut large_rename, LARGE_BYTES);
    report("small-delete", &mut small_delete, SMALL_BYTES * SMALLS);
    report("small-rename", &mut small_rename, SMALL_BYTES * SMALLS);
    drop((editor, index, temporary));
}

fn current(index: &Arc<ProjectIndex>, path: &str) -> zx_index::FileRecord {
    index.snapshot().file_by_path(path).unwrap().clone()
}

fn small_payload() -> Vec<u8> {
    let chunk = b"payload-line-0123456789-abcdefghij\n";
    let mut bytes = Vec::with_capacity(SMALL_BYTES);
    while bytes.len() < SMALL_BYTES {
        let take = (SMALL_BYTES - bytes.len()).min(chunk.len());
        bytes.extend_from_slice(&chunk[..take]);
    }
    bytes
}

fn fixture() -> (TempDir, Arc<ProjectIndex>, EditEngine) {
    let temporary = tempfile::tempdir().unwrap();
    fs::create_dir_all(temporary.path().join("d")).unwrap();
    fs::create_dir_all(temporary.path().join("r")).unwrap();
    let payload = small_payload();
    for number in 0..SMALLS {
        fs::write(
            temporary
                .path()
                .join("d")
                .join(format!("small-{number:02}.txt")),
            payload.as_slice(),
        )
        .unwrap();
        fs::write(
            temporary
                .path()
                .join("r")
                .join(format!("small-{number:02}.txt")),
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
    let editor = EditEngine::new(Arc::clone(&index));
    (temporary, index, editor)
}

fn report(label: &str, values: &mut [u128], fixture_bytes: usize) {
    values.sort_unstable();
    if values.is_empty() {
        println!("{label},0,0,0,{fixture_bytes}");
        return;
    }
    let p50 = values[values.len() / 2];
    let p95 = values[(values.len() * 95 / 100).min(values.len() - 1)];
    println!("{label},{p50},{p95},{},{fixture_bytes}", values.len());
}
