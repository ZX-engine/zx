use std::{fs, sync::Arc, time::Instant};
use tempfile::TempDir;
use zx_edit::EditEngine;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;

const EXISTING_FILES: usize = 2_000;
const SAMPLES: usize = 15;

fn main() {
    let (temporary, index, editor) = fixture();
    let mut create = Vec::with_capacity(SAMPLES);
    let mut rename = Vec::with_capacity(SAMPLES);
    let mut delete = Vec::with_capacity(SAMPLES);

    for sample in 0..SAMPLES {
        let created = format!("created-{sample:02}.txt");
        let started = Instant::now();
        editor.create_file(&created, b"created\n", false).unwrap();
        create.push(started.elapsed().as_micros());

        let target = if sample == 0 {
            "rename-target.txt".to_owned()
        } else {
            format!("renamed-{:02}.txt", sample - 1)
        };
        let destination = format!("renamed-{sample:02}.txt");
        let record = index.snapshot().file_by_path(&target).unwrap().clone();
        let started = Instant::now();
        editor
            .rename_file(record.id, record.content_hash, &destination)
            .unwrap();
        rename.push(started.elapsed().as_micros());

        let record = index.snapshot().file_by_path(&created).unwrap().clone();
        let started = Instant::now();
        editor.delete_file(record.id, record.content_hash).unwrap();
        delete.push(started.elapsed().as_micros());
    }

    create.sort_unstable();
    rename.sort_unstable();
    delete.sort_unstable();
    println!("existing_files={EXISTING_FILES}");
    println!("samples={SAMPLES}");
    println!("create_p50_us={}", percentile(&create, 50));
    println!("rename_p50_us={}", percentile(&rename, 50));
    println!("delete_p50_us={}", percentile(&delete, 50));
    println!("final_index_files={}", index.snapshot().len());
    drop((editor, index, temporary));
}

fn fixture() -> (TempDir, Arc<ProjectIndex>, EditEngine) {
    let temporary = tempfile::tempdir().unwrap();
    for number in 0..EXISTING_FILES {
        fs::write(
            temporary.path().join(format!("existing-{number:04}.txt")),
            b"abcdef\n",
        )
        .unwrap();
    }
    fs::write(temporary.path().join("rename-target.txt"), b"rename\n").unwrap();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap(),
    );
    index.scan().unwrap();
    let editor = EditEngine::new(Arc::clone(&index));
    (temporary, index, editor)
}

fn percentile(values: &[u128], percentile: usize) -> u128 {
    let index = values.len().saturating_sub(1) * percentile / 100;
    values[index]
}
