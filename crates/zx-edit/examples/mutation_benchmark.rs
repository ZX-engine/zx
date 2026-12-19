use std::{fs, sync::Arc, time::Instant};
use tempfile::TempDir;
use zx_edit::EditEngine;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;

fn main() {
    let (temporary, index, editor) = fixture(3_000);
    let mut create = Vec::new();
    for number in 0..10 {
        let path = format!("created-{number:02}.txt");
        let started = Instant::now();
        editor.create_file(&path, b"created\n", false).unwrap();
        create.push(started.elapsed().as_micros());
    }
    let mut rename = Vec::new();
    for number in 0..10 {
        let path = format!("src/file-{number:04}.txt");
        let record = index.snapshot().file_by_path(&path).unwrap().clone();
        let destination = format!("src/renamed-{number:04}.txt");
        let started = Instant::now();
        editor
            .rename_file(record.id, record.content_hash, &destination)
            .unwrap();
        rename.push(started.elapsed().as_micros());
    }
    let mut delete = Vec::new();
    for number in 20..30 {
        let path = format!("src/file-{number:04}.txt");
        let record = index.snapshot().file_by_path(&path).unwrap().clone();
        let started = Instant::now();
        editor.delete_file(record.id, record.content_hash).unwrap();
        delete.push(started.elapsed().as_micros());
    }
    println!("operation,p50_us,p95_us,project_files");
    report("create", &mut create, 3_000);
    report("rename", &mut rename, 3_000);
    report("delete", &mut delete, 3_000);
    drop((editor, index, temporary));
}

fn fixture(files: usize) -> (TempDir, Arc<ProjectIndex>, EditEngine) {
    let temporary = tempfile::tempdir().unwrap();
    fs::create_dir_all(temporary.path().join("src")).unwrap();
    for number in 0..files {
        fs::write(
            temporary
                .path()
                .join("src")
                .join(format!("file-{number:04}.txt")),
            format!("payload {number:04}\n").repeat(16),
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

fn report(label: &str, values: &mut [u128], files: usize) {
    values.sort_unstable();
    let p50 = values[values.len() / 2];
    let p95 = values[(values.len() * 95 / 100).min(values.len() - 1)];
    println!("{label},{p50},{p95},{files}");
}
