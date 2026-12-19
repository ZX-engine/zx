use std::{
    fs,
    sync::Arc,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;

fn measured(operation: impl FnOnce()) -> Duration {
    let started = Instant::now();
    operation();
    started.elapsed()
}

fn main() {
    let temporary = TempDir::new().expect("temporary benchmark workspace");
    fs::create_dir(temporary.path().join(".zx")).unwrap();
    fs::create_dir(temporary.path().join("src")).unwrap();
    for number in 0..500 {
        fs::write(
            temporary
                .path()
                .join("src")
                .join(format!("file-{number:04}.rs")),
            format!("pub fn item_{number}() -> usize {{ {number} }}\n").repeat(40),
        )
        .unwrap();
    }
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    let index = ProjectIndex::open(
        Arc::clone(&filesystem),
        IgnoreRules::default(),
        IndexOptions::default(),
    )
    .unwrap();

    let initial = measured(|| {
        index.scan().unwrap();
    });
    let unchanged = measured(|| {
        index.scan().unwrap();
    });
    let modified = measured(|| {
        fs::write(
            temporary.path().join("src/file-0001.rs"),
            "changed\ncontent\n",
        )
        .unwrap();
        index.scan().unwrap();
    });
    let added = measured(|| {
        fs::write(temporary.path().join("src/added.rs"), "added\n").unwrap();
        index.scan().unwrap();
    });
    let deleted = measured(|| {
        fs::remove_file(temporary.path().join("src/added.rs")).unwrap();
        index.scan().unwrap();
    });
    let renamed = measured(|| {
        fs::rename(
            temporary.path().join("src/file-0002.rs"),
            temporary.path().join("src/renamed.rs"),
        )
        .unwrap();
        index.scan().unwrap();
    });
    let record = index
        .snapshot()
        .file_by_path("src/file-0003.rs")
        .unwrap()
        .clone();
    let range = measured(|| {
        index.read_range(record.id, 0, 32).unwrap();
    });
    let lines = measured(|| {
        index.read_lines(record.id, 4, 8).unwrap();
    });
    let hash_validation = measured(|| {
        index.read_file(record.id).unwrap();
    });

    for (label, duration) in [
        ("initial scan", initial),
        ("unchanged scan", unchanged),
        ("single modification", modified),
        ("single addition", added),
        ("single deletion", deleted),
        ("rename", renamed),
        ("range lookup", range),
        ("line lookup", lines),
        ("hash validation", hash_validation),
    ] {
        println!("{label}: {:.2} ms", duration.as_secs_f64() * 1_000.0);
    }
}
