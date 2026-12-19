//! `INDEX-GENERATIONS` regression coverage.
//!
//! Every successful publication must leave only a bounded window of the
//! newest generation artifacts in `.zx/index`:
//! - the newest artifact always survives (it is the publication record),
//! - strictly older artifacts beyond the retention window are garbage-collected,
//! - foreign entries inside the directory are untouched,
//! - the published state keeps decoding and serving records after cleanup.

use std::{fs, sync::Arc};

use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, MIN_GENERATIONS_RETAINED, ProjectIndex};
use zx_project::IgnoreRules;

struct Fixture {
    temporary: TempDir,
    index: Arc<ProjectIndex>,
}

impl Fixture {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
        filesystem.ensure_directory(".zx").unwrap();
        let index = Arc::new(
            ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default())
                .unwrap(),
        );
        Self { temporary, index }
    }

    fn path(&self, relative: &str) -> std::path::PathBuf {
        self.temporary.path().join(relative)
    }

    fn write(&self, relative: &str, bytes: &[u8]) {
        let path = self.path(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    fn generation_numbers(&self) -> Vec<u64> {
        let mut numbers = fs::read_dir(self.path(".zx/index"))
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                name.strip_prefix("gen-")?
                    .strip_suffix(".zxi")?
                    .parse()
                    .ok()
            })
            .collect::<Vec<u64>>();
        numbers.sort_unstable();
        numbers
    }

    fn foreign_entry(&self) {
        self.write(".zx/index/operator-notes.txt", b"not an artifact\n");
    }
}

#[test]
fn publication_keeps_only_the_retained_newest_window() {
    let fixture = Fixture::new();
    fixture.write("src/main.rs", b"fn main() {}\n");
    fixture.index.scan().unwrap();
    // `latest` tracks the most recent published generation across both the
    // scan loop and the editor publication path below.
    let mut latest;

    // Publish far past the retention window: one content-observing scan per
    // generation, plus an in-place editor publication path. Size changes with
    // each revision so detection does not depend on filesystem timestamp
    // granularity on slower or differently configured runners.
    for index in 0..(MIN_GENERATIONS_RETAINED + 4) {
        fixture.write(
            "src/main.rs",
            format!(
                "fn main() {{ // revision {index}\n{}}}\n",
                " ".repeat(usize::try_from(index).expect("revision index fits in usize"))
            )
            .as_bytes(),
        );
        latest = fixture.index.scan().unwrap().generation;
        assert_eq!(latest, index + 2, "each observed change publishes");
    }

    fixture.write("src/next.rs", b"fn next() {}\n");
    latest = fixture
        .index
        .publish_created_file(
            std::path::Path::new("src/next.rs"),
            zx_types::ContentHash::digest(b"fn next() {}\n"),
        )
        .unwrap()
        .generation;

    let survivors = fixture.generation_numbers();
    assert_eq!(
        usize::try_from(MIN_GENERATIONS_RETAINED).unwrap(),
        survivors.len(),
        "retention removes all but the newest window"
    );
    let newest_expected: Vec<u64> = (latest - MIN_GENERATIONS_RETAINED + 1..=latest).collect();
    assert_eq!(
        survivors, newest_expected,
        "survivors are exactly the newest generations, newest never deleted"
    );
}

#[test]
fn retention_preserves_foreign_entries_and_decodability() {
    let fixture = Fixture::new();
    fixture.write("src/main.rs", b"fn main() {}\n");
    fixture.write("docs/readme.md", b"# readme\n");
    fixture.index.scan().unwrap();
    fixture.foreign_entry();

    for index in 0..8 {
        fixture.write(
            "src/main.rs",
            format!("fn main() {{ // revision {index}\n}}\n").as_bytes(),
        );
        fixture.index.scan().unwrap();
    }

    assert!(fixture.path(".zx/index/operator-notes.txt").is_file());
    assert!(
        !fixture
            .path(".zx/index/gen-00000000000000000001.zxi")
            .is_file()
    );

    // A fresh instance must still decode the newest generation and serve
    // the current indexed content after garbage collection.
    let filesystem = Arc::new(WorkspaceFs::open(fixture.temporary.path()).unwrap());
    let reopened =
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap();
    fs::write(fixture.path("src/main.rs"), b"fresh\n").unwrap();
    let report = reopened.scan().unwrap();
    assert!(report.indexed_files >= 2);
}
