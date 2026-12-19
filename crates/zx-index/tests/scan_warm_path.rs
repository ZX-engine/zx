//! `STARTUP-DUPLICATE-SCAN` regression coverage.
//!
//! The warm scan path must:
//! - validate the newest persisted generation without decoding it when this
//!   instance already holds exactly that generation,
//! - still reload when another instance publishes a newer generation,
//! - still detect externally modified files during the metadata walk even when
//!   the generation-decode is skipped,
//! - never publish a new generation for an unchanged workspace, and never clone
//!   the full snapshot into a successor for that case.

use std::{fs, sync::Arc};

use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{ChangeKind, IndexOptions, ProjectIndex};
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

    fn generation_files(&self) -> usize {
        fs::read_dir(self.path(".zx/index"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".zxi"))
            .count()
    }
}

#[test]
fn warm_rescan_validates_generation_without_decoding_it() {
    let fixture = Fixture::new();
    fixture.write("src/main.rs", b"fn main() {}\n");
    fixture.write("docs/readme.md", b"# readme\n");
    let first = fixture.index.scan().unwrap();
    assert_eq!(first.generation, 1);
    let (loaded_before, skipped_before) = fixture.index.generation_load_statistics();

    let second = fixture.index.scan().unwrap();
    assert_eq!(second.generation, 1, "unchanged scans keep the generation");
    let (loaded_second, skipped_after) = fixture.index.generation_load_statistics();
    assert_eq!(
        loaded_second, loaded_before,
        "the warm scan must not perform a full load"
    );
    assert_eq!(skipped_after, skipped_before + 1);

    let third = fixture.index.scan().unwrap();
    assert_eq!(third.generation, 1);
    assert_eq!(third.indexed_files, second.indexed_files);
    assert!(
        third
            .changes
            .iter()
            .all(|change| change.kind == ChangeKind::Unchanged)
    );
    assert_eq!(third.content_files_read, 0);
    assert_eq!(
        fixture.index.generation_load_statistics(),
        (loaded_before, skipped_before + 2)
    );
    assert_eq!(
        fixture.generation_files(),
        1,
        "unchanged scans publish no generation"
    );
}

#[test]
fn warm_rescan_detects_external_edits_without_decoding() {
    let fixture = Fixture::new();
    fixture.write("src/main.rs", b"fn main() {}\n");
    let initial = fixture.index.scan().unwrap();
    assert_eq!(initial.generation, 1);
    let initial_hash = fixture
        .index
        .snapshot()
        .file_by_path("src/main.rs")
        .unwrap()
        .content_hash;

    fs::write(fixture.path("src/main.rs"), b"fn main() { changed(); }\n").unwrap();
    let (loaded_before, _) = fixture.index.generation_load_statistics();

    let second = fixture.index.scan().unwrap();
    // The generation file on disk is unchanged, so the decode is skipped, but
    // the discovery+metadata walk must still catch the modification.
    assert!(second.generation > initial.generation);
    assert!(
        second
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::Modified),
        "warm scan must report the modification"
    );
    assert!(second.content_files_read >= 1);
    let (loaded_after, skipped) = fixture.index.generation_load_statistics();
    assert_eq!(
        loaded_after, loaded_before,
        "no reload happened for an unchanged generation"
    );
    assert!(skipped >= 1);
    let record = fixture
        .index
        .snapshot()
        .file_by_path("src/main.rs")
        .unwrap()
        .clone();
    assert_ne!(record.content_hash, initial_hash);
}

#[test]
fn rescan_reloads_when_another_instance_publishes_a_generation() {
    let temporary = tempfile::tempdir().unwrap();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let first = Arc::new(
        ProjectIndex::open(
            Arc::clone(&filesystem),
            IgnoreRules::default(),
            IndexOptions::default(),
        )
        .unwrap(),
    );
    fs::create_dir(temporary.path().join("src")).unwrap();
    fs::write(temporary.path().join("src/main.rs"), b"fn main() {}\n").unwrap();
    let scan = first.scan().unwrap();
    assert_eq!(scan.generation, 1);

    // A second runtime instance (simulated cross-process) observes and indexes
    // a newly created file, advancing the persisted generation.
    let second_runtime = ProjectIndex::open(
        Arc::clone(&filesystem),
        IgnoreRules::default(),
        IndexOptions::default(),
    )
    .unwrap();
    fs::write(
        temporary.path().join("src/added.rs"),
        b"// added by another process\n",
    )
    .unwrap();
    let advanced = second_runtime.scan().unwrap();
    assert_eq!(advanced.generation, 2);

    // The first instance must see the new generation, not trust its memory.
    let (loaded_before, skipped_before) = first.generation_load_statistics();
    let reconciled = first.scan().unwrap();
    assert_eq!(reconciled.generation, 2);
    assert!(
        first.snapshot().file_by_path("src/added.rs").is_some(),
        "the reload must adopt the other instance's addition"
    );
    let (loaded_after, skipped_after) = first.generation_load_statistics();
    assert_eq!(
        loaded_after,
        loaded_before + 1,
        "a newer on-disk generation forces a full load"
    );
    assert_eq!(skipped_after, skipped_before);

    // After reconciliation, further warm scans are validated skip-fast again.
    let warm = first.scan().unwrap();
    assert_eq!(warm.generation, 2);
    assert!(
        warm.changes
            .iter()
            .all(|change| change.kind == ChangeKind::Unchanged)
            && warm.content_files_read == 0
    );
    let (loaded_settled, skipped_settled) = first.generation_load_statistics();
    assert_eq!(loaded_settled, loaded_after);
    assert_eq!(skipped_settled, skipped_after + 1);
}

#[test]
fn warm_rescan_after_own_publication_skips_decode() {
    let fixture = Fixture::new();
    fixture.write("src/main.rs", b"fn main() {}\n");
    let first = fixture.index.scan().unwrap();
    assert_eq!(first.generation, 1);
    fixture.write("src/second.rs", b"// second\n");
    let changed = fixture.index.scan().unwrap();
    assert_eq!(
        changed.generation, 2,
        "own publish persists before publishing memory"
    );

    // The generation we just wrote must validate as current without a decode.
    let (_, skipped_before) = fixture.index.generation_load_statistics();
    let warm = fixture.index.scan().unwrap();
    assert_eq!(warm.generation, 2);
    let (_, skipped_after) = fixture.index.generation_load_statistics();
    assert_eq!(skipped_after, skipped_before + 1);
}
