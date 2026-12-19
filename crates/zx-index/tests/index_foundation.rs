use std::{fmt::Write as _, fs, path::Path, sync::Arc, thread};
use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{ChangeKind, IndexHealth, IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_types::{EncodingKind, ErrorCode, FileKind, LanguageKind, LineEnding};

struct Fixture {
    temporary: TempDir,
    index: Arc<ProjectIndex>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_rules(IgnoreRules::default())
    }

    fn with_rules(rules: IgnoreRules) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
        filesystem.ensure_directory(".zx").unwrap();
        let index =
            Arc::new(ProjectIndex::open(filesystem, rules, IndexOptions::default()).unwrap());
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
}

#[test]
fn empty_workspace_persists_and_reopens() {
    let fixture = Fixture::new();
    let report = fixture.index.scan().unwrap();
    assert_eq!(report.indexed_files, 0);
    assert_eq!(report.generation, 1);
    let reopened = ProjectIndex::open(
        Arc::new(WorkspaceFs::open(fixture.temporary.path()).unwrap()),
        IgnoreRules::default(),
        IndexOptions::default(),
    )
    .unwrap();
    assert_eq!(
        reopened.health(),
        IndexHealth::Ready {
            generation: 1,
            files: 0
        }
    );
}

#[test]
fn indexes_varied_files_deterministically_and_ignores_system_paths() {
    let fixture = Fixture::new();
    fixture.write(
        "src/main.rs",
        b"fn main() {\r\n    println!(\"hi\");\r\n}\r\n",
    );
    fixture.write("unicode/cafe.txt", "مرحبا café\n".as_bytes());
    fixture.write("image.bin", &[0, 1, 2, 0, 255]);
    fixture.write("target/generated.rs", b"ignored");
    fixture.write(".hidden", b"ignored");
    let report = fixture.index.scan().unwrap();
    assert_eq!(report.indexed_files, 3);
    let snapshot = fixture.index.snapshot();
    let rust = snapshot.file_by_path("src/main.rs").unwrap();
    assert_eq!(rust.file_kind, FileKind::Text);
    assert_eq!(rust.language, LanguageKind::Rust);
    assert_eq!(rust.encoding, EncodingKind::Utf8);
    assert_eq!(rust.line_ending, LineEnding::CrLf);
    assert!(!rust.blocks.is_empty());
    assert_eq!(
        snapshot.file_by_path("image.bin").unwrap().file_kind,
        FileKind::Binary
    );
    assert!(snapshot.file_by_path("target/generated.rs").is_none());
    assert!(
        snapshot
            .file_by_path(".zx/index/gen-00000000000000000001.zxi")
            .is_none()
    );
    let paths = snapshot
        .files()
        .map(|record| record.relative_path.clone())
        .collect::<Vec<_>>();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted);
}

#[test]
fn agent_critical_hidden_paths_are_indexed_without_exposing_arbitrary_hidden_files() {
    let fixture = Fixture::new();
    fixture.write(
        ".github/workflows/check.yml",
        b"steps:\n  - run: cargo test\n    continue-on-error: true\n",
    );
    fixture.write(".cargo/config.toml", b"[build]\ntarget-dir = \"target\"\n");
    fixture.write(".secret", b"do not index by default\n");

    fixture.index.scan().unwrap();
    let snapshot = fixture.index.snapshot();
    assert!(
        snapshot
            .file_by_path(".github/workflows/check.yml")
            .is_some()
    );
    assert!(snapshot.file_by_path(".cargo/config.toml").is_some());
    assert!(snapshot.file_by_path(".secret").is_none());
}

#[test]
fn include_hidden_option_indexes_non_system_hidden_files() {
    let fixture = Fixture::with_rules(IgnoreRules::default().with_hidden(true));
    fixture.write(".hidden", b"visible when explicitly configured\n");
    fixture.write(".git/private", b"system metadata must stay excluded\n");
    fixture.write(".zx/private", b"zx metadata must stay excluded\n");

    fixture.index.scan().unwrap();
    let snapshot = fixture.index.snapshot();
    assert!(snapshot.file_by_path(".hidden").is_some());
    assert!(snapshot.file_by_path(".git/private").is_none());
    assert!(snapshot.file_by_path(".zx/private").is_none());
}

#[test]
fn preserves_bom_utf16_and_all_line_ending_forms() {
    let fixture = Fixture::new();
    fixture.write("bom.txt", b"\xef\xbb\xbfalpha\nbeta\n");
    fixture.write(
        "utf16.txt",
        &[
            0xff, 0xfe, b'o', 0, b'n', 0, b'e', 0, b'\r', 0, b'\n', 0, b't', 0, b'w', 0, b'o', 0,
        ],
    );
    fixture.write("cr.txt", b"one\rtwo\r");
    fixture.write("mixed.txt", b"one\ntwo\r\nthree\r");
    fixture.index.scan().unwrap();
    let snapshot = fixture.index.snapshot();
    assert_eq!(
        snapshot.file_by_path("bom.txt").unwrap().encoding,
        EncodingKind::Utf8Bom
    );
    let utf16 = snapshot.file_by_path("utf16.txt").unwrap();
    assert_eq!(utf16.encoding, EncodingKind::Utf16Le);
    assert_eq!(utf16.line_ending, LineEnding::CrLf);
    assert_eq!(
        snapshot.file_by_path("cr.txt").unwrap().line_ending,
        LineEnding::Cr
    );
    assert_eq!(
        snapshot.file_by_path("mixed.txt").unwrap().line_ending,
        LineEnding::Mixed
    );
    assert_eq!(
        fixture.index.read_lines(utf16.id, 2, 2).unwrap(),
        [b't', 0, b'w', 0, b'o', 0]
    );
}

#[test]
fn unchanged_second_scan_reuses_hashes_ids_and_generation() {
    let fixture = Fixture::new();
    fixture.write("a.txt", b"alpha\n");
    fixture.write("b.txt", b"beta\n");
    let first = fixture.index.scan().unwrap();
    let ids = fixture
        .index
        .snapshot()
        .files()
        .map(|record| (record.relative_path.clone(), record.id))
        .collect::<Vec<_>>();
    let second = fixture.index.scan().unwrap();
    assert_eq!(second.generation, first.generation);
    assert_eq!(second.content_files_read, 0);
    assert_eq!(second.count(ChangeKind::Unchanged), 2);
    assert_eq!(
        ids,
        fixture
            .index
            .snapshot()
            .files()
            .map(|record| (record.relative_path.clone(), record.id))
            .collect::<Vec<_>>()
    );
}

#[test]
fn tracks_add_modify_delete_and_reliable_rename() {
    let fixture = Fixture::new();
    fixture.write("modify.txt", b"old\n");
    fixture.write("delete.txt", b"delete\n");
    fixture.write("rename.txt", b"rename\n");
    fixture.index.scan().unwrap();
    let prior = fixture.index.snapshot();
    let modified_id = prior.file_by_path("modify.txt").unwrap().id;
    let renamed_id = prior.file_by_path("rename.txt").unwrap().id;
    fixture.write("modify.txt", b"new and a different size\n");
    fs::remove_file(fixture.path("delete.txt")).unwrap();
    fs::rename(fixture.path("rename.txt"), fixture.path("renamed.txt")).unwrap();
    fixture.write("added.txt", b"added\n");
    let report = fixture.index.scan().unwrap();
    assert_eq!(report.count(ChangeKind::Added), 1);
    assert_eq!(report.count(ChangeKind::Modified), 1);
    assert_eq!(report.count(ChangeKind::Deleted), 1);
    assert_eq!(report.count(ChangeKind::Renamed), 1);
    let snapshot = fixture.index.snapshot();
    assert_eq!(snapshot.file_by_path("modify.txt").unwrap().id, modified_id);
    assert_eq!(snapshot.file_by_path("renamed.txt").unwrap().id, renamed_id);
}

#[test]
fn exact_full_range_and_line_reads_detect_stale_content() {
    let fixture = Fixture::new();
    fixture.write("lines.txt", b"one\ntwo\nthree\n");
    fixture.index.scan().unwrap();
    let id = fixture
        .index
        .snapshot()
        .file_by_path("lines.txt")
        .unwrap()
        .id;
    assert_eq!(fixture.index.read_file(id).unwrap(), b"one\ntwo\nthree\n");
    assert_eq!(fixture.index.read_range(id, 4, 7).unwrap(), b"two");
    assert_eq!(fixture.index.read_lines(id, 2, 3).unwrap(), b"two\nthree\n");
    fixture.write("lines.txt", b"changed\n");
    for result in [
        fixture.index.read_file(id),
        fixture.index.read_range(id, 0, 1),
        fixture.index.read_lines(id, 1, 1),
    ] {
        assert_eq!(result.unwrap_err().code, ErrorCode::IndexStale);
    }
}

#[test]
fn corrupted_generation_is_detected_and_explicit_rebuild_recovers() {
    let fixture = Fixture::new();
    fixture.write("source.txt", b"source\n");
    fixture.index.scan().unwrap();
    let artifact = fixture.path(".zx/index/gen-00000000000000000001.zxi");
    let mut bytes = fs::read(&artifact).unwrap();
    bytes[10] ^= 0xff;
    fs::write(&artifact, bytes).unwrap();
    let reopened = ProjectIndex::open(
        Arc::new(WorkspaceFs::open(fixture.temporary.path()).unwrap()),
        IgnoreRules::default(),
        IndexOptions::default(),
    )
    .unwrap();
    assert!(matches!(
        reopened.health(),
        IndexHealth::Corrupted { generation: 1, .. }
    ));
    assert_eq!(reopened.scan().unwrap_err().code, ErrorCode::IndexCorrupted);
    let rebuilt = reopened.rebuild().unwrap();
    assert_eq!(rebuilt.generation, 2);
    assert_eq!(
        reopened
            .read_file(reopened.snapshot().file_by_path("source.txt").unwrap().id)
            .unwrap(),
        b"source\n"
    );
}

#[test]
fn immutable_snapshots_and_concurrent_reads_survive_publication() {
    let fixture = Fixture::new();
    fixture.write("stable.txt", b"stable content\n");
    fixture.index.scan().unwrap();
    let old_snapshot = fixture.index.snapshot();
    let id = old_snapshot.file_by_path("stable.txt").unwrap().id;
    let readers = (0..8)
        .map(|_| {
            let index = Arc::clone(&fixture.index);
            thread::spawn(move || {
                for _ in 0..20 {
                    assert_eq!(index.read_range(id, 0, 6).unwrap(), b"stable");
                }
            })
        })
        .collect::<Vec<_>>();
    fixture.write("new.txt", b"new\n");
    fixture.index.scan().unwrap();
    for reader in readers {
        reader.join().unwrap();
    }
    assert!(old_snapshot.file_by_path("new.txt").is_none());
    assert!(fixture.index.snapshot().file_by_path("new.txt").is_some());
}

#[test]
fn blocks_remain_stable_when_a_distant_region_changes() {
    let fixture = Fixture::new();
    let mut source = String::new();
    for line in 0..220 {
        writeln!(source, "line {line:03} {}", "x".repeat(100)).unwrap();
    }
    fixture.write("large.txt", source.as_bytes());
    fixture.index.scan().unwrap();
    let indexed = fixture.index.snapshot();
    let blocks = &indexed.file_by_path("large.txt").unwrap().blocks;
    assert!(
        blocks
            .iter()
            .all(|block| block.byte_end - block.byte_start <= 16 * 1024)
    );
    let before = blocks.first().unwrap().id;
    source.push_str("unrelated tail\n");
    fixture.write("large.txt", source.as_bytes());
    fixture.index.scan().unwrap();
    assert_eq!(
        fixture
            .index
            .snapshot()
            .file_by_path("large.txt")
            .unwrap()
            .blocks
            .first()
            .unwrap()
            .id,
        before
    );
}

#[test]
fn hard_links_are_distinct_and_never_guessed_as_renames() {
    let fixture = Fixture::new();
    fixture.write("original.txt", b"same inode\n");
    fs::hard_link(fixture.path("original.txt"), fixture.path("linked.txt")).unwrap();
    fixture.index.scan().unwrap();
    let snapshot = fixture.index.snapshot();
    assert_ne!(
        snapshot.file_by_path("original.txt").unwrap().id,
        snapshot.file_by_path("linked.txt").unwrap().id
    );
    let linked_id = snapshot.file_by_path("linked.txt").unwrap().id;
    fs::rename(fixture.path("linked.txt"), fixture.path("moved-link.txt")).unwrap();
    let report = fixture.index.scan().unwrap();
    assert_eq!(report.count(ChangeKind::Renamed), 0);
    assert_ne!(
        fixture
            .index
            .snapshot()
            .file_by_path("moved-link.txt")
            .unwrap()
            .id,
        linked_id
    );
}

#[cfg(unix)]
#[test]
fn outward_symlink_is_not_followed_by_discovery() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), b"outside").unwrap();
    symlink(outside.path(), fixture.path("escape")).unwrap();
    fixture.index.scan().unwrap();
    assert!(
        fixture
            .index
            .snapshot()
            .file_by_path(Path::new("escape/secret.txt"))
            .is_none()
    );
}

#[cfg(windows)]
#[test]
fn outward_junction_is_not_followed_by_discovery() {
    let fixture = Fixture::new();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), b"outside").unwrap();
    junction::create(outside.path(), fixture.path("escape"))
        .expect("Windows security test requires NTFS junction capability");
    fixture.index.scan().unwrap();
    assert!(
        fixture
            .index
            .snapshot()
            .file_by_path(Path::new("escape/secret.txt"))
            .is_none()
    );
}

#[test]
fn batched_ranges_preserve_order_overlap_and_stale_detection() {
    let fixture = Fixture::new();
    fixture.write("ranges.txt", b"0123456789\n");
    fixture.index.scan().unwrap();
    let record = fixture
        .index
        .snapshot()
        .file_by_path("ranges.txt")
        .unwrap()
        .clone();
    let values = fixture
        .index
        .read_ranges_state(
            record.id,
            &record.relative_path,
            record.content_hash,
            &[(0, 5), (3, 8), (8, 11)],
        )
        .unwrap();
    assert_eq!(
        values,
        vec![b"01234".to_vec(), b"34567".to_vec(), b"89\n".to_vec()]
    );

    fixture.write("ranges.txt", b"changed but same-ish\n");
    assert_eq!(
        fixture
            .index
            .read_ranges_state(
                record.id,
                &record.relative_path,
                record.content_hash,
                &[(0, 1)],
            )
            .unwrap_err()
            .code,
        ErrorCode::IndexStale
    );
}

#[test]
fn newest_corrupt_generation_falls_back_to_previous_committed_generation() {
    let fixture = Fixture::new();
    fixture.write("source.txt", b"v1\n");
    assert_eq!(fixture.index.scan().unwrap().generation, 1);
    fixture.write("source.txt", b"v2\n");
    assert_eq!(fixture.index.scan().unwrap().generation, 2);

    let artifact = fixture.path(".zx/index/gen-00000000000000000002.zxi");
    let mut bytes = fs::read(&artifact).unwrap();
    bytes[0] ^= 0xff;
    fs::write(&artifact, bytes).unwrap();

    let reopened = ProjectIndex::open(
        Arc::new(WorkspaceFs::open(fixture.temporary.path()).unwrap()),
        IgnoreRules::default(),
        IndexOptions::default(),
    )
    .unwrap();
    assert!(matches!(
        reopened.health(),
        IndexHealth::Recovered {
            generation: 1,
            skipped_generations: 1,
            ..
        }
    ));
    assert_eq!(reopened.snapshot().generation(), 1);
    // A normal scan sees the newer source bytes and publishes a fresh successor
    // after the corrupt generation number rather than trusting it.
    assert_eq!(reopened.scan().unwrap().generation, 3);
}

#[test]
fn independent_index_instances_refresh_before_targeted_publication() {
    let temporary = tempfile::tempdir().unwrap();
    fs::write(temporary.path().join("a.txt"), b"a0").unwrap();
    fs::write(temporary.path().join("b.txt"), b"b0").unwrap();
    let first_fs = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    first_fs.ensure_directory(".zx").unwrap();
    let first = ProjectIndex::open(
        Arc::clone(&first_fs),
        IgnoreRules::default(),
        IndexOptions::default(),
    )
    .unwrap();
    first.scan().unwrap();
    let baseline = first.snapshot();
    let a = baseline.file_by_path("a.txt").unwrap().clone();
    let b = baseline.file_by_path("b.txt").unwrap().clone();

    // Open a second process-equivalent index handle from the same persisted
    // generation before either targeted publication occurs.
    let second = ProjectIndex::open(
        Arc::new(WorkspaceFs::open(temporary.path()).unwrap()),
        IgnoreRules::default(),
        IndexOptions::default(),
    )
    .unwrap();

    fs::write(temporary.path().join("a.txt"), b"a1").unwrap();
    let a1 = zx_types::ContentHash::digest(b"a1");
    first
        .publish_edited_file(a.id, Path::new("a.txt"), a.content_hash, a1)
        .unwrap();

    fs::write(temporary.path().join("b.txt"), b"b1").unwrap();
    let b1 = zx_types::ContentHash::digest(b"b1");
    second
        .publish_edited_file(b.id, Path::new("b.txt"), b.content_hash, b1)
        .unwrap();

    let reopened = ProjectIndex::open(
        Arc::new(WorkspaceFs::open(temporary.path()).unwrap()),
        IgnoreRules::default(),
        IndexOptions::default(),
    )
    .unwrap();
    let snapshot = reopened.snapshot();
    assert_eq!(snapshot.file_by_path("a.txt").unwrap().content_hash, a1);
    assert_eq!(snapshot.file_by_path("b.txt").unwrap().content_hash, b1);
}

#[test]
fn batched_ranges_reject_aggregate_output_amplification() {
    let temporary = tempfile::tempdir().unwrap();
    fs::write(temporary.path().join("tiny.txt"), b"abcd").unwrap();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = ProjectIndex::open(
        filesystem,
        IgnoreRules::default(),
        IndexOptions { max_file_bytes: 4 },
    )
    .unwrap();
    index.scan().unwrap();
    let record = index.snapshot().file_by_path("tiny.txt").unwrap().clone();
    let error = index
        .read_ranges_state(
            record.id,
            &record.relative_path,
            record.content_hash,
            &[(0, 3), (1, 4)],
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRange);
}

#[test]
fn scan_with_deadline_cancels_without_publishing() {
    let fixture = Fixture::new();
    fixture.write("a.txt", b"one\n");
    fixture.write("b.txt", b"two\n");
    let first = fixture.index.scan().unwrap();
    assert_eq!(first.generation, 1);

    // New content waits for a successful scan; the expired deadline aborts
    // before publication, so the published generation stays untouched.
    fixture.write("c.txt", b"three\n");
    let error = fixture
        .index
        .scan_with_deadline(&zx_types::Deadline::after(std::time::Duration::ZERO))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Canceled);
    assert_eq!(
        fixture.index.health(),
        IndexHealth::Ready {
            generation: 1,
            files: 2
        }
    );

    // A live budget scans normally and picks up the pending file.
    let final_report = fixture.index.scan().unwrap();
    assert_eq!(final_report.generation, 2);
    assert_eq!(final_report.indexed_files, 3);
}
