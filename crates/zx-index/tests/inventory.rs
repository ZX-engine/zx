//! `IGNORE-INVENTORY` regression coverage: the opt-in inventory report must
//! classify every workspace entry correctly, quantify included versus excluded
//! bytes, and never require scanning or mutating index state.

use std::{fs, sync::Arc};

use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::{IgnoreRules, PathDisposition};

struct Fixture {
    temporary: TempDir,
    rules: IgnoreRules,
}

impl Fixture {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let rules = rules_with(&IgnoreRules::default(), "*BACKUP*");
        Self { temporary, rules }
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

fn rules_with(existing: &IgnoreRules, extra: &str) -> IgnoreRules {
    let mut authored = existing.rules().to_vec();
    authored.push(extra.to_owned());
    IgnoreRules::new(authored)
}

#[test]
fn inventory_bucketizes_files_and_bytes_without_any_index_interaction() {
    let fixture = Fixture::new();
    let filesystem = Arc::new(WorkspaceFs::open(fixture.temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index =
        ProjectIndex::open(filesystem, fixture.rules.clone(), IndexOptions::default()).unwrap();

    fixture.write("src/engine.rs", b"pub fn main() {}"); // 16 bytes, Included
    fixture.write("notes.png", b"w\x00w\x00w\x00w\x00"); // 8 bytes, Binary
    fixture.write("backup-dir/stuff.rs", b"r;\n"); // wildcard BACKUP rule → Ignored
    fixture.write("target/debug/o.o", b"x;\n"); // default ignored rule
    fixture.write(".secret-notes/file", b"y;\n"); // Hidden
    fixture.write(".zx/config.zxc", b"z;\n"); // System

    // No scan has run: the report is independent of published index state.
    let report = index.inventory(10).unwrap();
    assert_eq!(report.published_generation, None);
    assert_eq!(report.published_files, None);

    assert_eq!(report.included.files, 1);
    assert_eq!(report.included.bytes, 16);
    assert_eq!(report.binary.files, 1);
    assert_eq!(report.binary.bytes, 8);
    assert_eq!(report.ignored.files, 2);
    assert_eq!(report.ignored.bytes, 6);
    assert_eq!(report.hidden.files, 1);
    assert_eq!(report.hidden.bytes, 3);
    assert_eq!(report.system.files, 1);
    assert_eq!(report.system.bytes, 3);
    assert!(report.generated.files == 0 && report.generated.bytes == 0);
    assert!(
        report.directories >= 4,
        "the walk must enumerate directories"
    );

    let engine_group = report
        .top_level
        .iter()
        .find(|group| group.name == "src")
        .expect("src group must be reported");
    assert_eq!(engine_group.included_files, 1);
    assert_eq!(engine_group.included_bytes, 16);
    assert_eq!(engine_group.files, 1);

    assert_eq!(
        report
            .largest_included
            .first()
            .map(|largest| largest.relative_path.clone()),
        Some(std::path::PathBuf::from("src/engine.rs"))
    );
}

#[test]
fn inventory_reflects_a_published_generation_and_large_file_cap() {
    let fixture = Fixture::new();
    let filesystem = Arc::new(WorkspaceFs::open(fixture.temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index =
        ProjectIndex::open(filesystem, fixture.rules.clone(), IndexOptions::default()).unwrap();

    fixture.write("src/small.rs", b"a;\n");
    fixture.write("src/large.rs", vec![b'x'; 9000].as_slice());
    fixture.write("src/tiny.rs", b"b;\n");

    index.scan().unwrap();
    let report = index.inventory(2).unwrap();
    assert_eq!(report.published_generation, Some(1));
    assert_eq!(report.published_files, Some(3));
    assert_eq!(report.included.files, 3);
    assert_eq!(report.included.bytes, 9006);

    let names: Vec<_> = report
        .largest_included
        .iter()
        .map(|largest| largest.relative_path.clone())
        .collect();
    assert_eq!(names.len(), 2);
    assert_eq!(names[0], std::path::PathBuf::from("src").join("large.rs"));
    assert_eq!(report.largest_included[0].bytes, 9000);
}

#[test]
fn subtree_rule_excludes_from_included_and_appears_as_ignored_bytes() {
    let temporary = TempDir::new().unwrap();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let rules = IgnoreRules::new(vec!["third_party/lib".to_owned()]);
    let index = ProjectIndex::open(filesystem, rules, IndexOptions::default()).unwrap();

    let mut nested = std::path::PathBuf::from(temporary.path());
    for part in ["third_party", "lib", "dep.rs"] {
        nested.push(part);
    }
    fs::create_dir_all(nested.parent().unwrap()).unwrap();
    fs::write(&nested, b"d;\n").unwrap();
    fs::create_dir_all(temporary.path().join("src")).unwrap();
    fs::write(temporary.path().join("src/app.rs"), b"app;\n").unwrap();

    let report = index.inventory(5).unwrap();
    assert_eq!(report.included.files, 1);
    assert_eq!(report.included.bytes, 5);
    assert_eq!(report.ignored.files, 1);
    assert_eq!(report.ignored.bytes, 3);
    assert_eq!(
        report
            .top_level
            .iter()
            .find(|group| group.name == "third_party")
            .map(|group| (group.files, group.included_files)),
        Some((1, 0))
    );
}

#[test]
fn inventory_marks_directory_placements_with_expected_dispositions() {
    let temporary = TempDir::new().unwrap();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index =
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap();

    fs::create_dir_all(temporary.path().join("dist/generated")).unwrap();
    fs::write(temporary.path().join("dist/generated/out.rs"), b"g;\n").unwrap();
    fs::write(temporary.path().join("dist/notes.md"), b"n;\n").unwrap();

    let report = index.inventory(5).unwrap();
    assert_eq!(report.generated.files, 2);
    assert_eq!(report.generated.bytes, 6);
    // Sanity: the fixed Generated classification flows from zx-project.
    assert_eq!(
        IgnoreRules::default().classify(std::path::Path::new("dist/notes.md")),
        PathDisposition::Generated
    );
    assert_eq!(report.included.files, 0);
}
