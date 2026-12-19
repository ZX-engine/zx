//! `D2` trigram-postings regression coverage: postings are derived from the
//! same verified bytes as the content hash and must never claim windows that
//! the body cannot support.

use std::{fs, sync::Arc};

use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex, TrigramPostings};
use zx_project::IgnoreRules;

struct Fixture {
    temporary: TempDir,
    index: ProjectIndex,
}

impl Fixture {
    fn new() -> Self {
        let temporary = TempDir::new().unwrap();
        let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
        filesystem.ensure_directory(".zx").unwrap();
        let index = ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default())
            .unwrap();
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
fn scan_derives_postings_from_verified_utf8_bytes_without_the_bom() {
    let fixture = Fixture::new();
    fixture.write("src/plain.rs", b"fn needle_here() {}\nfn other() {}\n");
    // 0xEF 0xBB 0xBF prefix: the BOM must be excluded from posted windows.
    fixture.write(
        "src/bom.rs",
        [0xef_u8, 0xbb, 0xbf, b'a', b'b', b'c'].as_slice(),
    );
    // UTF-16 bodies cannot be byte-verified against exact UTF-8 needles, so
    // they must never carry Known postings.
    fixture.write("src/utf16le.rs", b"\xff\xfe\x66\x00\x6f\x00\x6f\x00");
    // Binary-payload files never carry Known postings either. The extension is
    // deliberately NOT one of the fixed binary list, so the scan still indexes
    // the record (as FileKind::Binary) — only its postings stay Unknown.
    fixture.write("src/payload.dat", [0x89u8, 0x50, 0x4e, 0x47].as_slice());

    fixture.index.rebuild().unwrap();

    let snapshot = fixture.index.snapshot();
    let plain = snapshot.file_by_path("src/plain.rs").unwrap();
    assert!(plain.trigram_postings.is_known());
    assert!(plain.trigram_postings.has_all_windows(b"needle_here"));
    assert!(!plain.trigram_postings.has_all_windows(b"absent"));

    let bom = snapshot.file_by_path("src/bom.rs").unwrap();
    assert!(bom.trigram_postings.is_known());
    assert!(bom.trigram_postings.has_all_windows(b"abc"));
    assert!(
        !bom.trigram_postings
            .has_all_windows("\u{feff}abbc".as_bytes())
    );

    let utf16 = snapshot.file_by_path("src/utf16le.rs").unwrap();
    assert_eq!(utf16.trigram_postings, TrigramPostings::Unknown);

    let binary = snapshot.file_by_path("src/payload.dat").unwrap();
    assert_eq!(binary.trigram_postings, TrigramPostings::Unknown);
}
