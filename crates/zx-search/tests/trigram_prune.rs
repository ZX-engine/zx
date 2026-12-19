//! `D2` trigram-postings prune regression coverage: pruning only happens for
//! case-sensitive exact searches whose needle's 3-byte windows are provably
//! absent from record postings derived from the scan's verified bytes, and it
//! always requires the scan-same metadata gate. Present matches are never
//! degraded: covered files are opened, verified, and matched exactly as before.

use std::{fs, sync::Arc};

use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_search::{SearchEngine, SearchMode, SearchRequest};
use zx_types::ErrorCode;

const NEEDLE: &str = "delta_meta_2019";

struct Fixture {
    temporary: TempDir,
    index: Arc<ProjectIndex>,
    engine: SearchEngine,
}

impl Fixture {
    fn new() -> Self {
        let temporary = TempDir::new().unwrap();
        let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
        filesystem.ensure_directory(".zx").unwrap();
        let index = Arc::new(
            ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default())
                .unwrap(),
        );
        let engine = SearchEngine::new(Arc::clone(&index));
        Self {
            temporary,
            index,
            engine,
        }
    }

    fn index(&self) -> Arc<ProjectIndex> {
        Arc::clone(&self.index)
    }

    fn write(&self, relative: &str, body: &[u8]) {
        let path = self.temporary.path().join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, body).unwrap();
    }

    fn rescan(&self) {
        self.index().rebuild().unwrap();
    }
}

fn request(needle: &str, mode: SearchMode) -> SearchRequest {
    SearchRequest {
        mode,
        ..SearchRequest::exact(needle)
    }
}

#[test]
fn absent_needle_with_rare_trigrams_prunes_gate_passed_candidates() {
    let fixture = Fixture::new();
    fixture.write("src/clean.rs", b"alpha beta\ngamma epsilon\n");
    fixture.write("src/with_needle.rs", b"fn call_delta_meta_2019() {}\n");
    fixture.rescan();

    let response = fixture
        .engine
        .search(&request(NEEDLE, SearchMode::Exact))
        .unwrap();

    assert_eq!(response.matches.len(), 1);
    assert_eq!(
        response.matches[0].relative_path,
        std::path::PathBuf::from("src/with_needle.rs")
    );
    // The needle-free file's postings lack the needle's windows and its
    // metadata still satisfied the scan contract: it must be pruned, never
    // opened. The containing file is trigram-covered: opened and verified.
    assert_eq!(response.statistics.files_pruned, 1);
    assert_eq!(response.statistics.files_opened, 1);
    assert_eq!(response.statistics.candidate_files, 2);
}

#[test]
fn trigram_covered_files_are_opened_and_verified_without_pruning() {
    let fixture = Fixture::new();
    fixture.write("src/cover_only.rs", b"bet\nxxeta\ngamma\n");
    fixture.write("src/real.rs", b"val beta = 1;\n");
    fixture.rescan();

    let response = fixture
        .engine
        .search(&request("beta", SearchMode::Exact))
        .unwrap();

    // `cover_only.rs` contains the needle's own windows ("bet", "eta") but no
    // actual "beta" occurrence: postings must NOT prune it, and exact
    // verification finds nothing there.
    assert_eq!(response.statistics.files_pruned, 0);
    assert_eq!(response.statistics.files_opened, 2);
    assert_eq!(response.matches.len(), 1);
    assert_eq!(
        response.matches[0].relative_path,
        std::path::PathBuf::from("src/real.rs")
    );
}

#[test]
fn externally_changed_file_fails_the_gate_and_is_verified_instead_of_pruned() {
    let fixture = Fixture::new();
    fixture.write("src/stale.rs", b"original content without needle\n");
    fixture.write("src/with_needle.rs", b"fn call_delta_meta_2019() {}\n");
    let index = fixture.index();
    index.rebuild().unwrap();

    // Replace the file so its bytes, size, and modification time all differ
    // from what the scan recorded. "delta" still does not occur in it.
    fs::write(
        fixture.temporary.path().join("src/stale.rs"),
        b"rewritten content which is a lot longer and still lacks the marker\n",
    )
    .unwrap();

    // If `src/stale.rs` were pruned postings-style, both files would return
    // `Ok` (one match). Instead the gate fails, the file is opened, and the
    // hash mismatch surfaces as the engine's pre-existing stale error.
    let error = fixture
        .engine
        .search(&request(NEEDLE, SearchMode::Exact))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::IndexStale);
}

#[test]
fn case_insensitive_mode_and_unknown_postings_never_prune() {
    let fixture = Fixture::new();
    fixture.write("src/clean.rs", b"alpha beta\ngamma epsilon\n");
    fixture.write("src/wide.rs", b"\xff\xfe\x66\x00\x6f\x00\x6f\x00");
    fixture.rescan();

    let insensitive = fixture
        .engine
        .search(&request(NEEDLE, SearchMode::ExactCaseInsensitive))
        .unwrap();
    assert_eq!(insensitive.statistics.files_pruned, 0);
    assert_eq!(insensitive.statistics.files_opened, 2);
    assert_eq!(insensitive.matches.len(), 0);

    // The UTF-16 record has Unknown postings: even in Exact mode it is
    // opened through the decoded path instead of being pruned. The UTF-8
    // record is legitimately pruned in Exact mode (Known postings say the
    // needle cannot occur); only the CI mode must skip pruning entirely.
    let exact = fixture
        .engine
        .search(&request(NEEDLE, SearchMode::Exact))
        .unwrap();
    assert_eq!(exact.statistics.files_pruned, 1);
    assert_eq!(exact.statistics.files_opened, 1);
    assert_eq!(exact.matches.len(), 0);
}

#[test]
fn needles_shorter_than_a_trigram_window_never_prune() {
    let fixture = Fixture::new();
    fixture.write("src/one.rs", b"alpha beta\n");
    fixture.write("src/two.rs", b"omega psi\n");
    fixture.rescan();

    let response = fixture
        .engine
        .search(&request("ab", SearchMode::Exact))
        .unwrap();
    assert_eq!(response.statistics.files_pruned, 0);
    assert_eq!(response.statistics.files_opened, 2);
    assert_eq!(response.matches.len(), 0);
}
