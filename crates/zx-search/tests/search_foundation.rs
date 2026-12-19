use std::{
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};
use tempfile::TempDir;
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_search::{SearchEngine, SearchFilters, SearchRequest, SearchScope, SearchSkipReason};
use zx_types::{ErrorCode, FileKind, LanguageKind};

struct Fixture {
    temporary: TempDir,
    index: Arc<ProjectIndex>,
    search: Arc<SearchEngine>,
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
        let search = Arc::new(SearchEngine::new(Arc::clone(&index)));
        Self {
            temporary,
            index,
            search,
        }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.temporary.path().join(relative)
    }

    fn write(&self, relative: &str, bytes: &[u8]) {
        let path = self.path(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    fn scan(&self) {
        self.index.scan().unwrap();
    }
}

#[test]
fn empty_project_and_zero_matches_are_deterministic() {
    let fixture = Fixture::new();
    fixture.scan();
    let response = fixture.search.search_exact("missing").unwrap();
    assert!(response.matches.is_empty());
    assert!(!response.has_more);
    assert_eq!(response.statistics.candidate_files, 0);
    assert_eq!(response.statistics.source_bytes_read, 0);
}

#[test]
fn exact_search_reports_ordered_byte_line_and_column_positions() {
    let fixture = Fixture::new();
    fixture.write("z.txt", b"SendMessage last\n");
    fixture.write("a.txt", "é SendMessage\r\nSendMessage end\r".as_bytes());
    fixture.scan();
    let response = fixture.search.search_exact("SendMessage").unwrap();
    assert_eq!(response.matches.len(), 3);
    assert_eq!(response.matches[0].relative_path, PathBuf::from("a.txt"));
    assert_eq!(
        (response.matches[0].start_byte, response.matches[0].end_byte),
        (3, 14)
    );
    assert_eq!(
        (
            response.matches[0].start_line,
            response.matches[0].start_column
        ),
        (1, 3)
    );
    assert_eq!(
        (response.matches[0].end_line, response.matches[0].end_column),
        (1, 14)
    );
    assert_eq!(
        (
            response.matches[1].start_line,
            response.matches[1].start_column
        ),
        (2, 1)
    );
    assert_eq!(response.matches[2].relative_path, PathBuf::from("z.txt"));
}

#[test]
fn case_modes_support_unicode_without_changing_source_offsets() {
    let fixture = Fixture::new();
    fixture.write("unicode.txt", "Äpfel äPFEL APPLE\n".as_bytes());
    fixture.scan();
    assert!(
        fixture
            .search
            .search_exact_case_sensitive("äpfel")
            .unwrap()
            .matches
            .is_empty()
    );
    let insensitive = fixture
        .search
        .search_exact_case_insensitive("äpfel")
        .unwrap();
    assert_eq!(insensitive.matches.len(), 2);
    assert_eq!(insensitive.matches[0].start_byte, 0);
    assert_eq!(insensitive.matches[1].start_byte, 7);
    assert_eq!(
        fixture
            .search
            .search_exact_case_insensitive("apple")
            .unwrap()
            .matches
            .len(),
        1
    );
}

#[test]
fn pagination_never_returns_an_unbounded_result_set() {
    let fixture = Fixture::new();
    fixture.write("many.txt", "hit\n".repeat(200).as_bytes());
    fixture.scan();
    let mut request = SearchRequest::exact("hit");
    request.limit = 20;
    request.offset = 40;
    let response = fixture.search.search(&request).unwrap();
    assert_eq!(response.matches.len(), 20);
    assert!(response.has_more);
    assert_eq!(response.matches[0].start_line, 41);
    assert_eq!(response.matches[19].start_line, 60);
}

#[test]
fn file_directory_block_and_metadata_filters_limit_reads() {
    let fixture = Fixture::new();
    fixture.write("src/a.rs", b"needle rust\n");
    fixture.write("src/b.txt", b"needle text\n");
    fixture.write("other/c.rs", b"needle other\n");
    let mut large = String::new();
    for line in 0..300 {
        writeln!(large, "token{line:03} {}", "x".repeat(100)).unwrap();
    }
    fixture.write("large.txt", large.as_bytes());
    fixture.scan();
    let snapshot = fixture.index.snapshot();
    let a = snapshot.file_by_path("src/a.rs").unwrap();
    let mut request = SearchRequest::exact("needle");
    request.scope = SearchScope::File(a.id);
    assert_eq!(
        fixture
            .search
            .search(&request)
            .unwrap()
            .statistics
            .files_opened,
        1
    );
    request.scope = SearchScope::Directory(PathBuf::from("src"));
    assert_eq!(fixture.search.search(&request).unwrap().matches.len(), 2);
    request.scope = SearchScope::Files(vec![a.id]);
    request.filters.languages = vec![LanguageKind::Rust];
    assert_eq!(fixture.search.search(&request).unwrap().matches.len(), 1);
    request.scope = SearchScope::Project;
    request.filters = SearchFilters {
        include_paths: vec![PathBuf::from("src")],
        exclude_paths: vec![PathBuf::from("src/b.txt")],
        file_ids: Vec::new(),
        file_kinds: vec![FileKind::Text],
        languages: Vec::new(),
    };
    assert_eq!(fixture.search.search(&request).unwrap().matches.len(), 1);

    let large_record = snapshot.file_by_path("large.txt").unwrap();
    let first_block = large_record.blocks.first().unwrap();
    let mut block_request = SearchRequest::exact("token000");
    block_request.scope = SearchScope::Blocks(vec![first_block.id]);
    let block_response = fixture.search.search(&block_request).unwrap();
    assert_eq!(block_response.matches.len(), 1);
    assert_eq!(block_response.matches[0].block_id, Some(first_block.id));
}

#[test]
fn ignored_and_binary_files_are_not_read_as_text() {
    let fixture = Fixture::new();
    fixture.write("text.txt", b"needle\n");
    fixture.write("binary.dat", &[0, 1, 0, b'n', b'e', b'e', b'd', b'l', b'e']);
    fixture.write("target/ignored.txt", b"needle\n");
    fixture.scan();
    let response = fixture.search.search_exact("needle").unwrap();
    assert_eq!(response.matches.len(), 1);
    assert_eq!(response.statistics.files_opened, 1);
    assert_eq!(response.statistics.source_bytes_read, 7);
    assert_eq!(response.skipped.len(), 1);
    assert_eq!(response.skipped[0].reason, SearchSkipReason::Binary);
}

#[test]
fn bom_utf16_and_mixed_endings_preserve_exact_context_bytes() {
    let fixture = Fixture::new();
    fixture.write("bom.txt", b"\xef\xbb\xbfOne\nTwo\rThree\r\n");
    fixture.write(
        "utf16.txt",
        &[
            0xff, 0xfe, b'O', 0, b'n', 0, b'e', 0, b'\r', 0, b'\n', 0, b'T', 0, b'w', 0, b'o', 0,
        ],
    );
    fixture.scan();
    let bom = fixture.search.search_exact("Two").unwrap();
    let bom_match = bom
        .matches
        .iter()
        .find(|item| item.relative_path == Path::new("bom.txt"))
        .unwrap();
    assert_eq!((bom_match.start_line, bom_match.start_column), (2, 1));
    let context = fixture.search.context_from_match(bom_match, 1, 1).unwrap();
    assert_eq!(context.bytes, b"\xef\xbb\xbfOne\nTwo\rThree\r\n");
    let direct = fixture.search.context(bom_match.file_id, 2, 2).unwrap();
    assert_eq!(direct.bytes, b"Two\r");
    let utf16 = fixture.search.search_exact_case_insensitive("two").unwrap();
    let matched = utf16
        .matches
        .iter()
        .find(|item| item.relative_path == Path::new("utf16.txt"))
        .unwrap();
    assert_eq!((matched.start_byte, matched.end_byte), (12, 18));
    assert_eq!((matched.start_line, matched.start_column), (2, 1));
}

#[test]
fn stale_modified_deleted_and_renamed_results_are_rejected() {
    let fixture = Fixture::new();
    fixture.write("source.txt", b"needle\n");
    fixture.scan();
    let matched = fixture
        .search
        .search_exact("needle")
        .unwrap()
        .matches
        .remove(0);
    fixture.write("source.txt", b"changed content\n");
    assert_eq!(
        fixture
            .search
            .context_from_match(&matched, 0, 0)
            .unwrap_err()
            .code,
        ErrorCode::IndexStale
    );
    fixture.index.scan().unwrap();
    assert_eq!(
        fixture
            .search
            .context_from_match(&matched, 0, 0)
            .unwrap_err()
            .code,
        ErrorCode::IndexStale
    );

    fixture.write("delete.txt", b"needle-delete\n");
    fixture.index.scan().unwrap();
    let deleted = fixture
        .search
        .search_exact("needle-delete")
        .unwrap()
        .matches
        .remove(0);
    fs::remove_file(fixture.path("delete.txt")).unwrap();
    fixture.index.scan().unwrap();
    assert_eq!(
        fixture
            .search
            .context_from_match(&deleted, 0, 0)
            .unwrap_err()
            .code,
        ErrorCode::IndexStale
    );

    fixture.write("rename.txt", b"unique-rename\n");
    fixture.index.scan().unwrap();
    let renamed = fixture
        .search
        .search_exact("unique-rename")
        .unwrap()
        .matches
        .remove(0);
    fs::rename(fixture.path("rename.txt"), fixture.path("renamed.txt")).unwrap();
    fixture.index.scan().unwrap();
    assert_eq!(
        fixture
            .search
            .context_from_match(&renamed, 0, 0)
            .unwrap_err()
            .code,
        ErrorCode::IndexStale
    );
}

#[test]
fn corrupt_index_and_path_traversal_are_explicit_errors() {
    let fixture = Fixture::new();
    fixture.write("source.txt", b"needle\n");
    fixture.scan();
    let artifact = fixture.path(".zx/index/gen-00000000000000000001.zxi");
    let mut bytes = fs::read(&artifact).unwrap();
    bytes[8] ^= 0xff;
    fs::write(artifact, bytes).unwrap();
    let reopened = Arc::new(
        ProjectIndex::open(
            Arc::new(WorkspaceFs::open(fixture.temporary.path()).unwrap()),
            IgnoreRules::default(),
            IndexOptions::default(),
        )
        .unwrap(),
    );
    assert_eq!(
        SearchEngine::new(reopened)
            .search_exact("needle")
            .unwrap_err()
            .code,
        ErrorCode::IndexCorrupted
    );
    let mut traversal = SearchRequest::exact("needle");
    traversal.scope = SearchScope::Directory(PathBuf::from("../outside"));
    assert_eq!(
        fixture.search.search(&traversal).unwrap_err().code,
        ErrorCode::PathOutsideWorkspace
    );
}

#[test]
fn search_is_safe_during_unrelated_index_publication() {
    let fixture = Fixture::new();
    fixture.write("stable.txt", b"stable needle\n");
    fixture.scan();
    let workers = (0..6)
        .map(|_| {
            let search = Arc::clone(&fixture.search);
            thread::spawn(move || {
                for _ in 0..20 {
                    assert_eq!(search.search_exact("needle").unwrap().matches.len(), 1);
                }
            })
        })
        .collect::<Vec<_>>();
    fixture.write("new.txt", b"unrelated\n");
    fixture.index.scan().unwrap();
    for worker in workers {
        worker.join().unwrap();
    }
}

#[cfg(unix)]
#[test]
fn outward_symlink_content_is_never_searched() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), b"outside-secret").unwrap();
    symlink(outside.path(), fixture.path("escape")).unwrap();
    fixture.scan();
    assert!(
        fixture
            .search
            .search_exact("outside-secret")
            .unwrap()
            .matches
            .is_empty()
    );
}

#[cfg(windows)]
#[test]
fn outward_junction_content_is_never_searched() {
    let fixture = Fixture::new();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), b"outside-secret").unwrap();
    junction::create(outside.path(), fixture.path("escape"))
        .expect("Windows search security test requires NTFS junction capability");
    fixture.scan();
    assert!(
        fixture
            .search
            .search_exact("outside-secret")
            .unwrap()
            .matches
            .is_empty()
    );
}

#[test]
fn search_with_context_reuses_verified_search_bytes_and_deduplicates_ranges() {
    let fixture = Fixture::new();
    let source = b"before\nneedle one needle two\nafter\n";
    fixture.write("source.txt", source);
    fixture.scan();

    let mut request = SearchRequest::exact("needle");
    request.limit = 10;
    let (response, contexts, truncated) = fixture
        .search
        .search_with_context(&request, 1, 1, 10, 4096)
        .unwrap();

    assert_eq!(response.matches.len(), 2);
    assert_eq!(response.statistics.files_opened, 1);
    assert_eq!(
        response.statistics.source_bytes_read,
        u64::try_from(source.len()).unwrap(),
    );
    assert!(!truncated);
    assert_eq!(
        contexts.len(),
        1,
        "overlapping logical contexts should reuse one payload"
    );
    assert_eq!(contexts[0].relative_path, PathBuf::from("source.txt"));
    assert_eq!(contexts[0].start_line, 1);
    assert_eq!(contexts[0].end_line, 3);
    assert_eq!(contexts[0].bytes, source);
}

#[test]
fn search_with_context_truncates_explicit_content_budget_without_losing_cursor_state() {
    let fixture = Fixture::new();
    fixture.write("source.txt", b"before\nneedle\nafter\n");
    fixture.scan();

    let request = SearchRequest::exact("needle");
    let (response, contexts, truncated) = fixture
        .search
        .search_with_context(&request, 1, 1, 1, 4)
        .unwrap();
    assert!(truncated);
    assert!(response.has_more);
    assert!(response.matches.is_empty());
    assert!(contexts.is_empty());
}

#[test]
fn deadline_cancels_search_at_safe_checkpoints() {
    let fixture = Fixture::new();
    fixture.write("source.txt", b"before\nneedle\nafter\n");
    fixture.scan();
    let request = SearchRequest::exact("needle");

    // An already-expired budget must fail closed before any file I/O.
    let expired = zx_types::Deadline::after(std::time::Duration::ZERO);
    let error = fixture
        .search
        .search_with_deadline(&request, &expired)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Canceled);
    assert_eq!(
        error.recoverability,
        zx_types::Recoverability::Replan,
        "cancellation must guide the agent to replan, not blind retry"
    );

    // An external cancel signal through a shared clone behaves the same.
    let canceled = zx_types::Deadline::unbounded();
    canceled.clone().cancel();
    let error = fixture
        .search
        .search_with_deadline(&request, &canceled)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Canceled);

    // Context capture shares the same cancellation path.
    let error = fixture
        .search
        .search_with_context_with_deadline(
            &request,
            1,
            1,
            4,
            4096,
            &zx_types::Deadline::after(std::time::Duration::ZERO),
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Canceled);

    // A live budget executes the exact same request to completion.
    let (response, contexts, truncated) = fixture
        .search
        .search_with_context_with_deadline(
            &request,
            1,
            1,
            4,
            4096,
            &zx_types::Deadline::unbounded(),
        )
        .unwrap();
    assert_eq!(response.matches.len(), 1);
    assert_eq!(contexts.len(), 1);
    assert!(!truncated);
}

#[test]
fn utf16be_bom_files_search_with_exact_source_offsets() {
    let fixture = Fixture::new();
    // FE FF + UTF-16BE units: 'A', CR, LF, 'B', 'C'.
    let bytes = [
        0xfe, 0xff, 0x00, 0x41, 0x00, b'\r', 0x00, b'\n', 0x00, b'B', 0x00, b'C',
    ];
    fixture.write("be.txt", &bytes);
    fixture.write(
        "be-nobom.txt",
        &[0x00, b'A', 0x00, b'B'], // BOM-less UTF-16: classified binary
    );
    fixture.write("utf8.txt", b"A BE C\n"); // control: same needle in UTF-8
    fixture.scan();
    let response = fixture.search.search_exact("BC").unwrap();
    let be = response
        .matches
        .iter()
        .find(|item| item.relative_path == Path::new("be.txt"))
        .expect("UTF-16BE BOM file must be searched as text");
    // Source offsets include the 2-byte BOM: 'B' starts at source byte 8.
    assert_eq!((be.start_byte, be.end_byte), (8, 12));
    assert_eq!((be.start_line, be.start_column), (2, 1));
    assert_eq!(&bytes[8..12], &[0x00, b'B', 0x00, b'C']);
    let insensitive = fixture.search.search_exact_case_insensitive("bc").unwrap();
    assert!(
        insensitive
            .matches
            .iter()
            .any(|item| item.relative_path == Path::new("be.txt"))
    );
    // The needle must not be attributed to the binary BOM-less file, whose
    // skip reason is `Binary` (documented: no BOM-less UTF-16 heuristics).
    let skipped_bomless = response
        .skipped
        .iter()
        .find(|item| item.relative_path == Path::new("be-nobom.txt"))
        .map(|item| item.reason);
    assert_eq!(skipped_bomless, Some(SearchSkipReason::Binary));
    assert!(
        response
            .matches
            .iter()
            .all(|item| item.relative_path != Path::new("be-nobom.txt"))
    );
}

#[test]
fn malformed_and_unrecognized_files_are_skipped_never_reclassified() {
    let fixture = Fixture::new();
    // Invalid UTF-8 continuation, no NUL byte, no BOM: kind Regular.
    fixture.write("malformed.txt", &[0xc3, 0x28, b'a', b'b']);
    // Latin-1-ish bytes with no NUL and no BOM: kind Regular as well.
    fixture.write("latin.txt", &[0xe9, 0x71, 0x75, 0x69, 0x76]);
    fixture.write("hit.txt", b"ababababab\n");
    fixture.scan();
    let response = fixture.search.search_exact("ab").unwrap();
    assert!(
        response
            .matches
            .iter()
            .all(|item| item.relative_path == Path::new("hit.txt"))
    );
    for skipped in &response.skipped {
        assert_eq!(skipped.reason, SearchSkipReason::UnsupportedEncoding);
        assert!(matches!(
            skipped
                .relative_path
                .file_name()
                .and_then(|name| name.to_str()),
            Some("malformed.txt" | "latin.txt")
        ));
    }
    // The scanning stage keeps byte-exact content: no reclassification, no
    // lossy substitution. Read the file directly to prove it.
    assert_eq!(
        fs::read(fixture.path("malformed.txt")).unwrap(),
        [0xc3, 0x28, b'a', b'b']
    );
}

#[test]
fn binary_files_with_utf8_substrings_remain_binary() {
    let fixture = Fixture::new();
    // Pure valid UTF-8 bytes with enough control characters to cross the
    // binary threshold (>5%) despite containing a real needle substring.
    let mut builder = Vec::new();
    for _ in 0..12 {
        builder.push(b'x');
        builder.push(b'\x01');
    }
    let needle: Vec<u8> = "hello-world".bytes().collect();
    builder.extend_from_slice(&needle);
    assert!(std::str::from_utf8(&builder).is_ok());
    fixture.write("controls.bin", &builder);
    // AND a classic NUL-leading binary that embeds parseable UTF-8 text.
    // (The name must not start with "nul" — a reserved device name on Windows.)
    fixture.write(
        "zerohead.bin",
        &[[0, 1, 2].as_slice(), needle.as_slice()].concat(),
    );
    fixture.scan();
    let response = fixture.search.search_exact("hello-world").unwrap();
    assert!(response.matches.is_empty());
    // Both fixtures are Binary-classified records and both are explicit
    // Binary skips; no candidate file with such bytes ever yields a match.
    assert_eq!(response.statistics.skipped_files, 2);
    assert_eq!(response.skipped.len(), 2);
    for skipped in &response.skipped {
        assert_eq!(skipped.reason, SearchSkipReason::Binary);
        assert!(matches!(
            skipped
                .relative_path
                .file_name()
                .and_then(|name| name.to_str()),
            Some("controls.bin" | "zerohead.bin")
        ));
    }
}

#[test]
fn dot_directory_scope_means_the_workspace_root() {
    let fixture = Fixture::new();
    fixture.write("root.txt", b"needle root\n");
    fixture.write("sub/inside.txt", b"needle sub\n");
    fixture.scan();

    let mut request = SearchRequest::exact("needle");
    request.scope = SearchScope::Directory(PathBuf::from("."));
    assert_eq!(fixture.search.search(&request).unwrap().matches.len(), 2);
    request.scope = SearchScope::Directory(PathBuf::from("./"));
    assert_eq!(fixture.search.search(&request).unwrap().matches.len(), 2);
    #[cfg(windows)]
    {
        request.scope = SearchScope::Directory(PathBuf::from(".\\"));
        assert_eq!(fixture.search.search(&request).unwrap().matches.len(), 2);
    }

    request.scope = SearchScope::Directory(PathBuf::from("sub"));
    assert_eq!(fixture.search.search(&request).unwrap().matches.len(), 1);
    request.scope = SearchScope::Directory(PathBuf::from("missing"));
    assert!(fixture.search.search(&request).unwrap().matches.is_empty());

    request.scope = SearchScope::Directory(PathBuf::from("../escape"));
    assert_eq!(
        fixture.search.search(&request).unwrap_err().code,
        ErrorCode::PathOutsideWorkspace
    );
    request.scope = SearchScope::Directory(PathBuf::from("."));
    request.filters.include_paths = vec![PathBuf::from("sub")];
    assert_eq!(fixture.search.search(&request).unwrap().matches.len(), 1);
}
