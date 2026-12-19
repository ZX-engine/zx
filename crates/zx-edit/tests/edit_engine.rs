#[cfg(windows)]
use std::path::PathBuf;
use std::{fs, sync::Arc, thread};
use tempfile::TempDir;
use zx_edit::{ByteEdit, EditEngine, EditOperation};
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_types::{ContentHash, ErrorCode, FileId};

struct Fixture {
    temporary: TempDir,
    index: Arc<ProjectIndex>,
    editor: Arc<EditEngine>,
}

impl Fixture {
    fn new(files: &[(&str, &[u8])]) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        for (relative, bytes) in files {
            let path = temporary.path().join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, bytes).unwrap();
        }
        let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
        filesystem.ensure_directory(".zx").unwrap();
        let index = Arc::new(
            ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default())
                .unwrap(),
        );
        index.scan().unwrap();
        let editor = Arc::new(EditEngine::new(Arc::clone(&index)));
        Self {
            temporary,
            index,
            editor,
        }
    }

    fn record(&self, path: &str) -> zx_index::FileRecord {
        self.index.snapshot().file_by_path(path).unwrap().clone()
    }

    fn bytes(&self, path: &str) -> Vec<u8> {
        fs::read(self.temporary.path().join(path)).unwrap()
    }

    fn operation(&self, path: &str, start: u64, end: u64, replacement: &[u8]) -> EditOperation {
        let record = self.record(path);
        EditOperation {
            file_id: record.id,
            expected_content_hash: record.content_hash,
            start_byte: start,
            end_byte: end,
            replacement: replacement.to_vec(),
            replace_file: false,
        }
    }
}

#[test]
fn exact_replace_updates_bytes_hash_blocks_and_line_map() {
    let fixture = Fixture::new(&[("file.txt", b"ABCDEF\n")]);
    let before = fixture.record("file.txt");
    let result = fixture
        .editor
        .apply_edit(fixture.operation("file.txt", 2, 4, b"XY\nZ"))
        .unwrap();
    assert_eq!(fixture.bytes("file.txt"), b"ABXY\nZEF\n");
    let after = fixture.record("file.txt");
    assert_eq!(after.id, before.id);
    assert_eq!(after.content_hash, result.content_hash);
    assert_ne!(after.content_hash, before.content_hash);
    assert_ne!(after.blocks, before.blocks);
    assert_ne!(after.line_starts, before.line_starts);
}

#[test]
fn insertions_and_deletions_cover_boundaries_and_empty_files() {
    let fixture = Fixture::new(&[("value.txt", b"middle"), ("empty.txt", b"")]);
    fixture
        .editor
        .apply_edit(fixture.operation("value.txt", 0, 0, b"<"))
        .unwrap();
    let record = fixture.record("value.txt");
    fixture
        .editor
        .apply_ranges(
            record.id,
            record.content_hash,
            &[
                ByteEdit {
                    start_byte: 3,
                    end_byte: 5,
                    replacement: Vec::new(),
                },
                ByteEdit {
                    start_byte: 7,
                    end_byte: 7,
                    replacement: b">".to_vec(),
                },
            ],
        )
        .unwrap();
    assert_eq!(fixture.bytes("value.txt"), b"<mile>");
    fixture
        .editor
        .apply_edit(fixture.operation("empty.txt", 0, 0, b"now"))
        .unwrap();
    assert_eq!(fixture.bytes("empty.txt"), b"now");
    let length = fixture.record("value.txt").size;
    let operation = fixture.operation("value.txt", 0, length, b"");
    fixture.editor.apply_edit(operation).unwrap();
    assert!(fixture.bytes("value.txt").is_empty());
}

#[test]
fn same_file_batch_uses_original_offsets() {
    let fixture = Fixture::new(&[("file.txt", b"0123456789")]);
    let record = fixture.record("file.txt");
    fixture
        .editor
        .apply_ranges(
            record.id,
            record.content_hash,
            &[
                ByteEdit {
                    start_byte: 8,
                    end_byte: 10,
                    replacement: b"Z".to_vec(),
                },
                ByteEdit {
                    start_byte: 1,
                    end_byte: 3,
                    replacement: b"ABCDE".to_vec(),
                },
                ByteEdit {
                    start_byte: 5,
                    end_byte: 5,
                    replacement: b"!".to_vec(),
                },
            ],
        )
        .unwrap();
    assert_eq!(fixture.bytes("file.txt"), b"0ABCDE34!567Z");
}

#[test]
fn overlap_duplicate_and_invalid_ranges_never_write() {
    let fixture = Fixture::new(&[("file.txt", b"unchanged")]);
    let record = fixture.record("file.txt");
    let cases = [
        (
            vec![
                ByteEdit {
                    start_byte: 1,
                    end_byte: 5,
                    replacement: b"x".to_vec(),
                },
                ByteEdit {
                    start_byte: 4,
                    end_byte: 6,
                    replacement: b"y".to_vec(),
                },
            ],
            ErrorCode::OverlappingEdits,
        ),
        (
            vec![
                ByteEdit {
                    start_byte: 2,
                    end_byte: 2,
                    replacement: b"x".to_vec(),
                },
                ByteEdit {
                    start_byte: 2,
                    end_byte: 2,
                    replacement: b"x".to_vec(),
                },
            ],
            ErrorCode::DuplicateEdit,
        ),
        (
            vec![ByteEdit {
                start_byte: 8,
                end_byte: 99,
                replacement: b"x".to_vec(),
            }],
            ErrorCode::InvalidRange,
        ),
        (
            vec![ByteEdit {
                start_byte: 8,
                end_byte: 7,
                replacement: b"x".to_vec(),
            }],
            ErrorCode::InvalidRange,
        ),
    ];
    for (edits, code) in cases {
        let error = fixture
            .editor
            .apply_ranges(record.id, record.content_hash, &edits)
            .unwrap_err();
        assert_eq!(error.code, code);
        assert_eq!(fixture.bytes("file.txt"), b"unchanged");
    }
}

#[test]
fn stale_hash_wrong_id_external_change_and_disappearance_reject() {
    let fixture = Fixture::new(&[("file.txt", b"original")]);
    let record = fixture.record("file.txt");
    let mut wrong_hash = fixture.operation("file.txt", 0, 1, b"X");
    wrong_hash.expected_content_hash = ContentHash::digest(b"wrong");
    assert_eq!(
        fixture.editor.apply_edit(wrong_hash).unwrap_err().code,
        ErrorCode::IndexStale
    );
    let mut wrong_id = fixture.operation("file.txt", 0, 1, b"X");
    wrong_id.file_id = FileId::new();
    assert_eq!(
        fixture.editor.apply_edit(wrong_id).unwrap_err().code,
        ErrorCode::IndexStale
    );
    fs::write(fixture.temporary.path().join("file.txt"), b"external").unwrap();
    assert_eq!(
        fixture
            .editor
            .apply_ranges(
                record.id,
                record.content_hash,
                &[ByteEdit {
                    start_byte: 0,
                    end_byte: 1,
                    replacement: b"X".to_vec()
                }],
            )
            .unwrap_err()
            .code,
        ErrorCode::IndexStale
    );
    assert_eq!(fixture.bytes("file.txt"), b"external");
    fs::remove_file(fixture.temporary.path().join("file.txt")).unwrap();
    assert!(matches!(
        fixture
            .editor
            .apply_ranges(
                record.id,
                record.content_hash,
                &[ByteEdit {
                    start_byte: 0,
                    end_byte: 0,
                    replacement: b"X".to_vec()
                }],
            )
            .unwrap_err()
            .code,
        ErrorCode::FileDisappeared | ErrorCode::IndexStale
    ));
}

#[test]
fn binary_and_hard_link_targets_are_rejected() {
    let fixture = Fixture::new(&[("binary.bin", &[0, 1, 0, 2]), ("linked.txt", b"text")]);
    let binary = fixture.record("binary.bin");
    assert_eq!(
        fixture
            .editor
            .apply_ranges(
                binary.id,
                binary.content_hash,
                &[ByteEdit {
                    start_byte: 0,
                    end_byte: 1,
                    replacement: b"x".to_vec()
                }],
            )
            .unwrap_err()
            .code,
        ErrorCode::BinaryFile
    );
    fs::hard_link(
        fixture.temporary.path().join("linked.txt"),
        fixture.temporary.path().join("alias.txt"),
    )
    .unwrap();
    fixture.index.scan().unwrap();
    let linked = fixture.record("linked.txt");
    assert_eq!(
        fixture
            .editor
            .apply_ranges(
                linked.id,
                linked.content_hash,
                &[ByteEdit {
                    start_byte: 0,
                    end_byte: 1,
                    replacement: b"T".to_vec()
                }],
            )
            .unwrap_err()
            .code,
        ErrorCode::HardLinkAmbiguous
    );
    assert_eq!(fixture.bytes("alias.txt"), b"text");
}

#[test]
fn encoding_bom_line_endings_unicode_and_non_ascii_name_are_preserved() {
    let utf16le = [0xff, 0xfe, b'A', 0, b'\r', 0, b'\n', 0, b'B', 0];
    let fixture = Fixture::new(&[
        (
            "نص😀.txt",
            "مرحبا e\u{301} 世界😀\r\nnext\nlast\r".as_bytes(),
        ),
        ("bom.txt", &[0xef, 0xbb, 0xbf, b'A', b'\r', b'\n', b'B']),
        ("utf16.txt", &utf16le),
    ]);
    let unicode = fixture.bytes("نص😀.txt");
    let emoji = unicode
        .windows(4)
        .position(|part| part == "😀".as_bytes())
        .unwrap();
    fixture
        .editor
        .apply_edit(fixture.operation(
            "نص😀.txt",
            emoji as u64,
            (emoji + 4) as u64,
            "🚀".as_bytes(),
        ))
        .unwrap();
    let edited = fixture.bytes("نص😀.txt");
    assert!(String::from_utf8(edited.clone()).unwrap().contains("🚀"));
    assert!(edited.windows(2).any(|pair| pair == b"\r\n"));
    let bom = fixture.operation("bom.txt", 3, 4, b"Z");
    fixture.editor.apply_edit(bom).unwrap();
    assert!(fixture.bytes("bom.txt").starts_with(&[0xef, 0xbb, 0xbf]));
    let utf16 = fixture.operation("utf16.txt", 2, 4, &[b'Z', 0]);
    fixture.editor.apply_edit(utf16).unwrap();
    assert_eq!(
        fixture.bytes("utf16.txt"),
        [0xff, 0xfe, b'Z', 0, b'\r', 0, b'\n', 0, b'B', 0]
    );
}

#[test]
fn invalid_unicode_boundary_or_bom_change_rejects_without_write() {
    let fixture = Fixture::new(&[
        ("utf8.txt", "😀".as_bytes()),
        ("bom.txt", &[0xef, 0xbb, 0xbf, b'x']),
    ]);
    assert_eq!(
        fixture
            .editor
            .apply_edit(fixture.operation("utf8.txt", 1, 2, b"x"))
            .unwrap_err()
            .code,
        ErrorCode::UnsupportedEncoding
    );
    assert_eq!(fixture.bytes("utf8.txt"), "😀".as_bytes());
    assert_eq!(
        fixture
            .editor
            .apply_edit(fixture.operation("bom.txt", 0, 3, b""))
            .unwrap_err()
            .code,
        ErrorCode::UnsupportedEncoding
    );
    assert_eq!(fixture.bytes("bom.txt"), [0xef, 0xbb, 0xbf, b'x']);
}

// Rename/delete require identity-bound namespace mutation, which the Unix
// backend deliberately fails closed without. Windows exercises the full path.
#[cfg(windows)]
#[test]
fn create_rename_move_delete_and_path_escape_policy() {
    let fixture = Fixture::new(&[]);
    fixture
        .editor
        .create_file("dir/new.txt", b"created\n", false)
        .unwrap_err();
    fixture.index.filesystem().ensure_directory("dir").unwrap();
    fixture
        .editor
        .create_file("dir/new.txt", b"created\n", false)
        .unwrap();
    assert_eq!(
        fixture
            .editor
            .create_file("dir/new.txt", b"again", false)
            .unwrap_err()
            .code,
        ErrorCode::DestinationExists
    );
    let record = fixture.record("dir/new.txt");
    fixture
        .editor
        .rename_file(record.id, record.content_hash, "moved.txt")
        .unwrap();
    assert_eq!(fixture.bytes("moved.txt"), b"created\n");
    let moved = fixture.record("moved.txt");
    assert_eq!(moved.id, record.id);
    assert_eq!(
        fixture
            .editor
            .rename_file(
                moved.id,
                moved.content_hash,
                PathBuf::from("../outside.txt")
            )
            .unwrap_err()
            .code,
        ErrorCode::PathOutsideWorkspace
    );
    fixture
        .editor
        .delete_file(moved.id, moved.content_hash)
        .unwrap();
    assert!(!fixture.temporary.path().join("moved.txt").exists());
    let mut paths = vec![PathBuf::from("../escape.txt")];
    #[cfg(windows)]
    paths.extend([
        PathBuf::from("C:\\escape.txt"),
        PathBuf::from(r"\\server\share\escape.txt"),
    ]);
    #[cfg(unix)]
    paths.push(PathBuf::from("/escape.txt"));
    for path in paths {
        assert_eq!(
            fixture
                .editor
                .create_file(path, b"blocked", false)
                .unwrap_err()
                .code,
            ErrorCode::PathOutsideWorkspace
        );
    }
}

#[cfg(unix)]
#[test]
fn symlink_directory_substitution_rejects_edit_and_preserves_outside() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new(&[("safe-dir/file.txt", b"inside")]);
    let operation = fixture.operation("safe-dir/file.txt", 0, 6, b"edited");
    let moved = fixture.temporary.path().join("safe-dir-original");
    let outside = fixture.temporary.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("file.txt"), b"outside").unwrap();
    fs::rename(fixture.temporary.path().join("safe-dir"), &moved).unwrap();
    symlink(&outside, fixture.temporary.path().join("safe-dir")).unwrap();
    assert_eq!(
        fixture.editor.apply_edit(operation).unwrap_err().code,
        ErrorCode::ReparsePointEscape
    );
    assert_eq!(fs::read(outside.join("file.txt")).unwrap(), b"outside");
}

#[cfg(windows)]
#[test]
fn junction_directory_substitution_rejects_edit_and_preserves_outside() {
    let fixture = Fixture::new(&[("safe-dir/file.txt", b"inside")]);
    let operation = fixture.operation("safe-dir/file.txt", 0, 6, b"edited");
    let moved = fixture.temporary.path().join("safe-dir-original");
    let outside = fixture.temporary.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("file.txt"), b"outside").unwrap();
    fs::rename(fixture.temporary.path().join("safe-dir"), &moved).unwrap();
    junction::create(&outside, fixture.temporary.path().join("safe-dir")).unwrap_or_else(|error| {
        panic!("NTFS junction capability required for security test: {error}")
    });
    assert_eq!(
        fixture.editor.apply_edit(operation).unwrap_err().code,
        ErrorCode::ReparsePointEscape
    );
    assert_eq!(fs::read(outside.join("file.txt")).unwrap(), b"outside");
}

#[test]
fn same_file_concurrent_requests_are_serialized_and_stale_loser_rejects() {
    let fixture = Fixture::new(&[("file.txt", b"abcdef")]);
    let operation_a = fixture.operation("file.txt", 0, 1, b"A");
    let operation_b = fixture.operation("file.txt", 5, 6, b"F");
    let editor_a = Arc::clone(&fixture.editor);
    let editor_b = Arc::clone(&fixture.editor);
    let first = thread::spawn(move || editor_a.apply_edit(operation_a));
    let second = thread::spawn(move || editor_b.apply_edit(operation_b));
    let results = [first.join().unwrap(), second.join().unwrap()];
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .find_map(|result| result.as_ref().err())
            .unwrap()
            .code,
        ErrorCode::IndexStale
    );
    assert!(matches!(
        fixture.bytes("file.txt").as_slice(),
        b"Abcdef" | b"abcdeF"
    ));
}

#[test]
fn different_file_concurrent_edits_both_succeed() {
    let fixture = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb")]);
    let operation_a = fixture.operation("a.txt", 0, 1, b"A");
    let operation_b = fixture.operation("b.txt", 0, 1, b"B");
    let editor_a = Arc::clone(&fixture.editor);
    let editor_b = Arc::clone(&fixture.editor);
    let first = thread::spawn(move || editor_a.apply_edit(operation_a));
    let second = thread::spawn(move || editor_b.apply_edit(operation_b));
    assert!(first.join().unwrap().is_ok());
    assert!(second.join().unwrap().is_ok());
    assert_eq!(fixture.bytes("a.txt"), b"Aaa");
    assert_eq!(fixture.bytes("b.txt"), b"Bbb");
}

#[test]
fn index_publication_failure_reports_file_written_and_rebuild_recovers() {
    let fixture = Fixture::new(&[("file.txt", b"old")]);
    let record = fixture.record("file.txt");
    // A corrupt future generation is skipped during refresh, so it no longer
    // injects a publication failure. Make the index directory unavailable.
    let collision = fixture.temporary.path().join(".zx/index");
    let saved_index = fixture.temporary.path().join(".zx/index-saved");
    fs::rename(&collision, &saved_index).unwrap();
    fs::write(&collision, b"injected index directory failure").unwrap();
    let error = fixture
        .editor
        .apply_edit(fixture.operation("file.txt", 0, 3, b"new"))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::IndexUpdateFailed);
    assert!(error.message.contains("file mutation succeeded"));
    assert_eq!(fixture.bytes("file.txt"), b"new");
    assert_eq!(fixture.record("file.txt").content_hash, record.content_hash);
    fs::remove_file(&collision).unwrap();
    fs::rename(saved_index, collision).unwrap();
    fixture.index.rebuild().unwrap();
    assert_eq!(
        fixture.record("file.txt").content_hash,
        ContentHash::digest(b"new")
    );
}

#[test]
fn generated_non_overlapping_edits_match_trusted_reference() {
    for seed in 0_u64..64 {
        let original = format!("abcdefghijklmnopqrstuvwxyz-{seed:02}").into_bytes();
        let fixture = Fixture::new(&[("generated.txt", &original)]);
        let record = fixture.record("generated.txt");
        let seed_usize = usize::try_from(seed).unwrap();
        let a = (seed_usize % 5) + 1;
        let b = 9 + (seed_usize % 4);
        let c = original.len() - 3;
        let edits = vec![
            ByteEdit {
                start_byte: a as u64,
                end_byte: (a + 2) as u64,
                replacement: vec![b'0' + (seed % 10) as u8],
            },
            ByteEdit {
                start_byte: b as u64,
                end_byte: b as u64,
                replacement: b"INSERT".to_vec(),
            },
            ByteEdit {
                start_byte: c as u64,
                end_byte: (c + 2) as u64,
                replacement: Vec::new(),
            },
        ];
        let expected = trusted_apply(&original, &edits);
        fixture
            .editor
            .apply_ranges(record.id, record.content_hash, &edits)
            .unwrap();
        assert_eq!(fixture.bytes("generated.txt"), expected);
        assert_eq!(
            fixture.record("generated.txt").content_hash,
            ContentHash::digest(&expected)
        );
    }
}

#[cfg(windows)]
#[test]
fn delete_rejects_externally_modified_file_and_keeps_it_intact() {
    let fixture = Fixture::new(&[("file.txt", b"original-content\n")]);
    let record = fixture.record("file.txt");
    fs::write(fixture.temporary.path().join("file.txt"), b"tampered\n").unwrap();
    let error = fixture
        .editor
        .delete_file(record.id, record.content_hash)
        .unwrap_err();
    // The authoritative pre-mutation hash check under the path lock must
    // reject the stale identity even though the pre-read no longer happens.
    assert_eq!(error.code, ErrorCode::IndexStale);
    assert_eq!(fixture.bytes("file.txt"), b"tampered\n");
    let still_indexed = fixture.record("file.txt");
    assert_eq!(still_indexed.content_hash, record.content_hash);
    assert_eq!(still_indexed.id, record.id);
    fixture.index.rebuild().unwrap();
    let refreshed = fixture.record("file.txt");
    fixture
        .editor
        .delete_file(refreshed.id, refreshed.content_hash)
        .unwrap();
    assert!(!fixture.temporary.path().join("file.txt").exists());
    assert!(fixture.index.snapshot().file_by_path("file.txt").is_none());
}

#[cfg(windows)]
#[test]
fn rename_rejects_externally_modified_file_and_keeps_source_intact() {
    let fixture = Fixture::new(&[("source.txt", b"rename-source\n")]);
    let record = fixture.record("source.txt");
    fs::write(fixture.temporary.path().join("source.txt"), b"changed\n").unwrap();
    let error = fixture
        .editor
        .rename_file(record.id, record.content_hash, "renamed.txt")
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::IndexStale);
    assert!(!fixture.temporary.path().join("renamed.txt").exists());
    assert_eq!(fixture.bytes("source.txt"), b"changed\n");
    assert_eq!(
        fixture.record("source.txt").content_hash,
        record.content_hash
    );
}

#[test]
fn delete_and_rename_still_reject_binary_records_without_reading() {
    // A NUL byte at offset zero classifies this payload as binary during scan.
    let fixture = Fixture::new(&[("payload.bin", &[0, 1, 0, 2])]);
    let record = fixture.record("payload.bin");
    let delete_error = fixture
        .editor
        .delete_file(record.id, record.content_hash)
        .unwrap_err();
    assert_eq!(delete_error.code, ErrorCode::BinaryFile);
    let rename_error = fixture
        .editor
        .rename_file(record.id, record.content_hash, "moved.bin")
        .unwrap_err();
    assert_eq!(rename_error.code, ErrorCode::BinaryFile);
    assert!(fixture.temporary.path().join("payload.bin").exists());
    assert!(!fixture.temporary.path().join("moved.bin").exists());
    assert!(
        fixture
            .index
            .snapshot()
            .file_by_path("payload.bin")
            .is_some()
    );
}

#[cfg(windows)]
#[test]
fn concurrent_deletes_of_distinct_files_match_filesystem_state() {
    let files: Vec<(String, Vec<u8>)> = (0..24)
        .map(|index| {
            (
                format!("race/f{index:02}.txt"),
                format!("payload {index}\n").into_bytes(),
            )
        })
        .collect();
    let borrowed: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let fixture = Fixture::new(&borrowed);
    let handles: Vec<_> = files
        .iter()
        .map(|(path, _)| {
            let editor = Arc::clone(&fixture.editor);
            let index = Arc::clone(&fixture.index);
            let relative = path.clone();
            thread::spawn(move || {
                let record = index
                    .snapshot()
                    .file_by_path(relative.as_str())
                    .unwrap()
                    .clone();
                editor
                    .delete_file(record.id, record.content_hash)
                    .unwrap_or_else(|error| {
                        panic!("deleting {relative} failed: {}", error.message)
                    });
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    for (path, _) in &files {
        assert!(
            !fixture.temporary.path().join(path).exists(),
            "{path} was not deleted"
        );
        assert!(
            fixture.index.snapshot().file_by_path(path).is_none(),
            "{path} remains indexed"
        );
    }
}

#[test]
fn utf16be_bom_file_edits_preserve_surrounding_bytes() {
    // FE FF + UTF-16BE: 'A', CRLF, 'B' (source of the canonical BE contract).
    let original = [0xfe, 0xff, 0x00, 0x41, 0x00, b'\r', 0x00, b'\n', 0x00, b'B'];
    let fixture = Fixture::new(&[("be.txt", &original)]);
    let record = fixture.record("be.txt");
    assert_eq!(record.encoding, zx_types::EncodingKind::Utf16Be);
    // Replace the 'A' unit bytes with a 'Z' unit, touching nothing else.
    fixture
        .editor
        .apply_edit(fixture.operation("be.txt", 2, 4, &[0x00, b'Z']))
        .unwrap();
    assert_eq!(
        fixture.bytes("be.txt"),
        [0xfe, 0xff, 0x00, b'Z', 0x00, b'\r', 0x00, b'\n', 0x00, b'B']
    );
    // An edit that consumes the BOM must reject without any write.
    let error = fixture
        .editor
        .apply_edit(fixture.operation("be.txt", 0, 2, &[0x00, 0x00]))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsupportedEncoding);
    assert_eq!(
        fixture.bytes("be.txt"),
        [0xfe, 0xff, 0x00, b'Z', 0x00, b'\r', 0x00, b'\n', 0x00, b'B']
    );
}

#[test]
fn malformed_and_unknown_encoding_files_reject_edit_without_write() {
    // Invalid UTF-8 continuation, no NUL, no BOM: classified Unknown.
    let fixture = Fixture::new(&[("malformed.txt", &[0xc3, 0x28, b'a', b'b'])]);
    let record = fixture.record("malformed.txt");
    assert_eq!(record.encoding, zx_types::EncodingKind::Unknown);
    let error = fixture
        .editor
        .apply_edit(fixture.operation("malformed.txt", 0, 1, b"X"))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsupportedEncoding);
    assert_eq!(fixture.bytes("malformed.txt"), [0xc3, 0x28, b'a', b'b']);
}

fn trusted_apply(original: &[u8], edits: &[ByteEdit]) -> Vec<u8> {
    let mut result = original.to_vec();
    let mut descending = edits.to_vec();
    descending.sort_by_key(|edit| std::cmp::Reverse((edit.start_byte, edit.end_byte)));
    for edit in descending {
        result.splice(
            usize::try_from(edit.start_byte).unwrap()..usize::try_from(edit.end_byte).unwrap(),
            edit.replacement,
        );
    }
    result
}
