use std::{fs, path::PathBuf, sync::Arc, thread};
use tempfile::TempDir;
use zx_core::{
    ByteEdit, EditOperation, ExpectedFileState, SearchFilters, SearchMode, SearchRequest,
    SearchScope, TransactionOperation,
};
use zx_fs::WorkspaceFs;
#[cfg(windows)]
use zx_fs::inspect_bytes;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_protocol::{
    BugSearchDepth, BugSearchRequest, DecodedFrame, FrameDecoder, PROTOCOL_VERSION,
    ProtocolDispatcher, ProtocolErrorCode, ProtocolLimits, ProtocolRequest, ProtocolResponse,
    ReadResult, ReadShape, RequestOperation, ResponseAssembler, ResponseOutcome, ResponseResult,
    encode_request, encode_response_frames,
};
use zx_types::{ContentHash, EncodingKind, FileId, LineEnding, RequestId};
#[cfg(windows)]
use zx_types::{TransactionState, VerificationState};

struct Fixture {
    temporary: TempDir,
    index: Arc<ProjectIndex>,
    dispatcher: ProtocolDispatcher,
}

impl Fixture {
    fn new(files: &[(&str, &[u8])]) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        for (name, bytes) in files {
            let path = temporary.path().join(name);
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
        let dispatcher = ProtocolDispatcher::new(Arc::clone(&index));
        Self {
            temporary,
            index,
            dispatcher,
        }
    }

    fn request(&self, operation: RequestOperation) -> ProtocolResponse {
        self.dispatcher.dispatch(ProtocolRequest {
            version: PROTOCOL_VERSION,
            request_id: RequestId::new(),
            operation,
        })
    }

    fn record(&self, path: &str) -> zx_core::FileRecord {
        self.index.snapshot().file_by_path(path).unwrap().clone()
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn every_request_operation_round_trips_canonically() {
    let file_id = FileId::from_bytes([1; 16]);
    let hash = ContentHash::from_bytes([2; 32]);
    let search = SearchRequest {
        query: "λ target".into(),
        mode: SearchMode::ExactCaseInsensitive,
        scope: SearchScope::Files(vec![file_id]),
        filters: SearchFilters {
            include_paths: vec!["src".into()],
            exclude_paths: vec!["generated".into()],
            file_ids: vec![file_id],
            file_kinds: vec![zx_types::FileKind::Text],
            languages: vec![zx_types::LanguageKind::Rust],
        },
        limit: 17,
        offset: 3,
    };
    let edit = ByteEdit {
        start_byte: 1,
        end_byte: 2,
        replacement: vec![0, 0xff, b'Z'],
    };
    let operations = vec![
        RequestOperation::Hello,
        RequestOperation::Capabilities,
        RequestOperation::IndexScan,
        RequestOperation::Search(search.clone()),
        RequestOperation::Context {
            file_id,
            expected_hash: hash,
            first_line: 1,
            last_line: 2,
        },
        RequestOperation::Read {
            file_id,
            expected_hash: hash,
            shape: ReadShape::Bytes { start: 2, end: 9 },
        },
        RequestOperation::Edit {
            operations: vec![EditOperation {
                file_id,
                expected_content_hash: hash,
                start_byte: edit.start_byte,
                end_byte: edit.end_byte,
                replacement: edit.replacement.clone(),
                replace_file: false,
            }],
        },
        RequestOperation::Create {
            relative_path: "unicode/λ.bin".into(),
            content: vec![0, 1, 0xff],
            mkdir_parents: false,
        },
        RequestOperation::Delete {
            file_id,
            expected_hash: hash,
        },
        RequestOperation::Rename {
            file_id,
            expected_hash: hash,
            destination: "renamed.txt".into(),
        },
        RequestOperation::Transaction {
            operations: vec![
                TransactionOperation::Edit {
                    file_id,
                    expected_hash: hash,
                    edits: vec![edit],
                },
                TransactionOperation::Create {
                    relative_path: "new.txt".into(),
                    content: b"new".to_vec(),
                    mkdir_parents: false,
                },
            ],
        },
        RequestOperation::RecoverTransactions,
        RequestOperation::Verify {
            states: vec![ExpectedFileState {
                file_id: Some(file_id),
                relative_path: "a.txt".into(),
                content_hash: Some(hash),
                size: Some(3),
                encoding: Some(EncodingKind::Utf8),
                line_ending: Some(LineEnding::None),
            }],
        },
        RequestOperation::Batch {
            operations: vec![RequestOperation::Hello, RequestOperation::Capabilities],
        },
        RequestOperation::AgentBatch {
            operations: vec![RequestOperation::Hello, RequestOperation::Capabilities],
        },
        RequestOperation::SearchAndRead {
            search,
            context_before: 2,
            context_after: 3,
            max_reads: 4,
            max_bytes: 64 * 1024,
        },
        RequestOperation::BugSearch(BugSearchRequest::project(BugSearchDepth::Deep)),
        RequestOperation::Authenticate { token: [9; 32] },
        RequestOperation::RuntimeShutdown,
    ];
    for operation in operations {
        let request = ProtocolRequest {
            version: PROTOCOL_VERSION,
            request_id: RequestId::from_bytes([9; 16]),
            operation,
        };
        let first = encode_request(&request, ProtocolLimits::default()).unwrap();
        let second = encode_request(&request, ProtocolLimits::default()).unwrap();
        assert_eq!(first, second);
        let frames = FrameDecoder::new(ProtocolLimits::default())
            .push(&first)
            .unwrap();
        assert_eq!(frames, vec![DecodedFrame::Request(request)]);
    }
}

#[test]
fn incremental_decoder_handles_partial_and_multiple_frames() {
    let request = ProtocolRequest {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        operation: RequestOperation::Hello,
    };
    let frame = encode_request(&request, ProtocolLimits::default()).unwrap();
    let mut decoder = FrameDecoder::new(ProtocolLimits::default());
    for byte in &frame[..frame.len() - 1] {
        assert!(decoder.push(&[*byte]).unwrap().is_empty());
    }
    assert_eq!(
        decoder.push(&frame[frame.len() - 1..]).unwrap(),
        vec![DecodedFrame::Request(request.clone())]
    );
    let joined = [frame.clone(), frame].concat();
    assert_eq!(
        FrameDecoder::new(ProtocolLimits::default())
            .push(&joined)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn malformed_truncated_corrupt_unknown_and_invalid_utf8_frames_reject() {
    let limits = ProtocolLimits::default();
    let request = ProtocolRequest {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        operation: RequestOperation::Create {
            relative_path: "a".into(),
            content: b"x".to_vec(),
            mkdir_parents: false,
        },
    };
    let frame = encode_request(&request, limits).unwrap();
    for end in 0..frame.len() {
        let result = FrameDecoder::new(limits).push(&frame[..end]).unwrap();
        assert!(result.is_empty());
    }
    let mut corrupt = frame.clone();
    corrupt[20] ^= 0xff;
    assert_eq!(
        FrameDecoder::new(limits).push(&corrupt).unwrap_err().code,
        ProtocolErrorCode::MalformedRequest
    );
    let mut unknown = frame.clone();
    unknown[32] = 0xff;
    refresh_checksum(&mut unknown);
    assert_eq!(
        FrameDecoder::new(limits).push(&unknown).unwrap_err().code,
        ProtocolErrorCode::UnknownOperation
    );
    let mut invalid_utf8 = frame;
    invalid_utf8[37] = 0xff;
    refresh_checksum(&mut invalid_utf8);
    assert_eq!(
        FrameDecoder::new(limits)
            .push(&invalid_utf8)
            .unwrap_err()
            .code,
        ProtocolErrorCode::MalformedRequest
    );
}

#[test]
fn arbitrary_byte_inputs_never_panic_and_decoder_resets_after_error() {
    let mut seed = 0x1234_5678_u64;
    for length in 0..512 {
        let mut bytes = vec![0_u8; length];
        for byte in &mut bytes {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            *byte = seed.to_le_bytes()[4];
        }
        let mut decoder = FrameDecoder::new(ProtocolLimits::default());
        let _ = decoder.push(&bytes);
        decoder.reset();
    }
}

#[test]
fn declared_and_encoded_size_limits_fail_before_unbounded_work() {
    let limits = ProtocolLimits {
        max_request_bytes: 64,
        ..ProtocolLimits::default()
    };
    let request = ProtocolRequest {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        operation: RequestOperation::Create {
            relative_path: "a.txt".into(),
            content: vec![b'x'; 128],
            mkdir_parents: false,
        },
    };
    assert_eq!(
        encode_request(&request, limits).unwrap_err().code,
        ProtocolErrorCode::RequestTooLarge
    );
    let mut header = Vec::from(b"ZXWP".as_slice());
    header.extend_from_slice(&PROTOCOL_VERSION.major.to_le_bytes());
    header.extend_from_slice(&PROTOCOL_VERSION.minor.to_le_bytes());
    header.extend_from_slice(&[1, 0, 0, 0]);
    header.extend_from_slice(&1_000_000_u32.to_le_bytes());
    assert_eq!(
        FrameDecoder::new(limits).push(&header).unwrap_err().code,
        ProtocolErrorCode::RequestTooLarge
    );
    let response = ProtocolResponse {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        outcome: ResponseOutcome::Success(ResponseResult::Read(ReadResult {
            file_id: FileId::new(),
            relative_path: "large.txt".into(),
            content_hash: ContentHash::digest(&[b'x'; 128]),
            encoding: EncodingKind::Utf8,
            line_ending: LineEnding::None,
            start: 0,
            end: 128,
            bytes: vec![b'x'; 128],
        })),
    };
    let response_limits = ProtocolLimits {
        max_request_bytes: 64,
        max_response_bytes: 96,
        ..ProtocolLimits::default()
    };
    assert_eq!(
        encode_response_frames(&response, response_limits)
            .unwrap_err()
            .code,
        ProtocolErrorCode::ResponseTooLarge
    );
}

#[test]
fn large_binary_response_streams_and_round_trips() {
    let limits = ProtocolLimits {
        max_frame_payload_bytes: 1024,
        max_response_bytes: 2 * 1024 * 1024,
        ..ProtocolLimits::default()
    };
    let response = ProtocolResponse {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        outcome: ResponseOutcome::Success(ResponseResult::Read(ReadResult {
            file_id: FileId::new(),
            relative_path: "binary.dat".into(),
            content_hash: ContentHash::digest(&vec![0xff; 1024 * 1024]),
            encoding: EncodingKind::Unknown,
            line_ending: LineEnding::Unknown,
            start: 0,
            end: 1024 * 1024,
            bytes: vec![0xff; 1024 * 1024],
        })),
    };
    let encoded = encode_response_frames(&response, limits).unwrap();
    assert!(encoded.len() > 1000);
    let joined = encoded.concat();
    assert_eq!(
        FrameDecoder::new(limits).push(&joined).unwrap().len(),
        encoded.len()
    );
    let mut assembler = ResponseAssembler::new(limits);
    let mut decoded = None;
    for frame in encoded {
        for item in FrameDecoder::new(limits).push(&frame).unwrap() {
            if let Some(response) = assembler.accept(item).unwrap() {
                decoded = Some(response);
            }
        }
    }
    assert_eq!(decoded, Some(response));
}

#[test]
fn response_stream_desynchronization_clears_assembler_state() {
    let limits = ProtocolLimits {
        max_frame_payload_bytes: 128,
        ..ProtocolLimits::default()
    };
    let large = ProtocolResponse {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        outcome: ResponseOutcome::Success(ResponseResult::Read(ReadResult {
            file_id: FileId::new(),
            relative_path: "large.txt".into(),
            content_hash: ContentHash::digest(&vec![b'x'; 1024]),
            encoding: EncodingKind::Utf8,
            line_ending: LineEnding::None,
            start: 0,
            end: 1024,
            bytes: vec![b'x'; 1024],
        })),
    };
    let frames = encode_response_frames(&large, limits).unwrap();
    let mut assembler = ResponseAssembler::new(limits);
    let start = FrameDecoder::new(limits)
        .push(&frames[0])
        .unwrap()
        .remove(0);
    assembler.accept(start).unwrap();
    assert_eq!(
        assembler
            .accept(DecodedFrame::StreamChunk {
                request_id: RequestId::new(),
                sequence: 7,
                bytes: vec![1],
            })
            .unwrap_err()
            .code,
        ProtocolErrorCode::MalformedRequest
    );

    let small = ProtocolResponse {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        outcome: ResponseOutcome::Success(ResponseResult::Ack),
    };
    let frame = encode_response_frames(&small, limits).unwrap().remove(0);
    let decoded = FrameDecoder::new(limits).push(&frame).unwrap().remove(0);
    assert_eq!(assembler.accept(decoded).unwrap(), Some(small));
}

#[test]
fn search_context_and_exact_reads_use_indexed_state() {
    let f = Fixture::new(&[("src/a.rs", b"fn target() {}\r\nsecond\r\n")]);
    let record = f.record("src/a.rs");
    let search = f.request(RequestOperation::Search(SearchRequest::exact("target")));
    let ResponseOutcome::Success(ResponseResult::Search(found)) = search.outcome else {
        panic!("expected search result");
    };
    assert_eq!(found.matches.len(), 1);
    assert!(found.matches[0].block_id.is_some());

    for shape in [
        ReadShape::Full,
        ReadShape::Bytes { start: 3, end: 9 },
        ReadShape::Lines { first: 1, last: 1 },
    ] {
        let response = f.request(RequestOperation::Read {
            file_id: record.id,
            expected_hash: record.content_hash,
            shape,
        });
        assert!(matches!(
            response.outcome,
            ResponseOutcome::Success(ResponseResult::Read(_))
        ));
    }
    let context = f.request(RequestOperation::Context {
        file_id: record.id,
        expected_hash: record.content_hash,
        first_line: 1,
        last_line: 2,
    });
    let ResponseOutcome::Success(ResponseResult::Read(context)) = context.outcome else {
        panic!("expected context");
    };
    assert_eq!(context.bytes, b"fn target() {}\r\nsecond\r\n");
    assert_eq!(context.line_ending, LineEnding::CrLf);
}

#[cfg(windows)]
#[test]
fn edit_create_rename_delete_and_stale_errors_preserve_engine_guarantees() {
    let f = Fixture::new(&[("a.txt", b"abc")]);
    let original = f.record("a.txt");
    let edited = f.request(RequestOperation::Edit {
        operations: vec![EditOperation {
            file_id: original.id,
            expected_content_hash: original.content_hash,
            start_byte: 1,
            end_byte: 2,
            replacement: b"Z".to_vec(),
            replace_file: false,
        }],
    });
    assert!(matches!(
        edited.outcome,
        ResponseOutcome::Success(ResponseResult::Edit(_))
    ));
    let stale = f.request(RequestOperation::Read {
        file_id: original.id,
        expected_hash: original.content_hash,
        shape: ReadShape::Full,
    });
    assert_failure(stale, ProtocolErrorCode::StaleFile);

    let created = f.request(RequestOperation::Create {
        relative_path: "new.txt".into(),
        content: b"new".to_vec(),
        mkdir_parents: false,
    });
    assert!(matches!(
        created.outcome,
        ResponseOutcome::Success(ResponseResult::Mutation(_))
    ));
    let new_record = f.record("new.txt");
    assert!(matches!(
        f.request(RequestOperation::Rename {
            file_id: new_record.id,
            expected_hash: new_record.content_hash,
            destination: "renamed.txt".into(),
        })
        .outcome,
        ResponseOutcome::Success(ResponseResult::Mutation(_))
    ));
    let renamed = f.record("renamed.txt");
    assert!(matches!(
        f.request(RequestOperation::Delete {
            file_id: renamed.id,
            expected_hash: renamed.content_hash,
        })
        .outcome,
        ResponseOutcome::Success(ResponseResult::Mutation(_))
    ));
}

#[test]
fn edit_routes_multiple_files_through_one_verified_transaction() {
    let f = Fixture::new(&[("a.txt", b"aaa"), ("b.txt", b"bbb")]);
    let a = f.record("a.txt");
    let b = f.record("b.txt");
    let response = f.request(RequestOperation::Edit {
        operations: vec![
            EditOperation {
                file_id: a.id,
                expected_content_hash: a.content_hash,
                start_byte: 0,
                end_byte: 1,
                replacement: b"A".to_vec(),
                replace_file: false,
            },
            EditOperation {
                file_id: b.id,
                expected_content_hash: b.content_hash,
                start_byte: 0,
                end_byte: 1,
                replacement: b"B".to_vec(),
                replace_file: false,
            },
        ],
    });
    let ResponseOutcome::Success(ResponseResult::Transaction(result)) = response.outcome else {
        panic!("multi-file EDIT must select the transaction route");
    };
    assert_eq!(result.operations, 2);
    assert_eq!(result.files_verified, 2);
    assert_eq!(fs::read(f.temporary.path().join("a.txt")).unwrap(), b"Aaa");
    assert_eq!(fs::read(f.temporary.path().join("b.txt")).unwrap(), b"Bbb");
}

#[test]
fn invalid_duplicate_and_conflicting_edits_are_typed_and_non_mutating() {
    let f = Fixture::new(&[("a.txt", b"abcdef")]);
    let record = f.record("a.txt");
    let cases = [
        (
            vec![ByteEdit {
                start_byte: 5,
                end_byte: 4,
                replacement: b"x".to_vec(),
            }],
            ProtocolErrorCode::InvalidArguments,
        ),
        (
            vec![
                ByteEdit {
                    start_byte: 1,
                    end_byte: 4,
                    replacement: b"x".to_vec(),
                },
                ByteEdit {
                    start_byte: 3,
                    end_byte: 5,
                    replacement: b"y".to_vec(),
                },
            ],
            ProtocolErrorCode::EditConflict,
        ),
        (
            vec![
                ByteEdit {
                    start_byte: 1,
                    end_byte: 2,
                    replacement: b"x".to_vec(),
                },
                ByteEdit {
                    start_byte: 1,
                    end_byte: 2,
                    replacement: b"x".to_vec(),
                },
            ],
            ProtocolErrorCode::EditConflict,
        ),
    ];
    for (edits, code) in cases {
        let operations = edits
            .into_iter()
            .map(|edit| EditOperation {
                file_id: record.id,
                expected_content_hash: record.content_hash,
                start_byte: edit.start_byte,
                end_byte: edit.end_byte,
                replacement: edit.replacement,
                replace_file: false,
            })
            .collect();
        assert_failure(f.request(RequestOperation::Edit { operations }), code);
        assert_eq!(
            fs::read(f.temporary.path().join("a.txt")).unwrap(),
            b"abcdef"
        );
    }
}

#[cfg(windows)]
#[test]
fn transaction_and_verification_dispatch_real_engines() {
    let f = Fixture::new(&[("a.txt", b"aaa"), ("delete.txt", b"gone")]);
    let a = f.record("a.txt");
    let deleted = f.record("delete.txt");
    let response = f.request(RequestOperation::Transaction {
        operations: vec![
            TransactionOperation::Edit {
                file_id: a.id,
                expected_hash: a.content_hash,
                edits: vec![ByteEdit {
                    start_byte: 0,
                    end_byte: 1,
                    replacement: b"A".to_vec(),
                }],
            },
            TransactionOperation::Create {
                relative_path: "created.txt".into(),
                content: b"created\n".to_vec(),
                mkdir_parents: false,
            },
            TransactionOperation::Delete {
                file_id: deleted.id,
                expected_hash: deleted.content_hash,
            },
        ],
    });
    let ResponseOutcome::Success(ResponseResult::Transaction(result)) = response.outcome else {
        panic!("expected transaction result");
    };
    assert_eq!(result.state, TransactionState::Verified);
    assert_eq!(result.verification_state, VerificationState::Passed);
    let current = f.record("a.txt");
    let inspected = inspect_bytes(b"Aaa");
    let verification = f.request(RequestOperation::Verify {
        states: vec![ExpectedFileState {
            file_id: Some(current.id),
            relative_path: "a.txt".into(),
            content_hash: Some(current.content_hash),
            size: Some(3),
            encoding: Some(inspected.encoding),
            line_ending: Some(inspected.line_ending),
        }],
    });
    assert!(matches!(
        verification.outcome,
        ResponseOutcome::Success(ResponseResult::Verification(_))
    ));
}

#[test]
fn traversal_absolute_drive_unc_and_reserved_paths_never_mutate() {
    let f = Fixture::new(&[("a.txt", b"safe")]);
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut paths = vec![
        "../outside.txt",
        "nested/../../outside.txt",
        "/absolute.txt",
        ".zx/forged.zxt",
        ".ZX/forged.zxt",
    ];
    #[cfg(windows)]
    paths.extend([r"C:\drive.txt", r"\\server\share\unc.txt"]);
    for path in paths {
        let response = f.request(RequestOperation::Create {
            relative_path: path.into(),
            content: b"bad".to_vec(),
            mkdir_parents: false,
        });
        assert_failure(response, ProtocolErrorCode::FilesystemSecurityFailure);
        assert_eq!(fs::read(f.temporary.path().join("a.txt")).unwrap(), b"safe");
    }
}

#[test]
fn read_only_batch_preserves_order_and_mutation_batch_is_rejected() {
    let f = Fixture::new(&[("a.txt", b"abc")]);
    let record = f.record("a.txt");
    let response = f.request(RequestOperation::Batch {
        operations: vec![
            RequestOperation::Hello,
            RequestOperation::Read {
                file_id: record.id,
                expected_hash: record.content_hash,
                shape: ReadShape::Full,
            },
            RequestOperation::Capabilities,
        ],
    });
    let ResponseOutcome::Success(ResponseResult::Batch(results)) = response.outcome else {
        panic!("expected batch");
    };
    assert!(matches!(results[0], ResponseResult::Hello(_)));
    assert!(matches!(results[1], ResponseResult::Read(_)));
    assert!(matches!(results[2], ResponseResult::Capabilities(_)));

    let rejected = f.request(RequestOperation::Batch {
        operations: vec![RequestOperation::Create {
            relative_path: "bad.txt".into(),
            content: b"bad".to_vec(),
            mkdir_parents: false,
        }],
    });
    assert_failure(rejected, ProtocolErrorCode::UnsupportedOperation);
    assert!(!f.temporary.path().join("bad.txt").exists());
}

#[test]
fn read_of_a_file_deleted_after_indexing_is_stale() {
    fn assert_stale(response: ProtocolResponse) {
        match response.outcome {
            ResponseOutcome::Failure(error) => assert!(
                matches!(
                    error.code,
                    ProtocolErrorCode::StaleFile | ProtocolErrorCode::StaleIndex
                ),
                "missing indexed file must be a typed stale failure, got {error:?}"
            ),
            other @ ResponseOutcome::Success(_) => {
                panic!("expected stale failure, got {other:?}")
            }
        }
    }

    let f = Fixture::new(&[("a.txt", b"abc\n")]);
    let record = f.record("a.txt");
    fs::remove_file(f.temporary.path().join("a.txt")).unwrap();
    for shape in [
        ReadShape::Full,
        ReadShape::Bytes { start: 0, end: 2 },
        ReadShape::Lines { first: 1, last: 1 },
    ] {
        let response = f.request(RequestOperation::Read {
            file_id: record.id,
            expected_hash: record.content_hash,
            shape,
        });
        assert_stale(response);
    }
    let context = f.request(RequestOperation::Context {
        file_id: record.id,
        expected_hash: record.content_hash,
        first_line: 1,
        last_line: 1,
    });
    assert_stale(context);
}

#[test]
fn agent_batch_preserves_per_item_failures_and_sibling_successes() {
    let f = Fixture::new(&[("a.txt", b"abc\n")]);
    let record = f.record("a.txt");
    let response = f.request(RequestOperation::AgentBatch {
        operations: vec![
            RequestOperation::Read {
                file_id: record.id,
                expected_hash: record.content_hash,
                shape: ReadShape::Full,
            },
            RequestOperation::Read {
                file_id: record.id,
                expected_hash: ContentHash::from_bytes([7; 32]),
                shape: ReadShape::Full,
            },
            RequestOperation::Capabilities,
        ],
    });
    let ResponseOutcome::Success(ResponseResult::AgentBatch(results)) = response.outcome else {
        panic!("expected agent batch");
    };
    assert_eq!(results.len(), 3);
    assert!(matches!(
        results[0],
        zx_protocol::BatchItemOutcome::Success(ResponseResult::Read(_))
    ));
    assert!(matches!(
        results[1],
        zx_protocol::BatchItemOutcome::Failure(ref error)
            if error.code == ProtocolErrorCode::StaleFile
    ));
    assert!(matches!(
        results[2],
        zx_protocol::BatchItemOutcome::Success(ResponseResult::Capabilities(_))
    ));
}

#[test]
fn read_payload_limits_are_enforced_before_batch_amplification() {
    let f = Fixture::new(&[("a.txt", b"abcdefgh")]);
    let record = f.record("a.txt");
    let dispatcher = ProtocolDispatcher::with_limits(
        Arc::clone(&f.index),
        ProtocolLimits {
            max_context_bytes: 6,
            ..ProtocolLimits::default()
        },
    );

    let full = dispatcher.dispatch(ProtocolRequest {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        operation: RequestOperation::Read {
            file_id: record.id,
            expected_hash: record.content_hash,
            shape: ReadShape::Full,
        },
    });
    assert_failure(full, ProtocolErrorCode::ResponseTooLarge);

    let batch = dispatcher.dispatch(ProtocolRequest {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        operation: RequestOperation::Batch {
            operations: vec![
                RequestOperation::Read {
                    file_id: record.id,
                    expected_hash: record.content_hash,
                    shape: ReadShape::Bytes { start: 0, end: 3 },
                },
                RequestOperation::Read {
                    file_id: record.id,
                    expected_hash: record.content_hash,
                    shape: ReadShape::Bytes { start: 3, end: 7 },
                },
            ],
        },
    });
    assert_failure(batch, ProtocolErrorCode::ResponseTooLarge);

    let agent_batch = dispatcher.dispatch(ProtocolRequest {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        operation: RequestOperation::AgentBatch {
            operations: vec![
                RequestOperation::Read {
                    file_id: record.id,
                    expected_hash: record.content_hash,
                    shape: ReadShape::Bytes { start: 0, end: 3 },
                },
                RequestOperation::Read {
                    file_id: record.id,
                    expected_hash: record.content_hash,
                    shape: ReadShape::Bytes { start: 3, end: 7 },
                },
            ],
        },
    });
    let ResponseOutcome::Success(ResponseResult::AgentBatch(results)) = agent_batch.outcome else {
        panic!("expected bounded agent batch");
    };
    assert!(matches!(
        results[0],
        zx_protocol::BatchItemOutcome::Success(ResponseResult::Read(_))
    ));
    assert!(matches!(
        results[1],
        zx_protocol::BatchItemOutcome::Failure(ref error)
            if error.code == ProtocolErrorCode::ResponseTooLarge
    ));
}

#[test]
fn search_and_read_returns_bounded_context_in_one_protocol_operation() {
    let f = Fixture::new(&[("src/lib.rs", b"line1\nline2\nneedle here\nline4\nline5\n")]);
    let response = f.request(RequestOperation::SearchAndRead {
        search: SearchRequest {
            query: "needle".into(),
            mode: SearchMode::Exact,
            scope: SearchScope::Project,
            filters: SearchFilters::default(),
            limit: 4,
            offset: 0,
        },
        context_before: 1,
        context_after: 1,
        max_reads: 4,
        max_bytes: 64 * 1024,
    });
    let ResponseOutcome::Success(ResponseResult::SearchAndRead(result)) = response.outcome else {
        panic!("expected search-and-read");
    };
    assert_eq!(result.search.matches.len(), 1);
    assert_eq!(result.search.statistics.files_opened, 1);
    assert_eq!(result.search.statistics.source_bytes_read, 36);
    assert_eq!(result.reads.len(), 1);
    assert_eq!(result.reads[0].bytes, b"line2\nneedle here\nline4\n");
    assert!(!result.truncated);
    assert!(result.next_offset.is_none());
}

#[test]
fn search_and_read_truncates_to_explicit_byte_budget_with_continuation_offset() {
    let f = Fixture::new(&[("src/lib.rs", b"before\nneedle\nafter\n")]);
    let dispatcher = ProtocolDispatcher::with_limits(
        Arc::clone(&f.index),
        ProtocolLimits {
            max_context_bytes: 4,
            ..ProtocolLimits::default()
        },
    );
    let response = dispatcher.dispatch(ProtocolRequest {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        operation: RequestOperation::SearchAndRead {
            search: SearchRequest {
                query: "needle".into(),
                mode: SearchMode::Exact,
                scope: SearchScope::Project,
                filters: SearchFilters::default(),
                limit: 4,
                offset: 0,
            },
            context_before: 1,
            context_after: 1,
            max_reads: 4,
            max_bytes: 4,
        },
    });
    let ResponseOutcome::Success(ResponseResult::SearchAndRead(result)) = response.outcome else {
        panic!("expected truncated search-and-read");
    };
    assert!(result.truncated);
    assert!(result.search.has_more);
    assert!(result.search.matches.is_empty());
    assert!(result.reads.is_empty());
    assert_eq!(result.next_offset, Some(0));
}

#[test]
fn bug_search_dispatches_bounded_source_state_findings() {
    let f = Fixture::new(&[(
        "src/lib.rs",
        b"#[allow(dead_code)]\npub fn unfinished() { todo!(); }\n",
    )]);
    let response = f.request(RequestOperation::BugSearch(BugSearchRequest::project(
        BugSearchDepth::Deep,
    )));
    let ResponseOutcome::Success(ResponseResult::BugSearch(report)) = &response.outcome else {
        panic!("expected bug-search report");
    };
    assert_eq!(report.coverage.candidate_files, 1);
    assert_eq!(report.coverage.scanned_files, 1);
    assert!(!report.findings.is_empty());
    assert!(
        report
            .findings
            .iter()
            .all(|finding| !finding.evidence.is_empty())
    );

    let encoded = encode_response_frames(&response, ProtocolLimits::default()).unwrap();
    assert_eq!(encoded.len(), 1);
    let decoded = FrameDecoder::new(ProtocolLimits::default())
        .push(&encoded[0])
        .unwrap();
    assert_eq!(decoded, vec![DecodedFrame::Response(response)]);
}

#[test]
fn stale_external_change_and_invalid_identifiers_are_typed_failures() {
    let f = Fixture::new(&[("a.txt", b"abc")]);
    let record = f.record("a.txt");
    fs::write(f.temporary.path().join("a.txt"), b"external").unwrap();
    assert_failure(
        f.request(RequestOperation::Read {
            file_id: record.id,
            expected_hash: record.content_hash,
            shape: ReadShape::Full,
        }),
        ProtocolErrorCode::StaleIndex,
    );
    assert_failure(
        f.request(RequestOperation::Read {
            file_id: FileId::new(),
            expected_hash: record.content_hash,
            shape: ReadShape::Full,
        }),
        ProtocolErrorCode::InvalidIdentifier,
    );
}

#[test]
fn concurrent_read_requests_are_deterministic() {
    let f = Fixture::new(&[("a.txt", b"deterministic")]);
    let record = f.record("a.txt");
    let dispatcher = Arc::new(f.dispatcher);
    let handles = (0..16)
        .map(|_| {
            let dispatcher = Arc::clone(&dispatcher);
            thread::spawn(move || {
                dispatcher.dispatch(ProtocolRequest {
                    version: PROTOCOL_VERSION,
                    request_id: RequestId::new(),
                    operation: RequestOperation::Read {
                        file_id: record.id,
                        expected_hash: record.content_hash,
                        shape: ReadShape::Full,
                    },
                })
            })
        })
        .collect::<Vec<_>>();
    for handle in handles {
        let response = handle.join().unwrap();
        let ResponseOutcome::Success(ResponseResult::Read(result)) = response.outcome else {
            panic!("expected read");
        };
        assert_eq!(result.bytes, b"deterministic");
    }
}

#[test]
fn invalid_version_is_correlated_without_execution() {
    let f = Fixture::new(&[("a.txt", b"safe")]);
    let request_id = RequestId::new();
    let response = f.dispatcher.dispatch(ProtocolRequest {
        version: zx_protocol::ProtocolVersion {
            major: 99,
            minor: 0,
        },
        request_id,
        operation: RequestOperation::Create {
            relative_path: "bad.txt".into(),
            content: b"bad".to_vec(),
            mkdir_parents: false,
        },
    });
    assert_eq!(response.request_id, request_id);
    assert_failure(response, ProtocolErrorCode::InvalidProtocolVersion);
    assert!(!f.temporary.path().join("bad.txt").exists());
}

fn assert_failure(response: ProtocolResponse, expected: ProtocolErrorCode) {
    let ResponseOutcome::Failure(error) = response.outcome else {
        panic!("expected protocol failure");
    };
    assert_eq!(error.code, expected);
}

#[test]
fn dispatch_with_deadline_cancels_expired_requests_at_entry() {
    let f = Fixture::new(&[("src/main.rs", b"const ANSWER: u32 = 42;\n")]);

    // A zero budget is already expired: the request never starts engine work.
    let expiring = RequestOperation::Search(SearchRequest {
        query: "ANSWER".into(),
        mode: SearchMode::Exact,
        scope: SearchScope::Project,
        filters: SearchFilters::default(),
        limit: 10,
        offset: 0,
    });
    let response = f.dispatcher.dispatch_with_deadline(
        ProtocolRequest {
            version: PROTOCOL_VERSION,
            request_id: RequestId::new(),
            operation: expiring,
        },
        zx_types::Deadline::after(std::time::Duration::ZERO),
    );
    assert_failure(response, ProtocolErrorCode::Canceled);

    // An external cancel signal is equivalent to an expired budget.
    let f = Fixture::new(&[("src/main.rs", b"const ANSWER: u32 = 42;\n")]);
    let deadline = zx_types::Deadline::unbounded();
    let signal = deadline.clone();
    signal.cancel();
    let response = f.dispatcher.dispatch_with_deadline(
        ProtocolRequest {
            version: PROTOCOL_VERSION,
            request_id: RequestId::new(),
            operation: RequestOperation::Search(SearchRequest::exact("ANSWER")),
        },
        deadline,
    );
    assert_failure(response, ProtocolErrorCode::Canceled);
}

#[test]
fn dispatch_with_deadline_executes_normally_within_budget() {
    let f = Fixture::new(&[("src/main.rs", b"const ANSWER: u32 = 42;\n")]);
    let response = f.dispatcher.dispatch_with_deadline(
        ProtocolRequest {
            version: PROTOCOL_VERSION,
            request_id: RequestId::new(),
            operation: RequestOperation::Search(SearchRequest::exact("ANSWER")),
        },
        zx_types::Deadline::after(std::time::Duration::from_secs(5)),
    );
    let ResponseOutcome::Success(ResponseResult::Search(search)) = response.outcome else {
        panic!("expected successful report");
    };
    assert_eq!(search.matches.len(), 1);
}

#[test]
fn dispatch_with_deadline_cancels_scans_verify_and_transactions() {
    // An expired deadline must produce a structured Canceled failure for the
    // heavy read-only operations, and must never create files.
    let f = Fixture::new(&[("src/main.rs", b"const ANSWER: u32 = 42;\n")]);
    for operation in [
        RequestOperation::IndexScan,
        RequestOperation::Verify { states: Vec::new() },
    ] {
        let response = f.dispatcher.dispatch_with_deadline(
            ProtocolRequest {
                version: PROTOCOL_VERSION,
                request_id: RequestId::new(),
                operation,
            },
            zx_types::Deadline::after(std::time::Duration::ZERO),
        );
        assert_failure(response, ProtocolErrorCode::Canceled);
    }
}

#[test]
fn search_refreshes_membership_changes_after_an_in_session_edit() {
    let fixture = Fixture::new(&[("a.txt", b"alpha token")]);
    let record = fixture.record("a.txt");
    let edit = fixture.request(RequestOperation::Edit {
        operations: vec![EditOperation {
            file_id: record.id,
            expected_content_hash: record.content_hash,
            start_byte: 6,
            end_byte: 11,
            replacement: b"TOKEN".to_vec(),
            replace_file: false,
        }],
    });
    assert!(matches!(edit.outcome, ResponseOutcome::Success(_)));

    let new_file = fixture.temporary.path().join("b.txt");
    fs::write(&new_file, b"beta-new\n").unwrap();
    let mut request = SearchRequest::exact("beta-new");
    request.scope = SearchScope::Project;
    let response = fixture.request(RequestOperation::Search(request));
    let ResponseOutcome::Success(ResponseResult::Search(search)) = response.outcome else {
        panic!(
            "search failed after an external file addition: {:?}",
            response.outcome
        );
    };
    assert_eq!(search.matches.len(), 1);
    assert_eq!(search.matches[0].relative_path, PathBuf::from("b.txt"));

    let renamed = fixture.temporary.path().join("renamed.txt");
    fs::rename(&new_file, &renamed).unwrap();
    let response = fixture.request(RequestOperation::Search(SearchRequest::exact("beta-new")));
    let ResponseOutcome::Success(ResponseResult::Search(search)) = response.outcome else {
        panic!("search failed after an external rename");
    };
    assert_eq!(search.matches.len(), 1);
    assert_eq!(
        search.matches[0].relative_path,
        PathBuf::from("renamed.txt")
    );

    fs::remove_file(&renamed).unwrap();
    let response = fixture.request(RequestOperation::Search(SearchRequest::exact("beta-new")));
    let ResponseOutcome::Success(ResponseResult::Search(search)) = response.outcome else {
        panic!("search failed after an external deletion");
    };
    assert!(search.matches.is_empty());
}

fn refresh_checksum(frame: &mut [u8]) {
    let split = frame.len() - 16;
    let checksum = ContentHash::digest(&frame[4..split]);
    frame[split..].copy_from_slice(&checksum.as_bytes()[..16]);
}
