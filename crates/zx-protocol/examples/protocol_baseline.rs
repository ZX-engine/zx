use std::{
    fs,
    hint::black_box,
    io::Write as _,
    sync::Arc,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use zx_core::{ByteEdit, EditOperation, ExpectedFileState, SearchRequest};
use zx_fs::WorkspaceFs;
use zx_index::{IndexOptions, ProjectIndex};
use zx_project::IgnoreRules;
use zx_protocol::{
    DecodedFrame, FrameDecoder, PROTOCOL_VERSION, ProtocolDispatcher, ProtocolLimits,
    ProtocolRequest, ProtocolResponse, ReadResult, ReadShape, RequestOperation, ResponseAssembler,
    ResponseOutcome, ResponseResult, encode_request, encode_response_frames,
};
use zx_types::{ContentHash, EncodingKind, FileId, LineEnding, RequestId};

const ITERATIONS: usize = 10_000;

fn main() {
    let limits = ProtocolLimits::default();
    let file_id = FileId::from_bytes([1; 16]);
    let hash = ContentHash::from_bytes([2; 32]);
    let request = envelope(RequestOperation::Read {
        file_id,
        expected_hash: hash,
        shape: ReadShape::Bytes { start: 10, end: 90 },
    });
    let response = ProtocolResponse {
        version: PROTOCOL_VERSION,
        request_id: request.request_id,
        outcome: ResponseOutcome::Success(ResponseResult::Read(ReadResult {
            file_id,
            relative_path: "src/main.rs".into(),
            content_hash: hash,
            encoding: EncodingKind::Utf8,
            line_ending: LineEnding::Lf,
            start: 10,
            end: 90,
            bytes: vec![b'x'; 80],
        })),
    };
    let request_frame = encode_request(&request, limits).unwrap();
    let response_frames = encode_response_frames(&response, limits).unwrap();

    report_codec(
        "single request encode",
        ITERATIONS,
        request_frame.len(),
        || {
            black_box(encode_request(black_box(&request), limits).unwrap());
        },
    );
    report_codec(
        "single request decode",
        ITERATIONS,
        request_frame.len(),
        || {
            let mut decoder = FrameDecoder::new(limits);
            black_box(decoder.push(black_box(&request_frame)).unwrap());
        },
    );
    let response_bytes = wire_bytes(&response_frames);
    report_codec("single response encode", ITERATIONS, response_bytes, || {
        black_box(encode_response_frames(black_box(&response), limits).unwrap());
    });
    report_codec("single response decode", ITERATIONS, response_bytes, || {
        black_box(decode_response(black_box(&response_frames), limits));
    });

    for count in [100, 1_000] {
        report_codec(
            "individual request encode",
            count,
            request_frame.len(),
            || {
                black_box(encode_request(black_box(&request), limits).unwrap());
            },
        );
    }
    let batch = envelope(RequestOperation::Batch {
        operations: (0..100).map(|_| RequestOperation::Capabilities).collect(),
    });
    let batch_frame = encode_request(&batch, limits).unwrap();
    report_codec(
        "100-operation batch encode",
        ITERATIONS,
        batch_frame.len(),
        || {
            black_box(encode_request(black_box(&batch), limits).unwrap());
        },
    );
    println!(
        "batch_wire: individual={} bytes, batch={} bytes, saved={} bytes",
        request_frame.len() * 100,
        batch_frame.len(),
        request_frame.len() * 100 - batch_frame.len()
    );

    request_costs(file_id, hash, limits);
    large_response(file_id, hash, limits);
    agent_efficiency(limits);
    workflow(limits);
}

fn agent_efficiency(limits: ProtocolLimits) {
    let temporary = TempDir::new().unwrap();
    let mut source = Vec::with_capacity(2 * 1024 * 1024);
    for line in 0..32_768_u32 {
        writeln!(
            &mut source,
            "fn symbol_{line}() {{ /* agent-read-marker */ }}"
        )
        .unwrap();
    }
    fs::write(temporary.path().join("large.rs"), &source).unwrap();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap(),
    );
    index.scan().unwrap();
    let dispatcher = ProtocolDispatcher::new(Arc::clone(&index));
    let record = index.snapshot().file_by_path("large.rs").unwrap().clone();
    benchmark_agent_read_many(&dispatcher, record.id, record.content_hash, limits);
    benchmark_agent_inspect(&dispatcher, record.line_starts.len(), limits);
}

fn benchmark_agent_read_many(
    dispatcher: &ProtocolDispatcher,
    file_id: FileId,
    content_hash: ContentHash,
    limits: ProtocolLimits,
) {
    const READS: usize = 8;
    const SAMPLES: usize = 40;
    let read_operations = (0..READS)
        .map(|index| {
            let start = u64::try_from(index * 64).unwrap();
            RequestOperation::Read {
                file_id,
                expected_hash: content_hash,
                shape: ReadShape::Bytes {
                    start,
                    end: start + 48,
                },
            }
        })
        .collect::<Vec<_>>();
    let separate_wire_bytes = read_operations
        .iter()
        .map(|operation| {
            encode_request(&envelope(operation.clone()), limits)
                .unwrap()
                .len()
        })
        .sum::<usize>();
    let batch_request = envelope(RequestOperation::AgentBatch {
        operations: read_operations.clone(),
    });
    let batch_wire_bytes = encode_request(&batch_request, limits).unwrap().len();
    println!(
        "agent_read_many_wire: separate_requests={READS} separate_bytes={separate_wire_bytes} batch_requests=1 batch_bytes={batch_wire_bytes} saved_bytes={} reduction_pct={}",
        separate_wire_bytes.saturating_sub(batch_wire_bytes),
        format_percent_reduction(separate_wire_bytes, batch_wire_bytes)
    );

    for operation in &read_operations {
        black_box(dispatcher.dispatch(envelope(operation.clone())));
    }
    black_box(dispatcher.dispatch(batch_request.clone()));
    let separate_samples = sample_durations(SAMPLES, || {
        for operation in &read_operations {
            black_box(dispatcher.dispatch(envelope(operation.clone())));
        }
    });
    let batch_samples = sample_durations(SAMPLES, || {
        black_box(dispatcher.dispatch(batch_request.clone()));
    });
    println!(
        "agent_read_many_exec: separate_p50_us={:.3} separate_p95_us={:.3} batch_p50_us={:.3} batch_p95_us={:.3}",
        micros(percentile(&separate_samples, 50)),
        micros(percentile(&separate_samples, 95)),
        micros(percentile(&batch_samples, 50)),
        micros(percentile(&batch_samples, 95)),
    );
}

fn benchmark_agent_inspect(
    dispatcher: &ProtocolDispatcher,
    line_count: usize,
    limits: ProtocolLimits,
) {
    const READS: usize = 8;
    const SAMPLES: usize = 40;
    let mut search = SearchRequest::exact("agent-read-marker");
    search.limit = READS;
    let search_operation = RequestOperation::Search(search.clone());
    let setup = dispatcher.dispatch(envelope(search_operation.clone()));
    let ResponseOutcome::Success(ResponseResult::Search(setup_search)) = setup.outcome else {
        panic!("benchmark setup search failed");
    };
    let total_lines = u64::try_from(line_count).unwrap();
    let inspect_read_operations = setup_search
        .matches
        .iter()
        .take(READS)
        .map(|matched| RequestOperation::Read {
            file_id: matched.file_id,
            expected_hash: matched.content_hash,
            shape: ReadShape::Lines {
                first: matched.start_line.saturating_sub(1).max(1),
                last: matched.end_line.saturating_add(1).min(total_lines),
            },
        })
        .collect::<Vec<_>>();
    assert_eq!(inspect_read_operations.len(), READS);
    let inspect_operation = RequestOperation::SearchAndRead {
        search,
        context_before: 1,
        context_after: 1,
        max_reads: READS,
        max_bytes: 64 * 1024,
    };
    let separate_inspect_wire = encode_request(&envelope(search_operation.clone()), limits)
        .unwrap()
        .len()
        + inspect_read_operations
            .iter()
            .map(|operation| {
                encode_request(&envelope(operation.clone()), limits)
                    .unwrap()
                    .len()
            })
            .sum::<usize>();
    let inspect_wire = encode_request(&envelope(inspect_operation.clone()), limits)
        .unwrap()
        .len();
    println!(
        "agent_inspect_wire: conceptual_separate_requests={} separate_request_bytes={} inspect_requests=1 inspect_request_bytes={} saved_request_bytes={} reduction_pct={}",
        READS + 1,
        separate_inspect_wire,
        inspect_wire,
        separate_inspect_wire.saturating_sub(inspect_wire),
        format_percent_reduction(separate_inspect_wire, inspect_wire)
    );
    let search_then_reads = sample_durations(SAMPLES, || {
        black_box(dispatcher.dispatch(envelope(search_operation.clone())));
        for operation in &inspect_read_operations {
            black_box(dispatcher.dispatch(envelope(operation.clone())));
        }
    });
    let inspect_samples = sample_durations(SAMPLES, || {
        black_box(dispatcher.dispatch(envelope(inspect_operation.clone())));
    });
    println!(
        "agent_inspect_exec: separate_p50_us={:.3} separate_p95_us={:.3} inspect_p50_us={:.3} inspect_p95_us={:.3}",
        micros(percentile(&search_then_reads, 50)),
        micros(percentile(&search_then_reads, 95)),
        micros(percentile(&inspect_samples, 50)),
        micros(percentile(&inspect_samples, 95)),
    );
}

fn sample_durations(mut samples: usize, mut operation: impl FnMut()) -> Vec<Duration> {
    samples = samples.max(1);
    let mut values = Vec::with_capacity(samples);
    for _ in 0..samples {
        let started = Instant::now();
        operation();
        values.push(started.elapsed());
    }
    values.sort_unstable();
    values
}

fn percentile(values: &[Duration], percentile: usize) -> Duration {
    let index = values
        .len()
        .saturating_sub(1)
        .saturating_mul(percentile.min(100))
        / 100;
    values[index]
}

fn micros(value: Duration) -> f64 {
    value.as_secs_f64() * 1_000_000.0
}

fn format_percent_reduction(before: usize, after: usize) -> String {
    if before == 0 {
        return "0.00".to_owned();
    }
    let before = u64::try_from(before).unwrap_or(u64::MAX);
    let after = u64::try_from(after).unwrap_or(u64::MAX);
    let saved = u128::from(before.saturating_sub(after));
    let hundredths = saved.saturating_mul(10_000) / u128::from(before);
    let whole = hundredths / 100;
    let fraction = hundredths % 100;
    format!("{whole}.{fraction:02}")
}

fn request_costs(file_id: FileId, hash: ContentHash, limits: ProtocolLimits) {
    let cases = [
        (
            "search",
            envelope(RequestOperation::Search(SearchRequest::exact("target"))),
        ),
        (
            "read",
            envelope(RequestOperation::Read {
                file_id,
                expected_hash: hash,
                shape: ReadShape::Bytes { start: 4, end: 128 },
            }),
        ),
        (
            "edit",
            envelope(RequestOperation::Edit {
                operations: vec![EditOperation {
                    file_id,
                    expected_content_hash: hash,
                    start_byte: 4,
                    end_byte: 10,
                    replacement: b"replacement".to_vec(),
                    replace_file: false,
                }],
            }),
        ),
        (
            "transaction",
            envelope(RequestOperation::Transaction {
                operations: vec![zx_core::TransactionOperation::Edit {
                    file_id,
                    expected_hash: hash,
                    edits: vec![ByteEdit {
                        start_byte: 4,
                        end_byte: 10,
                        replacement: b"replacement".to_vec(),
                    }],
                }],
            }),
        ),
    ];
    for (name, request) in cases {
        let frame = encode_request(&request, limits).unwrap();
        report_codec(name, ITERATIONS, frame.len(), || {
            black_box(encode_request(black_box(&request), limits).unwrap());
        });
    }
}

fn large_response(file_id: FileId, hash: ContentHash, limits: ProtocolLimits) {
    let response = ProtocolResponse {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        outcome: ResponseOutcome::Success(ResponseResult::Read(ReadResult {
            file_id,
            relative_path: "large.bin".into(),
            content_hash: hash,
            encoding: EncodingKind::Utf8,
            line_ending: LineEnding::None,
            start: 0,
            end: 4 * 1024 * 1024,
            bytes: vec![b'z'; 4 * 1024 * 1024],
        })),
    };
    let (encode_elapsed, frames) = measured(|| encode_response_frames(&response, limits).unwrap());
    let bytes = wire_bytes(&frames);
    let (decode_elapsed, decoded) = measured(|| decode_response(&frames, limits));
    black_box(decoded);
    println!(
        "large bounded response: encode={:.3} ms decode={:.3} ms frames={} wire_bytes={bytes}",
        millis(encode_elapsed),
        millis(decode_elapsed),
        frames.len()
    );
}

fn workflow(limits: ProtocolLimits) {
    let temporary = TempDir::new().unwrap();
    let source = b"fn target() { println!(\"old\"); }\n";
    fs::write(temporary.path().join("main.rs"), source).unwrap();
    let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
    filesystem.ensure_directory(".zx").unwrap();
    let index = Arc::new(
        ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default()).unwrap(),
    );
    index.scan().unwrap();
    let dispatcher = ProtocolDispatcher::new(Arc::clone(&index));
    let original = index.snapshot().file_by_path("main.rs").unwrap().clone();
    let mut requests = Vec::new();
    let mut responses = Vec::new();
    let operations = [
        RequestOperation::Capabilities,
        RequestOperation::Search(SearchRequest::exact("target")),
        RequestOperation::Context {
            file_id: original.id,
            expected_hash: original.content_hash,
            first_line: 1,
            last_line: 1,
        },
        RequestOperation::Read {
            file_id: original.id,
            expected_hash: original.content_hash,
            shape: ReadShape::Bytes { start: 0, end: 11 },
        },
        RequestOperation::Edit {
            operations: vec![EditOperation {
                file_id: original.id,
                expected_content_hash: original.content_hash,
                start_byte: 23,
                end_byte: 26,
                replacement: b"new".to_vec(),
                replace_file: false,
            }],
        },
    ];
    for operation in operations {
        transfer(
            &dispatcher,
            operation,
            limits,
            &mut requests,
            &mut responses,
        );
    }
    let current = index.snapshot().file_by_path("main.rs").unwrap().clone();
    transfer(
        &dispatcher,
        RequestOperation::Verify {
            states: vec![ExpectedFileState {
                file_id: Some(current.id),
                relative_path: current.relative_path.clone(),
                content_hash: Some(current.content_hash),
                size: Some(current.size),
                encoding: Some(current.encoding),
                line_ending: Some(current.line_ending),
            }],
        },
        limits,
        &mut requests,
        &mut responses,
    );
    let request_bytes: usize = requests.iter().sum();
    let response_bytes: usize = responses.iter().sum();
    let source_bytes = source.len() + 11;
    let replacement_bytes = 3;
    let metadata_bytes = request_bytes + response_bytes - source_bytes - replacement_bytes;
    println!(
        "workflow: raw_request_bytes={request_bytes} raw_response_bytes={response_bytes} \
         source_payload_bytes={source_bytes} replacement_bytes={replacement_bytes} \
         duplicated_source_bytes=0 metadata_and_framing_bytes={metadata_bytes}"
    );
}

fn transfer(
    dispatcher: &ProtocolDispatcher,
    operation: RequestOperation,
    limits: ProtocolLimits,
    requests: &mut Vec<usize>,
    responses: &mut Vec<usize>,
) {
    let request = envelope(operation);
    let request_frame = encode_request(&request, limits).unwrap();
    let decoded = FrameDecoder::new(limits).push(&request_frame).unwrap();
    let DecodedFrame::Request(decoded) = decoded.into_iter().next().unwrap() else {
        panic!("request frame expected");
    };
    let response = dispatcher.dispatch(decoded);
    assert!(matches!(&response.outcome, ResponseOutcome::Success(_)));
    let response_frames = encode_response_frames(&response, limits).unwrap();
    black_box(decode_response(&response_frames, limits));
    requests.push(request_frame.len());
    responses.push(wire_bytes(&response_frames));
}

fn envelope(operation: RequestOperation) -> ProtocolRequest {
    ProtocolRequest {
        version: PROTOCOL_VERSION,
        request_id: RequestId::new(),
        operation,
    }
}

fn decode_response(frames: &[Vec<u8>], limits: ProtocolLimits) -> ProtocolResponse {
    let mut decoder = FrameDecoder::new(limits);
    let mut assembler = ResponseAssembler::new(limits);
    for frame in frames {
        for decoded in decoder.push(frame).unwrap() {
            if let Some(response) = assembler.accept(decoded).unwrap() {
                return response;
            }
        }
    }
    panic!("complete response expected");
}

fn report_codec(label: &str, iterations: usize, bytes_each: usize, mut operation: impl FnMut()) {
    let (elapsed, ()) = measured(|| {
        for _ in 0..iterations {
            operation();
        }
    });
    let seconds = elapsed.as_secs_f64();
    println!(
        "{label}: iterations={iterations} elapsed={:.3} ms throughput={:.0}/s wire_each={bytes_each} bytes total_bytes={}",
        millis(elapsed),
        f64::from(u32::try_from(iterations).unwrap()) / seconds,
        iterations * bytes_each
    );
}

fn measured<T>(operation: impl FnOnce() -> T) -> (Duration, T) {
    let started = Instant::now();
    let value = operation();
    (started.elapsed(), value)
}

fn wire_bytes(frames: &[Vec<u8>]) -> usize {
    frames.iter().map(Vec::len).sum()
}

fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}
