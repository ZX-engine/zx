use crate::{
    BatchItemOutcome, CapabilitiesResult, EditProtocolResult, IndexFileEntry, IndexResult,
    MutationProtocolResult, PROTOCOL_VERSION, ProtocolError, ProtocolErrorCode, ProtocolLimits,
    ProtocolRequest, ProtocolResponse, ProtocolVersion, ReadResult, ReadShape, RequestOperation,
    ResponseOutcome, ResponseResult, SearchAndReadResult, TransactionProtocolResult,
};
use std::path::{Path, PathBuf};
use zx_analysis::{
    AnalysisCompleteness, BugClass, BugFinding, BugSearchBudget, BugSearchCoverage, BugSearchDepth,
    BugSearchReport, BugSearchRequest, BugSearchScope, EvidenceSite, FindingAnalysisEvidence,
    FindingConfidence, FindingSeverity, FindingStatus, ProgramGraphSummary, ProofTier,
    SemanticMode, UnexploredArea, UnexploredKind,
};
use zx_core::{
    ByteEdit, ExpectedFileState, RecoveryReport, SearchFilters, SearchMatch, SearchMode,
    SearchRequest, SearchResponse, SearchScope, SearchSkip, SearchSkipReason, SearchStatistics,
    TransactionOperation, VerificationReport,
};
use zx_types::{
    BlockId, ContentHash, EncodingKind, ErrorCode, FileId, FileKind, LanguageKind, LineEnding,
    Recoverability, RequestId, TransactionId, TransactionState, VerificationState,
};

const MAGIC: &[u8; 4] = b"ZXWP";
const HEADER_BYTES: usize = 16;
const CHECKSUM_BYTES: usize = 16;
const KIND_REQUEST: u8 = 1;
const KIND_RESPONSE: u8 = 2;
const KIND_STREAM_START: u8 = 3;
const KIND_STREAM_CHUNK: u8 = 4;
const KIND_STREAM_END: u8 = 5;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodedFrame {
    Request(ProtocolRequest),
    Response(ProtocolResponse),
    StreamStart {
        version: ProtocolVersion,
        request_id: RequestId,
        total_bytes: usize,
        chunks: u32,
        content_hash: ContentHash,
    },
    StreamChunk {
        request_id: RequestId,
        sequence: u32,
        bytes: Vec<u8>,
    },
    StreamEnd {
        request_id: RequestId,
        chunks: u32,
    },
}

#[derive(Debug)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
    limits: ProtocolLimits,
}

impl FrameDecoder {
    #[must_use]
    pub fn new(limits: ProtocolLimits) -> Self {
        Self {
            buffer: Vec::new(),
            limits,
        }
    }

    /// Consumes any number of complete frames and retains one partial frame.
    ///
    /// # Errors
    ///
    /// Rejects malformed, unsupported, corrupt, or oversized input and clears
    /// buffered state so desynchronization cannot affect a later stream.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<DecodedFrame>, ProtocolError> {
        let result = self.push_inner(bytes);
        if result.is_err() {
            self.buffer.clear();
        }
        result
    }

    pub fn reset(&mut self) {
        self.buffer.clear();
    }

    #[must_use]
    pub fn has_pending_bytes(&self) -> bool {
        !self.buffer.is_empty()
    }

    fn push_inner(&mut self, bytes: &[u8]) -> Result<Vec<DecodedFrame>, ProtocolError> {
        let chunk_capacity = self
            .limits
            .max_frame_payload_bytes
            .saturating_sub(20)
            .max(1);
        let response_frames = self
            .limits
            .max_response_bytes
            .div_ceil(chunk_capacity)
            .saturating_add(2);
        let response_wire_bound = self
            .limits
            .max_response_bytes
            .saturating_add(response_frames.saturating_mul(HEADER_BYTES + CHECKSUM_BYTES + 20));
        let maximum = self
            .limits
            .max_request_bytes
            .saturating_add(HEADER_BYTES + CHECKSUM_BYTES)
            .max(response_wire_bound);
        if self.buffer.len().saturating_add(bytes.len()) > maximum {
            return Err(request_too_large());
        }
        self.buffer.extend_from_slice(bytes);
        let mut frames = Vec::new();
        loop {
            if self.buffer.len() < HEADER_BYTES {
                break;
            }
            if self.buffer.get(..4) != Some(MAGIC) {
                return Err(malformed("invalid frame magic"));
            }
            let version = ProtocolVersion {
                major: u16::from_le_bytes([self.buffer[4], self.buffer[5]]),
                minor: u16::from_le_bytes([self.buffer[6], self.buffer[7]]),
            };
            if version != PROTOCOL_VERSION {
                return Err(ProtocolError::new(
                    ProtocolErrorCode::InvalidProtocolVersion,
                    "unsupported frame version",
                    Recoverability::Replan,
                ));
            }
            let kind = self.buffer[8];
            if self.buffer[9] != 0 || self.buffer[10] != 0 || self.buffer[11] != 0 {
                return Err(malformed("nonzero frame flags/reserved bytes"));
            }
            let payload_len = u32::from_le_bytes([
                self.buffer[12],
                self.buffer[13],
                self.buffer[14],
                self.buffer[15],
            ]) as usize;
            let allowed = if kind == KIND_REQUEST {
                self.limits.max_request_bytes
            } else {
                self.limits.max_frame_payload_bytes
            };
            if payload_len > allowed {
                return Err(if kind == KIND_REQUEST {
                    request_too_large()
                } else {
                    response_too_large()
                });
            }
            let frame_len = HEADER_BYTES
                .checked_add(payload_len)
                .and_then(|value| value.checked_add(CHECKSUM_BYTES))
                .ok_or_else(|| malformed("frame length overflow"))?;
            if self.buffer.len() < frame_len {
                break;
            }
            let expected = ContentHash::digest(&self.buffer[4..HEADER_BYTES + payload_len]);
            if expected.as_bytes()[..CHECKSUM_BYTES]
                != self.buffer[HEADER_BYTES + payload_len..frame_len]
            {
                return Err(malformed("frame checksum mismatch"));
            }
            let payload = self.buffer[HEADER_BYTES..HEADER_BYTES + payload_len].to_vec();
            frames.push(decode_frame(kind, version, &payload, self.limits)?);
            self.buffer.drain(..frame_len);
        }
        Ok(frames)
    }
}

#[derive(Debug)]
pub struct ResponseAssembler {
    limits: ProtocolLimits,
    active: Option<ActiveResponse>,
}

#[derive(Debug)]
struct ActiveResponse {
    version: ProtocolVersion,
    request_id: RequestId,
    total_bytes: usize,
    chunks: u32,
    next_sequence: u32,
    content_hash: ContentHash,
    bytes: Vec<u8>,
}

impl ResponseAssembler {
    #[must_use]
    pub const fn new(limits: ProtocolLimits) -> Self {
        Self {
            limits,
            active: None,
        }
    }

    /// Accepts decoded response frames in strict order.
    ///
    /// # Errors
    ///
    /// Rejects interleaving, sequence gaps, mismatched IDs, length/hash errors,
    /// and response limit violations.
    pub fn accept(
        &mut self,
        frame: DecodedFrame,
    ) -> Result<Option<ProtocolResponse>, ProtocolError> {
        let result = self.accept_inner(frame);
        if result.is_err() {
            self.active = None;
        }
        result
    }

    fn accept_inner(
        &mut self,
        frame: DecodedFrame,
    ) -> Result<Option<ProtocolResponse>, ProtocolError> {
        match frame {
            DecodedFrame::Response(response) if self.active.is_none() => Ok(Some(response)),
            DecodedFrame::StreamStart {
                version,
                request_id,
                total_bytes,
                chunks,
                content_hash,
            } if self.active.is_none() => {
                if total_bytes > self.limits.max_response_bytes || chunks == 0 {
                    return Err(response_too_large());
                }
                self.active = Some(ActiveResponse {
                    version,
                    request_id,
                    total_bytes,
                    chunks,
                    next_sequence: 0,
                    content_hash,
                    bytes: Vec::with_capacity(total_bytes),
                });
                Ok(None)
            }
            DecodedFrame::StreamChunk {
                request_id,
                sequence,
                bytes,
            } => {
                let active = self
                    .active
                    .as_mut()
                    .ok_or_else(|| malformed("stream chunk has no start"))?;
                if active.request_id != request_id || active.next_sequence != sequence {
                    return Err(malformed("stream chunk ID or sequence mismatch"));
                }
                if active.bytes.len().saturating_add(bytes.len()) > active.total_bytes {
                    return Err(response_too_large());
                }
                active.bytes.extend_from_slice(&bytes);
                active.next_sequence += 1;
                Ok(None)
            }
            DecodedFrame::StreamEnd { request_id, chunks } => {
                let active = self
                    .active
                    .take()
                    .ok_or_else(|| malformed("stream end has no start"))?;
                if active.request_id != request_id
                    || active.chunks != chunks
                    || active.next_sequence != chunks
                    || active.bytes.len() != active.total_bytes
                    || ContentHash::digest(&active.bytes) != active.content_hash
                {
                    return Err(malformed("stream terminal integrity check failed"));
                }
                decode_response_payload(active.version, &active.bytes, self.limits).map(Some)
            }
            _ => Err(malformed("invalid or interleaved response frame")),
        }
    }
}

/// Encodes one canonical request frame.
///
/// # Errors
///
/// Rejects values outside protocol limits or non-UTF-8 paths.
pub fn encode_request(
    request: &ProtocolRequest,
    limits: ProtocolLimits,
) -> Result<Vec<u8>, ProtocolError> {
    if request.version != PROTOCOL_VERSION {
        return Err(ProtocolError::new(
            ProtocolErrorCode::InvalidProtocolVersion,
            "cannot encode unsupported request version",
            Recoverability::Replan,
        ));
    }
    let mut writer = Writer::new(limits);
    writer.id(request.request_id.as_bytes());
    encode_operation(&mut writer, &request.operation, 0)?;
    if writer.overflowed || writer.bytes.len() > limits.max_request_bytes {
        return Err(request_too_large());
    }
    build_frame(KIND_REQUEST, request.version, &writer.bytes, limits)
}

/// Encodes a response as one frame or a strict start/chunk/end stream.
///
/// # Errors
///
/// Rejects responses outside the announced response bound.
pub fn encode_response_frames(
    response: &ProtocolResponse,
    limits: ProtocolLimits,
) -> Result<Vec<Vec<u8>>, ProtocolError> {
    let payload = encode_response_payload(response, limits)?;
    if payload.len() > limits.max_response_bytes {
        return Err(response_too_large());
    }
    if payload.len() <= limits.max_frame_payload_bytes {
        return Ok(vec![build_frame(
            KIND_RESPONSE,
            response.version,
            &payload,
            limits,
        )?]);
    }
    let chunk_capacity = limits
        .max_frame_payload_bytes
        .checked_sub(20)
        .filter(|value| *value > 0)
        .ok_or_else(response_too_large)?;
    let chunks = payload.len().div_ceil(chunk_capacity);
    let chunks = u32::try_from(chunks).map_err(|_| response_too_large())?;
    let mut frames = Vec::with_capacity(chunks as usize + 2);
    let mut start = Writer::new(limits);
    start.id(response.request_id.as_bytes());
    start.u32(u32::try_from(payload.len()).map_err(|_| response_too_large())?);
    start.u32(chunks);
    start.raw(ContentHash::digest(&payload).as_bytes());
    frames.push(build_frame(
        KIND_STREAM_START,
        response.version,
        &start.bytes,
        limits,
    )?);
    for (sequence, chunk) in payload.chunks(chunk_capacity).enumerate() {
        let mut body = Writer::new(limits);
        body.id(response.request_id.as_bytes());
        body.u32(u32::try_from(sequence).map_err(|_| response_too_large())?);
        body.raw(chunk);
        frames.push(build_frame(
            KIND_STREAM_CHUNK,
            response.version,
            &body.bytes,
            limits,
        )?);
    }
    let mut end = Writer::new(limits);
    end.id(response.request_id.as_bytes());
    end.u32(chunks);
    frames.push(build_frame(
        KIND_STREAM_END,
        response.version,
        &end.bytes,
        limits,
    )?);
    Ok(frames)
}

fn build_frame(
    kind: u8,
    version: ProtocolVersion,
    payload: &[u8],
    limits: ProtocolLimits,
) -> Result<Vec<u8>, ProtocolError> {
    if payload.len() > limits.max_request_bytes.max(limits.max_frame_payload_bytes) {
        return Err(request_too_large());
    }
    let payload_len = u32::try_from(payload.len()).map_err(|_| request_too_large())?;
    let mut frame = Vec::with_capacity(HEADER_BYTES + payload.len() + CHECKSUM_BYTES);
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&version.major.to_le_bytes());
    frame.extend_from_slice(&version.minor.to_le_bytes());
    frame.push(kind);
    frame.extend_from_slice(&[0, 0, 0]);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(payload);
    let checksum = ContentHash::digest(&frame[4..]);
    frame.extend_from_slice(&checksum.as_bytes()[..CHECKSUM_BYTES]);
    Ok(frame)
}

fn decode_frame(
    kind: u8,
    version: ProtocolVersion,
    payload: &[u8],
    limits: ProtocolLimits,
) -> Result<DecodedFrame, ProtocolError> {
    match kind {
        KIND_REQUEST => decode_request_payload(version, payload, limits).map(DecodedFrame::Request),
        KIND_RESPONSE => {
            decode_response_payload(version, payload, limits).map(DecodedFrame::Response)
        }
        KIND_STREAM_START => {
            let mut reader = Reader::new(payload, limits);
            let request_id = RequestId::from_bytes(reader.id()?);
            let total_bytes = reader.u32()? as usize;
            let chunks = reader.u32()?;
            let content_hash = ContentHash::from_bytes(reader.array()?);
            reader.finish()?;
            Ok(DecodedFrame::StreamStart {
                version,
                request_id,
                total_bytes,
                chunks,
                content_hash,
            })
        }
        KIND_STREAM_CHUNK => {
            let mut reader = Reader::new(payload, limits);
            let request_id = RequestId::from_bytes(reader.id()?);
            let sequence = reader.u32()?;
            let bytes = reader.remaining().to_vec();
            Ok(DecodedFrame::StreamChunk {
                request_id,
                sequence,
                bytes,
            })
        }
        KIND_STREAM_END => {
            let mut reader = Reader::new(payload, limits);
            let request_id = RequestId::from_bytes(reader.id()?);
            let chunks = reader.u32()?;
            reader.finish()?;
            Ok(DecodedFrame::StreamEnd { request_id, chunks })
        }
        _ => Err(ProtocolError::new(
            ProtocolErrorCode::UnknownOperation,
            "unknown frame kind",
            Recoverability::Replan,
        )),
    }
}

fn decode_request_payload(
    version: ProtocolVersion,
    payload: &[u8],
    limits: ProtocolLimits,
) -> Result<ProtocolRequest, ProtocolError> {
    let mut reader = Reader::new(payload, limits);
    let request_id = RequestId::from_bytes(reader.id()?);
    let operation = decode_operation(&mut reader, 0)?;
    reader.finish()?;
    Ok(ProtocolRequest {
        version,
        request_id,
        operation,
    })
}

// Keeping the complete current tag-to-payload mapping together makes the canonical
// field order reviewable and prevents encoder/decoder drift.
#[allow(clippy::too_many_lines)]
fn encode_operation(
    writer: &mut Writer,
    operation: &RequestOperation,
    depth: usize,
) -> Result<(), ProtocolError> {
    if depth > writer.limits.max_nesting_depth {
        return Err(invalid("operation nesting exceeds limit"));
    }
    match operation {
        RequestOperation::Hello => writer.u8(1),
        RequestOperation::Capabilities => writer.u8(2),
        RequestOperation::IndexScan => writer.u8(3),
        RequestOperation::Search(request) => {
            writer.u8(4);
            encode_search_request(writer, request)?;
        }
        RequestOperation::Context {
            file_id,
            expected_hash,
            first_line,
            last_line,
        } => {
            writer.u8(5);
            writer.id(file_id.as_bytes());
            writer.raw(expected_hash.as_bytes());
            writer.u64(*first_line);
            writer.u64(*last_line);
        }
        RequestOperation::Read {
            file_id,
            expected_hash,
            shape,
        } => {
            writer.u8(6);
            writer.id(file_id.as_bytes());
            writer.raw(expected_hash.as_bytes());
            match shape {
                ReadShape::Full => writer.u8(0),
                ReadShape::Bytes { start, end } => {
                    writer.u8(1);
                    writer.u64(*start);
                    writer.u64(*end);
                }
                ReadShape::Lines { first, last } => {
                    writer.u8(2);
                    writer.u64(*first);
                    writer.u64(*last);
                }
            }
        }
        RequestOperation::Edit { operations } => {
            writer.u8(7);
            writer.count(operations.len())?;
            for operation in operations {
                writer.id(operation.file_id.as_bytes());
                writer.raw(operation.expected_content_hash.as_bytes());
                writer.u64(operation.start_byte);
                writer.u64(operation.end_byte);
                writer.bytes(&operation.replacement)?;
                writer.bool(operation.replace_file);
            }
        }
        RequestOperation::Create {
            relative_path,
            content,
            mkdir_parents,
        } => {
            writer.u8(8);
            writer.string(relative_path)?;
            writer.bytes(content)?;
            writer.bool(*mkdir_parents);
        }
        RequestOperation::Delete {
            file_id,
            expected_hash,
        } => {
            writer.u8(9);
            writer.id(file_id.as_bytes());
            writer.raw(expected_hash.as_bytes());
        }
        RequestOperation::Rename {
            file_id,
            expected_hash,
            destination,
        } => {
            writer.u8(10);
            writer.id(file_id.as_bytes());
            writer.raw(expected_hash.as_bytes());
            writer.string(destination)?;
        }
        RequestOperation::Transaction { operations } => {
            writer.u8(11);
            writer.count(operations.len())?;
            for operation in operations {
                encode_transaction_operation(writer, operation)?;
            }
        }
        RequestOperation::RecoverTransactions => writer.u8(12),
        RequestOperation::Verify { states } => {
            writer.u8(13);
            writer.count(states.len())?;
            for state in states {
                encode_expected_state(writer, state)?;
            }
        }
        RequestOperation::Batch { operations } => {
            writer.u8(14);
            writer.count(operations.len())?;
            for operation in operations {
                encode_operation(writer, operation, depth + 1)?;
            }
        }
        RequestOperation::Authenticate { token } => {
            writer.u8(15);
            writer.raw(token);
        }
        RequestOperation::RuntimeShutdown => writer.u8(16),
        RequestOperation::AgentBatch { operations } => {
            writer.u8(17);
            writer.count(operations.len())?;
            for operation in operations {
                encode_operation(writer, operation, depth + 1)?;
            }
        }
        RequestOperation::SearchAndRead {
            search,
            context_before,
            context_after,
            max_reads,
            max_bytes,
        } => {
            writer.u8(18);
            encode_search_request(writer, search)?;
            writer.u64(*context_before);
            writer.u64(*context_after);
            writer.usize(*max_reads)?;
            writer.usize(*max_bytes)?;
        }
        RequestOperation::BugSearch(request) => {
            writer.u8(19);
            encode_bug_search_request(writer, request)?;
        }
    }
    Ok(())
}

fn decode_operation(
    reader: &mut Reader<'_>,
    depth: usize,
) -> Result<RequestOperation, ProtocolError> {
    if depth > reader.limits.max_nesting_depth {
        return Err(invalid("operation nesting exceeds limit"));
    }
    Ok(match reader.u8()? {
        1 => RequestOperation::Hello,
        2 => RequestOperation::Capabilities,
        3 => RequestOperation::IndexScan,
        4 => RequestOperation::Search(decode_search_request(reader)?),
        5 => RequestOperation::Context {
            file_id: FileId::from_bytes(reader.id()?),
            expected_hash: ContentHash::from_bytes(reader.array()?),
            first_line: reader.u64()?,
            last_line: reader.u64()?,
        },
        6 => decode_read_operation(reader)?,
        7 => decode_edit_request(reader)?,
        8 => RequestOperation::Create {
            relative_path: reader.string(reader.limits.max_path_bytes)?,
            content: reader.bytes(reader.limits.max_request_bytes)?.to_vec(),
            mkdir_parents: reader.bool()?,
        },
        9 => RequestOperation::Delete {
            file_id: FileId::from_bytes(reader.id()?),
            expected_hash: ContentHash::from_bytes(reader.array()?),
        },
        10 => RequestOperation::Rename {
            file_id: FileId::from_bytes(reader.id()?),
            expected_hash: ContentHash::from_bytes(reader.array()?),
            destination: reader.string(reader.limits.max_path_bytes)?,
        },
        11 => decode_transaction_request(reader)?,
        12 => RequestOperation::RecoverTransactions,
        13 => decode_verify_request(reader)?,
        14 => RequestOperation::Batch {
            operations: decode_nested_operations(reader, depth)?,
        },
        15 => RequestOperation::Authenticate {
            token: reader.array()?,
        },
        16 => RequestOperation::RuntimeShutdown,
        17 => RequestOperation::AgentBatch {
            operations: decode_nested_operations(reader, depth)?,
        },
        18 => RequestOperation::SearchAndRead {
            search: decode_search_request(reader)?,
            context_before: reader.u64()?,
            context_after: reader.u64()?,
            max_reads: reader.usize()?,
            max_bytes: reader.usize()?,
        },
        19 => RequestOperation::BugSearch(decode_bug_search_request(reader)?),
        _ => {
            return Err(ProtocolError::new(
                ProtocolErrorCode::UnknownOperation,
                "unknown request operation",
                Recoverability::Replan,
            ));
        }
    })
}

fn encode_bug_search_request(
    writer: &mut Writer,
    request: &BugSearchRequest,
) -> Result<(), ProtocolError> {
    match &request.scope {
        BugSearchScope::Project => writer.u8(0),
        BugSearchScope::Directory(path) => {
            writer.u8(1);
            writer.path(path)?;
        }
    }
    writer.u8(bug_search_depth_code(request.depth));
    writer.usize(request.budget.max_files)?;
    writer.u64(request.budget.max_bytes);
    writer.usize(request.budget.max_findings)?;
    writer.u8(u8::from(request.include_low_confidence));
    writer.u8(semantic_mode_code(request.semantic_mode));
    Ok(())
}

fn decode_bug_search_request(reader: &mut Reader<'_>) -> Result<BugSearchRequest, ProtocolError> {
    let scope = match reader.u8()? {
        0 => BugSearchScope::Project,
        1 => BugSearchScope::Directory(PathBuf::from(reader.string(reader.limits.max_path_bytes)?)),
        _ => return Err(malformed("invalid bug-search scope")),
    };
    Ok(BugSearchRequest {
        scope,
        depth: bug_search_depth_from(reader.u8()?)?,
        budget: BugSearchBudget {
            max_files: reader.usize()?,
            max_bytes: reader.u64()?,
            max_findings: reader.usize()?,
        },
        include_low_confidence: reader.bool()?,
        semantic_mode: semantic_mode_from(reader.u8()?)?,
    })
}

fn decode_read_operation(reader: &mut Reader<'_>) -> Result<RequestOperation, ProtocolError> {
    let file_id = FileId::from_bytes(reader.id()?);
    let expected_hash = ContentHash::from_bytes(reader.array()?);
    let shape = match reader.u8()? {
        0 => ReadShape::Full,
        1 => ReadShape::Bytes {
            start: reader.u64()?,
            end: reader.u64()?,
        },
        2 => ReadShape::Lines {
            first: reader.u64()?,
            last: reader.u64()?,
        },
        _ => return Err(invalid("invalid read shape")),
    };
    Ok(RequestOperation::Read {
        file_id,
        expected_hash,
        shape,
    })
}

fn decode_edit_request(reader: &mut Reader<'_>) -> Result<RequestOperation, ProtocolError> {
    let count = reader.count()?;
    let mut operations = Vec::with_capacity(count);
    for _ in 0..count {
        operations.push(zx_core::EditOperation {
            file_id: FileId::from_bytes(reader.id()?),
            expected_content_hash: ContentHash::from_bytes(reader.array()?),
            start_byte: reader.u64()?,
            end_byte: reader.u64()?,
            replacement: reader.bytes(reader.limits.max_request_bytes)?.to_vec(),
            replace_file: reader.bool()?,
        });
    }
    Ok(RequestOperation::Edit { operations })
}

fn decode_transaction_request(reader: &mut Reader<'_>) -> Result<RequestOperation, ProtocolError> {
    let count = reader.count()?;
    let mut operations = Vec::with_capacity(count);
    for _ in 0..count {
        operations.push(decode_transaction_operation(reader)?);
    }
    Ok(RequestOperation::Transaction { operations })
}

fn decode_verify_request(reader: &mut Reader<'_>) -> Result<RequestOperation, ProtocolError> {
    let count = reader.count()?;
    let mut states = Vec::with_capacity(count);
    for _ in 0..count {
        states.push(decode_expected_state(reader)?);
    }
    Ok(RequestOperation::Verify { states })
}

fn decode_nested_operations(
    reader: &mut Reader<'_>,
    depth: usize,
) -> Result<Vec<RequestOperation>, ProtocolError> {
    let count = reader.count()?;
    let mut operations = Vec::with_capacity(count);
    for _ in 0..count {
        operations.push(decode_operation(reader, depth + 1)?);
    }
    Ok(operations)
}

fn encode_search_request(
    writer: &mut Writer,
    request: &SearchRequest,
) -> Result<(), ProtocolError> {
    writer.string(&request.query)?;
    writer.u8(match request.mode {
        SearchMode::Exact => 0,
        SearchMode::ExactCaseInsensitive => 1,
    });
    match &request.scope {
        SearchScope::Project => writer.u8(0),
        SearchScope::Directory(path) => {
            writer.u8(1);
            writer.path(path)?;
        }
        SearchScope::File(file_id) => {
            writer.u8(2);
            writer.id(file_id.as_bytes());
        }
        SearchScope::Files(file_ids) => {
            writer.u8(3);
            encode_ids(writer, file_ids.iter().map(FileId::as_bytes))?;
        }
        SearchScope::Blocks(block_ids) => {
            writer.u8(4);
            encode_ids(writer, block_ids.iter().map(BlockId::as_bytes))?;
        }
    }
    encode_paths(writer, &request.filters.include_paths)?;
    encode_paths(writer, &request.filters.exclude_paths)?;
    encode_ids(
        writer,
        request.filters.file_ids.iter().map(FileId::as_bytes),
    )?;
    writer.count(request.filters.file_kinds.len())?;
    for value in &request.filters.file_kinds {
        writer.u8(file_kind_code(*value));
    }
    writer.count(request.filters.languages.len())?;
    for value in &request.filters.languages {
        writer.u8(language_code(*value));
    }
    writer.u32(u32::try_from(request.limit).map_err(|_| invalid("search limit overflow"))?);
    writer.u32(u32::try_from(request.offset).map_err(|_| invalid("search offset overflow"))?);
    Ok(())
}

fn decode_search_request(reader: &mut Reader<'_>) -> Result<SearchRequest, ProtocolError> {
    let query = reader.string(1024 * 1024)?;
    let mode = match reader.u8()? {
        0 => SearchMode::Exact,
        1 => SearchMode::ExactCaseInsensitive,
        _ => return Err(invalid("invalid search mode")),
    };
    let scope = match reader.u8()? {
        0 => SearchScope::Project,
        1 => SearchScope::Directory(PathBuf::from(reader.string(reader.limits.max_path_bytes)?)),
        2 => SearchScope::File(FileId::from_bytes(reader.id()?)),
        3 => SearchScope::Files(decode_file_ids(reader)?),
        4 => SearchScope::Blocks(decode_block_ids(reader)?),
        _ => return Err(invalid("invalid search scope")),
    };
    let include_paths = decode_paths(reader)?;
    let exclude_paths = decode_paths(reader)?;
    let file_ids = decode_file_ids(reader)?;
    let file_kind_count = reader.count()?;
    let mut file_kinds = Vec::with_capacity(file_kind_count);
    for _ in 0..file_kind_count {
        file_kinds.push(file_kind_from(reader.u8()?)?);
    }
    let language_count = reader.count()?;
    let mut languages = Vec::with_capacity(language_count);
    for _ in 0..language_count {
        languages.push(language_from(reader.u8()?)?);
    }
    Ok(SearchRequest {
        query,
        mode,
        scope,
        filters: SearchFilters {
            include_paths,
            exclude_paths,
            file_ids,
            file_kinds,
            languages,
        },
        limit: reader.u32()? as usize,
        offset: reader.u32()? as usize,
    })
}

fn encode_edits(writer: &mut Writer, edits: &[ByteEdit]) -> Result<(), ProtocolError> {
    writer.count(edits.len())?;
    for edit in edits {
        writer.u64(edit.start_byte);
        writer.u64(edit.end_byte);
        writer.bytes(&edit.replacement)?;
    }
    Ok(())
}

fn decode_edits(reader: &mut Reader<'_>) -> Result<Vec<ByteEdit>, ProtocolError> {
    let count = reader.count()?;
    let mut edits = Vec::with_capacity(count);
    for _ in 0..count {
        edits.push(ByteEdit {
            start_byte: reader.u64()?,
            end_byte: reader.u64()?,
            replacement: reader.bytes(reader.limits.max_request_bytes)?.to_vec(),
        });
    }
    Ok(edits)
}

fn encode_transaction_operation(
    writer: &mut Writer,
    operation: &TransactionOperation,
) -> Result<(), ProtocolError> {
    match operation {
        TransactionOperation::Edit {
            file_id,
            expected_hash,
            edits,
        } => {
            writer.u8(1);
            writer.id(file_id.as_bytes());
            writer.raw(expected_hash.as_bytes());
            encode_edits(writer, edits)?;
        }
        TransactionOperation::Create {
            relative_path,
            content,
            mkdir_parents,
        } => {
            writer.u8(2);
            writer.path(relative_path)?;
            writer.bytes(content)?;
            writer.bool(*mkdir_parents);
        }
        TransactionOperation::Delete {
            file_id,
            expected_hash,
        } => {
            writer.u8(3);
            writer.id(file_id.as_bytes());
            writer.raw(expected_hash.as_bytes());
        }
        TransactionOperation::Rename {
            file_id,
            expected_hash,
            destination,
        } => {
            writer.u8(4);
            writer.id(file_id.as_bytes());
            writer.raw(expected_hash.as_bytes());
            writer.path(destination)?;
        }
    }
    Ok(())
}

fn decode_transaction_operation(
    reader: &mut Reader<'_>,
) -> Result<TransactionOperation, ProtocolError> {
    Ok(match reader.u8()? {
        1 => TransactionOperation::Edit {
            file_id: FileId::from_bytes(reader.id()?),
            expected_hash: ContentHash::from_bytes(reader.array()?),
            edits: decode_edits(reader)?,
        },
        2 => TransactionOperation::Create {
            relative_path: PathBuf::from(reader.string(reader.limits.max_path_bytes)?),
            content: reader.bytes(reader.limits.max_request_bytes)?.to_vec(),
            mkdir_parents: reader.bool()?,
        },
        3 => TransactionOperation::Delete {
            file_id: FileId::from_bytes(reader.id()?),
            expected_hash: ContentHash::from_bytes(reader.array()?),
        },
        4 => TransactionOperation::Rename {
            file_id: FileId::from_bytes(reader.id()?),
            expected_hash: ContentHash::from_bytes(reader.array()?),
            destination: PathBuf::from(reader.string(reader.limits.max_path_bytes)?),
        },
        _ => return Err(invalid("unknown transaction operation")),
    })
}

fn encode_expected_state(
    writer: &mut Writer,
    state: &ExpectedFileState,
) -> Result<(), ProtocolError> {
    encode_option_id(writer, state.file_id.as_ref().map(FileId::as_bytes));
    writer.path(&state.relative_path)?;
    encode_option_hash(writer, state.content_hash.as_ref());
    encode_option_u64(writer, state.size);
    encode_option_u8(writer, state.encoding.map(encoding_code));
    encode_option_u8(writer, state.line_ending.map(line_ending_code));
    Ok(())
}

fn decode_expected_state(reader: &mut Reader<'_>) -> Result<ExpectedFileState, ProtocolError> {
    let file_id = decode_option_id(reader)?.map(FileId::from_bytes);
    let relative_path = PathBuf::from(reader.string(reader.limits.max_path_bytes)?);
    let content_hash = decode_option_hash(reader)?;
    let size = decode_option_u64(reader)?;
    let encoding = decode_option_u8(reader)?.map(encoding_from).transpose()?;
    let line_ending = decode_option_u8(reader)?
        .map(line_ending_from)
        .transpose()?;
    Ok(ExpectedFileState {
        file_id,
        relative_path,
        content_hash,
        size,
        encoding,
        line_ending,
    })
}

fn encode_response_payload(
    response: &ProtocolResponse,
    limits: ProtocolLimits,
) -> Result<Vec<u8>, ProtocolError> {
    if response.version != PROTOCOL_VERSION {
        return Err(ProtocolError::new(
            ProtocolErrorCode::InvalidProtocolVersion,
            "cannot encode unsupported response version",
            Recoverability::Replan,
        ));
    }
    let mut writer = Writer::new(limits);
    writer.id(response.request_id.as_bytes());
    match &response.outcome {
        ResponseOutcome::Success(result) => {
            writer.u8(0);
            encode_result(&mut writer, result, 0)?;
        }
        ResponseOutcome::Failure(error) => {
            writer.u8(1);
            encode_error(&mut writer, error)?;
        }
    }
    if writer.overflowed || writer.bytes.len() > limits.max_response_bytes {
        return Err(response_too_large());
    }
    Ok(writer.bytes)
}

fn decode_response_payload(
    version: ProtocolVersion,
    payload: &[u8],
    limits: ProtocolLimits,
) -> Result<ProtocolResponse, ProtocolError> {
    let mut reader = Reader::new(payload, limits);
    let request_id = RequestId::from_bytes(reader.id()?);
    let outcome = match reader.u8()? {
        0 => ResponseOutcome::Success(decode_result(&mut reader, 0)?),
        1 => ResponseOutcome::Failure(decode_error(&mut reader)?),
        _ => return Err(malformed("invalid response outcome")),
    };
    reader.finish()?;
    Ok(ProtocolResponse {
        version,
        request_id,
        outcome,
    })
}

fn encode_result(
    writer: &mut Writer,
    result: &ResponseResult,
    depth: usize,
) -> Result<(), ProtocolError> {
    if depth > writer.limits.max_nesting_depth {
        return Err(response_too_large());
    }
    match result {
        ResponseResult::Hello(value) => {
            writer.u8(1);
            encode_capabilities(writer, value)?;
        }
        ResponseResult::Capabilities(value) => {
            writer.u8(2);
            encode_capabilities(writer, value)?;
        }
        ResponseResult::Ack => writer.u8(3),
        ResponseResult::Index(value) => {
            writer.u8(4);
            writer.u64(value.generation);
            writer.usize(value.files)?;
            writer.usize(value.changed)?;

            writer.result_count(value.entries.len())?;

            for entry in &value.entries {
                writer.id(entry.file_id.as_bytes());
                writer.path(&entry.relative_path)?;
                writer.raw(entry.content_hash.as_bytes());
                writer.u64(entry.size);
                writer.u64(entry.lines);
            }

            writer.u8(u8::from(value.entries_truncated));
        }
        ResponseResult::Search(value) => {
            writer.u8(5);
            encode_search_response(writer, value)?;
        }
        ResponseResult::Read(value) => {
            writer.u8(6);
            encode_read_result(writer, value)?;
        }
        ResponseResult::Edit(value) => encode_edit_result(writer, value)?,
        ResponseResult::Mutation(value) => encode_mutation_result(writer, value)?,
        ResponseResult::Transaction(value) => encode_transaction_result(writer, value)?,
        ResponseResult::Recovery(values) => encode_recovery_results(writer, values)?,
        ResponseResult::Verification(value) => encode_verification_result(writer, value)?,
        ResponseResult::Batch(values) => {
            writer.u8(12);
            writer.count(values.len())?;
            for value in values {
                encode_result(writer, value, depth + 1)?;
            }
        }
        ResponseResult::AgentBatch(values) => encode_agent_batch_result(writer, values, depth)?,
        ResponseResult::SearchAndRead(value) => encode_search_and_read_result(writer, value)?,
        ResponseResult::BugSearch(value) => encode_bug_search_report(writer, value)?,
    }
    Ok(())
}

fn encode_edit_result(
    writer: &mut Writer,
    value: &EditProtocolResult,
) -> Result<(), ProtocolError> {
    writer.u8(7);
    writer.id(value.file_id.as_bytes());
    writer.path(&value.relative_path)?;
    writer.raw(value.previous_hash.as_bytes());
    writer.raw(value.content_hash.as_bytes());
    writer.usize(value.edits_applied)?;
    writer.u64(value.index_generation);
    Ok(())
}

fn encode_mutation_result(
    writer: &mut Writer,
    value: &MutationProtocolResult,
) -> Result<(), ProtocolError> {
    writer.u8(8);
    encode_option_path(writer, value.relative_path.as_deref())?;
    encode_option_hash(writer, value.content_hash.as_ref());
    writer.u64(value.index_generation);
    Ok(())
}

fn encode_transaction_result(
    writer: &mut Writer,
    value: &TransactionProtocolResult,
) -> Result<(), ProtocolError> {
    writer.u8(9);
    writer.id(value.transaction_id.as_bytes());
    writer.u8(transaction_state_code(value.state));
    writer.u8(verification_state_code(value.verification_state));
    writer.usize(value.operations)?;
    writer.usize(value.files_verified)?;
    Ok(())
}

fn encode_recovery_results(
    writer: &mut Writer,
    values: &[RecoveryReport],
) -> Result<(), ProtocolError> {
    writer.u8(10);
    writer.count(values.len())?;
    for value in values {
        writer.id(value.transaction_id.as_bytes());
        writer.u8(transaction_state_code(value.state));
    }
    Ok(())
}

fn encode_verification_result(
    writer: &mut Writer,
    value: &VerificationReport,
) -> Result<(), ProtocolError> {
    writer.u8(11);
    writer.usize(value.files_verified)?;
    writer.u64(value.bytes_read);
    writer.u64(value.index_generation);
    Ok(())
}

fn encode_agent_batch_result(
    writer: &mut Writer,
    values: &[BatchItemOutcome],
    depth: usize,
) -> Result<(), ProtocolError> {
    writer.u8(13);
    writer.count(values.len())?;
    for value in values {
        match value {
            BatchItemOutcome::Success(result) => {
                writer.u8(0);
                encode_result(writer, result, depth + 1)?;
            }
            BatchItemOutcome::Failure(error) => {
                writer.u8(1);
                encode_error(writer, error)?;
            }
        }
    }
    Ok(())
}

fn encode_search_and_read_result(
    writer: &mut Writer,
    value: &SearchAndReadResult,
) -> Result<(), ProtocolError> {
    writer.u8(14);
    encode_search_response(writer, &value.search)?;
    writer.count(value.reads.len())?;
    for read in &value.reads {
        encode_read_result(writer, read)?;
    }
    writer.u8(u8::from(value.truncated));
    writer.u8(u8::from(value.next_offset.is_some()));
    if let Some(next_offset) = value.next_offset {
        writer.usize(next_offset)?;
    }
    Ok(())
}

fn decode_result(reader: &mut Reader<'_>, depth: usize) -> Result<ResponseResult, ProtocolError> {
    if depth > reader.limits.max_nesting_depth {
        return Err(response_too_large());
    }
    Ok(match reader.u8()? {
        1 => ResponseResult::Hello(decode_capabilities(reader)?),
        2 => ResponseResult::Capabilities(decode_capabilities(reader)?),
        3 => ResponseResult::Ack,
        4 => ResponseResult::Index(decode_index_result(reader)?),
        5 => ResponseResult::Search(decode_search_response(reader)?),
        6 => ResponseResult::Read(decode_read_result(reader)?),
        7 => ResponseResult::Edit(EditProtocolResult {
            file_id: FileId::from_bytes(reader.id()?),
            relative_path: PathBuf::from(reader.string(reader.limits.max_path_bytes)?),
            previous_hash: ContentHash::from_bytes(reader.array()?),
            content_hash: ContentHash::from_bytes(reader.array()?),
            edits_applied: reader.usize()?,
            index_generation: reader.u64()?,
        }),
        8 => ResponseResult::Mutation(MutationProtocolResult {
            relative_path: decode_option_path(reader)?,
            content_hash: decode_option_hash(reader)?,
            index_generation: reader.u64()?,
        }),
        9 => ResponseResult::Transaction(TransactionProtocolResult {
            transaction_id: TransactionId::from_bytes(reader.id()?),
            state: transaction_state_from(reader.u8()?)?,
            verification_state: verification_state_from(reader.u8()?)?,
            operations: reader.usize()?,
            files_verified: reader.usize()?,
        }),
        10 => ResponseResult::Recovery(decode_recovery_reports(reader)?),
        11 => ResponseResult::Verification(VerificationReport {
            files_verified: reader.usize()?,
            bytes_read: reader.u64()?,
            index_generation: reader.u64()?,
        }),
        12 => ResponseResult::Batch(decode_batch_results(reader, depth)?),
        13 => ResponseResult::AgentBatch(decode_agent_batch_results(reader, depth)?),
        14 => ResponseResult::SearchAndRead(decode_search_and_read_result(reader)?),
        15 => ResponseResult::BugSearch(Box::new(decode_bug_search_report(reader)?)),
        _ => return Err(malformed("unknown response result")),
    })
}

fn decode_index_result(reader: &mut Reader<'_>) -> Result<IndexResult, ProtocolError> {
    let generation = reader.u64()?;
    let files = reader.usize()?;
    let changed = reader.usize()?;
    let count = reader.result_count()?;
    let mut entries = Vec::with_capacity(count);

    for _ in 0..count {
        entries.push(IndexFileEntry {
            file_id: FileId::from_bytes(reader.id()?),
            relative_path: PathBuf::from(reader.string(reader.limits.max_path_bytes)?),
            content_hash: ContentHash::from_bytes(reader.array()?),
            size: reader.u64()?,
            lines: reader.u64()?,
        });
    }

    let entries_truncated = reader.bool()?;

    Ok(IndexResult {
        generation,
        files,
        changed,
        entries,
        entries_truncated,
    })
}

fn decode_recovery_reports(reader: &mut Reader<'_>) -> Result<Vec<RecoveryReport>, ProtocolError> {
    let count = reader.count()?;
    let mut values = Vec::with_capacity(count);

    for _ in 0..count {
        values.push(RecoveryReport {
            transaction_id: TransactionId::from_bytes(reader.id()?),
            state: transaction_state_from(reader.u8()?)?,
        });
    }

    Ok(values)
}

fn decode_batch_results(
    reader: &mut Reader<'_>,
    depth: usize,
) -> Result<Vec<ResponseResult>, ProtocolError> {
    let count = reader.count()?;
    let mut values = Vec::with_capacity(count);

    for _ in 0..count {
        values.push(decode_result(reader, depth + 1)?);
    }

    Ok(values)
}

fn decode_agent_batch_results(
    reader: &mut Reader<'_>,
    depth: usize,
) -> Result<Vec<BatchItemOutcome>, ProtocolError> {
    let count = reader.count()?;
    let mut values = Vec::with_capacity(count);

    for _ in 0..count {
        values.push(match reader.u8()? {
            0 => BatchItemOutcome::Success(decode_result(reader, depth + 1)?),
            1 => BatchItemOutcome::Failure(decode_error(reader)?),
            _ => return Err(malformed("invalid agent batch item outcome")),
        });
    }

    Ok(values)
}

fn decode_search_and_read_result(
    reader: &mut Reader<'_>,
) -> Result<SearchAndReadResult, ProtocolError> {
    let search = decode_search_response(reader)?;
    let count = reader.count()?;
    let mut reads = Vec::with_capacity(count);

    for _ in 0..count {
        reads.push(decode_read_result(reader)?);
    }

    let truncated = reader.bool()?;
    let next_offset = if reader.bool()? {
        Some(reader.usize()?)
    } else {
        None
    };

    Ok(SearchAndReadResult {
        search,
        reads,
        truncated,
        next_offset,
    })
}

fn encode_bug_search_report(
    writer: &mut Writer,
    report: &BugSearchReport,
) -> Result<(), ProtocolError> {
    writer.u8(15);
    writer.u64(report.generation);
    writer.u8(bug_search_depth_code(report.depth));
    writer.u8(analysis_completeness_code(report.completeness));
    encode_program_graph_summary(writer, report.graph)?;
    encode_bug_search_coverage(writer, &report.coverage)?;
    writer.result_count(report.findings.len())?;
    for finding in &report.findings {
        encode_bug_finding(writer, finding)?;
    }
    writer.count(report.unexplored.len())?;
    for area in &report.unexplored {
        encode_unexplored_area(writer, area)?;
    }
    writer.u8(u8::from(report.truncated));
    Ok(())
}

fn decode_bug_search_report(reader: &mut Reader<'_>) -> Result<BugSearchReport, ProtocolError> {
    let generation = reader.u64()?;
    let depth = bug_search_depth_from(reader.u8()?)?;
    let completeness = analysis_completeness_from(reader.u8()?)?;
    let graph = decode_program_graph_summary(reader)?;
    let coverage = decode_bug_search_coverage(reader)?;
    let count = reader.result_count()?;
    let mut findings = Vec::with_capacity(count);
    for _ in 0..count {
        findings.push(decode_bug_finding(reader)?);
    }
    let count = reader.count()?;
    let mut unexplored = Vec::with_capacity(count);
    for _ in 0..count {
        unexplored.push(decode_unexplored_area(reader)?);
    }
    Ok(BugSearchReport {
        generation,
        depth,
        graph,
        coverage,
        findings,
        unexplored,
        truncated: reader.bool()?,
        completeness,
    })
}

fn encode_program_graph_summary(
    writer: &mut Writer,
    graph: ProgramGraphSummary,
) -> Result<(), ProtocolError> {
    writer.u64(graph.generation);
    writer.usize(graph.file_nodes)?;
    writer.usize(graph.fact_nodes)?;
    writer.usize(graph.relation_edges)
}

fn decode_program_graph_summary(
    reader: &mut Reader<'_>,
) -> Result<ProgramGraphSummary, ProtocolError> {
    Ok(ProgramGraphSummary {
        generation: reader.u64()?,
        file_nodes: reader.usize()?,
        fact_nodes: reader.usize()?,
        relation_edges: reader.usize()?,
    })
}

fn encode_bug_search_coverage(
    writer: &mut Writer,
    coverage: &BugSearchCoverage,
) -> Result<(), ProtocolError> {
    writer.usize(coverage.candidate_files)?;
    writer.usize(coverage.scanned_files)?;
    writer.usize(coverage.skipped_binary)?;
    writer.usize(coverage.unsupported_encoding)?;
    writer.u64(coverage.source_bytes);
    writer.usize(coverage.unique_detectors)?;
    writer.usize(coverage.rules_evaluated)?;
    writer.usize(coverage.findings_emitted)?;
    writer.usize(coverage.semantic_files)?;
    writer.usize(coverage.compiler_assisted_files)?;
    writer.usize(coverage.compiler_frontend_failures)?;
    writer.usize(coverage.semantic_cache_hits)?;
    writer.usize(coverage.semantic_cache_misses)?;
    writer.usize(coverage.semantic_memory_hits)?;
    writer.usize(coverage.semantic_persistent_hits)?;
    writer.usize(coverage.semantic_cache_stale)?;
    writer.usize(coverage.semantic_cache_corrupt)?;
    writer.usize(coverage.semantic_cache_persist_failures)?;
    writer.usize(coverage.semantic_units_invalidated)?;
    writer.usize(coverage.semantic_units_reused)?;
    writer.usize(coverage.semantic_units_reanalyzed)?;
    writer.usize(coverage.semantic_workspace_units_total)?;
    writer.usize(coverage.semantic_functions)?;
    writer.usize(coverage.semantic_operations)?;
    writer.usize(coverage.cfg_edges)?;
    writer.usize(coverage.dataflow_nodes)?;
    writer.usize(coverage.dataflow_edges)?;
    writer.usize(coverage.resolved_calls)?;
    writer.usize(coverage.ambiguous_calls)?;
    writer.usize(coverage.unresolved_calls)?;
    writer.usize(coverage.alias_points_to_sets)?;
    writer.usize(coverage.alias_must_pairs)?;
    writer.usize(coverage.alias_strong_updates)?;
    writer.usize(coverage.alias_weak_updates)?;
    writer.usize(coverage.alias_truncated)?;
    writer.usize(coverage.abstract_iterations)?;
    writer.usize(coverage.taint_sources)?;
    writer.usize(coverage.taint_sinks)?;
    writer.usize(coverage.taint_paths_explored)?;
    writer.usize(coverage.taint_paths_found)?;
    writer.usize(coverage.taint_alias_hops)?;
    writer.usize(coverage.taint_sanitizer_suppressions)?;
    writer.usize(coverage.taint_uncertain_edges)?;
    writer.usize(coverage.semantic_paths_generated)?;
    writer.usize(coverage.semantic_paths_truncated)?;
    writer.usize(coverage.smt_queries)?;
    writer.usize(coverage.smt_sat)?;
    writer.usize(coverage.smt_unsat)?;
    writer.usize(coverage.smt_unknown)?;
    writer.usize(coverage.smt_timeout)?;
    writer.usize(coverage.smt_unsupported)?;
    writer.usize(coverage.smt_unavailable)?;
    writer.usize(coverage.paths_pruned_unsat)?;
    writer.usize(coverage.findings_feasible)?;
    writer.usize(coverage.findings_unknown)?;
    writer.u64(coverage.solver_time_ms);
    writer.u64(coverage.query_bytes);
    writer.usize(coverage.concurrency_findings)?;
    writer.usize(coverage.concurrency_happens_before_facts)?;
    writer.usize(coverage.concurrency_lock_edges)?;
    writer.usize(coverage.concurrency_spawn_sites)?;
    writer.usize(coverage.concurrency_await_sites)?;
    writer.usize(coverage.concurrency_join_sites)?;
    writer.usize(coverage.concurrency_channel_ops)?;
    writer.usize(coverage.concurrency_atomic_ops)?;
    writer.usize(coverage.concurrency_race_candidates)?;
    writer.usize(coverage.external_solver_available)?;
    writer.usize(coverage.binary_files_analyzed)?;
    writer.usize(coverage.binary_functions)?;
    writer.usize(coverage.binary_instructions)?;
    writer.usize(coverage.firmware_profiles)?;
    writer.usize(coverage.sca_packages)?;
    writer.usize(coverage.sca_advisory_matches)?;
    writer.usize(coverage.sca_reachable_advisories)?;
    writer.usize(coverage.sca_not_proven_reachable)?;
    writer.usize(coverage.sca_unknown_reachability)?;
    writer.usize(coverage.proof_backends_available)?;
    writer.usize(coverage.compiler_unavailable_files)?;
    writer.usize(coverage.compiler_diagnostic_findings)?;
    writer.usize(coverage.compiler_diagnostics_dropped)?;
    writer.usize(coverage.division_by_literal_zero_sites)?;
    writer.usize(coverage.division_by_const_zero_sites)?;
    writer.usize(coverage.self_comparison_sites)?;
    writer.usize(coverage.unreachable_statement_sites)?;
    Ok(())
}

fn decode_bug_search_coverage(reader: &mut Reader<'_>) -> Result<BugSearchCoverage, ProtocolError> {
    Ok(BugSearchCoverage {
        candidate_files: reader.usize()?,
        scanned_files: reader.usize()?,
        skipped_binary: reader.usize()?,
        unsupported_encoding: reader.usize()?,
        source_bytes: reader.u64()?,
        unique_detectors: reader.usize()?,
        rules_evaluated: reader.usize()?,
        findings_emitted: reader.usize()?,
        semantic_files: reader.usize()?,
        compiler_assisted_files: reader.usize()?,
        compiler_frontend_failures: reader.usize()?,
        semantic_cache_hits: reader.usize()?,
        semantic_cache_misses: reader.usize()?,
        semantic_memory_hits: reader.usize()?,
        semantic_persistent_hits: reader.usize()?,
        semantic_cache_stale: reader.usize()?,
        semantic_cache_corrupt: reader.usize()?,
        semantic_cache_persist_failures: reader.usize()?,
        semantic_units_invalidated: reader.usize()?,
        semantic_units_reused: reader.usize()?,
        semantic_units_reanalyzed: reader.usize()?,
        semantic_workspace_units_total: reader.usize()?,
        semantic_functions: reader.usize()?,
        semantic_operations: reader.usize()?,
        cfg_edges: reader.usize()?,
        dataflow_nodes: reader.usize()?,
        dataflow_edges: reader.usize()?,
        resolved_calls: reader.usize()?,
        ambiguous_calls: reader.usize()?,
        unresolved_calls: reader.usize()?,
        alias_points_to_sets: reader.usize()?,
        alias_must_pairs: reader.usize()?,
        alias_strong_updates: reader.usize()?,
        alias_weak_updates: reader.usize()?,
        alias_truncated: reader.usize()?,
        abstract_iterations: reader.usize()?,
        taint_sources: reader.usize()?,
        taint_sinks: reader.usize()?,
        taint_paths_explored: reader.usize()?,
        taint_paths_found: reader.usize()?,
        taint_alias_hops: reader.usize()?,
        taint_sanitizer_suppressions: reader.usize()?,
        taint_uncertain_edges: reader.usize()?,
        semantic_paths_generated: reader.usize()?,
        semantic_paths_truncated: reader.usize()?,
        smt_queries: reader.usize()?,
        smt_sat: reader.usize()?,
        smt_unsat: reader.usize()?,
        smt_unknown: reader.usize()?,
        smt_timeout: reader.usize()?,
        smt_unsupported: reader.usize()?,
        smt_unavailable: reader.usize()?,
        paths_pruned_unsat: reader.usize()?,
        findings_feasible: reader.usize()?,
        findings_unknown: reader.usize()?,
        solver_time_ms: reader.u64()?,
        query_bytes: reader.u64()?,
        concurrency_findings: reader.usize()?,
        concurrency_happens_before_facts: reader.usize()?,
        concurrency_lock_edges: reader.usize()?,
        concurrency_spawn_sites: reader.usize()?,
        concurrency_await_sites: reader.usize()?,
        concurrency_join_sites: reader.usize()?,
        concurrency_channel_ops: reader.usize()?,
        concurrency_atomic_ops: reader.usize()?,
        concurrency_race_candidates: reader.usize()?,
        external_solver_available: reader.usize()?,
        binary_files_analyzed: reader.usize()?,
        binary_functions: reader.usize()?,
        binary_instructions: reader.usize()?,
        firmware_profiles: reader.usize()?,
        sca_packages: reader.usize()?,
        sca_advisory_matches: reader.usize()?,
        sca_reachable_advisories: reader.usize()?,
        sca_not_proven_reachable: reader.usize()?,
        sca_unknown_reachability: reader.usize()?,
        proof_backends_available: reader.usize()?,
        compiler_unavailable_files: reader.usize()?,
        compiler_diagnostic_findings: reader.usize()?,
        compiler_diagnostics_dropped: reader.usize()?,
        division_by_literal_zero_sites: reader.usize()?,
        division_by_const_zero_sites: reader.usize()?,
        self_comparison_sites: reader.usize()?,
        unreachable_statement_sites: reader.usize()?,
    })
}

fn encode_bug_finding(writer: &mut Writer, finding: &BugFinding) -> Result<(), ProtocolError> {
    writer.string(&finding.id)?;
    writer.string(&finding.rule)?;
    writer.u8(bug_class_code(finding.class));
    writer.u8(finding_status_code(finding.status));
    writer.u8(finding_severity_code(finding.severity));
    writer.u8(finding_confidence_code(finding.confidence));
    writer.u8(proof_tier_code(finding.proof_tier));
    writer.string(&finding.summary)?;
    writer.string(&finding.invariant)?;
    writer.count(finding.evidence.len())?;
    for site in &finding.evidence {
        encode_evidence_site(writer, site)?;
    }
    writer.u8(u8::from(finding.analysis.is_some()));
    if let Some(analysis) = finding.analysis.as_ref() {
        encode_optional_string(writer, analysis.taint_cwe.as_deref())?;
        encode_optional_string(writer, analysis.taint_source_model.as_deref())?;
        encode_optional_string(writer, analysis.taint_sink_model.as_deref())?;
        encode_string_vec(writer, &analysis.call_path)?;
        encode_string_vec(writer, &analysis.dataflow_path)?;
        writer.usize(analysis.alias_hops)?;
        encode_string_vec(writer, &analysis.alias_evidence)?;
        encode_string_vec(writer, &analysis.sanitizers)?;
        encode_string_vec(writer, &analysis.branch_constraints)?;
        writer.string(&analysis.path_status)?;
        writer.u8(u8::from(analysis.solver_status.is_some()));
        if let Some(status) = analysis.solver_status.as_ref() {
            writer.string(status)?;
        }
        encode_string_vec(writer, &analysis.proof_references)?;
        encode_string_vec(writer, &analysis.unresolved_edges)?;
        writer.u8(u8::from(analysis.complete));
        writer.u8(u8::from(analysis.ambiguous));
        writer.u8(u8::from(analysis.unresolved));
        writer.u8(u8::from(analysis.truncated));
        encode_string_vec(writer, &analysis.uncertainty)?;
    }
    Ok(())
}

fn decode_bug_finding(reader: &mut Reader<'_>) -> Result<BugFinding, ProtocolError> {
    let id = reader.string(reader.limits.max_identifier_bytes)?;
    let rule = reader.string(1024)?;
    let class = bug_class_from(reader.u8()?)?;
    let status = finding_status_from(reader.u8()?)?;
    let severity = finding_severity_from(reader.u8()?)?;
    let confidence = finding_confidence_from(reader.u8()?)?;
    let proof_tier = proof_tier_from(reader.u8()?)?;
    let summary = reader.string(1024)?;
    let invariant = reader.string(1024)?;
    let count = reader.count()?;
    let mut evidence = Vec::with_capacity(count);
    for _ in 0..count {
        evidence.push(decode_evidence_site(reader)?);
    }
    let analysis = if reader.bool()? {
        let taint_cwe = decode_optional_string(reader, 1024)?;
        let taint_source_model = decode_optional_string(reader, 4096)?;
        let taint_sink_model = decode_optional_string(reader, 4096)?;
        let call_path = decode_string_vec(reader)?;
        let dataflow_path = decode_string_vec(reader)?;
        let alias_hops = reader.usize()?;
        let alias_evidence = decode_string_vec(reader)?;
        let sanitizers = decode_string_vec(reader)?;
        let branch_constraints = decode_string_vec(reader)?;
        let path_status = reader.string(1024)?;
        let solver_status = if reader.bool()? {
            Some(reader.string(1024)?)
        } else {
            None
        };
        let proof_references = decode_string_vec(reader)?;
        let unresolved_edges = decode_string_vec(reader)?;
        let complete = reader.bool()?;
        let ambiguous = reader.bool()?;
        let unresolved = reader.bool()?;
        let truncated = reader.bool()?;
        let uncertainty = decode_string_vec(reader)?;
        Some(FindingAnalysisEvidence {
            taint_cwe,
            taint_source_model,
            taint_sink_model,
            call_path,
            dataflow_path,
            alias_hops,
            alias_evidence,
            sanitizers,
            branch_constraints,
            path_status,
            solver_status,
            proof_references,
            unresolved_edges,
            complete,
            ambiguous,
            unresolved,
            truncated,
            uncertainty,
        })
    } else {
        None
    };
    Ok(BugFinding {
        id,
        rule,
        class,
        status,
        severity,
        confidence,
        proof_tier,
        summary,
        invariant,
        evidence,
        analysis,
    })
}

fn encode_optional_string(writer: &mut Writer, value: Option<&str>) -> Result<(), ProtocolError> {
    writer.u8(u8::from(value.is_some()));
    if let Some(value) = value {
        writer.string(value)?;
    }
    Ok(())
}

fn decode_optional_string(
    reader: &mut Reader<'_>,
    max_bytes: usize,
) -> Result<Option<String>, ProtocolError> {
    if reader.bool()? {
        Ok(Some(reader.string(max_bytes)?))
    } else {
        Ok(None)
    }
}

fn encode_string_vec(writer: &mut Writer, values: &[String]) -> Result<(), ProtocolError> {
    writer.count(values.len())?;
    for value in values {
        writer.string(value)?;
    }
    Ok(())
}

fn decode_string_vec(reader: &mut Reader<'_>) -> Result<Vec<String>, ProtocolError> {
    let count = reader.count()?;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(reader.string(4096)?);
    }
    Ok(values)
}

fn encode_evidence_site(writer: &mut Writer, site: &EvidenceSite) -> Result<(), ProtocolError> {
    writer.id(site.file_id.as_bytes());
    writer.path(&site.relative_path)?;
    writer.raw(site.content_hash.as_bytes());
    writer.u64(site.start_byte);
    writer.u64(site.end_byte);
    writer.u64(site.line);
    Ok(())
}

fn decode_evidence_site(reader: &mut Reader<'_>) -> Result<EvidenceSite, ProtocolError> {
    Ok(EvidenceSite {
        file_id: FileId::from_bytes(reader.id()?),
        relative_path: PathBuf::from(reader.string(reader.limits.max_path_bytes)?),
        content_hash: ContentHash::from_bytes(reader.array()?),
        start_byte: reader.u64()?,
        end_byte: reader.u64()?,
        line: reader.u64()?,
    })
}

fn encode_unexplored_area(writer: &mut Writer, area: &UnexploredArea) -> Result<(), ProtocolError> {
    writer.u8(unexplored_kind_code(area.kind));
    writer.usize(area.count)?;
    writer.string(&area.detail)
}

fn decode_unexplored_area(reader: &mut Reader<'_>) -> Result<UnexploredArea, ProtocolError> {
    Ok(UnexploredArea {
        kind: unexplored_kind_from(reader.u8()?)?,
        count: reader.usize()?,
        detail: reader.string(2048)?,
    })
}

const fn bug_search_depth_code(value: BugSearchDepth) -> u8 {
    match value {
        BugSearchDepth::Fast => 0,
        BugSearchDepth::Deep => 1,
        BugSearchDepth::Exhaustive => 2,
    }
}

fn bug_search_depth_from(value: u8) -> Result<BugSearchDepth, ProtocolError> {
    match value {
        0 => Ok(BugSearchDepth::Fast),
        1 => Ok(BugSearchDepth::Deep),
        2 => Ok(BugSearchDepth::Exhaustive),
        _ => Err(malformed("invalid bug-search depth")),
    }
}

const fn analysis_completeness_code(value: AnalysisCompleteness) -> u8 {
    match value {
        AnalysisCompleteness::CompleteWithFindings => 0,
        AnalysisCompleteness::CompleteWithoutFindings => 1,
        AnalysisCompleteness::Partial => 2,
        AnalysisCompleteness::FailedComponents => 3,
    }
}

fn analysis_completeness_from(value: u8) -> Result<AnalysisCompleteness, ProtocolError> {
    match value {
        0 => Ok(AnalysisCompleteness::CompleteWithFindings),
        1 => Ok(AnalysisCompleteness::CompleteWithoutFindings),
        2 => Ok(AnalysisCompleteness::Partial),
        3 => Ok(AnalysisCompleteness::FailedComponents),
        _ => Err(malformed("invalid analysis completeness")),
    }
}

const fn semantic_mode_code(value: SemanticMode) -> u8 {
    match value {
        SemanticMode::StaticSafe => 0,
        SemanticMode::CompilerAssisted => 1,
    }
}

fn semantic_mode_from(value: u8) -> Result<SemanticMode, ProtocolError> {
    match value {
        0 => Ok(SemanticMode::StaticSafe),
        1 => Ok(SemanticMode::CompilerAssisted),
        _ => Err(malformed("invalid semantic mode")),
    }
}

const fn proof_tier_code(value: ProofTier) -> u8 {
    match value {
        ProofTier::Observation => 0,
        ProofTier::SemanticPath => 1,
        ProofTier::Feasible => 2,
        ProofTier::Reproduced => 3,
        ProofTier::Counterexample => 4,
        ProofTier::Proven => 5,
    }
}

fn proof_tier_from(value: u8) -> Result<ProofTier, ProtocolError> {
    match value {
        0 => Ok(ProofTier::Observation),
        1 => Ok(ProofTier::SemanticPath),
        2 => Ok(ProofTier::Feasible),
        3 => Ok(ProofTier::Reproduced),
        4 => Ok(ProofTier::Counterexample),
        5 => Ok(ProofTier::Proven),
        _ => Err(malformed("invalid proof tier")),
    }
}

const fn bug_class_code(value: BugClass) -> u8 {
    match value {
        BugClass::VerificationBlindSpot => 0,
        BugClass::IncompleteBehavior => 1,
        BugClass::UnsafeInvariantGap => 2,
        BugClass::SilentFailureDiscard => 3,
        BugClass::CrossFileContractDrift => 4,
        BugClass::SuppressedFailure => 5,
        BugClass::SecurityTaintedFlow => 6,
        BugClass::ConcurrencyRisk => 7,
        BugClass::VulnerableDependency => 8,
        BugClass::BinaryRisk => 9,
        BugClass::CompilerDiagnostic => 10,
    }
}

fn bug_class_from(value: u8) -> Result<BugClass, ProtocolError> {
    match value {
        0 => Ok(BugClass::VerificationBlindSpot),
        1 => Ok(BugClass::IncompleteBehavior),
        2 => Ok(BugClass::UnsafeInvariantGap),
        3 => Ok(BugClass::SilentFailureDiscard),
        4 => Ok(BugClass::CrossFileContractDrift),
        5 => Ok(BugClass::SuppressedFailure),
        6 => Ok(BugClass::SecurityTaintedFlow),
        7 => Ok(BugClass::ConcurrencyRisk),
        8 => Ok(BugClass::VulnerableDependency),
        9 => Ok(BugClass::BinaryRisk),
        10 => Ok(BugClass::CompilerDiagnostic),
        _ => Err(malformed("invalid bug class")),
    }
}

const fn finding_status_code(value: FindingStatus) -> u8 {
    match value {
        FindingStatus::Proven => 0,
        FindingStatus::Reproducible => 1,
        FindingStatus::High => 2,
        FindingStatus::Hypothesis => 3,
    }
}

fn finding_status_from(value: u8) -> Result<FindingStatus, ProtocolError> {
    match value {
        0 => Ok(FindingStatus::Proven),
        1 => Ok(FindingStatus::Reproducible),
        2 => Ok(FindingStatus::High),
        3 => Ok(FindingStatus::Hypothesis),
        _ => Err(malformed("invalid finding status")),
    }
}

const fn finding_severity_code(value: FindingSeverity) -> u8 {
    match value {
        FindingSeverity::Critical => 0,
        FindingSeverity::High => 1,
        FindingSeverity::Medium => 2,
        FindingSeverity::Low => 3,
        FindingSeverity::Info => 4,
    }
}

fn finding_severity_from(value: u8) -> Result<FindingSeverity, ProtocolError> {
    match value {
        0 => Ok(FindingSeverity::Critical),
        1 => Ok(FindingSeverity::High),
        2 => Ok(FindingSeverity::Medium),
        3 => Ok(FindingSeverity::Low),
        4 => Ok(FindingSeverity::Info),
        _ => Err(malformed("invalid finding severity")),
    }
}

const fn finding_confidence_code(value: FindingConfidence) -> u8 {
    match value {
        FindingConfidence::Certain => 0,
        FindingConfidence::High => 1,
        FindingConfidence::Medium => 2,
        FindingConfidence::Low => 3,
    }
}

fn finding_confidence_from(value: u8) -> Result<FindingConfidence, ProtocolError> {
    match value {
        0 => Ok(FindingConfidence::Certain),
        1 => Ok(FindingConfidence::High),
        2 => Ok(FindingConfidence::Medium),
        3 => Ok(FindingConfidence::Low),
        _ => Err(malformed("invalid finding confidence")),
    }
}

const fn unexplored_kind_code(value: UnexploredKind) -> u8 {
    match value {
        UnexploredKind::FileBudget => 0,
        UnexploredKind::ByteBudget => 1,
        UnexploredKind::UnsupportedEncoding => 2,
        UnexploredKind::AdvancedSymbolic => 3,
        UnexploredKind::AdvancedConcurrency => 4,
        UnexploredKind::DynamicProof => 5,
        UnexploredKind::WebResearch => 6,
        UnexploredKind::FindingBudget => 7,
        UnexploredKind::GraphBudget => 8,
        UnexploredKind::SemanticFrontend => 9,
        UnexploredKind::CrossScopeDependencies => 10,
        UnexploredKind::DeepLocalAnalysis => 11,
        UnexploredKind::CrossFileContracts => 12,
    }
}

fn unexplored_kind_from(value: u8) -> Result<UnexploredKind, ProtocolError> {
    match value {
        0 => Ok(UnexploredKind::FileBudget),
        1 => Ok(UnexploredKind::ByteBudget),
        2 => Ok(UnexploredKind::UnsupportedEncoding),
        3 => Ok(UnexploredKind::AdvancedSymbolic),
        4 => Ok(UnexploredKind::AdvancedConcurrency),
        5 => Ok(UnexploredKind::DynamicProof),
        6 => Ok(UnexploredKind::WebResearch),
        7 => Ok(UnexploredKind::FindingBudget),
        8 => Ok(UnexploredKind::GraphBudget),
        9 => Ok(UnexploredKind::SemanticFrontend),
        10 => Ok(UnexploredKind::CrossScopeDependencies),
        11 => Ok(UnexploredKind::DeepLocalAnalysis),
        12 => Ok(UnexploredKind::CrossFileContracts),
        _ => Err(malformed("invalid unexplored-area kind")),
    }
}

fn encode_read_result(writer: &mut Writer, value: &ReadResult) -> Result<(), ProtocolError> {
    writer.id(value.file_id.as_bytes());
    writer.path(&value.relative_path)?;
    writer.raw(value.content_hash.as_bytes());
    writer.u8(encoding_code(value.encoding));
    writer.u8(line_ending_code(value.line_ending));
    writer.u64(value.start);
    writer.u64(value.end);
    writer.bytes(&value.bytes)
}

fn decode_read_result(reader: &mut Reader<'_>) -> Result<ReadResult, ProtocolError> {
    Ok(ReadResult {
        file_id: FileId::from_bytes(reader.id()?),
        relative_path: PathBuf::from(reader.string(reader.limits.max_path_bytes)?),
        content_hash: ContentHash::from_bytes(reader.array()?),
        encoding: encoding_from(reader.u8()?)?,
        line_ending: line_ending_from(reader.u8()?)?,
        start: reader.u64()?,
        end: reader.u64()?,
        bytes: reader.bytes(reader.limits.max_response_bytes)?.to_vec(),
    })
}

fn encode_capabilities(
    writer: &mut Writer,
    value: &CapabilitiesResult,
) -> Result<(), ProtocolError> {
    writer.bytes(&value.operations)?;
    writer.usize(value.limits.max_request_bytes)?;
    writer.usize(value.limits.max_response_bytes)?;
    writer.usize(value.limits.max_frame_payload_bytes)?;
    writer.usize(value.limits.max_operations)?;
    writer.usize(value.limits.max_result_items)?;
    writer.usize(value.limits.max_nesting_depth)?;
    writer.usize(value.limits.max_identifier_bytes)?;
    writer.usize(value.limits.max_path_bytes)?;
    writer.usize(value.limits.max_context_bytes)?;
    writer.u8(u8::from(value.chunked_responses));
    Ok(())
}

fn decode_capabilities(reader: &mut Reader<'_>) -> Result<CapabilitiesResult, ProtocolError> {
    let operations = reader.bytes(256)?.to_vec();
    Ok(CapabilitiesResult {
        operations,
        limits: ProtocolLimits {
            max_request_bytes: reader.usize()?,
            max_response_bytes: reader.usize()?,
            max_frame_payload_bytes: reader.usize()?,
            max_operations: reader.usize()?,
            max_result_items: reader.usize()?,
            max_nesting_depth: reader.usize()?,
            max_identifier_bytes: reader.usize()?,
            max_path_bytes: reader.usize()?,
            max_context_bytes: reader.usize()?,
        },
        chunked_responses: reader.u8()? == 1,
    })
}

fn encode_search_response(
    writer: &mut Writer,
    response: &SearchResponse,
) -> Result<(), ProtocolError> {
    writer.result_count(response.matches.len())?;
    for found in &response.matches {
        writer.id(found.file_id.as_bytes());
        writer.path(&found.relative_path)?;
        writer.u64(found.start_byte);
        writer.u64(found.end_byte);
        writer.u64(found.start_line);
        writer.u64(found.start_column);
        writer.u64(found.end_line);
        writer.u64(found.end_column);
        writer.raw(found.content_hash.as_bytes());
        writer.raw(found.matched_text_hash.as_bytes());
        encode_option_id(writer, found.block_id.as_ref().map(BlockId::as_bytes));
    }
    writer.result_count(response.skipped.len())?;
    for skipped in &response.skipped {
        writer.id(skipped.file_id.as_bytes());
        writer.path(&skipped.relative_path)?;
        writer.u8(match skipped.reason {
            SearchSkipReason::Binary => 0,
            SearchSkipReason::UnsupportedEncoding => 1,
        });
    }
    writer.u8(u8::from(response.has_more));
    writer.u64(response.index_generation);
    writer.usize(response.statistics.candidate_files)?;
    writer.usize(response.statistics.files_opened)?;
    writer.usize(response.statistics.skipped_files)?;
    writer.u64(response.statistics.source_bytes_read);
    writer.usize(response.statistics.files_pruned)?;
    Ok(())
}

fn decode_search_response(reader: &mut Reader<'_>) -> Result<SearchResponse, ProtocolError> {
    let match_count = reader.result_count()?;
    let mut matches = Vec::with_capacity(match_count);
    for _ in 0..match_count {
        matches.push(SearchMatch {
            file_id: FileId::from_bytes(reader.id()?),
            relative_path: PathBuf::from(reader.string(reader.limits.max_path_bytes)?),
            start_byte: reader.u64()?,
            end_byte: reader.u64()?,
            start_line: reader.u64()?,
            start_column: reader.u64()?,
            end_line: reader.u64()?,
            end_column: reader.u64()?,
            content_hash: ContentHash::from_bytes(reader.array()?),
            matched_text_hash: ContentHash::from_bytes(reader.array()?),
            block_id: decode_option_id(reader)?.map(BlockId::from_bytes),
        });
    }
    let skip_count = reader.result_count()?;
    let mut skipped = Vec::with_capacity(skip_count);
    for _ in 0..skip_count {
        skipped.push(SearchSkip {
            file_id: FileId::from_bytes(reader.id()?),
            relative_path: PathBuf::from(reader.string(reader.limits.max_path_bytes)?),
            reason: match reader.u8()? {
                0 => SearchSkipReason::Binary,
                1 => SearchSkipReason::UnsupportedEncoding,
                _ => return Err(malformed("invalid search skip reason")),
            },
        });
    }
    Ok(SearchResponse {
        matches,
        skipped,
        has_more: reader.bool()?,
        index_generation: reader.u64()?,
        statistics: SearchStatistics {
            candidate_files: reader.usize()?,
            files_opened: reader.usize()?,
            skipped_files: reader.usize()?,
            source_bytes_read: reader.u64()?,
            files_pruned: reader.usize()?,
        },
    })
}

fn encode_error(writer: &mut Writer, error: &ProtocolError) -> Result<(), ProtocolError> {
    writer.u8(protocol_error_code(error.code));
    encode_option_u8(writer, error.engine_code.map(error_code));
    writer.u8(recoverability_code(error.recoverability));
    writer.string(&error.message)
}

fn decode_error(reader: &mut Reader<'_>) -> Result<ProtocolError, ProtocolError> {
    Ok(ProtocolError {
        code: protocol_error_from(reader.u8()?)?,
        engine_code: decode_option_u8(reader)?.map(error_from).transpose()?,
        recoverability: recoverability_from(reader.u8()?)?,
        message: reader.string(512)?,
    })
}

fn encode_paths(writer: &mut Writer, values: &[PathBuf]) -> Result<(), ProtocolError> {
    writer.count(values.len())?;
    for value in values {
        writer.path(value)?;
    }
    Ok(())
}

fn decode_paths(reader: &mut Reader<'_>) -> Result<Vec<PathBuf>, ProtocolError> {
    let count = reader.count()?;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(PathBuf::from(reader.string(reader.limits.max_path_bytes)?));
    }
    Ok(values)
}

fn encode_ids<'a>(
    writer: &mut Writer,
    values: impl Iterator<Item = &'a [u8; 16]>,
) -> Result<(), ProtocolError> {
    let values = values.collect::<Vec<_>>();
    writer.count(values.len())?;
    for value in values {
        writer.id(value);
    }
    Ok(())
}

fn decode_file_ids(reader: &mut Reader<'_>) -> Result<Vec<FileId>, ProtocolError> {
    let count = reader.count()?;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(FileId::from_bytes(reader.id()?));
    }
    Ok(values)
}

fn decode_block_ids(reader: &mut Reader<'_>) -> Result<Vec<BlockId>, ProtocolError> {
    let count = reader.count()?;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(BlockId::from_bytes(reader.id()?));
    }
    Ok(values)
}

fn encode_option_path(writer: &mut Writer, value: Option<&Path>) -> Result<(), ProtocolError> {
    if let Some(value) = value {
        writer.u8(1);
        writer.path(value)
    } else {
        writer.u8(0);
        Ok(())
    }
}

fn decode_option_path(reader: &mut Reader<'_>) -> Result<Option<PathBuf>, ProtocolError> {
    Ok(if reader.bool()? {
        Some(PathBuf::from(reader.string(reader.limits.max_path_bytes)?))
    } else {
        None
    })
}

fn encode_option_id(writer: &mut Writer, value: Option<&[u8; 16]>) {
    if let Some(value) = value {
        writer.u8(1);
        writer.id(value);
    } else {
        writer.u8(0);
    }
}

fn decode_option_id(reader: &mut Reader<'_>) -> Result<Option<[u8; 16]>, ProtocolError> {
    Ok(if reader.bool()? {
        Some(reader.id()?)
    } else {
        None
    })
}

fn encode_option_hash(writer: &mut Writer, value: Option<&ContentHash>) {
    if let Some(value) = value {
        writer.u8(1);
        writer.raw(value.as_bytes());
    } else {
        writer.u8(0);
    }
}

fn decode_option_hash(reader: &mut Reader<'_>) -> Result<Option<ContentHash>, ProtocolError> {
    Ok(if reader.bool()? {
        Some(ContentHash::from_bytes(reader.array()?))
    } else {
        None
    })
}

fn encode_option_u64(writer: &mut Writer, value: Option<u64>) {
    if let Some(value) = value {
        writer.u8(1);
        writer.u64(value);
    } else {
        writer.u8(0);
    }
}

fn decode_option_u64(reader: &mut Reader<'_>) -> Result<Option<u64>, ProtocolError> {
    Ok(if reader.bool()? {
        Some(reader.u64()?)
    } else {
        None
    })
}

fn encode_option_u8(writer: &mut Writer, value: Option<u8>) {
    if let Some(value) = value {
        writer.u8(1);
        writer.u8(value);
    } else {
        writer.u8(0);
    }
}

fn decode_option_u8(reader: &mut Reader<'_>) -> Result<Option<u8>, ProtocolError> {
    Ok(if reader.bool()? {
        Some(reader.u8()?)
    } else {
        None
    })
}

#[derive(Debug)]
struct Writer {
    bytes: Vec<u8>,
    limits: ProtocolLimits,
    overflowed: bool,
}

impl Writer {
    const fn new(limits: ProtocolLimits) -> Self {
        Self {
            bytes: Vec::new(),
            limits,
            overflowed: false,
        }
    }
    fn raw(&mut self, bytes: &[u8]) {
        let maximum = self
            .limits
            .max_request_bytes
            .max(self.limits.max_response_bytes);
        if self.bytes.len().saturating_add(bytes.len()) > maximum {
            self.overflowed = true;
            return;
        }
        self.bytes.extend_from_slice(bytes);
    }
    fn u8(&mut self, value: u8) {
        self.raw(&[value]);
    }
    fn bool(&mut self, value: bool) {
        self.u8(u8::from(value));
    }
    fn u32(&mut self, value: u32) {
        self.raw(&value.to_le_bytes());
    }
    fn u64(&mut self, value: u64) {
        self.raw(&value.to_le_bytes());
    }
    fn usize(&mut self, value: usize) -> Result<(), ProtocolError> {
        self.u32(u32::try_from(value).map_err(|_| response_too_large())?);
        Ok(())
    }
    fn count(&mut self, count: usize) -> Result<(), ProtocolError> {
        if count > self.limits.max_operations {
            return Err(invalid("collection exceeds operation limit"));
        }
        self.usize(count)
    }
    fn result_count(&mut self, count: usize) -> Result<(), ProtocolError> {
        if count > self.limits.max_result_items {
            return Err(response_too_large());
        }
        self.usize(count)
    }
    fn id(&mut self, value: &[u8; 16]) {
        self.raw(value);
    }
    fn bytes(&mut self, value: &[u8]) -> Result<(), ProtocolError> {
        self.usize(value.len())?;
        self.raw(value);
        Ok(())
    }
    fn string(&mut self, value: &str) -> Result<(), ProtocolError> {
        if value.len() > self.limits.max_request_bytes {
            return Err(request_too_large());
        }
        self.bytes(value.as_bytes())
    }
    fn path(&mut self, value: &Path) -> Result<(), ProtocolError> {
        let value = value.to_str().ok_or_else(|| {
            ProtocolError::new(
                ProtocolErrorCode::InvalidArguments,
                "protocol paths must be lossless UTF-8",
                Recoverability::Replan,
            )
        })?;
        if value.len() > self.limits.max_path_bytes {
            return Err(invalid("path exceeds protocol limit"));
        }
        self.string(value)
    }
}

#[derive(Debug)]
struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
    limits: ProtocolLimits,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8], limits: ProtocolLimits) -> Self {
        Self {
            bytes,
            position: 0,
            limits,
        }
    }
    fn take(&mut self, count: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .position
            .checked_add(count)
            .ok_or_else(|| malformed("field length overflow"))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| malformed("truncated field"))?;
        self.position = end;
        Ok(value)
    }
    fn remaining(&mut self) -> &'a [u8] {
        let value = &self.bytes[self.position..];
        self.position = self.bytes.len();
        value
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], ProtocolError> {
        self.take(N)?
            .try_into()
            .map_err(|_| malformed("invalid fixed field"))
    }
    fn id(&mut self) -> Result<[u8; 16], ProtocolError> {
        self.array()
    }
    fn u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> Result<bool, ProtocolError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(malformed("invalid boolean")),
        }
    }
    fn u32(&mut self) -> Result<u32, ProtocolError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, ProtocolError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn usize(&mut self) -> Result<usize, ProtocolError> {
        Ok(self.u32()? as usize)
    }
    fn count(&mut self) -> Result<usize, ProtocolError> {
        let count = self.usize()?;
        if count > self.limits.max_operations {
            return Err(invalid("collection exceeds operation limit"));
        }
        Ok(count)
    }
    fn result_count(&mut self) -> Result<usize, ProtocolError> {
        let count = self.usize()?;
        if count > self.limits.max_result_items {
            return Err(response_too_large());
        }
        Ok(count)
    }
    fn bytes(&mut self, maximum: usize) -> Result<&'a [u8], ProtocolError> {
        let count = self.usize()?;
        if count > maximum {
            return Err(request_too_large());
        }
        self.take(count)
    }
    fn string(&mut self, maximum: usize) -> Result<String, ProtocolError> {
        let value = self.bytes(maximum)?;
        std::str::from_utf8(value)
            .map(str::to_owned)
            .map_err(|_| malformed("invalid UTF-8 string"))
    }
    fn finish(&self) -> Result<(), ProtocolError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(malformed("unexpected trailing fields"))
        }
    }
}

fn protocol_error_code(value: ProtocolErrorCode) -> u8 {
    value as u8
}
fn protocol_error_from(value: u8) -> Result<ProtocolErrorCode, ProtocolError> {
    Ok(match value {
        0 => ProtocolErrorCode::InvalidProtocolVersion,
        1 => ProtocolErrorCode::MalformedRequest,
        2 => ProtocolErrorCode::UnknownOperation,
        3 => ProtocolErrorCode::InvalidArguments,
        4 => ProtocolErrorCode::RequestTooLarge,
        5 => ProtocolErrorCode::ResponseTooLarge,
        6 => ProtocolErrorCode::InvalidIdentifier,
        7 => ProtocolErrorCode::StaleIndex,
        8 => ProtocolErrorCode::StaleFile,
        9 => ProtocolErrorCode::EditConflict,
        10 => ProtocolErrorCode::TransactionFailure,
        11 => ProtocolErrorCode::VerificationFailure,
        12 => ProtocolErrorCode::FilesystemSecurityFailure,
        13 => ProtocolErrorCode::UnsupportedOperation,
        14 => ProtocolErrorCode::InternalEngineFailure,
        _ => return Err(malformed("invalid protocol error code")),
    })
}

fn error_code(value: ErrorCode) -> u8 {
    value as u8
}
fn error_from(value: u8) -> Result<ErrorCode, ProtocolError> {
    const VALUES: &[ErrorCode] = &[
        ErrorCode::InvalidInput,
        ErrorCode::TargetNotFound,
        ErrorCode::AmbiguousTarget,
        ErrorCode::StaleVersion,
        ErrorCode::HashMismatch,
        ErrorCode::Conflict,
        ErrorCode::PathOutsideWorkspace,
        ErrorCode::SymlinkEscape,
        ErrorCode::ReparsePointEscape,
        ErrorCode::PathRaceDetected,
        ErrorCode::FileDisappeared,
        ErrorCode::InvalidPath,
        ErrorCode::InvalidOperation,
        ErrorCode::TransactionFailed,
        ErrorCode::TransactionConflict,
        ErrorCode::TransactionInvalid,
        ErrorCode::TransactionStateInvalid,
        ErrorCode::TransactionAlreadyCommitted,
        ErrorCode::TransactionNotFound,
        ErrorCode::RecoveryRequired,
        ErrorCode::RecoveryConflict,
        ErrorCode::RecoveryJournalCorrupt,
        ErrorCode::RecoveryJournalIncomplete,
        ErrorCode::RollbackFailed,
        ErrorCode::IndexInconsistent,
        ErrorCode::StagingFailed,
        ErrorCode::CommitFailed,
        ErrorCode::VerificationFailed,
        ErrorCode::IndexStale,
        ErrorCode::IndexCorrupted,
        ErrorCode::PermissionDenied,
        ErrorCode::BinaryFile,
        ErrorCode::InvalidRange,
        ErrorCode::OverlappingEdits,
        ErrorCode::DuplicateEdit,
        ErrorCode::UnsupportedEncoding,
        ErrorCode::HardLinkAmbiguous,
        ErrorCode::WriteFailed,
        ErrorCode::IndexUpdateFailed,
        ErrorCode::DestinationExists,
        ErrorCode::InvalidConfiguration,
        ErrorCode::NotImplemented,
        ErrorCode::Internal,
        ErrorCode::Io,
    ];
    VALUES
        .get(value as usize)
        .copied()
        .ok_or_else(|| malformed("invalid engine error code"))
}

fn recoverability_code(value: Recoverability) -> u8 {
    value as u8
}
fn recoverability_from(value: u8) -> Result<Recoverability, ProtocolError> {
    Ok(match value {
        0 => Recoverability::Retry,
        1 => Recoverability::Refresh,
        2 => Recoverability::Replan,
        3 => Recoverability::Repair,
        4 => Recoverability::Denied,
        5 => Recoverability::Fatal,
        _ => return Err(malformed("invalid recoverability")),
    })
}

fn encoding_code(value: EncodingKind) -> u8 {
    value as u8
}
fn encoding_from(value: u8) -> Result<EncodingKind, ProtocolError> {
    Ok(match value {
        0 => EncodingKind::Utf8,
        1 => EncodingKind::Utf8Bom,
        2 => EncodingKind::Utf16Le,
        3 => EncodingKind::Utf16Be,
        4 => EncodingKind::Unknown,
        _ => return Err(malformed("invalid encoding")),
    })
}
fn line_ending_code(value: LineEnding) -> u8 {
    value as u8
}
fn line_ending_from(value: u8) -> Result<LineEnding, ProtocolError> {
    Ok(match value {
        0 => LineEnding::None,
        1 => LineEnding::Lf,
        2 => LineEnding::CrLf,
        3 => LineEnding::Cr,
        4 => LineEnding::Mixed,
        5 => LineEnding::Unknown,
        _ => return Err(malformed("invalid line ending")),
    })
}
fn file_kind_code(value: FileKind) -> u8 {
    value as u8
}
fn file_kind_from(value: u8) -> Result<FileKind, ProtocolError> {
    Ok(match value {
        0 => FileKind::Regular,
        1 => FileKind::Text,
        2 => FileKind::Binary,
        3 => FileKind::Directory,
        4 => FileKind::Symlink,
        5 => FileKind::Special,
        _ => return Err(malformed("invalid file kind")),
    })
}
fn language_code(value: LanguageKind) -> u8 {
    value as u8
}
fn language_from(value: u8) -> Result<LanguageKind, ProtocolError> {
    Ok(match value {
        0 => LanguageKind::Generic,
        1 => LanguageKind::Rust,
        2 => LanguageKind::TypeScript,
        3 => LanguageKind::JavaScript,
        4 => LanguageKind::Python,
        5 => LanguageKind::CSharp,
        6 => LanguageKind::Cpp,
        7 => LanguageKind::Unknown,
        8 => LanguageKind::C,
        9 => LanguageKind::Go,
        10 => LanguageKind::Java,
        11 => LanguageKind::Kotlin,
        12 => LanguageKind::Swift,
        13 => LanguageKind::ObjectiveC,
        14 => LanguageKind::Php,
        15 => LanguageKind::Ruby,
        16 => LanguageKind::Dart,
        17 => LanguageKind::Scala,
        18 => LanguageKind::Lua,
        19 => LanguageKind::Perl,
        20 => LanguageKind::R,
        21 => LanguageKind::Julia,
        22 => LanguageKind::Shell,
        23 => LanguageKind::PowerShell,
        24 => LanguageKind::Batch,
        25 => LanguageKind::Sql,
        26 => LanguageKind::Html,
        27 => LanguageKind::Css,
        28 => LanguageKind::Json,
        29 => LanguageKind::Yaml,
        30 => LanguageKind::Toml,
        31 => LanguageKind::Xml,
        32 => LanguageKind::Hcl,
        33 => LanguageKind::Dockerfile,
        34 => LanguageKind::Make,
        35 => LanguageKind::CMake,
        36 => LanguageKind::Starlark,
        37 => LanguageKind::Solidity,
        38 => LanguageKind::Vyper,
        39 => LanguageKind::Move,
        40 => LanguageKind::Cobol,
        41 => LanguageKind::Fortran,
        42 => LanguageKind::Ada,
        43 => LanguageKind::Pascal,
        44 => LanguageKind::VisualBasic,
        45 => LanguageKind::Vba,
        46 => LanguageKind::Erlang,
        47 => LanguageKind::Elixir,
        48 => LanguageKind::Haskell,
        49 => LanguageKind::Ocaml,
        50 => LanguageKind::FSharp,
        51 => LanguageKind::Clojure,
        52 => LanguageKind::Groovy,
        53 => LanguageKind::Abap,
        54 => LanguageKind::Apex,
        55 => LanguageKind::Assembly,
        56 => LanguageKind::LlvmIr,
        57 => LanguageKind::WebAssembly,
        58 => LanguageKind::Ebpf,
        59 => LanguageKind::JvmBytecode,
        60 => LanguageKind::Cil,
        61 => LanguageKind::Firmware,
        _ => return Err(malformed("invalid language")),
    })
}
fn transaction_state_code(value: TransactionState) -> u8 {
    value as u8
}
fn transaction_state_from(value: u8) -> Result<TransactionState, ProtocolError> {
    Ok(match value {
        0 => TransactionState::Created,
        1 => TransactionState::Validated,
        2 => TransactionState::Prepared,
        3 => TransactionState::Committing,
        4 => TransactionState::Committed,
        5 => TransactionState::Verifying,
        6 => TransactionState::Verified,
        7 => TransactionState::Failed,
        8 => TransactionState::RolledBack,
        9 => TransactionState::RecoveryRequired,
        _ => return Err(malformed("invalid transaction state")),
    })
}
fn verification_state_code(value: VerificationState) -> u8 {
    value as u8
}
fn verification_state_from(value: u8) -> Result<VerificationState, ProtocolError> {
    Ok(match value {
        0 => VerificationState::NotRun,
        1 => VerificationState::Passed,
        2 => VerificationState::Failed,
        3 => VerificationState::Skipped,
        _ => return Err(malformed("invalid verification state")),
    })
}

fn malformed(message: &str) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorCode::MalformedRequest,
        message,
        Recoverability::Replan,
    )
}
fn invalid(message: &str) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorCode::InvalidArguments,
        message,
        Recoverability::Replan,
    )
}
fn request_too_large() -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorCode::RequestTooLarge,
        "request exceeds protocol limit",
        Recoverability::Replan,
    )
}
fn response_too_large() -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorCode::ResponseTooLarge,
        "response exceeds protocol limit",
        Recoverability::Replan,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_frame_has_canonical_header_and_round_trips() {
        let limits = ProtocolLimits::default();
        let request = ProtocolRequest {
            version: PROTOCOL_VERSION,
            request_id: RequestId::from_bytes([7; 16]),
            operation: RequestOperation::Hello,
        };
        let first = encode_request(&request, limits).unwrap();
        let second = encode_request(&request, limits).unwrap();
        assert_eq!(first, second);
        assert_eq!(&first[..4], MAGIC);
        assert_eq!(first[8], KIND_REQUEST);
        assert_eq!(
            FrameDecoder::new(limits).push(&first).unwrap(),
            vec![DecodedFrame::Request(request)]
        );
    }

    #[test]
    fn bounded_writer_stops_before_aggregate_growth() {
        let limits = ProtocolLimits {
            max_request_bytes: 8,
            max_response_bytes: 16,
            ..ProtocolLimits::default()
        };
        let mut writer = Writer::new(limits);
        writer.raw(&[1; 12]);
        writer.raw(&[2; 12]);
        assert!(writer.overflowed);
        assert_eq!(writer.bytes, vec![1; 12]);
    }
}
