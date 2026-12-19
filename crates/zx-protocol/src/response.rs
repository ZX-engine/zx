use crate::{ProtocolError, ProtocolLimits, ProtocolVersion};
use std::path::PathBuf;
use zx_analysis::BugSearchReport;
use zx_core::{RecoveryReport, SearchResponse, VerificationReport};
use zx_types::{
    ContentHash, EncodingKind, FileId, LineEnding, RequestId, TransactionId, TransactionState,
    VerificationState,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilitiesResult {
    pub operations: Vec<u8>,
    pub limits: ProtocolLimits,
    pub chunked_responses: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexFileEntry {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub content_hash: ContentHash,
    pub size: u64,
    pub lines: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexResult {
    pub generation: u64,
    pub files: usize,
    pub changed: usize,
    pub entries: Vec<IndexFileEntry>,
    pub entries_truncated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadResult {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub content_hash: ContentHash,
    pub encoding: EncodingKind,
    pub line_ending: LineEnding,
    pub start: u64,
    pub end: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EditProtocolResult {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub previous_hash: ContentHash,
    pub content_hash: ContentHash,
    pub edits_applied: usize,
    pub index_generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MutationProtocolResult {
    pub relative_path: Option<PathBuf>,
    pub content_hash: Option<ContentHash>,
    pub index_generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransactionProtocolResult {
    pub transaction_id: TransactionId,
    pub state: TransactionState,
    pub verification_state: VerificationState,
    pub operations: usize,
    pub files_verified: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BatchItemOutcome {
    Success(ResponseResult),
    Failure(ProtocolError),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchAndReadResult {
    pub search: SearchResponse,
    pub reads: Vec<ReadResult>,
    pub truncated: bool,
    pub next_offset: Option<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResponseResult {
    Hello(CapabilitiesResult),
    Capabilities(CapabilitiesResult),
    Ack,
    Index(IndexResult),
    Search(SearchResponse),
    Read(ReadResult),
    Edit(EditProtocolResult),
    Mutation(MutationProtocolResult),
    Transaction(TransactionProtocolResult),
    Recovery(Vec<RecoveryReport>),
    Verification(VerificationReport),
    Batch(Vec<ResponseResult>),
    AgentBatch(Vec<BatchItemOutcome>),
    SearchAndRead(SearchAndReadResult),
    BugSearch(Box<BugSearchReport>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResponseOutcome {
    Success(ResponseResult),
    Failure(ProtocolError),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolResponse {
    pub version: ProtocolVersion,
    pub request_id: RequestId,
    pub outcome: ResponseOutcome,
}
