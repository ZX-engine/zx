//! Compact, bounded, transport-neutral protocol for explicit ZX operations.

mod codec;
mod dispatch;
mod error;
mod request;
mod response;

pub use codec::{
    DecodedFrame, FrameDecoder, ResponseAssembler, encode_request, encode_response_frames,
};
pub use dispatch::ProtocolDispatcher;
pub use error::{ProtocolError, ProtocolErrorCode};
pub use request::{
    PROTOCOL_VERSION, ProtocolLimits, ProtocolRequest, ProtocolVersion, ReadShape, RequestOperation,
};
pub use response::{
    BatchItemOutcome, CapabilitiesResult, EditProtocolResult, IndexFileEntry, IndexResult,
    MutationProtocolResult, ProtocolResponse, ReadResult, ResponseOutcome, ResponseResult,
    SearchAndReadResult, TransactionProtocolResult,
};
pub use zx_analysis::{
    AnalysisCompleteness, BugClass, BugFinding, BugSearchBudget, BugSearchCoverage, BugSearchDepth,
    BugSearchReport, BugSearchRequest, BugSearchScope, EvidenceSite, FindingAnalysisEvidence,
    FindingConfidence, FindingSeverity, FindingStatus, ProgramGraphSummary, ProofTier,
    SemanticMode, UnexploredArea, UnexploredKind,
};
