use zx_analysis::BugSearchRequest;
use zx_core::{EditOperation, ExpectedFileState, SearchRequest, TransactionOperation};
use zx_types::{ContentHash, FileId, RequestId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

pub const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion {
    major: 2,
    minor: 13,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolLimits {
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    pub max_frame_payload_bytes: usize,
    pub max_operations: usize,
    pub max_result_items: usize,
    pub max_nesting_depth: usize,
    pub max_identifier_bytes: usize,
    pub max_path_bytes: usize,
    pub max_context_bytes: usize,
}

impl Default for ProtocolLimits {
    fn default() -> Self {
        Self {
            max_request_bytes: 8 * 1024 * 1024,
            max_response_bytes: 16 * 1024 * 1024,
            max_frame_payload_bytes: 256 * 1024,
            max_operations: 256,
            max_result_items: 10_000,
            max_nesting_depth: 4,
            max_identifier_bytes: 64,
            max_path_bytes: 4 * 1024,
            max_context_bytes: 4 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadShape {
    Full,
    Bytes { start: u64, end: u64 },
    Lines { first: u64, last: u64 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestOperation {
    Hello,
    Capabilities,
    IndexScan,
    Search(SearchRequest),
    Context {
        file_id: FileId,
        expected_hash: ContentHash,
        first_line: u64,
        last_line: u64,
    },
    Read {
        file_id: FileId,
        expected_hash: ContentHash,
        shape: ReadShape,
    },
    Edit {
        operations: Vec<EditOperation>,
    },
    Create {
        relative_path: String,
        content: Vec<u8>,
        mkdir_parents: bool,
    },
    Delete {
        file_id: FileId,
        expected_hash: ContentHash,
    },
    Rename {
        file_id: FileId,
        expected_hash: ContentHash,
        destination: String,
    },
    Transaction {
        operations: Vec<TransactionOperation>,
    },
    RecoverTransactions,
    Verify {
        states: Vec<ExpectedFileState>,
    },
    Batch {
        operations: Vec<RequestOperation>,
    },
    /// Executes a bounded read-only batch while retaining one outcome per item.
    ///
    /// Unlike `Batch`, one failed item does not discard successful sibling results.
    /// This is intended for autonomous Agent fan-out such as `read_many`.
    AgentBatch {
        operations: Vec<RequestOperation>,
    },
    /// Performs one exact search followed by bounded context reads for the top matches.
    SearchAndRead {
        search: SearchRequest,
        context_before: u64,
        context_after: u64,
        max_reads: usize,
        max_bytes: usize,
    },
    /// Runs bounded, source-state-bound deep bug discovery without mutating source.
    BugSearch(BugSearchRequest),
    /// Authenticates one local IPC connection. The runtime consumes this
    /// operation before engine dispatch; it is never logged or forwarded.
    Authenticate {
        token: [u8; 32],
    },
    /// Requests graceful runtime shutdown after the correlated response is sent.
    RuntimeShutdown,
}

impl RequestOperation {
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::Hello
                | Self::Capabilities
                | Self::Search(_)
                | Self::Context { .. }
                | Self::Read { .. }
                | Self::Verify { .. }
                | Self::SearchAndRead { .. }
                | Self::BugSearch(_)
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolRequest {
    pub version: ProtocolVersion,
    pub request_id: RequestId,
    pub operation: RequestOperation,
}
