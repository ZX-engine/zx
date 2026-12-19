use crate::{
    BatchItemOutcome, CapabilitiesResult, EditProtocolResult, IndexFileEntry, IndexResult,
    MutationProtocolResult, PROTOCOL_VERSION, ProtocolError, ProtocolErrorCode, ProtocolLimits,
    ProtocolRequest, ProtocolResponse, ReadResult, ReadShape, RequestOperation, ResponseOutcome,
    ResponseResult, SearchAndReadResult, TransactionProtocolResult,
};
use std::{
    path::{Component, Path},
    sync::Arc,
};
use zx_analysis::BugSearchEngine;
use zx_core::{
    ByteEdit, EditEngine, EditOperation, ProjectIndex, SearchEngine, TransactionEngine,
    TransactionOperation, VerificationEngine,
};
use zx_types::{Deadline, ErrorCode, Recoverability, ZxError};

const MAX_INDEX_ENTRIES: usize = 201;

#[derive(Debug)]
pub struct ProtocolDispatcher {
    index: Arc<ProjectIndex>,
    search: SearchEngine,
    edit: EditEngine,
    transactions: TransactionEngine,
    verification: VerificationEngine,
    bug_search: BugSearchEngine,
    limits: ProtocolLimits,
}

#[derive(Debug)]
struct ReadGroup {
    file_id: zx_types::FileId,
    content_hash: zx_types::ContentHash,
    relative_path: std::path::PathBuf,
    encoding: zx_types::EncodingKind,
    line_ending: zx_types::LineEnding,
    indices: Vec<usize>,
    ranges: Vec<(u64, u64)>,
}

impl ProtocolDispatcher {
    #[must_use]
    pub fn new(index: Arc<ProjectIndex>) -> Self {
        Self::with_limits(index, ProtocolLimits::default())
    }

    #[must_use]
    pub fn with_limits(index: Arc<ProjectIndex>, limits: ProtocolLimits) -> Self {
        Self {
            search: SearchEngine::new(Arc::clone(&index)),
            edit: EditEngine::new(Arc::clone(&index)),
            transactions: TransactionEngine::new(Arc::clone(&index)),
            verification: VerificationEngine::new(Arc::clone(&index)),
            bug_search: BugSearchEngine::new(Arc::clone(&index)),
            index,
            limits,
        }
    }

    #[must_use]
    pub const fn limits(&self) -> ProtocolLimits {
        self.limits
    }

    #[must_use]
    // Dispatch consumes a decoded request as the protocol boundary's unit of work.
    #[allow(clippy::needless_pass_by_value)]
    pub fn dispatch(&self, request: ProtocolRequest) -> ProtocolResponse {
        self.dispatch_with_deadline(request, Deadline::unbounded())
    }

    /// Dispatches one request under a cooperative deadline shared by every
    /// engine loop the operation touches.
    ///
    /// The deadline is honored only at safe checkpoints (per file, per batch
    /// item, per transaction stage), so cancellation can never interrupt a
    /// filesystem mutation mid-flight. A canceled request returns a
    /// `Canceled` protocol failure; the index stays consistent, and any
    /// transaction that already started publishing is unwound through the
    /// existing journal-based rollback.
    #[must_use]
    // Dispatch consumes a decoded request as the protocol boundary's unit of work.
    #[allow(clippy::needless_pass_by_value)]
    pub fn dispatch_with_deadline(
        &self,
        request: ProtocolRequest,
        deadline: Deadline,
    ) -> ProtocolResponse {
        let request_id = request.request_id;
        let outcome = if request.version == PROTOCOL_VERSION {
            match deadline.check() {
                Ok(()) => match self.execute(&request.operation, 0, &deadline) {
                    Ok(result) => ResponseOutcome::Success(result),
                    Err(error) => ResponseOutcome::Failure(error),
                },
                Err(error) => ResponseOutcome::Failure(engine(error)),
            }
        } else {
            ResponseOutcome::Failure(ProtocolError::new(
                ProtocolErrorCode::InvalidProtocolVersion,
                "unsupported ZX protocol version",
                Recoverability::Replan,
            ))
        };
        ProtocolResponse {
            version: PROTOCOL_VERSION,
            request_id,
            outcome,
        }
    }

    // The match is the single auditable operation allow-list for the protocol.
    #[allow(clippy::too_many_lines)]
    fn execute(
        &self,
        operation: &RequestOperation,
        depth: usize,
        deadline: &Deadline,
    ) -> Result<ResponseResult, ProtocolError> {
        if depth > self.limits.max_nesting_depth {
            return Err(invalid("operation nesting exceeds protocol limit"));
        }
        match operation {
            RequestOperation::Hello => Ok(ResponseResult::Hello(self.capabilities())),
            RequestOperation::Capabilities => Ok(ResponseResult::Capabilities(self.capabilities())),
            RequestOperation::IndexScan => {
                let report = self.index.scan_with_deadline(deadline).map_err(engine)?;
                let snapshot = self.index.snapshot();

                let mut entries = snapshot
                    .files()
                    .take(MAX_INDEX_ENTRIES)
                    .map(|record| IndexFileEntry {
                        file_id: record.id,
                        relative_path: record.relative_path.clone(),
                        content_hash: record.content_hash,
                        size: record.size,
                        lines: u64::try_from(record.line_starts.len()).unwrap_or(u64::MAX),
                    })
                    .collect::<Vec<_>>();

                let entries_truncated = report.indexed_files > 200 || entries.len() > 200;

                if entries_truncated {
                    entries.truncate(200);
                }

                Ok(ResponseResult::Index(IndexResult {
                    generation: report.generation,
                    files: report.indexed_files,
                    changed: report.changes.len(),
                    entries,
                    entries_truncated,
                }))
            }
            RequestOperation::Search(request) => {
                self.refresh_index_membership(deadline)?;
                self.search
                    .search_with_deadline(request, deadline)
                    .map(ResponseResult::Search)
                    .map_err(engine)
            }
            RequestOperation::Context {
                file_id,
                expected_hash,
                first_line,
                last_line,
            } => {
                let context = self
                    .search
                    .context(*file_id, *first_line, *last_line)
                    .map_err(engine)?;
                if context.content_hash != *expected_hash {
                    return Err(stale());
                }
                if context.bytes.len() > self.limits.max_context_bytes {
                    return Err(response_too_large());
                }
                let record = self.record(*file_id, *expected_hash)?;
                Ok(ResponseResult::Read(ReadResult {
                    file_id: *file_id,
                    relative_path: context.relative_path,
                    content_hash: *expected_hash,
                    encoding: record.encoding,
                    line_ending: record.line_ending,
                    start: context.start_byte,
                    end: context.end_byte,
                    bytes: context.bytes,
                }))
            }
            RequestOperation::Read {
                file_id,
                expected_hash,
                shape,
            } => self.read(*file_id, *expected_hash, shape),
            RequestOperation::Edit { operations } => {
                if operations.is_empty() || operations.len() > self.limits.max_operations {
                    return Err(invalid("edit count is outside protocol limits"));
                }
                self.adaptive_edit(operations)
            }
            RequestOperation::Create {
                relative_path,
                content,
                mkdir_parents,
            } => {
                validate_protocol_path(relative_path)?;
                self.edit
                    .create_file(relative_path, content, *mkdir_parents)
                    .map(mutation)
                    .map_err(engine)
            }
            RequestOperation::Delete {
                file_id,
                expected_hash,
            } => self
                .edit
                .delete_file(*file_id, *expected_hash)
                .map(mutation)
                .map_err(engine),
            RequestOperation::Rename {
                file_id,
                expected_hash,
                destination,
            } => {
                validate_protocol_path(destination)?;
                self.edit
                    .rename_file(*file_id, *expected_hash, destination)
                    .map(mutation)
                    .map_err(engine)
            }
            RequestOperation::Transaction { operations } => {
                if operations.is_empty() || operations.len() > self.limits.max_operations {
                    return Err(invalid(
                        "transaction operation count is outside protocol limits",
                    ));
                }
                forbid_implicit_whole_file_transaction_edit(operations, &self.index)?;
                let mut transaction = self.transactions.create(operations.clone());
                transaction.set_deadline(deadline.clone());
                transaction.validate().map_err(engine)?;
                transaction.prepare().map_err(engine)?;
                let result = transaction.commit_and_verify().map_err(engine)?;
                Ok(ResponseResult::Transaction(TransactionProtocolResult {
                    transaction_id: result.transaction_id,
                    state: result.state,
                    verification_state: result.verification_state,
                    operations: result.operations,
                    files_verified: result
                        .verification
                        .as_ref()
                        .map_or(0, |report| report.files_verified),
                }))
            }
            RequestOperation::RecoverTransactions => self
                .transactions
                .recover_all_with_deadline(deadline)
                .map(ResponseResult::Recovery)
                .map_err(engine),
            RequestOperation::Verify { states } => {
                if states.is_empty() || states.len() > self.limits.max_operations * 2 {
                    return Err(invalid(
                        "verification state count is outside protocol limits",
                    ));
                }
                self.verification
                    .verify_with_deadline(states, deadline)
                    .map(ResponseResult::Verification)
                    .map_err(engine)
            }
            RequestOperation::Batch { operations } => {
                if operations.is_empty() || operations.len() > self.limits.max_operations {
                    return Err(invalid("batch operation count is outside protocol limits"));
                }
                if operations.iter().any(|operation| !operation.is_read_only()) {
                    return Err(ProtocolError::new(
                        ProtocolErrorCode::UnsupportedOperation,
                        "generic batches are read-only; use Edit or Transaction for mutations",
                        Recoverability::Replan,
                    ));
                }
                let mut results = Vec::with_capacity(operations.len());
                let mut remaining_read_bytes = self.limits.max_context_bytes;
                for operation in operations {
                    deadline.check().map_err(engine)?;
                    if let RequestOperation::Read {
                        file_id,
                        expected_hash,
                        shape,
                    } = operation
                    {
                        let read_bytes =
                            self.preflight_read_length(*file_id, *expected_hash, shape)?;
                        if read_bytes > remaining_read_bytes {
                            return Err(response_too_large());
                        }
                        remaining_read_bytes -= read_bytes;
                    }
                    results.push(self.execute(operation, depth + 1, deadline)?);
                }
                Ok(ResponseResult::Batch(results))
            }
            RequestOperation::AgentBatch { operations } => {
                self.agent_batch(operations, depth + 1, deadline)
            }
            RequestOperation::SearchAndRead {
                search,
                context_before,
                context_after,
                max_reads,
                max_bytes,
            } => self.search_and_read(
                search,
                *context_before,
                *context_after,
                *max_reads,
                *max_bytes,
                deadline,
            ),
            RequestOperation::BugSearch(request) => self
                .bug_search
                .search_with_deadline(request, deadline)
                .map(|report| ResponseResult::BugSearch(Box::new(report)))
                .map_err(engine),
            RequestOperation::Authenticate { .. } | RequestOperation::RuntimeShutdown => {
                Err(ProtocolError::new(
                    ProtocolErrorCode::UnsupportedOperation,
                    "runtime control operation requires a runtime transport",
                    Recoverability::Replan,
                ))
            }
        }
    }

    fn agent_batch(
        &self,
        operations: &[RequestOperation],
        depth: usize,
        deadline: &Deadline,
    ) -> Result<ResponseResult, ProtocolError> {
        if operations.is_empty() || operations.len() > self.limits.max_operations {
            return Err(invalid(
                "agent batch operation count is outside protocol limits",
            ));
        }
        if operations.iter().any(|operation| !operation.is_read_only()) {
            return Err(ProtocolError::new(
                ProtocolErrorCode::UnsupportedOperation,
                "agent batches are read-only; use Edit or Transaction for mutations",
                Recoverability::Replan,
            ));
        }
        if operations
            .iter()
            .all(|operation| matches!(operation, RequestOperation::Read { .. }))
        {
            return Ok(ResponseResult::AgentBatch(
                self.read_batch(operations, deadline),
            ));
        }

        let mut results = Vec::with_capacity(operations.len());
        let mut remaining_read_bytes = self.limits.max_context_bytes;
        for operation in operations {
            if let RequestOperation::Read {
                file_id,
                expected_hash,
                shape,
            } = operation
            {
                match self.preflight_read_length(*file_id, *expected_hash, shape) {
                    Ok(read_bytes) if read_bytes <= remaining_read_bytes => {
                        remaining_read_bytes -= read_bytes;
                    }
                    Ok(_) => {
                        results.push(BatchItemOutcome::Failure(response_too_large()));
                        continue;
                    }
                    Err(error) => {
                        results.push(BatchItemOutcome::Failure(error));
                        continue;
                    }
                }
            }
            // A canceled deadline marks this and every remaining batch item as
            // canceled instead of silently continuing to burn the budget.
            if deadline.is_canceled() {
                results.push(BatchItemOutcome::Failure(canceled_error()));
                continue;
            }
            results.push(match self.execute(operation, depth, deadline) {
                Ok(result) => BatchItemOutcome::Success(result),
                Err(error) => BatchItemOutcome::Failure(error),
            });
        }
        Ok(ResponseResult::AgentBatch(results))
    }

    fn read_batch(
        &self,
        operations: &[RequestOperation],
        deadline: &Deadline,
    ) -> Vec<BatchItemOutcome> {
        let mut outcomes = vec![None; operations.len()];
        let mut groups: Vec<ReadGroup> = Vec::new();
        let mut remaining_read_bytes = self.limits.max_context_bytes;
        let mut canceled = false;
        for (index, operation) in operations.iter().enumerate() {
            // The all-read fast path must honor the same per-item deadline
            // checkpoints as the mixed agent batch: a canceled batch reports an
            // explicit cancellation outcome for this and every remaining item
            // instead of silently reading the whole batch.
            if canceled || deadline.is_canceled() {
                canceled = true;
                outcomes[index] = Some(BatchItemOutcome::Failure(canceled_error()));
                continue;
            }
            let RequestOperation::Read {
                file_id,
                expected_hash,
                shape,
            } = operation
            else {
                outcomes[index] = Some(BatchItemOutcome::Failure(ProtocolError::new(
                    ProtocolErrorCode::InternalEngineFailure,
                    "read batch received a non-read operation",
                    Recoverability::Retry,
                )));
                continue;
            };
            let record = match self.record(*file_id, *expected_hash) {
                Ok(record) => record,
                Err(error) => {
                    outcomes[index] = Some(BatchItemOutcome::Failure(error));
                    continue;
                }
            };
            let range = match read_bounds(&record, shape) {
                Ok(range) => range,
                Err(error) => {
                    outcomes[index] = Some(BatchItemOutcome::Failure(error));
                    continue;
                }
            };
            let read_bytes = match range_length(range) {
                Ok(read_bytes) => read_bytes,
                Err(error) => {
                    outcomes[index] = Some(BatchItemOutcome::Failure(error));
                    continue;
                }
            };
            if read_bytes > remaining_read_bytes {
                outcomes[index] = Some(BatchItemOutcome::Failure(response_too_large()));
                continue;
            }
            remaining_read_bytes -= read_bytes;
            if let Some(group) = groups.iter_mut().find(|group| {
                group.file_id == *file_id
                    && group.content_hash == *expected_hash
                    && group.relative_path == record.relative_path
            }) {
                group.indices.push(index);
                group.ranges.push(range);
            } else {
                groups.push(ReadGroup {
                    file_id: *file_id,
                    content_hash: *expected_hash,
                    relative_path: record.relative_path,
                    encoding: record.encoding,
                    line_ending: record.line_ending,
                    indices: vec![index],
                    ranges: vec![range],
                });
            }
        }

        self.execute_read_groups(groups, &mut outcomes);
        outcomes
            .into_iter()
            .map(|outcome| {
                outcome.unwrap_or_else(|| {
                    BatchItemOutcome::Failure(ProtocolError::new(
                        ProtocolErrorCode::InternalEngineFailure,
                        "read batch did not produce an item outcome",
                        Recoverability::Retry,
                    ))
                })
            })
            .collect()
    }

    fn execute_read_groups(
        &self,
        groups: Vec<ReadGroup>,
        outcomes: &mut [Option<BatchItemOutcome>],
    ) {
        for group in groups {
            match self.index.read_ranges_state(
                group.file_id,
                &group.relative_path,
                group.content_hash,
                &group.ranges,
            ) {
                Ok(values) => {
                    for ((index, (start, end)), bytes) in
                        group.indices.into_iter().zip(group.ranges).zip(values)
                    {
                        outcomes[index] = Some(BatchItemOutcome::Success(ResponseResult::Read(
                            ReadResult {
                                file_id: group.file_id,
                                relative_path: group.relative_path.clone(),
                                content_hash: group.content_hash,
                                encoding: group.encoding,
                                line_ending: group.line_ending,
                                start,
                                end,
                                bytes,
                            },
                        )));
                    }
                }
                Err(error) => {
                    let error = engine(error);
                    for index in group.indices {
                        outcomes[index] = Some(BatchItemOutcome::Failure(error.clone()));
                    }
                }
            }
        }
    }

    /// Refreshes the index when externally added, deleted, or renamed files
    /// changed the workspace membership since the loaded snapshot.
    ///
    /// The probe walks directory entries without reading contents or file
    /// metadata. When membership is unchanged, no scan or publication occurs.
    fn refresh_index_membership(&self, deadline: &Deadline) -> Result<(), ProtocolError> {
        // Preserve the established contract: a missing or corrupt index is
        // reported by search itself; only a usable snapshot is refreshed.
        if !self.index.is_ready() {
            return Ok(());
        }
        if !self.index.membership_is_current().map_err(engine)? {
            self.index.scan_with_deadline(deadline).map_err(engine)?;
        }
        Ok(())
    }

    fn search_and_read(
        &self,
        request: &zx_core::SearchRequest,
        context_before: u64,
        context_after: u64,
        max_reads: usize,
        max_bytes: usize,
        deadline: &Deadline,
    ) -> Result<ResponseResult, ProtocolError> {
        self.refresh_index_membership(deadline)?;
        if max_reads == 0 || max_reads > 32 {
            return Err(invalid("search-and-read max_reads must be in 1..=32"));
        }
        if context_before > 200 || context_after > 200 {
            return Err(invalid(
                "search-and-read context must be <= 200 lines per side",
            ));
        }
        if max_bytes == 0 || max_bytes > self.limits.max_context_bytes {
            return Err(invalid(
                "search-and-read byte budget exceeds protocol limits",
            ));
        }
        let (search, contexts, contexts_truncated) = self
            .search
            .search_with_context_with_deadline(
                request,
                context_before,
                context_after,
                max_reads,
                max_bytes,
                deadline,
            )
            .map_err(engine)?;
        let mut reads = Vec::with_capacity(contexts.len());
        for context in contexts {
            let record = self.record(context.file_id, context.content_hash)?;
            reads.push(ReadResult {
                file_id: context.file_id,
                relative_path: context.relative_path,
                content_hash: context.content_hash,
                encoding: record.encoding,
                line_ending: record.line_ending,
                start: context.start_byte,
                end: context.end_byte,
                bytes: context.bytes,
            });
        }
        let next_offset = (search.has_more || contexts_truncated)
            .then_some(request.offset.saturating_add(search.matches.len()));
        Ok(ResponseResult::SearchAndRead(SearchAndReadResult {
            search,
            reads,
            truncated: contexts_truncated,
            next_offset,
        }))
    }

    fn adaptive_edit(&self, operations: &[EditOperation]) -> Result<ResponseResult, ProtocolError> {
        forbid_implicit_whole_file_replacement(operations, &self.index)?;
        let first = &operations[0];
        if operations.iter().all(|operation| {
            operation.file_id == first.file_id
                && operation.expected_content_hash == first.expected_content_hash
        }) {
            let result = self
                .edit
                .apply_edits(first.file_id, operations)
                .map_err(engine)?;
            return Ok(ResponseResult::Edit(EditProtocolResult {
                file_id: result.file_id,
                relative_path: result.relative_path,
                previous_hash: result.previous_hash,
                content_hash: result.content_hash,
                edits_applied: result.edits_applied,
                index_generation: result.index_generation,
            }));
        }

        let mut grouped: Vec<TransactionOperation> = Vec::new();
        for operation in operations {
            if let Some(TransactionOperation::Edit {
                file_id: _,
                expected_hash: _,
                edits,
            }) = grouped.iter_mut().find(|group| {
                matches!(
                    group,
                    TransactionOperation::Edit { file_id, expected_hash, .. }
                        if *file_id == operation.file_id
                            && *expected_hash == operation.expected_content_hash
                )
            }) {
                edits.push(ByteEdit {
                    start_byte: operation.start_byte,
                    end_byte: operation.end_byte,
                    replacement: operation.replacement.clone(),
                });
            } else {
                grouped.push(TransactionOperation::Edit {
                    file_id: operation.file_id,
                    expected_hash: operation.expected_content_hash,
                    edits: vec![ByteEdit {
                        start_byte: operation.start_byte,
                        end_byte: operation.end_byte,
                        replacement: operation.replacement.clone(),
                    }],
                });
            }
        }
        let mut transaction = self.transactions.create(grouped);
        transaction.validate().map_err(engine)?;
        transaction.prepare().map_err(engine)?;
        let result = transaction.commit_and_verify().map_err(engine)?;
        Ok(ResponseResult::Transaction(TransactionProtocolResult {
            transaction_id: result.transaction_id,
            state: result.state,
            verification_state: result.verification_state,
            operations: result.operations,
            files_verified: result
                .verification
                .as_ref()
                .map_or(0, |report| report.files_verified),
        }))
    }

    fn read(
        &self,
        file_id: zx_types::FileId,
        expected_hash: zx_types::ContentHash,
        shape: &ReadShape,
    ) -> Result<ResponseResult, ProtocolError> {
        let record = self.record(file_id, expected_hash)?;
        let range = read_bounds(&record, shape)?;
        if range_length(range)? > self.limits.max_context_bytes {
            return Err(response_too_large());
        }
        let (start, end, bytes) = match shape {
            ReadShape::Full => (
                0,
                record.size,
                self.index
                    .read_file_state(file_id, &record.relative_path, expected_hash)
                    .map_err(engine)?,
            ),
            ReadShape::Bytes { start, end } => (
                *start,
                *end,
                self.index
                    .read_range_state(file_id, &record.relative_path, expected_hash, *start, *end)
                    .map_err(engine)?,
            ),
            ReadShape::Lines { first, last } => {
                let context = self
                    .search
                    .context(file_id, *first, *last)
                    .map_err(engine)?;
                if context.content_hash != expected_hash {
                    return Err(stale());
                }
                (context.start_byte, context.end_byte, context.bytes)
            }
        };
        Ok(ResponseResult::Read(ReadResult {
            file_id,
            relative_path: record.relative_path,
            content_hash: expected_hash,
            encoding: record.encoding,
            line_ending: record.line_ending,
            start,
            end,
            bytes,
        }))
    }

    fn preflight_read_length(
        &self,
        file_id: zx_types::FileId,
        expected_hash: zx_types::ContentHash,
        shape: &ReadShape,
    ) -> Result<usize, ProtocolError> {
        let record = self.record(file_id, expected_hash)?;
        range_length(read_bounds(&record, shape)?)
    }

    fn record(
        &self,
        file_id: zx_types::FileId,
        expected_hash: zx_types::ContentHash,
    ) -> Result<zx_core::FileRecord, ProtocolError> {
        let snapshot = self.index.snapshot();
        let record = snapshot.file(file_id).cloned().ok_or_else(|| {
            ProtocolError::new(
                ProtocolErrorCode::InvalidIdentifier,
                "file identifier is not present in the index",
                Recoverability::Refresh,
            )
        })?;
        if record.content_hash != expected_hash {
            return Err(stale());
        }
        Ok(record)
    }

    fn capabilities(&self) -> CapabilitiesResult {
        let mut operations = (1_u8..=14).collect::<Vec<_>>();
        operations.extend([17, 18, 19]);
        CapabilitiesResult {
            operations,
            limits: self.limits,
            chunked_responses: true,
        }
    }
}

fn read_bounds(
    record: &zx_core::FileRecord,
    shape: &ReadShape,
) -> Result<(u64, u64), ProtocolError> {
    match shape {
        ReadShape::Full => Ok((0, record.size)),
        ReadShape::Bytes { start, end } => {
            if start > end || *end > record.size {
                Err(invalid("read byte range is outside file bounds"))
            } else {
                Ok((*start, *end))
            }
        }
        ReadShape::Lines { first, last } => {
            if record.line_starts.is_empty() {
                return Err(ProtocolError::from_engine(&ZxError::new(
                    ErrorCode::BinaryFile,
                    "indexed file has no text line map",
                    Recoverability::Replan,
                )));
            }
            let count = u64::try_from(record.line_starts.len())
                .map_err(|_| invalid("read line count overflow"))?;
            if *first == 0 || first > last || *last > count {
                return Err(invalid("read line range is outside file bounds"));
            }
            let first_index =
                usize::try_from(*first - 1).map_err(|_| invalid("read line range overflow"))?;
            let last_index =
                usize::try_from(*last).map_err(|_| invalid("read line range overflow"))?;
            let start = record.line_starts[first_index];
            let end = record
                .line_starts
                .get(last_index)
                .copied()
                .unwrap_or(record.size);
            Ok((start, end))
        }
    }
}

fn range_length((start, end): (u64, u64)) -> Result<usize, ProtocolError> {
    usize::try_from(end.saturating_sub(start))
        .map_err(|_| invalid("read byte range exceeds platform limits"))
}

fn mutation(result: zx_core::FileMutationResult) -> ResponseResult {
    ResponseResult::Mutation(MutationProtocolResult {
        relative_path: result.relative_path,
        content_hash: result.content_hash,
        index_generation: result.index_generation,
    })
}

// `Result::map_err` transfers ownership; the public error deliberately retains
// only bounded, structured protocol data.
#[allow(clippy::needless_pass_by_value)]
fn engine(error: ZxError) -> ProtocolError {
    ProtocolError::from_engine(&error)
}

/// Refuses any edit that would replace an entire file without explicit
/// replace-file intent.
///
/// This is the authoritative pre-write contract for every mutation entry
/// point (protocol edit, agent batch, MCP and CLI adapters): a file-span
/// reference or a full-file read is a span description, never an implicit
/// permission to destroy the file content. The failure happens before any
/// staging, so the source is byte-identical after the refusal.
fn forbid_implicit_whole_file_replacement(
    operations: &[EditOperation],
    index: &ProjectIndex,
) -> Result<(), ProtocolError> {
    let mut cached_record: Option<(zx_types::FileId, zx_core::FileRecord)> = None;
    for operation in operations {
        let size = if let Some(record) = cached_record
            .as_ref()
            .and_then(|(id, record)| (*id == operation.file_id).then_some(record))
        {
            record.size
        } else {
            let snapshot = index.snapshot();
            let Some(record) = snapshot.file(operation.file_id) else {
                // Unknown file: the normal per-operation validation path
                // reports it; nothing is overwritten here.
                continue;
            };
            let record = record.clone();
            cached_record = Some((operation.file_id, record));
            cached_record.as_ref().map_or(0, |(_, record)| record.size)
        };
        // `replace_file` is whole-file intent: a partial span carrying it would
        // silently perform a range replacement while the caller declared a
        // whole-file rewrite. Refuse the contradiction before any staging.
        if operation.replace_file && !(operation.start_byte == 0 && operation.end_byte >= size) {
            return Err(engine(ZxError::new(
                ErrorCode::InvalidOperation,
                "replace_file requires an edit span covering the entire file",
                Recoverability::Replan,
            )));
        }
        if operation.start_byte == 0
            && operation.end_byte >= size
            && size > 0
            && !operation.replace_file
        {
            return Err(engine(ZxError::new(
                ErrorCode::InvalidOperation,
                "edit would replace the entire file content; implicit whole-file replacement is refused, pass explicit replace-file intent (replace_file:true) or use a span reference or an `old` selector",
                Recoverability::Replan,
            )));
        }
    }
    Ok(())
}

/// Same whole-file contract for transactional edit operations.
///
/// Transactions carry no byte-accurate replace-file intent, so a byte edit
/// that covers an entire non-empty file is refused before any staging:
/// whole-file replacement must use the flat edit operation with explicit
/// `replace_file:true`.
fn forbid_implicit_whole_file_transaction_edit(
    operations: &[TransactionOperation],
    index: &ProjectIndex,
) -> Result<(), ProtocolError> {
    let mut cached_record: Option<(zx_types::FileId, zx_core::FileRecord)> = None;
    for operation in operations {
        let TransactionOperation::Edit { file_id, edits, .. } = operation else {
            continue;
        };
        for edit in edits {
            let size = if let Some(record) = cached_record
                .as_ref()
                .and_then(|(id, record)| (*id == *file_id).then_some(record))
            {
                record.size
            } else {
                let snapshot = index.snapshot();
                let Some(record) = snapshot.file(*file_id) else {
                    continue;
                };
                let record = record.clone();
                cached_record = Some((*file_id, record));
                cached_record.as_ref().map_or(0, |(_, record)| record.size)
            };
            if edit.start_byte == 0 && edit.end_byte >= size && size > 0 {
                return Err(engine(ZxError::new(
                    ErrorCode::InvalidOperation,
                    "transaction edit would replace the entire file content; implicit whole-file replacement is refused, use the flat edit operation with explicit replace_file intent",
                    Recoverability::Replan,
                )));
            }
        }
    }
    Ok(())
}

fn invalid(message: &str) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorCode::InvalidArguments,
        message,
        Recoverability::Replan,
    )
}

fn stale() -> ProtocolError {
    ProtocolError {
        code: ProtocolErrorCode::StaleFile,
        engine_code: Some(ErrorCode::IndexStale),
        recoverability: Recoverability::Refresh,
        message: "file identifier/hash no longer names the indexed state".into(),
    }
}

fn response_too_large() -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorCode::ResponseTooLarge,
        "requested source bytes exceed the protocol context limit",
        Recoverability::Replan,
    )
}

fn canceled_error() -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorCode::Canceled,
        "request exceeded its deadline and stopped at a safe checkpoint",
        Recoverability::Replan,
    )
}

fn validate_protocol_path(value: &str) -> Result<(), ProtocolError> {
    let path = Path::new(value);
    let windows_absolute = value.starts_with("\\\\")
        || value
            .as_bytes()
            .get(1)
            .is_some_and(|separator| *separator == b':');
    if value.is_empty()
        || path.is_absolute()
        || windows_absolute
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
        || path
            .components()
            .next()
            .is_some_and(|component| component.as_os_str().eq_ignore_ascii_case(".zx"))
    {
        return Err(ProtocolError::new(
            ProtocolErrorCode::FilesystemSecurityFailure,
            "protocol path is outside the authorized source namespace",
            Recoverability::Denied,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod deadline_batch_tests {
    use super::*;
    use std::sync::Arc;
    use zx_fs::WorkspaceFs;
    use zx_index::{IndexOptions, ProjectIndex};
    use zx_project::IgnoreRules;

    fn fixture() -> (tempfile::TempDir, ProtocolDispatcher) {
        let temporary = tempfile::tempdir().unwrap();
        std::fs::write(temporary.path().join("a.txt"), b"abcdefgh\n").unwrap();
        let filesystem = Arc::new(WorkspaceFs::open(temporary.path()).unwrap());
        filesystem.ensure_directory(".zx").unwrap();
        let index = Arc::new(
            ProjectIndex::open(filesystem, IgnoreRules::default(), IndexOptions::default())
                .unwrap(),
        );
        index.scan().unwrap();
        let dispatcher = ProtocolDispatcher::new(Arc::clone(&index));
        (temporary, dispatcher)
    }

    fn read_operations(dispatcher: &ProtocolDispatcher) -> Vec<RequestOperation> {
        let record = dispatcher
            .index
            .snapshot()
            .file_by_path("a.txt")
            .unwrap()
            .clone();
        vec![
            RequestOperation::Read {
                file_id: record.id,
                expected_hash: record.content_hash,
                shape: ReadShape::Full,
            },
            RequestOperation::Read {
                file_id: record.id,
                expected_hash: record.content_hash,
                shape: ReadShape::Bytes { start: 0, end: 3 },
            },
        ]
    }

    #[test]
    fn read_only_agent_batch_reports_canceled_items_after_the_deadline() {
        let (_temporary, dispatcher) = fixture();
        let operations = read_operations(&dispatcher);
        let deadline = Deadline::after(std::time::Duration::from_mins(1));
        deadline.cancel();
        let outcome = dispatcher.agent_batch(&operations, 0, &deadline).unwrap();
        let ResponseResult::AgentBatch(results) = outcome else {
            panic!("expected agent batch");
        };
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|item| matches!(
            item,
            BatchItemOutcome::Failure(error) if error.code == ProtocolErrorCode::Canceled
        )));
    }

    #[test]
    fn read_only_agent_batch_still_reads_without_cancellation() {
        let (_temporary, dispatcher) = fixture();
        let operations = read_operations(&dispatcher);
        let outcome = dispatcher
            .agent_batch(&operations, 0, &Deadline::unbounded())
            .unwrap();
        let ResponseResult::AgentBatch(results) = outcome else {
            panic!("expected agent batch");
        };
        assert_eq!(results.len(), 2);
        assert!(
            results
                .iter()
                .all(|item| matches!(item, BatchItemOutcome::Success(ResponseResult::Read(_))))
        );
    }
}
