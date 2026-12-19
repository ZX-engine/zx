//! Deterministic low-level text search and explicit source-context retrieval.

use memchr::memmem;

mod model;
mod text;

pub use model::{
    ContextResponse, SearchFilters, SearchMatch, SearchMode, SearchRequest, SearchResponse,
    SearchScope, SearchSkip, SearchSkipReason, SearchStatistics,
};

use crate::text::DecodedText;
use std::{
    collections::{BTreeMap, HashSet},
    path::{Component, Path},
    sync::Arc,
};
use zx_index::{FileRecord, IndexHealth, ProjectIndex};
use zx_types::{
    ContentHash, Deadline, EncodingKind, ErrorCode, FileId, FileKind, Recoverability, ZxError,
    ZxResult,
};

const MAX_QUERY_BYTES: usize = 1024 * 1024;
const MAX_PAGE_SIZE: usize = 10_000;
const MAX_OFFSET: usize = 10_000_000;
const MAX_CONTEXT_LINES: u64 = 100_000;

#[derive(Clone, Copy, Debug)]
struct ContextPlan {
    before_lines: u64,
    after_lines: u64,
    max_contexts: usize,
    max_context_bytes: usize,
}

#[derive(Debug)]
pub struct SearchEngine {
    index: Arc<ProjectIndex>,
}

#[derive(Debug)]
struct SearchProgress {
    response: SearchResponse,
    contexts: Vec<ContextResponse>,
    context_keys: HashSet<(FileId, u64, u64)>,
    context_bytes: usize,
    contexts_truncated: bool,
    matched_before_page: usize,
}

impl SearchProgress {
    fn new(
        request: &SearchRequest,
        context_plan: Option<ContextPlan>,
        generation: u64,
        candidate_files: usize,
    ) -> Self {
        let mut response = SearchResponse {
            matches: Vec::with_capacity(request.limit.min(256)),
            skipped: Vec::new(),
            has_more: false,
            index_generation: generation,
            statistics: SearchStatistics::default(),
        };
        response.statistics.candidate_files = candidate_files;
        Self {
            response,
            contexts: Vec::with_capacity(
                context_plan.map_or(0, |plan| plan.max_contexts.min(request.limit).min(64)),
            ),
            context_keys: HashSet::new(),
            context_bytes: 0,
            contexts_truncated: false,
            matched_before_page: 0,
        }
    }

    fn finish(self) -> (SearchResponse, Vec<ContextResponse>, bool) {
        (self.response, self.contexts, self.contexts_truncated)
    }

    fn visit_text_record(
        &mut self,
        request: &SearchRequest,
        context_plan: Option<ContextPlan>,
        record: &FileRecord,
        allowed_ranges: &[(u64, u64)],
        bytes: &[u8],
        decoded: &DecodedText,
    ) -> ZxResult<bool> {
        let mut match_error = None;
        let completed = visit_ranges(decoded, request.mode, &request.query, |start, end| {
            if !allowed_ranges
                .iter()
                .any(|range| start >= range.0 && end <= range.1)
            {
                return true;
            }
            if self.matched_before_page < request.offset {
                self.matched_before_page += 1;
                return true;
            }
            if self.response.matches.len() == request.limit {
                self.response.has_more = true;
                return false;
            }
            match make_match(record, decoded, bytes, start, end) {
                Ok(found) => {
                    if let Some(plan) = context_plan
                        && let Err(error) = self.push_context(record, bytes, &found, plan)
                    {
                        match_error = Some(error);
                        return false;
                    }
                    if self.contexts_truncated {
                        self.response.has_more = true;
                        return false;
                    }
                    self.response.matches.push(found);
                    true
                }
                Err(error) => {
                    match_error = Some(error);
                    false
                }
            }
        });
        if let Some(error) = match_error {
            return Err(error);
        }
        Ok(completed)
    }

    fn visit_utf8_exact_record(
        &mut self,
        request: &SearchRequest,
        context_plan: Option<ContextPlan>,
        record: &FileRecord,
        allowed_ranges: &[(u64, u64)],
        bytes: &[u8],
    ) -> ZxResult<bool> {
        let (body, base) = match record.encoding {
            EncodingKind::Utf8 => (bytes, 0_u64),
            EncodingKind::Utf8Bom => (
                bytes
                    .strip_prefix(&[0xef, 0xbb, 0xbf])
                    .ok_or_else(|| unsupported_encoding(record))?,
                3_u64,
            ),
            _ => return Err(unsupported_encoding(record)),
        };
        let query = request.query.as_bytes();
        for relative_start in memmem::find_iter(body, query) {
            let start = base.saturating_add(relative_start as u64);
            let end = start.saturating_add(query.len() as u64);
            if !allowed_ranges
                .iter()
                .any(|range| start >= range.0 && end <= range.1)
            {
                continue;
            }
            if self.matched_before_page < request.offset {
                self.matched_before_page += 1;
                continue;
            }
            if self.response.matches.len() == request.limit {
                self.response.has_more = true;
                return Ok(false);
            }
            let found = make_match_utf8(record, bytes, start, end, base)?;
            if let Some(plan) = context_plan {
                self.push_context(record, bytes, &found, plan)?;
            }
            if self.contexts_truncated {
                self.response.has_more = true;
                return Ok(false);
            }
            self.response.matches.push(found);
        }
        Ok(true)
    }

    fn push_context(
        &mut self,
        record: &FileRecord,
        bytes: &[u8],
        found: &SearchMatch,
        plan: ContextPlan,
    ) -> ZxResult<()> {
        let context = context_for_match(record, bytes, found, plan)?;
        let key = (context.file_id, context.start_byte, context.end_byte);
        if self.context_keys.contains(&key) {
            return Ok(());
        }
        if self.contexts.len() >= plan.max_contexts {
            self.contexts_truncated = true;
            return Ok(());
        }
        let Some(total) = self.context_bytes.checked_add(context.bytes.len()) else {
            self.contexts_truncated = true;
            return Ok(());
        };
        if total > plan.max_context_bytes {
            self.contexts_truncated = true;
            return Ok(());
        }
        self.context_bytes = total;
        self.context_keys.insert(key);
        self.contexts.push(context);
        Ok(())
    }
}

impl SearchEngine {
    #[must_use]
    pub fn new(index: Arc<ProjectIndex>) -> Self {
        Self { index }
    }

    /// Executes a deterministic, bounded search against one immutable index snapshot.
    ///
    /// # Errors
    ///
    /// Returns invalid-request, missing-scope, corrupt-index, stale-file, or secure-read errors.
    pub fn search(&self, request: &SearchRequest) -> ZxResult<SearchResponse> {
        self.search_with_deadline(request, &Deadline::unbounded())
    }

    /// Same as [`Self::search`] with cooperative deadline cancellation.
    ///
    /// The deadline is honored at per-file checkpoints only, so a canceled
    /// search never leaves the index or workspace in a modified state.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::search`], plus `Canceled` when the
    /// deadline expired before a checkpoint.
    pub fn search_with_deadline(
        &self,
        request: &SearchRequest,
        deadline: &Deadline,
    ) -> ZxResult<SearchResponse> {
        self.search_internal(request, None, deadline)
            .map(|(response, _, _)| response)
    }

    /// Executes search and captures bounded context directly from the same
    /// verified file bytes used for matching. This avoids reopening and
    /// rehashing matching files merely to materialize Agent context.
    ///
    /// # Errors
    ///
    /// Returns the same search errors plus invalid context configuration errors.
    /// Content-budget exhaustion is reported as explicit truncation rather than failure.
    pub fn search_with_context(
        &self,
        request: &SearchRequest,
        before_lines: u64,
        after_lines: u64,
        max_contexts: usize,
        max_context_bytes: usize,
    ) -> ZxResult<(SearchResponse, Vec<ContextResponse>, bool)> {
        self.search_with_context_with_deadline(
            request,
            before_lines,
            after_lines,
            max_contexts,
            max_context_bytes,
            &Deadline::unbounded(),
        )
    }

    /// Same as [`Self::search_with_context`] with cooperative deadline
    /// cancellation at per-file checkpoints.
    ///
    /// # Errors
    ///
    /// Returns the same errors plus `Canceled` when the deadline expired
    /// before a checkpoint.
    pub fn search_with_context_with_deadline(
        &self,
        request: &SearchRequest,
        before_lines: u64,
        after_lines: u64,
        max_contexts: usize,
        max_context_bytes: usize,
        deadline: &Deadline,
    ) -> ZxResult<(SearchResponse, Vec<ContextResponse>, bool)> {
        if max_contexts == 0 || max_contexts > MAX_PAGE_SIZE {
            return Err(invalid("search context count is outside supported limits"));
        }
        if before_lines.saturating_add(after_lines) > MAX_CONTEXT_LINES {
            return Err(invalid("requested context exceeds the line limit"));
        }
        if max_context_bytes == 0 {
            return Err(invalid("search context byte budget must be nonzero"));
        }
        self.search_internal(
            request,
            Some(ContextPlan {
                before_lines,
                after_lines,
                max_contexts,
                max_context_bytes,
            }),
            deadline,
        )
    }

    fn search_internal(
        &self,
        request: &SearchRequest,
        context_plan: Option<ContextPlan>,
        deadline: &Deadline,
    ) -> ZxResult<(SearchResponse, Vec<ContextResponse>, bool)> {
        validate_request(request)?;
        ensure_ready(&self.index)?;
        let snapshot = self.index.snapshot();
        let ranges = scope_ranges(request, &snapshot)?;
        let candidate_files = snapshot
            .files()
            .filter(|record| {
                ranges.contains_key(&record.id) && matches_filters(record, &request.filters)
            })
            .count();
        let mut progress = SearchProgress::new(
            request,
            context_plan,
            snapshot.generation(),
            candidate_files,
        );

        for record in snapshot.files() {
            // Cooperative cancellation checkpoint: runs before any file I/O
            // for this record, so a canceled search leaves the index and the
            // workspace untouched.
            deadline.check()?;
            let Some(allowed_ranges) = ranges.get(&record.id) else {
                continue;
            };
            if !matches_filters(record, &request.filters) {
                continue;
            }
            if record.file_kind == FileKind::Binary {
                record_skip(
                    &mut progress.response,
                    record,
                    SearchSkipReason::Binary,
                    request.limit,
                );
                continue;
            }
            if record.file_kind != FileKind::Text {
                record_skip(
                    &mut progress.response,
                    record,
                    SearchSkipReason::UnsupportedEncoding,
                    request.limit,
                );
                continue;
            }

            // D2 trigram postings pre-filter: for case-sensitive exact
            // searches over UTF-8 bodies, a needle cannot occur where one of
            // its own 3-byte windows is absent from the record's postings
            // (derived from the same verified bytes as the hash). Pruning
            // additionally requires the incremental-scan unchanged-candidate
            // metadata gate, so absent-match decisions carry precisely the
            // scan's content-free reuse trust — never weaker.
            if request.mode == SearchMode::Exact
                && matches!(record.encoding, EncodingKind::Utf8 | EncodingKind::Utf8Bom)
                && record.trigram_postings.is_known()
                && !record
                    .trigram_postings
                    .has_all_windows(request.query.as_bytes())
                && self.index.record_unchanged_on_filesystem(record)
            {
                progress.response.statistics.files_pruned += 1;
                continue;
            }

            let bytes = self
                .index
                .read_file_state(record.id, &record.relative_path, record.content_hash)
                .map_err(state_error)?;
            progress.response.statistics.files_opened += 1;
            progress.response.statistics.source_bytes_read = progress
                .response
                .statistics
                .source_bytes_read
                .saturating_add(record.size);
            let completed = if request.mode == SearchMode::Exact
                && matches!(record.encoding, EncodingKind::Utf8 | EncodingKind::Utf8Bom)
            {
                progress.visit_utf8_exact_record(
                    request,
                    context_plan,
                    record,
                    allowed_ranges,
                    &bytes,
                )?
            } else {
                let decoded = DecodedText::decode(&bytes, record.encoding)
                    .ok_or_else(|| unsupported_encoding(record))?;
                progress.visit_text_record(
                    request,
                    context_plan,
                    record,
                    allowed_ranges,
                    &bytes,
                    &decoded,
                )?
            };
            if !completed {
                return Ok(progress.finish());
            }
        }
        Ok(progress.finish())
    }

    /// Convenience project-wide case-sensitive exact search.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::search`].
    pub fn search_exact(&self, query: impl Into<String>) -> ZxResult<SearchResponse> {
        self.search(&SearchRequest::exact(query))
    }

    /// Explicitly named alias for case-sensitive exact search.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::search`].
    pub fn search_exact_case_sensitive(
        &self,
        query: impl Into<String>,
    ) -> ZxResult<SearchResponse> {
        self.search_exact(query)
    }

    /// Convenience project-wide Unicode-lowercase exact search.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::search`].
    pub fn search_exact_case_insensitive(
        &self,
        query: impl Into<String>,
    ) -> ZxResult<SearchResponse> {
        let mut request = SearchRequest::exact(query);
        request.mode = SearchMode::ExactCaseInsensitive;
        self.search(&request)
    }

    /// Reads an explicit inclusive one-based line range from the current index state.
    ///
    /// # Errors
    ///
    /// Returns invalid-range, missing-file, binary, stale, or secure-read errors.
    pub fn context(
        &self,
        file_id: FileId,
        start_line: u64,
        end_line: u64,
    ) -> ZxResult<ContextResponse> {
        ensure_ready(&self.index)?;
        context_current(&self.index, file_id, start_line, end_line)
    }

    /// Reads bounded context around a prior match without relocating it.
    ///
    /// # Errors
    ///
    /// Returns `IndexStale` if ID, path, or hash no longer matches, plus range/read errors.
    pub fn context_from_match(
        &self,
        matched: &SearchMatch,
        before_lines: u64,
        after_lines: u64,
    ) -> ZxResult<ContextResponse> {
        if before_lines.saturating_add(after_lines) > MAX_CONTEXT_LINES {
            return Err(invalid("requested context exceeds the line limit"));
        }
        ensure_ready(&self.index)?;
        let snapshot = self.index.snapshot();
        let record = snapshot.file(matched.file_id).ok_or_else(stale)?;
        if record.relative_path != matched.relative_path
            || record.content_hash != matched.content_hash
        {
            return Err(stale());
        }
        let start = matched.start_line.saturating_sub(before_lines).max(1);
        let end = matched
            .end_line
            .saturating_add(after_lines)
            .min(u64::try_from(record.line_starts.len()).unwrap_or(u64::MAX));
        context_current(&self.index, matched.file_id, start, end)
    }
}

fn context_for_match(
    record: &FileRecord,
    bytes: &[u8],
    matched: &SearchMatch,
    plan: ContextPlan,
) -> ZxResult<ContextResponse> {
    if record.line_starts.is_empty() {
        return Err(unsupported_encoding(record));
    }
    let start_line = matched.start_line.saturating_sub(plan.before_lines).max(1);
    let end_line = matched
        .end_line
        .saturating_add(plan.after_lines)
        .min(u64::try_from(record.line_starts.len()).unwrap_or(u64::MAX));
    let start_index = usize::try_from(start_line.saturating_sub(1))
        .map_err(|_| invalid("context line offset overflow"))?;
    let end_index =
        usize::try_from(end_line).map_err(|_| invalid("context line offset overflow"))?;
    let start_byte = *record
        .line_starts
        .get(start_index)
        .ok_or_else(|| invalid("context start line is outside file bounds"))?;
    let end_byte = record
        .line_starts
        .get(end_index)
        .copied()
        .unwrap_or(record.size);
    let start = usize::try_from(start_byte).map_err(|_| invalid("context byte offset overflow"))?;
    let end = usize::try_from(end_byte).map_err(|_| invalid("context byte offset overflow"))?;
    let slice = bytes
        .get(start..end)
        .ok_or_else(|| invalid("context byte range is outside file bounds"))?;
    Ok(ContextResponse {
        file_id: record.id,
        relative_path: record.relative_path.clone(),
        content_hash: record.content_hash,
        start_line,
        end_line,
        start_byte,
        end_byte,
        bytes: slice.to_vec(),
    })
}

fn validate_request(request: &SearchRequest) -> ZxResult<()> {
    if request.query.is_empty() || request.query.len() > MAX_QUERY_BYTES {
        return Err(invalid("search query must be between 1 byte and 1 MiB"));
    }
    if request.limit == 0 || request.limit > MAX_PAGE_SIZE || request.offset > MAX_OFFSET {
        return Err(invalid("search pagination is outside supported limits"));
    }
    request
        .offset
        .checked_add(request.limit)
        .ok_or_else(|| invalid("search pagination overflow"))?;
    for path in request
        .filters
        .include_paths
        .iter()
        .chain(&request.filters.exclude_paths)
    {
        validate_relative(path)?;
    }
    if let SearchScope::Directory(path) = &request.scope {
        validate_relative(path)?;
    }
    Ok(())
}

fn validate_relative(path: &Path) -> ZxResult<()> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(invalid(
            "search path scope must be a non-empty relative path",
        ));
    }
    if path.components().any(|part| {
        matches!(
            part,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(ZxError::new(
            ErrorCode::PathOutsideWorkspace,
            "search path scope escapes the workspace",
            Recoverability::Denied,
        ));
    }
    // The engine's own metadata namespace is reserved: the mutation surface
    // already rejects it, so a search scope must not be able to name it
    // either. Undo and staging files hold source bytes, and the metadata
    // directory is never part of the searchable workspace.
    if path.components().any(|component| {
        matches!(component, Component::Normal(part) if is_reserved_metadata_component(part))
    }) {
        return Err(ZxError::new(
            ErrorCode::PathOutsideWorkspace,
            "search path scope must not enter the engine metadata namespace",
            Recoverability::Denied,
        ));
    }
    Ok(())
}

/// True when one path component names the engine metadata namespace under the
/// spellings Windows treats as equivalent: ASCII case differences, an NTFS
/// alternate-data-stream suffix (`:stream`), and trailing dots or spaces (which
/// Windows strips from a name) all resolve to `.zx`.
fn is_reserved_metadata_component(component: &std::ffi::OsStr) -> bool {
    let text = component.to_string_lossy();
    let base = text.split(':').next().unwrap_or_default();
    base.trim_end_matches([' ', '.'])
        .eq_ignore_ascii_case(".zx")
}

/// True when `path` belongs to `directory` after lexical normalization.
///
/// `.` (and `./`, `.\`) denotes the workspace root, so it matches every
/// indexed file. Separators are handled by path components, and Windows
/// component comparison is ASCII case-insensitive like the platform itself.
fn record_is_in_directory(path: &Path, directory: &Path) -> bool {
    let directory = normalized_components(directory);
    if directory.is_empty() {
        return true;
    }
    let path = normalized_components(path);
    path.len() >= directory.len()
        && path
            .iter()
            .zip(directory.iter())
            .all(|(left, right)| path_component_eq(left, right))
}

fn normalized_components(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

fn path_component_eq(left: &str, right: &str) -> bool {
    if cfg!(windows) {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

fn ensure_ready(index: &ProjectIndex) -> ZxResult<()> {
    match index.health() {
        IndexHealth::Ready { .. } | IndexHealth::Recovered { .. } => Ok(()),
        IndexHealth::Missing => Err(ZxError::new(
            ErrorCode::IndexStale,
            "search requires a built index",
            Recoverability::Refresh,
        )),
        IndexHealth::Corrupted { reason, .. } => Err(ZxError::new(
            ErrorCode::IndexCorrupted,
            reason,
            Recoverability::Repair,
        )),
    }
}

fn scope_ranges(
    request: &SearchRequest,
    snapshot: &zx_index::IndexSnapshot,
) -> ZxResult<BTreeMap<FileId, Vec<(u64, u64)>>> {
    let mut ranges = BTreeMap::new();
    match &request.scope {
        SearchScope::Project => {
            for record in snapshot.files() {
                ranges.insert(record.id, vec![(0, record.size)]);
            }
        }
        SearchScope::Directory(directory) => {
            for record in snapshot
                .files()
                .filter(|record| record_is_in_directory(&record.relative_path, directory))
            {
                ranges.insert(record.id, vec![(0, record.size)]);
            }
        }
        SearchScope::File(file_id) => {
            insert_file_range(snapshot, &mut ranges, *file_id)?;
        }
        SearchScope::Files(file_ids) => {
            for file_id in file_ids {
                insert_file_range(snapshot, &mut ranges, *file_id)?;
            }
        }
        SearchScope::Blocks(block_ids) => {
            let requested = block_ids.iter().copied().collect::<HashSet<_>>();
            let mut found = HashSet::new();
            for record in snapshot.files() {
                for block in record
                    .blocks
                    .iter()
                    .filter(|block| requested.contains(&block.id))
                {
                    ranges
                        .entry(record.id)
                        .or_insert_with(Vec::new)
                        .push((block.byte_start, block.byte_end));
                    found.insert(block.id);
                }
            }
            if found.len() != requested.len() {
                return Err(ZxError::new(
                    ErrorCode::TargetNotFound,
                    "one or more block IDs are not present in the index",
                    Recoverability::Refresh,
                ));
            }
            for file_ranges in ranges.values_mut() {
                normalize_ranges(file_ranges);
            }
        }
    }
    Ok(ranges)
}

fn insert_file_range(
    snapshot: &zx_index::IndexSnapshot,
    ranges: &mut BTreeMap<FileId, Vec<(u64, u64)>>,
    file_id: FileId,
) -> ZxResult<()> {
    let record = snapshot.file(file_id).ok_or_else(|| {
        ZxError::new(
            ErrorCode::TargetNotFound,
            "file scope is not present in the index",
            Recoverability::Refresh,
        )
    })?;
    ranges.insert(file_id, vec![(0, record.size)]);
    Ok(())
}

fn normalize_ranges(ranges: &mut Vec<(u64, u64)>) {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for &(start, end) in ranges.iter() {
        if let Some(last) = merged.last_mut().filter(|last| start <= last.1) {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    *ranges = merged;
}

fn matches_filters(record: &FileRecord, filters: &SearchFilters) -> bool {
    (filters.include_paths.is_empty()
        || filters
            .include_paths
            .iter()
            .any(|path| record.relative_path.starts_with(path)))
        && !filters
            .exclude_paths
            .iter()
            .any(|path| record.relative_path.starts_with(path))
        && (filters.file_ids.is_empty() || filters.file_ids.contains(&record.id))
        && (filters.file_kinds.is_empty() || filters.file_kinds.contains(&record.file_kind))
        && (filters.languages.is_empty() || filters.languages.contains(&record.language))
}

fn visit_ranges(
    decoded: &DecodedText,
    mode: SearchMode,
    query: &str,
    mut visitor: impl FnMut(u64, u64) -> bool,
) -> bool {
    match mode {
        SearchMode::Exact => {
            for (start, found) in decoded.text.match_indices(query) {
                if let Some((source_start, source_end)) =
                    decoded.source_range(start, start + found.len())
                    && !visitor(source_start, source_end)
                {
                    return false;
                }
            }
        }
        SearchMode::ExactCaseInsensitive => {
            let folded = decoded.folded();
            let query = query.to_lowercase();
            for (start, found) in folded.text.match_indices(&query) {
                if let Some((source_start, source_end)) =
                    folded.source_range(start, start + found.len())
                    && !visitor(source_start, source_end)
                {
                    return false;
                }
            }
        }
    }
    true
}

fn make_match_utf8(
    record: &FileRecord,
    bytes: &[u8],
    start: u64,
    end: u64,
    bom_base: u64,
) -> ZxResult<SearchMatch> {
    let (start_line, start_column) = position_utf8(record, bytes, start, bom_base)?;
    let (end_line, end_column) = position_utf8(record, bytes, end, bom_base)?;
    let block_id = record
        .blocks
        .iter()
        .find(|block| start >= block.byte_start && end <= block.byte_end)
        .map(|block| block.id);
    let start_index = usize::try_from(start).map_err(|_| invalid("match offset overflow"))?;
    let end_index = usize::try_from(end).map_err(|_| invalid("match offset overflow"))?;
    let matched_bytes = bytes
        .get(start_index..end_index)
        .ok_or_else(|| invalid("match range exceeds source bytes"))?;
    Ok(SearchMatch {
        file_id: record.id,
        relative_path: record.relative_path.clone(),
        start_byte: start,
        end_byte: end,
        start_line,
        start_column,
        end_line,
        end_column,
        content_hash: record.content_hash,
        matched_text_hash: ContentHash::digest(matched_bytes),
        block_id,
    })
}

fn position_utf8(
    record: &FileRecord,
    bytes: &[u8],
    offset: u64,
    bom_base: u64,
) -> ZxResult<(u64, u64)> {
    let line_index = record
        .line_starts
        .partition_point(|start| *start <= offset)
        .saturating_sub(1);
    let line_start = record.line_starts.get(line_index).copied().unwrap_or(0);
    let effective_start = if line_index == 0 {
        line_start.max(bom_base)
    } else {
        line_start
    };
    let start_index =
        usize::try_from(effective_start).map_err(|_| invalid("line offset overflow"))?;
    let end_index = usize::try_from(offset).map_err(|_| invalid("match offset overflow"))?;
    let slice = bytes
        .get(start_index..end_index)
        .ok_or_else(|| invalid("match position exceeds source bytes"))?;
    let text = std::str::from_utf8(slice)
        .map_err(|_| invalid("indexed UTF-8 bytes no longer decode as UTF-8"))?;
    Ok(((line_index + 1) as u64, text.chars().count() as u64 + 1))
}

fn make_match(
    record: &FileRecord,
    decoded: &DecodedText,
    bytes: &[u8],
    start: u64,
    end: u64,
) -> ZxResult<SearchMatch> {
    let (start_line, start_column) = position(record, decoded, start);
    let (end_line, end_column) = position(record, decoded, end);
    let block_id = record
        .blocks
        .iter()
        .find(|block| start >= block.byte_start && end <= block.byte_end)
        .map(|block| block.id);
    let start_index = usize::try_from(start).map_err(|_| invalid("match offset overflow"))?;
    let end_index = usize::try_from(end).map_err(|_| invalid("match offset overflow"))?;
    let matched_bytes = bytes
        .get(start_index..end_index)
        .ok_or_else(|| invalid("match range exceeds source bytes"))?;
    Ok(SearchMatch {
        file_id: record.id,
        relative_path: record.relative_path.clone(),
        start_byte: start,
        end_byte: end,
        start_line,
        start_column,
        end_line,
        end_column,
        content_hash: record.content_hash,
        matched_text_hash: ContentHash::digest(matched_bytes),
        block_id,
    })
}

fn position(record: &FileRecord, decoded: &DecodedText, offset: u64) -> (u64, u64) {
    let line_index = record
        .line_starts
        .partition_point(|start| *start <= offset)
        .saturating_sub(1);
    let line_start = record.line_starts.get(line_index).copied().unwrap_or(0);
    (
        (line_index + 1) as u64,
        decoded.character_column(line_start, offset),
    )
}

fn context_current(
    index: &ProjectIndex,
    file_id: FileId,
    start_line: u64,
    end_line: u64,
) -> ZxResult<ContextResponse> {
    let requested_lines = end_line
        .checked_sub(start_line)
        .and_then(|difference| difference.checked_add(1));
    if start_line == 0
        || start_line > end_line
        || requested_lines.is_none_or(|count| count > MAX_CONTEXT_LINES)
    {
        return Err(invalid("context line range is invalid or too large"));
    }
    let snapshot = index.snapshot();
    let record = snapshot.file(file_id).ok_or_else(|| {
        ZxError::new(
            ErrorCode::TargetNotFound,
            "context file is not present in the index",
            Recoverability::Refresh,
        )
    })?;
    let first = usize::try_from(start_line - 1).map_err(|_| invalid("context line overflow"))?;
    let last = usize::try_from(end_line).map_err(|_| invalid("context line overflow"))?;
    let start_byte = *record
        .line_starts
        .get(first)
        .ok_or_else(|| invalid("context starts after the final line"))?;
    let end_byte = record.line_starts.get(last).copied().unwrap_or(record.size);
    let bytes = index
        .read_lines_state(
            file_id,
            &record.relative_path,
            record.content_hash,
            start_line,
            end_line,
        )
        .map_err(state_error)?;
    Ok(ContextResponse {
        file_id,
        relative_path: record.relative_path.clone(),
        content_hash: record.content_hash,
        start_line,
        end_line,
        start_byte,
        end_byte,
        bytes,
    })
}

fn skip(record: &FileRecord, reason: SearchSkipReason) -> SearchSkip {
    SearchSkip {
        file_id: record.id,
        relative_path: record.relative_path.clone(),
        reason,
    }
}
fn record_skip(
    response: &mut SearchResponse,
    record: &FileRecord,
    reason: SearchSkipReason,
    limit: usize,
) {
    response.statistics.skipped_files += 1;
    if response.skipped.len() < limit {
        response.skipped.push(skip(record, reason));
    }
}
fn unsupported_encoding(record: &FileRecord) -> ZxError {
    ZxError::new(
        ErrorCode::BinaryFile,
        format!(
            "{} cannot be searched with its indexed encoding",
            record.relative_path.display()
        ),
        Recoverability::Replan,
    )
}
fn invalid(message: impl Into<String>) -> ZxError {
    ZxError::new(ErrorCode::InvalidInput, message, Recoverability::Replan)
}
fn stale() -> ZxError {
    ZxError::new(
        ErrorCode::IndexStale,
        "search result no longer matches the indexed file state",
        Recoverability::Refresh,
    )
}
fn state_error(error: ZxError) -> ZxError {
    if matches!(
        error.code,
        ErrorCode::TargetNotFound | ErrorCode::FileDisappeared | ErrorCode::IndexStale
    ) {
        stale()
    } else {
        error
    }
}
