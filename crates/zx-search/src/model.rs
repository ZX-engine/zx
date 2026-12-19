use std::path::PathBuf;
use zx_types::{BlockId, ContentHash, FileId, FileKind, LanguageKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SearchMode {
    Exact,
    ExactCaseInsensitive,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SearchScope {
    Project,
    Directory(PathBuf),
    File(FileId),
    Files(Vec<FileId>),
    Blocks(Vec<BlockId>),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SearchFilters {
    pub include_paths: Vec<PathBuf>,
    pub exclude_paths: Vec<PathBuf>,
    pub file_ids: Vec<FileId>,
    pub file_kinds: Vec<FileKind>,
    pub languages: Vec<LanguageKind>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchRequest {
    pub query: String,
    pub mode: SearchMode,
    pub scope: SearchScope,
    pub filters: SearchFilters,
    pub limit: usize,
    pub offset: usize,
}

impl SearchRequest {
    #[must_use]
    pub fn exact(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            mode: SearchMode::Exact,
            scope: SearchScope::Project,
            filters: SearchFilters::default(),
            limit: 100,
            offset: 0,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchMatch {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub start_byte: u64,
    pub end_byte: u64,
    pub start_line: u64,
    pub start_column: u64,
    pub end_line: u64,
    pub end_column: u64,
    pub content_hash: ContentHash,
    pub matched_text_hash: ContentHash,
    pub block_id: Option<BlockId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SearchSkipReason {
    Binary,
    UnsupportedEncoding,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchSkip {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub reason: SearchSkipReason,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SearchStatistics {
    pub candidate_files: usize,
    pub files_opened: usize,
    pub skipped_files: usize,
    pub source_bytes_read: u64,
    /// D2: candidates excluded by the trigram-postings pre-filter after the
    /// same-scan-contract metadata gate passed. Pruned files were neither
    /// read nor verified; they are not in `skipped_files` because they are
    /// not classification skips.
    pub files_pruned: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchResponse {
    pub matches: Vec<SearchMatch>,
    pub skipped: Vec<SearchSkip>,
    pub has_more: bool,
    pub index_generation: u64,
    pub statistics: SearchStatistics,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContextResponse {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub content_hash: ContentHash,
    pub start_line: u64,
    pub end_line: u64,
    pub start_byte: u64,
    pub end_byte: u64,
    pub bytes: Vec<u8>,
}
