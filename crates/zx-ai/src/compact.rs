use crate::{AdapterError, AdapterMetrics, ZxTransport, parse_file_id, parse_hash};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use zx_core::{
    ByteEdit, EditOperation, ExpectedFileState, SearchFilters, SearchMode, SearchRequest,
    SearchScope, TransactionOperation,
};
use zx_protocol::{
    AnalysisCompleteness, BatchItemOutcome, BugClass, BugSearchBudget, BugSearchDepth,
    BugSearchRequest, BugSearchScope, FindingConfidence, FindingSeverity, FindingStatus, ProofTier,
    ProtocolError, ProtocolErrorCode, ReadResult, ReadShape, RequestOperation, ResponseOutcome,
    ResponseResult, SemanticMode, UnexploredKind,
};
use zx_types::Recoverability;

pub const COMPACT_SCHEMA: &str = include_str!("../schema/zx-tool.schema.json");
const MAX_BATCH_OPERATIONS: usize = 16;
const MAX_PROJECT_FILES: usize = 200;
const MAX_SESSION_REFERENCES: usize = 2_048;
const MAX_SESSION_REFERENCE_CONTENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_STORED_REFERENCE_CONTENT_BYTES: usize = 256 * 1024;
const MAX_SESSION_SEEN_READS: usize = 4_096;
const MAX_SESSION_PATH_REFERENCES: usize = 2_048;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct SessionUsage {
    pub references: usize,
    pub stored_content_bytes: usize,
    pub seen_reads: usize,
    pub path_references: usize,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct SessionState {
    binding: String,
    generation: Option<u64>,
    next_reference: u64,
    references: BTreeMap<String, StoredReference>,
    reference_order: VecDeque<String>,
    reference_content_bytes: usize,
    seen_reads: BTreeSet<String>,
    seen_read_order: VecDeque<String>,
    next_path_reference: u64,
    path_references: BTreeMap<String, String>,
    path_by_value: BTreeMap<String, String>,
    path_order: VecDeque<String>,
}

impl SessionState {
    #[must_use]
    pub fn for_binding(binding: impl Into<String>) -> Self {
        Self {
            binding: binding.into(),
            ..Self::default()
        }
    }

    pub fn bind(&mut self, binding: &str) {
        if self.binding == binding {
            self.repair_accounting();
        } else {
            *self = Self::for_binding(binding);
        }
    }

    #[must_use]
    pub fn usage(&self) -> SessionUsage {
        SessionUsage {
            references: self.references.len(),
            stored_content_bytes: self.reference_content_bytes,
            seen_reads: self.seen_reads.len(),
            path_references: self.path_references.len(),
        }
    }

    fn clear_generation_scoped(&mut self) {
        self.references.clear();
        self.reference_order.clear();
        self.reference_content_bytes = 0;
        self.seen_reads.clear();
        self.seen_read_order.clear();
        self.path_references.clear();
        self.path_by_value.clear();
        self.path_order.clear();
    }

    fn repair_accounting(&mut self) {
        self.next_reference = self.next_reference.max(
            self.references
                .keys()
                .filter_map(|reference| reference.get(1..)?.parse::<u64>().ok())
                .max()
                .unwrap_or(0),
        );
        self.reference_order
            .retain(|reference| self.references.contains_key(reference));
        for reference in self.references.keys() {
            if !self.reference_order.contains(reference) {
                self.reference_order.push_back(reference.clone());
            }
        }
        self.reference_content_bytes = self
            .references
            .values()
            .map(|value| value.content.as_ref().map_or(0, Vec::len))
            .sum();
        while self.references.len() > MAX_SESSION_REFERENCES
            || self.reference_content_bytes > MAX_SESSION_REFERENCE_CONTENT_BYTES
        {
            if !self.evict_oldest_reference() {
                break;
            }
        }

        self.seen_read_order
            .retain(|key| self.seen_reads.contains(key));
        for key in &self.seen_reads {
            if !self.seen_read_order.contains(key) {
                self.seen_read_order.push_back(key.clone());
            }
        }
        while self.seen_reads.len() > MAX_SESSION_SEEN_READS {
            let Some(key) = self.seen_read_order.pop_front() else {
                self.seen_reads.clear();
                break;
            };
            self.seen_reads.remove(&key);
        }

        self.next_path_reference = self.next_path_reference.max(
            self.path_references
                .keys()
                .filter_map(|reference| reference.strip_prefix('P')?.parse::<u64>().ok())
                .max()
                .unwrap_or(0),
        );
        self.path_order
            .retain(|reference| self.path_references.contains_key(reference));
        for reference in self.path_references.keys() {
            if !self.path_order.contains(reference) {
                self.path_order.push_back(reference.clone());
            }
        }
        let path_references = &self.path_references;
        self.path_by_value.retain(|path, reference| {
            path_references
                .get(reference)
                .is_some_and(|stored| stored == path)
        });
        for (reference, path) in &self.path_references {
            self.path_by_value
                .entry(path.clone())
                .or_insert_with(|| reference.clone());
        }
        while self.path_references.len() > MAX_SESSION_PATH_REFERENCES {
            if !self.evict_oldest_path() {
                break;
            }
        }
    }

    fn set_generation(&mut self, generation: u64) {
        if self.generation.is_some_and(|current| current != generation) {
            self.clear_generation_scoped();
        }
        self.generation = Some(generation);
    }

    fn invalidate_after_mutation(&mut self, scope: &MutationScope, generation: Option<u64>) {
        if scope == &MutationScope::Global {
            self.clear_generation_scoped();
            self.generation = generation;
            return;
        }
        // Only references belonging to a mutated file can no longer revalidate.
        // Unrelated file-bound references survive: the engine still validates
        // every dispatched operation against the current snapshot (file id,
        // relative path, and exact content hash), so an unrelated file returns
        // the same verified content while a mutated or externally changed file
        // produces a precise stale failure instead of a silent reuse.
        let mut expired: Vec<String> = Vec::new();
        for (reference, value) in &self.references {
            let file_bound_hit = value.file_id.as_deref().is_some_and(|file_id| {
                scope
                    .files()
                    .iter()
                    .any(|mutated| mutated.file_id.as_deref() == Some(file_id))
            });
            let path_hit = scope
                .files()
                .iter()
                .any(|mutated| mutated.path == value.path);
            if file_bound_hit || path_hit {
                expired.push(reference.clone());
            }
        }
        for reference in &expired {
            if let Some(value) = self.references.remove(reference) {
                self.reference_content_bytes = self
                    .reference_content_bytes
                    .saturating_sub(value.content.as_ref().map_or(0, Vec::len));
            }
            self.reference_order.retain(|entry| entry != reference);
        }
        // Dedup keys embed the old content hash; drop keys of mutated file ids
        // so repeated reads of a rewritten file always produce a fresh result.
        self.seen_reads.retain(|key| {
            let prefix = key.split(':').next().unwrap_or_default();
            !scope
                .files()
                .iter()
                .any(|mutated| mutated.file_id.as_deref() == Some(prefix))
        });
        self.seen_read_order
            .retain(|key| self.seen_reads.contains(key));
        for mutated in scope.files() {
            if let Some(reference) = self.path_by_value.remove(&mutated.path) {
                self.path_references.remove(&reference);
                self.path_order.retain(|entry| entry != &reference);
            }
        }
        self.generation = generation;
    }

    fn insert(&mut self, kind: ReferenceKind, mut value: StoredReference) -> String {
        if value
            .content
            .as_ref()
            .is_some_and(|content| content.len() > MAX_STORED_REFERENCE_CONTENT_BYTES)
        {
            value.content = None;
        }
        let content_bytes = value.content.as_ref().map_or(0, Vec::len);
        while self.references.len() >= MAX_SESSION_REFERENCES
            || self.reference_content_bytes.saturating_add(content_bytes)
                > MAX_SESSION_REFERENCE_CONTENT_BYTES
        {
            if !self.evict_oldest_reference() {
                value.content = None;
                break;
            }
        }

        self.next_reference = self.next_reference.saturating_add(1);
        let prefix = match kind {
            ReferenceKind::Match => 'M',
            ReferenceKind::Read => 'R',
            ReferenceKind::Edit => 'E',
        };
        let reference = format!("{prefix}{}", self.next_reference);
        value.kind = kind;
        self.reference_content_bytes = self
            .reference_content_bytes
            .saturating_add(value.content.as_ref().map_or(0, Vec::len));
        self.references.insert(reference.clone(), value);
        self.reference_order.push_back(reference.clone());
        reference
    }

    fn evict_oldest_reference(&mut self) -> bool {
        let Some(reference) = self.reference_order.pop_front() else {
            return false;
        };
        if let Some(value) = self.references.remove(&reference) {
            self.reference_content_bytes = self
                .reference_content_bytes
                .saturating_sub(value.content.as_ref().map_or(0, Vec::len));
        }
        true
    }

    fn mark_read_seen(&mut self, key: String) -> bool {
        if self.seen_reads.contains(&key) {
            return true;
        }
        self.seen_reads.insert(key.clone());
        self.seen_read_order.push_back(key);
        while self.seen_reads.len() > MAX_SESSION_SEEN_READS {
            if let Some(oldest) = self.seen_read_order.pop_front() {
                self.seen_reads.remove(&oldest);
            } else {
                break;
            }
        }
        false
    }

    fn intern_path(&mut self, path: &str) -> (String, bool) {
        if let Some(reference) = self.path_by_value.get(path) {
            return (reference.clone(), false);
        }
        while self.path_references.len() >= MAX_SESSION_PATH_REFERENCES {
            if !self.evict_oldest_path() {
                break;
            }
        }
        self.next_path_reference = self.next_path_reference.saturating_add(1);
        let reference = format!("P{}", self.next_path_reference);
        self.path_references
            .insert(reference.clone(), path.to_owned());
        self.path_by_value
            .insert(path.to_owned(), reference.clone());
        self.path_order.push_back(reference.clone());
        (reference, true)
    }

    fn evict_oldest_path(&mut self) -> bool {
        let Some(reference) = self.path_order.pop_front() else {
            return false;
        };
        if let Some(path) = self.path_references.remove(&reference) {
            self.path_by_value.remove(&path);
        }
        true
    }

    fn resolve_path(&self, reference: &str) -> Result<String, AdapterError> {
        self.path_references.get(reference).cloned().ok_or_else(|| {
            AdapterError::new("invalid_reference", "path reference is missing or expired")
        })
    }

    fn find_read_reference(
        &self,
        file_id: &str,
        hash: &str,
        start: u64,
        end: u64,
    ) -> Option<String> {
        self.references.iter().find_map(|(reference, value)| {
            (value.kind == ReferenceKind::Read
                && value.file_id.as_deref() == Some(file_id)
                && value.hash.as_deref() == Some(hash)
                && value.start == start
                && value.end == end)
                .then(|| reference.clone())
        })
    }

    /// Looks up a verified session reuse for an identical read scope.
    ///
    /// Returns the existing reference id together with a clone of its stored
    /// reference when a previous engine-verified read in this session already
    /// covered the exact requested scope for the same file identity and
    /// content hash. Mutations of the file invalidate its entries, so reuse
    /// never outlives session knowledge of a content change.
    fn lookup_session_read(
        &self,
        file_id: &str,
        hash: &str,
        shape: &RequestedShape,
    ) -> Option<(String, StoredReference)> {
        self.references.iter().find_map(|(reference, stored)| {
            let scope_match = match shape {
                RequestedShape::Full => {
                    // The stored entry must have covered the whole file. A
                    // byte range that merely starts at byte 0 and whose
                    // content length equals its end is still a partial read,
                    // so the line range must also reach the file's last line.
                    let covers_whole_file = stored.read_scope == Some(ReadScopeKind::Full)
                        || stored
                            .file_lines
                            .zip(stored.end_line)
                            .is_some_and(|(file_lines, end_line)| file_lines == end_line);
                    covers_whole_file
                        && stored.start == 0
                        && stored
                            .content
                            .as_ref()
                            .is_some_and(|content| content.len() as u64 == stored.end)
                }
                RequestedShape::Bytes { start, end } => {
                    stored.start == *start && stored.end == *end
                }
                RequestedShape::Lines { first, last } => {
                    // A line-range read is never answered from the session
                    // cache. The engine revalidates the file identity against
                    // the current snapshot, so a file that changed on disk
                    // must still be reported as a typed stale error instead
                    // of being replayed from the cache.
                    let _ = (first, last);
                    false
                }
            };
            if matches!(stored.kind, ReferenceKind::Read)
                && stored.file_id.as_deref() == Some(file_id)
                && stored.hash.as_deref() == Some(hash)
                && stored.content.is_some()
                && scope_match
            {
                return Some((reference.clone(), stored.clone()));
            }
            None
        })
    }

    fn resolve(&self, reference: &str) -> Result<StoredReference, AdapterError> {
        let value = self.references.get(reference).cloned().ok_or_else(|| {
            AdapterError::new("invalid_reference", "reference is missing or expired")
        })?;
        // File-bound references (file id + content hash) carry their own
        // validated identity: the engine revalidates both against the current
        // snapshot on every dispatch and answers precisely when bytes, path,
        // or membership changed. Keeping them alive across unrelated mutations
        // avoids redundant full-session invalidation. References without a
        // file identity cannot revalidate engine-side, so a generation change
        // still expires them.
        if value.file_id.is_none()
            && let (Some(active), Some(stored)) = (self.generation, value.generation)
            && active != stored
        {
            return Err(AdapterError::new(
                "invalid_reference",
                "reference expired after index generation changed",
            ));
        }
        Ok(value)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReferenceKind {
    #[default]
    Match,
    Read,
    Edit,
}

/// The read scope a stored reference covers.
///
/// The scope must be matched before a stored read is reused: a stored partial
/// read holds only the requested range, so reusing it for a wider request
/// would answer with a truncated body.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReadScopeKind {
    /// The whole file was read.
    #[default]
    Full,
    /// A byte range was read.
    Bytes,
    /// A line range was read.
    Lines,
}

/// The exact scope of a read request, as it is recorded with the stored
/// reference.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ReadScope {
    kind: ReadScopeKind,
    /// The requested line range, for a line-range read.
    lines: Option<(u64, u64)>,
    /// The line count of the file the read belongs to.
    file_lines: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct StoredReference {
    kind: ReferenceKind,
    file_id: Option<String>,
    path: String,
    hash: Option<String>,
    start: u64,
    end: u64,
    start_line: Option<u64>,
    end_line: Option<u64>,
    file_lines: Option<u64>,
    content: Option<Vec<u8>>,
    generation: Option<u64>,
    /// The scope this reference covers. `None` for references that are not
    /// reads.
    read_scope: Option<ReadScopeKind>,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct CompactMetrics {
    pub requests: usize,
    pub request_bytes: usize,
    pub response_bytes: usize,
    pub zx_ns: u128,
    pub source_bytes: u64,
    pub duplicate_bytes: u64,
}

impl CompactMetrics {
    fn add_transport(&mut self, metrics: AdapterMetrics) {
        self.requests += metrics.requests;
        self.request_bytes += metrics.zxwp_request_bytes;
        self.response_bytes += metrics.zxwp_response_bytes;
        self.zx_ns += metrics.elapsed_ns;
    }

    fn add(&mut self, other: Self) {
        self.requests += other.requests;
        self.request_bytes += other.request_bytes;
        self.response_bytes += other.response_bytes;
        self.zx_ns += other.zx_ns;
        self.source_bytes += other.source_bytes;
        self.duplicate_bytes += other.duplicate_bytes;
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct CompactResponse(Value);

impl CompactResponse {
    #[must_use]
    pub fn value(&self) -> &Value {
        &self.0
    }

    fn success(fields: Map<String, Value>, metrics: CompactMetrics) -> Self {
        let mut value = fields;
        value.insert("ok".into(), Value::Bool(true));
        value.insert("m".into(), json!(metrics));
        Self(Value::Object(value))
    }

    fn failure(error: &ProtocolError, metrics: CompactMetrics) -> Self {
        let class = AgentErrorClass::for_error(error);
        Self(json!({
            "ok": false,
            "error": class.label,
            "detail": error.message,
            "engine_code": error.engine_code.map(|code| format!("{code:?}")),
            "retryable": class.retryable,
            "fs_changed": class.fs_changed,
            "recover": error.recoverability.as_token(),
            "m": metrics
        }))
    }

    fn metrics(&self) -> CompactMetrics {
        serde_json::from_value(self.0["m"].clone()).unwrap_or_default()
    }

    fn without_metrics(mut self) -> Value {
        if let Value::Object(ref mut object) = self.0 {
            object.remove("m");
        }
        self.0
    }
}

impl<'de> Deserialize<'de> for CompactMetrics {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Repr {
            requests: usize,
            request_bytes: usize,
            response_bytes: usize,
            zx_ns: u128,
            source_bytes: u64,
            duplicate_bytes: u64,
        }
        let value = Repr::deserialize(deserializer)?;
        Ok(Self {
            requests: value.requests,
            request_bytes: value.request_bytes,
            response_bytes: value.response_bytes,
            zx_ns: value.zx_ns,
            source_bytes: value.source_bytes,
            duplicate_bytes: value.duplicate_bytes,
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "op", content = "args", rename_all = "snake_case")]
enum CompactRequest {
    Help,
    Project,
    ResolvePath(ReferenceArgs),
    Search(SearchArgs),
    Inspect(InspectArgs),
    Bugs(BugSearchArgs),
    Read(ReadArgs),
    ReadMany(ReadManyArgs),
    Context(ContextArgs),
    Edit(EditArgs),
    Create(CreateArgs),
    Delete(ReferenceArgs),
    Rename(DestinationArgs),
    Move(DestinationArgs),
    Verify(VerifyArgs),
    Transaction(TransactionArgs),
    Recover,
    Batch(BatchArgs),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    q: String,
    #[serde(default)]
    ci: bool,
    dir: Option<String>,
    #[serde(default = "default_limit")]
    limit: usize,
}

const fn default_limit() -> usize {
    20
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectArgs {
    q: String,
    #[serde(default)]
    ci: bool,
    dir: Option<String>,
    #[serde(default = "default_inspect_limit")]
    limit: usize,
    #[serde(default = "default_context_lines")]
    before: u64,
    #[serde(default = "default_context_lines")]
    after: u64,
    #[serde(default = "default_inspect_bytes")]
    max_bytes: usize,
}

const fn default_inspect_limit() -> usize {
    8
}

const fn default_inspect_bytes() -> usize {
    64 * 1024
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum BugDepthArg {
    /// BUGS-DEFAULT-CACHE: an omitted depth is the speed-first survey; heavy
    /// analysis stays behind explicit `deep`/`exhaustive` requests.
    #[default]
    Fast,
    Deep,
    Exhaustive,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SemanticModeArg {
    #[default]
    StaticSafe,
    CompilerAssisted,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BugSearchArgs {
    dir: Option<String>,
    #[serde(default)]
    depth: BugDepthArg,
    #[serde(default = "default_bug_findings")]
    max_findings: usize,
    max_files: Option<usize>,
    max_bytes: Option<u64>,
    #[serde(default)]
    include_low_confidence: bool,
    #[serde(default)]
    semantic_mode: SemanticModeArg,
}

const fn default_bug_findings() -> usize {
    20
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArgs {
    /// Session-bound reference (M#/R#/E#). Mutually exclusive with inline reference fields.
    #[serde(rename = "ref")]
    reference: Option<String>,
    /// Inline file identity for cross-process references. Mutually exclusive with `ref`.
    file_id: Option<String>,
    /// Inline content hash for cross-process references. Mutually exclusive with `ref`.
    hash: Option<String>,
    /// Inline byte range start. Mutually exclusive with `ref`.
    start: Option<u64>,
    /// Inline byte range end. Mutually exclusive with `ref`.
    end: Option<u64>,
    /// Inline index generation. Mutually exclusive with `ref`.
    generation: Option<u64>,
    /// Inline relative path. Mutually exclusive with `ref`.
    path: Option<String>,
    #[serde(default)]
    full: bool,
    lines: Option<LineRange>,
    /// Bypass the session read reuse path and strict engine re verifies.
    #[serde(default)]
    fresh: bool,
}

/// The requested read scope before conversion to a protocol operation.
#[derive(Clone, Debug, Eq, PartialEq)]
enum RequestedShape {
    Full,
    Bytes { start: u64, end: u64 },
    Lines { first: u64, last: u64 },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadManyArgs {
    items: Vec<ReadArgs>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LineRange {
    first: u64,
    last: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextArgs {
    #[serde(rename = "ref")]
    reference: String,
    #[serde(default = "default_context_lines")]
    before: u64,
    #[serde(default = "default_context_lines")]
    after: u64,
}

const fn default_context_lines() -> u64 {
    3
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EditArgs {
    changes: Vec<ReferenceEdit>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceEdit {
    #[serde(rename = "ref")]
    reference: String,
    old: Option<String>,
    text: String,
    start: Option<u64>,
    end: Option<u64>,
    /// Explicit intent that this edit replaces the whole referenced file
    /// content. The adapter and the engine both refuse implicit whole-file
    /// replacement, so this flag is the only opt-in path.
    #[serde(default)]
    replace_file: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateArgs {
    path: String,
    content: String,
    #[serde(default)]
    mkdir_parents: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceArgs {
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationArgs {
    #[serde(rename = "ref")]
    reference: String,
    to: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyArgs {
    refs: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransactionArgs {
    operations: Vec<CompactTransactionOperation>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum CompactTransactionOperation {
    Edit {
        #[serde(rename = "ref")]
        reference: String,
        text: Option<String>,
        #[serde(default)]
        edits: Vec<RelativeEdit>,
    },
    Create {
        path: String,
        content: String,
        #[serde(default)]
        mkdir_parents: bool,
    },
    Delete {
        #[serde(rename = "ref")]
        reference: String,
    },
    Rename {
        #[serde(rename = "ref")]
        reference: String,
        to: String,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelativeEdit {
    start: u64,
    end: u64,
    text: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchArgs {
    operations: Vec<Value>,
}

enum EngineCall {
    Success(ResponseResult, AdapterMetrics),
    Failure(ProtocolError, AdapterMetrics),
}

/// Identifies what a successful mutation touched so session references can be
/// invalidated per file instead of workspace-wide.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MutationScope {
    /// One or more identified files (edit, create, delete, rename).
    Files(Vec<MutatedIdentity>),
    /// Cross-file effect (transaction): drop every session reference.
    Global,
}

impl MutationScope {
    fn files(&self) -> &[MutatedIdentity] {
        const EMPTY: &[MutatedIdentity] = &[];
        match self {
            Self::Files(files) => files.as_slice(),
            Self::Global => EMPTY,
        }
    }
}

/// Captures a mutated file's session identities (file id and relative path).
#[derive(Clone, Debug, PartialEq, Eq)]
struct MutatedIdentity {
    file_id: Option<String>,
    path: String,
}

/// Parses and executes one compact logical request using session-local references.
///
/// # Errors
///
/// Malformed input and invalid/expired references fail before engine execution.
pub fn execute_compact_json(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    request_json: &str,
) -> Result<CompactResponse, AdapterError> {
    let value: Value = serde_json::from_str(request_json)
        .map_err(|error| AdapterError::new("malformed_tool_request", error.to_string()))?;
    let request = parse_request(value)?;
    execute_request(transport, state, request)
}

/// Validates a complete compact request without contacting a runtime.
///
/// # Errors
///
/// Returns a malformed-request error for invalid operations, fields, types,
/// oversized batches, or nested batches.
pub fn validate_compact_json(request_json: &str) -> Result<(), AdapterError> {
    let value: Value = serde_json::from_str(request_json)
        .map_err(|error| AdapterError::new("malformed_tool_request", error.to_string()))?;
    validate_request(parse_request(value)?)
}

fn validate_request(request: CompactRequest) -> Result<(), AdapterError> {
    match request {
        CompactRequest::Search(args) if args.q.is_empty() || args.limit == 0 || args.limit > 20 => {
            Err(AdapterError::new(
                "malformed_tool_request",
                "search requires a non-empty q and limit in 1..=20",
            ))
        }
        CompactRequest::Inspect(args)
            if args.q.is_empty()
                || args.limit == 0
                || args.limit > 20
                || args.before > 50
                || args.after > 50
                || args.max_bytes == 0
                || args.max_bytes > 1024 * 1024 =>
        {
            Err(AdapterError::new(
                "malformed_tool_request",
                "inspect requires q, limit in 1..=20, context <= 50 lines, and max_bytes in 1..=1048576",
            ))
        }
        CompactRequest::Bugs(args) => validate_bug_search(&args),
        CompactRequest::Read(args) if args.full && args.lines.is_some() => Err(AdapterError::new(
            "malformed_tool_request",
            "read full and lines are mutually exclusive",
        )),
        CompactRequest::ReadMany(args) => validate_read_many(&args),
        CompactRequest::Batch(args) => {
            if args.operations.is_empty() || args.operations.len() > MAX_BATCH_OPERATIONS {
                return Err(AdapterError::new(
                    "malformed_tool_request",
                    "batch requires 1..=16 operations",
                ));
            }
            for value in args.operations {
                let operation = parse_request(value)?;
                if matches!(operation, CompactRequest::Batch(_)) {
                    return Err(AdapterError::new(
                        "malformed_tool_request",
                        "nested batches are not supported",
                    ));
                }
                validate_request(operation)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_bug_search(args: &BugSearchArgs) -> Result<(), AdapterError> {
    if args.max_findings == 0 || args.max_findings > 64 {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "bugs max_findings must be in 1..=64",
        ));
    }
    if args
        .max_files
        .is_some_and(|value| value == 0 || value > 50_000)
    {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "bugs max_files must be in 1..=50000",
        ));
    }
    if args
        .max_bytes
        .is_some_and(|value| value == 0 || value > 512 * 1024 * 1024)
    {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "bugs max_bytes must be in 1..=536870912",
        ));
    }
    if args.dir.as_ref().is_some_and(String::is_empty) {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "bugs dir cannot be empty",
        ));
    }
    Ok(())
}

fn validate_read_many(args: &ReadManyArgs) -> Result<(), AdapterError> {
    if args.items.is_empty() || args.items.len() > 64 {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "read_many requires 1..=64 items",
        ));
    }
    if args
        .items
        .iter()
        .any(|item| item.full && item.lines.is_some())
    {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "read_many items cannot combine full and lines",
        ));
    }
    if args.items.iter().any(|item| {
        item.lines
            .is_some_and(|lines| lines.first == 0 || lines.last < lines.first)
    }) {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "read_many contains an invalid line range",
        ));
    }
    // Validate inline reference fields are mutually exclusive with session ref
    for item in &args.items {
        let has_inline = item.file_id.is_some()
            || item.hash.is_some()
            || item.start.is_some()
            || item.end.is_some()
            || item.generation.is_some()
            || item.path.is_some();
        let has_ref = item.reference.is_some();
        if has_inline && has_ref {
            return Err(AdapterError::new(
                "malformed_tool_request",
                "inline reference fields (file_id, hash, start, end, generation, path) are mutually exclusive with session reference (ref)",
            ));
        }
    }
    Ok(())
}

fn parse_request(mut value: Value) -> Result<CompactRequest, AdapterError> {
    // `bugs` is intentionally zero-configuration for agents. The schema and
    // parser both accept {"op":"bugs"}; advanced args are optional.
    if value.get("op").and_then(Value::as_str) == Some("bugs")
        && let Value::Object(object) = &mut value
    {
        object.entry("args".to_owned()).or_insert_with(|| json!({}));
    }
    serde_json::from_value(value)
        .map_err(|error| AdapterError::new("malformed_tool_request", error.to_string()))
}

fn execute_request(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    request: CompactRequest,
) -> Result<CompactResponse, AdapterError> {
    match request {
        CompactRequest::Help => Ok(help()),
        CompactRequest::Project => project(transport, state),
        CompactRequest::ResolvePath(args) => resolve_path(state, &args),
        CompactRequest::Search(args) => search(transport, state, &args),
        CompactRequest::Inspect(args) => inspect(transport, state, &args),
        CompactRequest::Bugs(args) => bugs(transport, state, &args),
        CompactRequest::Read(args) => read(transport, state, &args, false),
        CompactRequest::ReadMany(args) => read_many(transport, state, &args),
        CompactRequest::Context(args) => {
            let source = state.resolve(&args.reference)?;
            let start_line = source.start_line.ok_or_else(|| {
                AdapterError::new("invalid_reference", "context requires a search reference")
            })?;
            let end_line = source.end_line.ok_or_else(|| {
                AdapterError::new("invalid_reference", "context requires a search reference")
            })?;
            let before = args.before.min(50);
            let after = args.after.min(50);
            let requested_last = end_line.saturating_add(after);
            let read_args = ReadArgs {
                reference: Some(args.reference),
                file_id: None,
                hash: None,
                start: None,
                end: None,
                generation: None,
                path: None,
                full: false,
                fresh: false,
                lines: Some(LineRange {
                    first: start_line.saturating_sub(before).max(1),
                    last: source.file_lines.map_or(requested_last, |lines| {
                        requested_last.min(lines.max(end_line))
                    }),
                }),
            };
            read(transport, state, &read_args, true)
        }
        CompactRequest::Edit(args) => edit(transport, state, args),
        CompactRequest::Create(args) => create(transport, state, args),
        CompactRequest::Delete(args) => delete(transport, state, &args),
        CompactRequest::Rename(args) | CompactRequest::Move(args) => rename(transport, state, args),
        CompactRequest::Verify(args) => verify(transport, state, &args),
        CompactRequest::Transaction(args) => transaction(transport, state, args),
        CompactRequest::Recover => recover(transport),
        CompactRequest::Batch(args) => batch(transport, state, args),
    }
}

fn call(
    transport: &mut dyn ZxTransport,
    operation: RequestOperation,
) -> Result<EngineCall, AdapterError> {
    let response = transport.request(operation)?;
    Ok(match response.response.outcome {
        ResponseOutcome::Success(result) => EngineCall::Success(result, response.metrics),
        ResponseOutcome::Failure(error) => EngineCall::Failure(error, response.metrics),
    })
}

/// Rejects a client-supplied path that is not a workspace-relative path
/// inside the authorized namespace.
///
/// The engine validates every path again on its own side; this check is the
/// protection *inside* the tool surface: a hostile path never reaches the
/// engine, and the client receives the same typed security envelope it would
/// have received from the engine.
///
/// The engine's own metadata namespace (`.zx`) is reserved. The mutation
/// surface already refuses it, undo and staging files hold source bytes, and
/// metadata is never part of the searchable workspace — so a scope may not
/// name it either.
fn validate_client_path(value: &str, kind: &str) -> Result<(), ProtocolError> {
    let path = Path::new(value);
    let windows_absolute = value.starts_with("\\\\")
        || value
            .as_bytes()
            .get(1)
            .is_some_and(|separator| *separator == b':');
    let reserved_namespace = path.components().any(|component| {
        matches!(component, Component::Normal(part) if is_reserved_metadata_component(part))
    });
    if value.is_empty()
        || path.is_absolute()
        || windows_absolute
        || reserved_namespace
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(ProtocolError::new(
            ProtocolErrorCode::FilesystemSecurityFailure,
            format!("{kind} path is outside the authorized workspace namespace"),
            Recoverability::Denied,
        ));
    }
    Ok(())
}

/// True when one path component names the engine metadata namespace under the
/// spellings Windows treats as equivalent: ASCII case differences, an NTFS
/// alternate-data-stream suffix (`:stream`), and trailing dots or spaces (which
/// Windows strips from a name) all resolve to `.zx`, so none of them may slip
/// past the guard as a lookalike.
fn is_reserved_metadata_component(component: &OsStr) -> bool {
    let text = component.to_string_lossy();
    let base = text.split(':').next().unwrap_or_default();
    base.trim_end_matches([' ', '.'])
        .eq_ignore_ascii_case(".zx")
}

/// Applies [`validate_client_path`] to a client-supplied scope and turns a
/// rejection into the same failure envelope the engine produces.
fn guard_scope(value: Option<&str>, kind: &str) -> Option<CompactResponse> {
    let value = value?;
    validate_client_path(value, kind)
        .err()
        .map(|error| CompactResponse::failure(&error, CompactMetrics::default()))
}

fn resolve_path(
    state: &SessionState,
    args: &ReferenceArgs,
) -> Result<CompactResponse, AdapterError> {
    let path = state.resolve_path(&args.reference)?;
    Ok(CompactResponse::success(
        object(&json!({"path_ref": args.reference, "file": path})),
        CompactMetrics::default(),
    ))
}

fn attach_path(fields: &mut Map<String, Value>, state: &mut SessionState, path: impl Into<String>) {
    let path = path.into();
    let (reference, _published) = state.intern_path(&path);
    // The relative path is always included so result shapes stay stable whether
    // or not the interned path reference is new to the session.
    fields.insert("file".into(), Value::String(path));
    fields.insert("path_ref".into(), Value::String(reference));
}

fn help() -> CompactResponse {
    CompactResponse::success(
        object(&json!({
            "agent_first": true,
            "default": {
                "intent": "find_or_fix_bugs",
                "call": {"op": "bugs"},
                "behavior": "bounded fast project bug survey with evidence refs, coverage, and explicit unexplored risk; request depth=deep or exhaustive for heavier analysis; no setup required"
            },
            "skills": [
                {
                    "intent": "understand_code",
                    "operation": "inspect",
                    "requires": ["exact query text"],
                    "then": "reuse returned refs instead of retransmitting source"
                },
                {
                    "intent": "find_or_fix_bugs",
                    "call": {"op": "bugs"},
                    "then": "inspect evidence refs, reason about the defect, edit transactionally, rerun bugs and verify"
                },
                {
                    "intent": "deepest_bounded_bug_search",
                    "call": {"op": "bugs", "args": {"depth": "exhaustive"}},
                    "then": "treat unexplored/residual_risk as part of the result; never infer no-bugs from zero findings"
                },
                {
                    "intent": "change_code_safely",
                    "operation": "edit_or_transaction",
                    "requires": ["fresh evidence/source refs", "explicit replacement"],
                    "note": "mutations invalidate stale refs; rerun bugs/verify after repair"
                }
            ],
            "bug_depths": {
                "fast": "default quick defect survey; heavier analysis is explicitly opt-in",
                "deep": "cross-file/local defect search with expanded rules and advisories",
                "exhaustive": "largest bounded P0 search; not a claim of mathematical completeness"
            },
            "rule": "ZX discovers and proves/corroborates defects; the AI agent performs repairs. Zero findings never means zero bugs."
        })),
        CompactMetrics::default(),
    )
}

fn project(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
) -> Result<CompactResponse, AdapterError> {
    match call(transport, RequestOperation::IndexScan)? {
        EngineCall::Success(ResponseResult::Index(index), transport_metrics) => {
            state.set_generation(index.generation);
            let more = index.entries_truncated || index.entries.len() > MAX_PROJECT_FILES;
            let files = index
                .entries
                .into_iter()
                .take(MAX_PROJECT_FILES)
                .map(|file| {
                    let path = file.relative_path.to_string_lossy().into_owned();
                    let reference = state.insert(
                        ReferenceKind::Match,
                        StoredReference {
                            file_id: Some(file.file_id.to_string()),
                            path: path.clone(),
                            hash: Some(file.content_hash.to_string()),
                            start: 0,
                            end: file.size,
                            file_lines: Some(file.lines),
                            generation: Some(index.generation),
                            ..StoredReference::default()
                        },
                    );
                    let mut fields = object(&json!({"ref": reference, "bytes": file.size}));
                    attach_path(&mut fields, state, path);
                    Value::Object(fields)
                })
                .collect::<Vec<_>>();
            let mut metrics = CompactMetrics::default();
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::success(
                object(&json!({
                    "generation": index.generation,
                    "files": index.files,
                    "changed": index.changed,
                    "entries": files,
                    "more": more
                })),
                metrics,
            ))
        }
        other => finish_unexpected(other),
    }
}

fn search(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    args: &SearchArgs,
) -> Result<CompactResponse, AdapterError> {
    if let Some(rejected) = guard_scope(args.dir.as_deref(), "search scope") {
        return Ok(rejected);
    }
    let exact_query = (!args.ci).then_some(args.q.as_bytes());
    let operation = resolve_search_operation(args)?;
    match call(transport, operation)? {
        EngineCall::Success(ResponseResult::Search(result), transport_metrics) => {
            let indexed = transport.indexed_files().unwrap_or_default();
            let (fields, mut metrics) = render_search_result(state, result, exact_query, &indexed);
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::success(object(&fields), metrics))
        }
        other => finish_unexpected(other),
    }
}

fn resolve_search_operation(args: &SearchArgs) -> Result<RequestOperation, AdapterError> {
    if args.q.is_empty() || args.limit == 0 || args.limit > 20 {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "search requires a non-empty q and limit in 1..=20",
        ));
    }
    Ok(RequestOperation::Search(SearchRequest {
        query: args.q.clone(),
        mode: if args.ci {
            SearchMode::ExactCaseInsensitive
        } else {
            SearchMode::Exact
        },
        scope: args.dir.as_ref().map_or(SearchScope::Project, |path| {
            SearchScope::Directory(PathBuf::from(path))
        }),
        filters: SearchFilters::default(),
        limit: args.limit,
        offset: 0,
    }))
}

fn render_search_result(
    state: &mut SessionState,
    result: zx_core::SearchResponse,
    exact_query: Option<&[u8]>,
    indexed: &[crate::IndexedFile],
) -> (Value, CompactMetrics) {
    state.set_generation(result.index_generation);
    let matches = result
        .matches
        .into_iter()
        .map(|item| {
            let path = item.relative_path.to_string_lossy().into_owned();
            let reference = state.insert(
                ReferenceKind::Match,
                StoredReference {
                    file_id: Some(item.file_id.to_string()),
                    path: path.clone(),
                    hash: Some(item.content_hash.to_string()),
                    start: item.start_byte,
                    end: item.end_byte,
                    start_line: Some(item.start_line),
                    end_line: Some(item.end_line),
                    file_lines: indexed
                        .iter()
                        .find(|file| file.id == item.file_id)
                        .and_then(|file| file.lines),
                    content: exact_query.map(<[u8]>::to_vec),
                    generation: Some(result.index_generation),
                    ..StoredReference::default()
                },
            );
            let mut fields = object(&json!({
                "ref": reference,
                "line": item.start_line,
                "column": item.start_column,
            }));
            attach_path(&mut fields, state, path);
            Value::Object(fields)
        })
        .collect::<Vec<_>>();
    let metrics = CompactMetrics {
        source_bytes: result.statistics.source_bytes_read,
        ..CompactMetrics::default()
    };
    let mut fields = object(&json!({"matches": matches}));
    if result.has_more {
        fields.insert("more".into(), Value::Bool(true));
    }
    (Value::Object(fields), metrics)
}

fn inspect(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    args: &InspectArgs,
) -> Result<CompactResponse, AdapterError> {
    if let Some(rejected) = guard_scope(args.dir.as_deref(), "inspect scope") {
        return Ok(rejected);
    }
    let operation = resolve_inspect_operation(args)?;
    match call(transport, operation)? {
        EngineCall::Success(ResponseResult::SearchAndRead(result), transport_metrics) => {
            let (fields, mut metrics) = render_inspect_result(state, result);
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::success(object(&fields), metrics))
        }
        other => finish_unexpected(other),
    }
}

fn resolve_inspect_operation(args: &InspectArgs) -> Result<RequestOperation, AdapterError> {
    if args.q.is_empty()
        || args.limit == 0
        || args.limit > 20
        || args.before > 50
        || args.after > 50
        || args.max_bytes == 0
        || args.max_bytes > 1024 * 1024
    {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "inspect requires q, limit in 1..=20, context <= 50 lines, and max_bytes in 1..=1048576",
        ));
    }
    Ok(RequestOperation::SearchAndRead {
        search: SearchRequest {
            query: args.q.clone(),
            mode: if args.ci {
                SearchMode::ExactCaseInsensitive
            } else {
                SearchMode::Exact
            },
            scope: args.dir.as_ref().map_or(SearchScope::Project, |path| {
                SearchScope::Directory(PathBuf::from(path))
            }),
            filters: SearchFilters::default(),
            limit: args.limit,
            offset: 0,
        },
        context_before: args.before,
        context_after: args.after,
        max_reads: args.limit,
        max_bytes: args.max_bytes,
    })
}

fn render_inspect_result(
    state: &mut SessionState,
    result: zx_protocol::SearchAndReadResult,
) -> (Value, CompactMetrics) {
    state.set_generation(result.search.index_generation);
    let more = result.search.has_more;
    let truncated = result.truncated;
    let next_offset = result.next_offset;
    let mut metrics = CompactMetrics {
        source_bytes: result.search.statistics.source_bytes_read,
        ..CompactMetrics::default()
    };
    let mut contexts = Vec::with_capacity(result.reads.len());
    for read in result.reads {
        let (value, read_metrics) = render_read_result(
            state,
            &read,
            false,
            ReadScope {
                kind: ReadScopeKind::Full,
                lines: None,
                file_lines: None,
            },
        );
        // SearchAndRead materializes context from the same verified bytes used by
        // search. Do not count those context bytes as another filesystem read.
        metrics.duplicate_bytes = metrics
            .duplicate_bytes
            .saturating_add(read_metrics.duplicate_bytes);
        contexts.push(value);
    }
    let mut fields = object(&json!({"contexts": contexts}));
    if more {
        fields.insert("more".into(), Value::Bool(true));
    }
    if truncated {
        fields.insert("truncated".into(), Value::Bool(true));
    }
    if let Some(next_offset) = next_offset {
        fields.insert("next_offset".into(), json!(next_offset));
    }
    (Value::Object(fields), metrics)
}

fn bugs(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    args: &BugSearchArgs,
) -> Result<CompactResponse, AdapterError> {
    if let Some(rejected) = guard_scope(args.dir.as_deref(), "bug-search scope") {
        return Ok(rejected);
    }
    validate_bug_search(args)?;
    let depth = match args.depth {
        BugDepthArg::Fast => BugSearchDepth::Fast,
        BugDepthArg::Deep => BugSearchDepth::Deep,
        BugDepthArg::Exhaustive => BugSearchDepth::Exhaustive,
    };
    let mut budget = BugSearchBudget::for_depth(depth);
    budget.max_findings = args.max_findings;
    if let Some(max_files) = args.max_files {
        budget.max_files = max_files;
    }
    if let Some(max_bytes) = args.max_bytes {
        budget.max_bytes = max_bytes;
    }
    let request = BugSearchRequest {
        scope: args.dir.as_ref().map_or(BugSearchScope::Project, |path| {
            BugSearchScope::Directory(PathBuf::from(path))
        }),
        depth,
        budget,
        include_low_confidence: args.include_low_confidence,
        semantic_mode: match args.semantic_mode {
            SemanticModeArg::StaticSafe => SemanticMode::StaticSafe,
            SemanticModeArg::CompilerAssisted => SemanticMode::CompilerAssisted,
        },
    };
    match call(transport, RequestOperation::BugSearch(request))? {
        EngineCall::Success(ResponseResult::BugSearch(report), transport_metrics) => {
            let (fields, mut metrics) = render_bug_search_result(state, *report);
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::success(object(&fields), metrics))
        }
        other => finish_unexpected(other),
    }
}

fn render_bug_search_result(
    state: &mut SessionState,
    report: zx_protocol::BugSearchReport,
) -> (Value, CompactMetrics) {
    let generation = report.generation;
    state.set_generation(generation);
    let findings = render_bug_findings(state, generation, report.findings);
    let unexplored = report
        .unexplored
        .into_iter()
        .map(|area| {
            json!({
                "kind": unexplored_kind_name(area.kind),
                "count": area.count,
                "detail": area.detail
            })
        })
        .collect::<Vec<_>>();
    let has_unexplored = !unexplored.is_empty();
    let coverage = render_bug_coverage(&report.coverage);
    let source_bytes = report.coverage.source_bytes;
    let fields = json!({
        "generation": report.generation,
        "depth": bug_depth_name(report.depth),
        "analysis_status": analysis_completeness_name(report.completeness),
        "findings": findings,
        "graph": {
            "files": report.graph.file_nodes,
            "facts": report.graph.fact_nodes,
            "edges": report.graph.relation_edges
        },
        "coverage": coverage,
        "unexplored": unexplored,
        "residual_risk": has_unexplored,
        "truncated": report.truncated
    });
    (
        fields,
        CompactMetrics {
            source_bytes,
            ..CompactMetrics::default()
        },
    )
}

fn render_bug_findings(
    state: &mut SessionState,
    generation: u64,
    findings: Vec<zx_protocol::BugFinding>,
) -> Vec<Value> {
    findings
        .into_iter()
        .map(|finding| {
            let evidence = finding
                .evidence
                .into_iter()
                .map(|site| render_bug_evidence(state, generation, &site))
                .collect::<Vec<_>>();
            json!({
                "bug": finding.id,
                "rule": finding.rule,
                "status": finding_status_name(finding.status),
                "severity": finding_severity_name(finding.severity),
                "confidence": finding_confidence_name(finding.confidence),
                "proof_tier": proof_tier_name(finding.proof_tier),
                "class": bug_class_name(finding.class),
                "summary": finding.summary,
                "invariant": finding.invariant,
                "evidence": evidence
            })
        })
        .collect()
}

fn render_bug_evidence(
    state: &mut SessionState,
    generation: u64,
    site: &zx_protocol::EvidenceSite,
) -> Value {
    let path = site.relative_path.to_string_lossy().into_owned();
    let reference = state.insert(
        ReferenceKind::Match,
        StoredReference {
            file_id: Some(site.file_id.to_string()),
            path: path.clone(),
            hash: Some(site.content_hash.to_string()),
            start: site.start_byte,
            end: site.end_byte,
            start_line: Some(site.line),
            end_line: Some(site.line),
            generation: Some(generation),
            ..StoredReference::default()
        },
    );
    let mut fields = object(&json!({
        "ref": reference,
        "line": site.line,
        "start": site.start_byte,
        "end": site.end_byte
    }));
    attach_path(&mut fields, state, path);
    Value::Object(fields)
}

fn render_bug_coverage(coverage: &zx_protocol::BugSearchCoverage) -> Map<String, Value> {
    let mut fields = Map::new();
    macro_rules! add {
        ($name:literal, $field:ident) => {
            fields.insert($name.into(), json!(coverage.$field));
        };
    }
    add!("candidate_files", candidate_files);
    add!("scanned_files", scanned_files);
    add!("skipped_binary", skipped_binary);
    add!("unsupported_encoding", unsupported_encoding);
    add!("source_bytes", source_bytes);
    add!("rules", unique_detectors);
    add!("rule_evaluations", rules_evaluated);
    add!("findings", findings_emitted);
    add!("semantic_files", semantic_files);
    add!("compiler_assisted_files", compiler_assisted_files);
    add!("compiler_frontend_failures", compiler_frontend_failures);
    add!("semantic_cache_hits", semantic_cache_hits);
    add!("semantic_cache_misses", semantic_cache_misses);
    add!("semantic_memory_hits", semantic_memory_hits);
    add!("semantic_persistent_hits", semantic_persistent_hits);
    add!("semantic_cache_stale", semantic_cache_stale);
    add!("semantic_cache_corrupt", semantic_cache_corrupt);
    add!(
        "semantic_cache_persist_failures",
        semantic_cache_persist_failures
    );
    add!("semantic_units_invalidated", semantic_units_invalidated);
    add!("semantic_units_reused", semantic_units_reused);
    add!("semantic_units_reanalyzed", semantic_units_reanalyzed);
    add!(
        "semantic_workspace_units_total",
        semantic_workspace_units_total
    );
    add!("semantic_functions", semantic_functions);
    add!("semantic_operations", semantic_operations);
    add!("cfg_edges", cfg_edges);
    add!("dataflow_nodes", dataflow_nodes);
    add!("dataflow_edges", dataflow_edges);
    add!("resolved_calls", resolved_calls);
    add!("ambiguous_calls", ambiguous_calls);
    add!("unresolved_calls", unresolved_calls);
    add!("alias_points_to_sets", alias_points_to_sets);
    add!("alias_must_pairs", alias_must_pairs);
    add!("alias_strong_updates", alias_strong_updates);
    add!("alias_weak_updates", alias_weak_updates);
    add!("alias_truncated", alias_truncated);
    add!("abstract_iterations", abstract_iterations);
    add!("taint_sources", taint_sources);
    add!("taint_sinks", taint_sinks);
    add!("taint_paths_explored", taint_paths_explored);
    add!("taint_paths_found", taint_paths_found);
    add!("taint_alias_hops", taint_alias_hops);
    add!("taint_sanitizer_suppressions", taint_sanitizer_suppressions);
    add!("taint_uncertain_edges", taint_uncertain_edges);
    add!("semantic_paths_generated", semantic_paths_generated);
    add!("semantic_paths_truncated", semantic_paths_truncated);
    add!("smt_queries", smt_queries);
    add!("smt_sat", smt_sat);
    add!("smt_unsat", smt_unsat);
    add!("smt_unknown", smt_unknown);
    add!("smt_timeout", smt_timeout);
    add!("smt_unsupported", smt_unsupported);
    add!("smt_unavailable", smt_unavailable);
    add!("paths_pruned_unsat", paths_pruned_unsat);
    add!("findings_feasible", findings_feasible);
    add!("findings_unknown", findings_unknown);
    add!("solver_time_ms", solver_time_ms);
    add!("query_bytes", query_bytes);
    add!("concurrency_findings", concurrency_findings);
    add!(
        "concurrency_happens_before_facts",
        concurrency_happens_before_facts
    );
    add!("concurrency_lock_edges", concurrency_lock_edges);
    add!("concurrency_spawn_sites", concurrency_spawn_sites);
    add!("concurrency_await_sites", concurrency_await_sites);
    add!("concurrency_join_sites", concurrency_join_sites);
    add!("concurrency_channel_ops", concurrency_channel_ops);
    add!("concurrency_atomic_ops", concurrency_atomic_ops);
    add!("concurrency_race_candidates", concurrency_race_candidates);
    add!("external_solver_available", external_solver_available);
    add!("binary_files_analyzed", binary_files_analyzed);
    add!("binary_functions", binary_functions);
    add!("binary_instructions", binary_instructions);
    add!("firmware_profiles", firmware_profiles);
    add!("sca_packages", sca_packages);
    add!("sca_advisory_matches", sca_advisory_matches);
    add!("sca_reachable_advisories", sca_reachable_advisories);
    add!("sca_not_proven_reachable", sca_not_proven_reachable);
    add!("sca_unknown_reachability", sca_unknown_reachability);
    add!("proof_backends_available", proof_backends_available);
    extend_bug_defense_coverage(&mut fields, coverage);
    fields
}

/// The compiler-evidence and general-rule counters (`compiler_unavailable_*`,
/// diagnostic conversion counts, and the Layer B stride site buckets) grouped
/// separately so the payload stays reviewable.
fn extend_bug_defense_coverage(
    fields: &mut Map<String, Value>,
    coverage: &zx_protocol::BugSearchCoverage,
) {
    macro_rules! add {
        ($name:literal, $field:ident) => {
            fields.insert($name.into(), json!(coverage.$field));
        };
    }
    add!("compiler_unavailable_files", compiler_unavailable_files);
    add!("compiler_diagnostic_findings", compiler_diagnostic_findings);
    add!("compiler_diagnostics_dropped", compiler_diagnostics_dropped);
    add!(
        "division_by_literal_zero_sites",
        division_by_literal_zero_sites
    );
    add!("division_by_const_zero_sites", division_by_const_zero_sites);
    add!("self_comparison_sites", self_comparison_sites);
    add!("unreachable_statement_sites", unreachable_statement_sites);
}

const fn bug_depth_name(value: BugSearchDepth) -> &'static str {
    match value {
        BugSearchDepth::Fast => "fast",
        BugSearchDepth::Deep => "deep",
        BugSearchDepth::Exhaustive => "exhaustive",
    }
}

/// Names the four explicit completion states of a `bugs()` run so that a
/// failed or unavailable analysis component can never present as a certified
/// clean scan.
const fn analysis_completeness_name(value: AnalysisCompleteness) -> &'static str {
    match value {
        AnalysisCompleteness::CompleteWithFindings => "complete_with_findings",
        AnalysisCompleteness::CompleteWithoutFindings => "complete_without_findings",
        AnalysisCompleteness::Partial => "partial",
        AnalysisCompleteness::FailedComponents => "failed_components",
    }
}

const fn bug_class_name(value: BugClass) -> &'static str {
    match value {
        BugClass::VerificationBlindSpot => "verification_blind_spot",
        BugClass::IncompleteBehavior => "incomplete_behavior",
        BugClass::UnsafeInvariantGap => "unsafe_invariant_gap",
        BugClass::SilentFailureDiscard => "silent_failure_discard",
        BugClass::SuppressedFailure => "suppressed_failure",
        BugClass::CrossFileContractDrift => "cross_file_contract_drift",
        BugClass::SecurityTaintedFlow => "security_tainted_flow",
        BugClass::ConcurrencyRisk => "concurrency_risk",
        BugClass::VulnerableDependency => "vulnerable_dependency",
        BugClass::BinaryRisk => "binary_risk",
        BugClass::CompilerDiagnostic => "compiler_diagnostic",
    }
}

const fn proof_tier_name(value: ProofTier) -> &'static str {
    match value {
        ProofTier::Observation => "observation",
        ProofTier::SemanticPath => "semantic_path",
        ProofTier::Feasible => "feasible",
        ProofTier::Reproduced => "reproduced",
        ProofTier::Counterexample => "counterexample",
        ProofTier::Proven => "proven",
    }
}

const fn finding_status_name(value: FindingStatus) -> &'static str {
    match value {
        FindingStatus::Proven => "proven",
        FindingStatus::Reproducible => "reproducible",
        FindingStatus::High => "high",
        FindingStatus::Hypothesis => "hypothesis",
    }
}

const fn finding_severity_name(value: FindingSeverity) -> &'static str {
    match value {
        FindingSeverity::Critical => "critical",
        FindingSeverity::High => "high",
        FindingSeverity::Medium => "medium",
        FindingSeverity::Low => "low",
        FindingSeverity::Info => "info",
    }
}

const fn finding_confidence_name(value: FindingConfidence) -> &'static str {
    match value {
        FindingConfidence::Certain => "certain",
        FindingConfidence::High => "high",
        FindingConfidence::Medium => "medium",
        FindingConfidence::Low => "low",
    }
}

const fn unexplored_kind_name(value: UnexploredKind) -> &'static str {
    match value {
        UnexploredKind::FileBudget => "file_budget",
        UnexploredKind::ByteBudget => "byte_budget",
        UnexploredKind::UnsupportedEncoding => "unsupported_encoding",
        UnexploredKind::FindingBudget => "finding_budget",
        UnexploredKind::GraphBudget => "graph_budget",
        UnexploredKind::SemanticFrontend => "semantic_frontend",
        UnexploredKind::CrossScopeDependencies => "cross_scope_dependencies",
        UnexploredKind::DeepLocalAnalysis => "deep_local_analysis",
        UnexploredKind::CrossFileContracts => "cross_file_contracts",
        UnexploredKind::AdvancedSymbolic => "advanced_symbolic",
        UnexploredKind::AdvancedConcurrency => "advanced_concurrency",
        UnexploredKind::DynamicProof => "dynamic_proof",
        UnexploredKind::WebResearch => "web_research",
    }
}

fn read(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    args: &ReadArgs,
    context: bool,
) -> Result<CompactResponse, AdapterError> {
    let (source, shape) = resolve_read_request(state, args)?;
    // Session reuse: an identical verified read (same file identity, content
    // hash, and requested scope) answered earlier in this session can be
    // served without a transport round trip. Session mutations invalidate the
    // reused file's entries, and `fresh: true` bypasses reuse for strict
    // engine-verified reads.
    if !args.fresh
        && let Some((reference, stored)) = state.lookup_session_read(
            source.file_id.as_deref().unwrap_or_default(),
            source.hash.as_deref().unwrap_or_default(),
            &shape,
        )
    {
        return Ok(session_reuse_response(state, &reference, stored));
    }
    let operation = to_read_operation(&source, &shape, context)?;
    match call(transport, operation)? {
        EngineCall::Success(ResponseResult::Read(result), transport_metrics) => {
            let (fields, mut metrics) = render_read_result(
                state,
                &result,
                args.fresh,
                read_scope(&shape, source.file_lines),
            );
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::success(object(&fields), metrics))
        }
        other => finish_unexpected(other),
    }
}

/// Renders a session-level reuse answer with no transport round trip.
fn session_reuse_response(
    state: &mut SessionState,
    reference: &str,
    stored: StoredReference,
) -> CompactResponse {
    let bytes = stored.content.as_ref().map_or(0, Vec::len);
    let mut fields = object(&json!({
        "ok": true,
        "ref": reference,
        "start": stored.start,
        "end": stored.end,
        "reused": true,
        "content_state": "reused",
    }));
    attach_path(&mut fields, state, stored.path);
    CompactResponse::success(
        fields,
        CompactMetrics {
            duplicate_bytes: u64::try_from(bytes).unwrap_or(u64::MAX),
            ..CompactMetrics::default()
        },
    )
}

fn read_many(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    args: &ReadManyArgs,
) -> Result<CompactResponse, AdapterError> {
    validate_read_many(args)?;
    let mut results: Vec<Option<Value>> = vec![None; args.items.len()];
    let mut duplicate_bytes: u64 = 0;
    let mut pending: Vec<(usize, RequestOperation, ReadScope)> =
        Vec::with_capacity(args.items.len());
    for (index, item) in args.items.iter().enumerate() {
        let (source, shape) = resolve_read_request(state, item)?;
        if !item.fresh
            && let Some((reference, stored)) = state.lookup_session_read(
                source.file_id.as_deref().unwrap_or_default(),
                source.hash.as_deref().unwrap_or_default(),
                &shape,
            )
        {
            let bytes = stored.content.as_ref().map_or(0, Vec::len);
            let mut fields = object(&json!({
                "ok": true,
                "ref": reference,
                "start": stored.start,
                "end": stored.end,
                "reused": true,
                "content_state": "reused",
            }));
            attach_path(&mut fields, state, stored.path);
            duplicate_bytes =
                duplicate_bytes.saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
            results[index] = Some(Value::Object(fields));
            continue;
        }
        pending.push((
            index,
            to_read_operation(&source, &shape, false)?,
            read_scope(&shape, source.file_lines),
        ));
    }
    let mut metrics = CompactMetrics::default();
    if !pending.is_empty() {
        let operations = pending
            .iter()
            .map(|(_, operation, _)| operation.clone())
            .collect::<Vec<_>>();
        match call(transport, RequestOperation::AgentBatch { operations })? {
            EngineCall::Success(ResponseResult::AgentBatch(outcomes), transport_metrics) => {
                if outcomes.len() != pending.len() {
                    return Err(AdapterError::new(
                        "protocol_failure",
                        "runtime read_many result count does not match request count",
                    ));
                }
                metrics.add_transport(transport_metrics);
                for ((index, _, scope), outcome) in pending.into_iter().zip(outcomes) {
                    match outcome {
                        BatchItemOutcome::Success(ResponseResult::Read(read)) => {
                            let (value, read_metrics) =
                                render_read_result(state, &read, args.items[index].fresh, scope);
                            metrics.source_bytes = metrics
                                .source_bytes
                                .saturating_add(read_metrics.source_bytes);
                            metrics.duplicate_bytes = metrics
                                .duplicate_bytes
                                .saturating_add(read_metrics.duplicate_bytes);
                            results[index] = Some(value);
                        }
                        BatchItemOutcome::Failure(error) => {
                            results[index] = Some(agent_failure_value(&error));
                        }
                        BatchItemOutcome::Success(_) => {
                            return Err(AdapterError::new(
                                "protocol_failure",
                                "runtime returned a non-read read_many result",
                            ));
                        }
                    }
                }
            }
            other => return finish_unexpected(other),
        }
    }
    let results = results
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect::<Vec<_>>();
    metrics.duplicate_bytes = metrics.duplicate_bytes.saturating_add(duplicate_bytes);
    Ok(CompactResponse::success(
        object(&json!({"results": results})),
        metrics,
    ))
}

fn resolve_read_request(
    state: &SessionState,
    args: &ReadArgs,
) -> Result<(StoredReference, RequestedShape), AdapterError> {
    if args.full && args.lines.is_some() {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "read full and lines are mutually exclusive",
        ));
    }

    // Check if inline reference fields are provided (cross-process reference)
    let has_inline = args.file_id.is_some()
        || args.hash.is_some()
        || args.start.is_some()
        || args.end.is_some()
        || args.generation.is_some()
        || args.path.is_some();
    let has_ref = args.reference.is_some();

    // Mutually exclusive: either inline fields OR session reference
    if has_inline && has_ref {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "inline reference fields (file_id, hash, start, end, generation, path) are mutually exclusive with session reference (ref)",
        ));
    }

    let source = if has_inline {
        // Cross-process reference: construct StoredReference from inline fields
        let file_id = args.file_id.as_deref().ok_or_else(|| {
            AdapterError::new(
                "malformed_tool_request",
                "inline reference requires file_id",
            )
        })?;
        let hash = args.hash.as_deref().ok_or_else(|| {
            AdapterError::new("malformed_tool_request", "inline reference requires hash")
        })?;
        let start = args.start.ok_or_else(|| {
            AdapterError::new("malformed_tool_request", "inline reference requires start")
        })?;
        let end = args.end.ok_or_else(|| {
            AdapterError::new("malformed_tool_request", "inline reference requires end")
        })?;
        let path = args.path.as_deref().ok_or_else(|| {
            AdapterError::new("malformed_tool_request", "inline reference requires path")
        })?;
        let generation = args.generation;

        StoredReference {
            kind: ReferenceKind::Read,
            file_id: Some(file_id.to_string()),
            path: path.to_string(),
            hash: Some(hash.to_string()),
            start,
            end,
            start_line: None,
            end_line: None,
            file_lines: None,
            content: None,
            generation,
            // A cross-process inline reference is never a session read entry.
            read_scope: None,
        }
    } else {
        // Session-bound reference
        let reference = args.reference.as_deref().ok_or_else(|| AdapterError::new(
            "malformed_tool_request",
            "read requires either ref or inline reference fields (file_id, hash, start, end, generation, path)",
        ))?;
        state.resolve(reference)?
    };

    let shape = if args.full || matches!(source.kind, ReferenceKind::Edit) {
        RequestedShape::Full
    } else if let Some(lines) = args.lines {
        if lines.first == 0 || lines.last < lines.first {
            return Err(AdapterError::new(
                "malformed_tool_request",
                "line range is invalid",
            ));
        }
        RequestedShape::Lines {
            first: lines.first,
            last: lines.last,
        }
    } else {
        RequestedShape::Bytes {
            start: source.start,
            end: source.end,
        }
    };
    Ok((source, shape))
}

fn to_read_operation(
    source: &StoredReference,
    shape: &RequestedShape,
    context: bool,
) -> Result<RequestOperation, AdapterError> {
    let file_id = parse_file_id(required(
        source.file_id.as_deref(),
        "reference has no file identity",
    )?)?;
    let hash = parse_hash(required(
        source.hash.as_deref(),
        "reference has no content hash",
    )?)?;
    if context {
        let RequestedShape::Lines { first, last } = *shape else {
            return Err(AdapterError::new(
                "malformed_tool_request",
                "context requires line bounds",
            ));
        };
        return Ok(RequestOperation::Context {
            file_id,
            expected_hash: hash,
            first_line: first,
            last_line: last,
        });
    }
    let shape = match shape {
        RequestedShape::Full => ReadShape::Full,
        RequestedShape::Bytes { start, end } => ReadShape::Bytes {
            start: *start,
            end: *end,
        },
        RequestedShape::Lines { first, last } => ReadShape::Lines {
            first: *first,
            last: *last,
        },
    };
    Ok(RequestOperation::Read {
        file_id,
        expected_hash: hash,
        shape,
    })
}

fn resolve_read_operation(
    state: &SessionState,
    args: &ReadArgs,
    context: bool,
) -> Result<RequestOperation, AdapterError> {
    let (source, shape) = resolve_read_request(state, args)?;
    to_read_operation(&source, &shape, context)
}

/// The scope of a requested read, together with the line count of the file
/// it belongs to. The line count is what proves that a stored entry covered
/// the whole file.
fn read_scope(shape: &RequestedShape, file_lines: Option<u64>) -> ReadScope {
    match shape {
        RequestedShape::Full => ReadScope {
            kind: ReadScopeKind::Full,
            lines: None,
            file_lines,
        },
        RequestedShape::Bytes { .. } => ReadScope {
            kind: ReadScopeKind::Bytes,
            lines: None,
            file_lines,
        },
        RequestedShape::Lines { first, last } => ReadScope {
            kind: ReadScopeKind::Lines,
            lines: Some((*first, *last)),
            file_lines,
        },
    }
}

fn render_read_result(
    state: &mut SessionState,
    result: &ReadResult,
    fresh: bool,
    scope: ReadScope,
) -> (Value, CompactMetrics) {
    let file_id = result.file_id.to_string();
    let hash = result.content_hash.to_string();
    let key = format!("{file_id}:{hash}:{}:{}", result.start, result.end);
    let duplicate = state.mark_read_seen(key);
    let source_bytes = u64::try_from(result.bytes.len()).unwrap_or(u64::MAX);
    let path = result.relative_path.to_string_lossy().into_owned();

    // The duplicate render branch is a presentation-layer byte saver for
    // default reads. A `fresh: true` request explicitly asks for engine-side
    // verified content this time, so the re-read must never be reported as
    // `reused:true` even when the bytes happen to repeat (defect D1): the
    // branch is skipped and the content is always emitted with an explicit
    // `fresh`/`fresh_empty` content state.
    if !fresh
        && duplicate
        && let Some(reference) =
            state.find_read_reference(&file_id, &hash, result.start, result.end)
    {
        let mut fields = object(&json!({
            "ok": true,
            "ref": reference,
            "start": result.start,
            "end": result.end,
            "reused": true,
            "content_state": "reused",
            "file_id": file_id,
            "hash": hash,
        }));
        attach_path(&mut fields, state, path);
        return (
            Value::Object(fields),
            CompactMetrics {
                duplicate_bytes: source_bytes,
                ..CompactMetrics::default()
            },
        );
    }

    let reference = state.insert(
        ReferenceKind::Read,
        StoredReference {
            file_id: Some(file_id.clone()),
            path: path.clone(),
            hash: Some(hash.clone()),
            start: result.start,
            end: result.end,
            start_line: scope.lines.map(|lines| lines.0),
            end_line: scope.lines.map(|lines| lines.1),
            file_lines: scope.file_lines,
            content: Some(result.bytes.clone()),
            generation: state.generation,
            read_scope: Some(scope.kind),
            ..StoredReference::default()
        },
    );
    let mut fields = object(&json!({
        "ok": true,
        "ref": reference,
        "start": result.start,
        "end": result.end,
        "content": String::from_utf8_lossy(&result.bytes),
        "content_state": if result.bytes.is_empty() {
            "fresh_empty"
        } else {
            "fresh"
        },
        "file_id": file_id,
        "hash": hash,
    }));
    attach_path(&mut fields, state, path);
    (
        Value::Object(fields),
        CompactMetrics {
            source_bytes,
            ..CompactMetrics::default()
        },
    )
}

fn edit(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    args: EditArgs,
) -> Result<CompactResponse, AdapterError> {
    if args.changes.is_empty() || args.changes.len() > 256 {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "edit requires 1..=256 explicit changes",
        ));
    }
    let count = args.changes.len();
    let mut touched: Vec<MutatedIdentity> = Vec::with_capacity(count);
    let mut operations = Vec::with_capacity(count);
    for change in args.changes {
        let (operation, identity) = resolve_edit(state, change)?;
        touched.push(identity);
        operations.push(operation);
    }
    match call(transport, RequestOperation::Edit { operations })? {
        EngineCall::Success(result, transport_metrics) => {
            let verified = match &result {
                ResponseResult::Edit(_) => 1,
                ResponseResult::Transaction(value) => value.files_verified,
                _ => 0,
            };
            let mut fields = object(&json!({"changed": count, "verified": verified}));
            let generation = match &result {
                ResponseResult::Edit(value) => Some(value.index_generation),
                _ => None,
            };
            state.invalidate_after_mutation(&MutationScope::Files(touched), generation);
            if let ResponseResult::Edit(value) = result {
                let reference = state.insert(
                    ReferenceKind::Edit,
                    StoredReference {
                        file_id: Some(value.file_id.to_string()),
                        path: value.relative_path.to_string_lossy().into_owned(),
                        hash: Some(value.content_hash.to_string()),
                        generation,
                        ..StoredReference::default()
                    },
                );
                fields.insert("ref".into(), Value::String(reference));
            }
            let mut metrics = CompactMetrics::default();
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::success(fields, metrics))
        }
        failure @ EngineCall::Failure(..) => finish_unexpected(failure),
    }
}

fn resolve_edit(
    state: &SessionState,
    change: ReferenceEdit,
) -> Result<(EditOperation, MutatedIdentity), AdapterError> {
    // Request-shape validation first: an explicit replace-file intent may not
    // be combined with any other selector, independent of session state.
    if change.replace_file
        && (change.old.is_some() || change.start.is_some() || change.end.is_some())
    {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "edit replace_file combines with neither old nor start/end",
        ));
    }
    let source = state.resolve(&change.reference)?;
    let (start, end) = if let Some(old) = change.old.as_deref() {
        if change.start.is_some() || change.end.is_some() {
            return Err(AdapterError::new(
                "malformed_tool_request",
                "edit old cannot be combined with start/end",
            ));
        }
        unique_literal_bounds(&source, old)?
    } else {
        relative_bounds(&source, change.start, change.end)?
    };
    // Whole-file replacement is an explicit-intent operation. A file-span
    // reference or a full read proves the span, not the intent, so the
    // default contract refuses and points the caller at the safe paths
    // (span reference, `old` selector, or explicit replace_file:true).
    let covers_whole_file = change.old.is_none()
        && change.start.is_none()
        && change.end.is_none()
        && source.start == 0
        && source.end > 0
        && !matches!(source.kind, ReferenceKind::Edit);
    if covers_whole_file && !change.replace_file {
        return Err(AdapterError::new(
            "invalid_reference",
            "edit would replace the entire file content; implicit whole-file replacement is refused, use a span reference with explicit offsets or an `old` selector, or pass replace_file:true to replace the file on purpose",
        ));
    }
    let identity = MutatedIdentity {
        file_id: source.file_id.clone(),
        path: source.path.clone(),
    };
    Ok((
        EditOperation {
            file_id: parse_file_id(required(
                source.file_id.as_deref(),
                "reference has no file identity",
            )?)?,
            expected_content_hash: parse_hash(required(
                source.hash.as_deref(),
                "reference has no content hash",
            )?)?,
            start_byte: start,
            end_byte: end,
            replacement: change.text.into_bytes(),
            replace_file: change.replace_file,
        },
        identity,
    ))
}

fn unique_literal_bounds(source: &StoredReference, old: &str) -> Result<(u64, u64), AdapterError> {
    if old.is_empty() {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "edit old must not be empty",
        ));
    }
    let content = source.content.as_deref().ok_or_else(|| {
        AdapterError::new("invalid_reference", "edit old requires a read reference")
    })?;
    let needle = old.as_bytes();
    let mut offsets = content
        .windows(needle.len())
        .enumerate()
        .filter_map(|(offset, candidate)| (candidate == needle).then_some(offset));
    let offset = offsets.next().ok_or_else(|| {
        AdapterError::new(
            "malformed_tool_request",
            "edit old was not found in the referenced range",
        )
    })?;
    if offsets.next().is_some() {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "edit old is not unique in the referenced range",
        ));
    }
    let start = source
        .start
        .checked_add(
            u64::try_from(offset)
                .map_err(|_| AdapterError::new("malformed_tool_request", "edit offset overflow"))?,
        )
        .ok_or_else(|| AdapterError::new("malformed_tool_request", "edit offset overflow"))?;
    let length = u64::try_from(needle.len())
        .map_err(|_| AdapterError::new("malformed_tool_request", "edit offset overflow"))?;
    let end = start
        .checked_add(length)
        .ok_or_else(|| AdapterError::new("malformed_tool_request", "edit offset overflow"))?;
    Ok((start, end))
}

fn relative_bounds(
    source: &StoredReference,
    start: Option<u64>,
    end: Option<u64>,
) -> Result<(u64, u64), AdapterError> {
    match (start, end) {
        (None, None) if !matches!(source.kind, ReferenceKind::Edit) => {
            Ok((source.start, source.end))
        }
        (Some(start), Some(end)) if start <= end && end <= source.end - source.start => Ok((
            source.start.checked_add(start).ok_or_else(|| {
                AdapterError::new("malformed_tool_request", "edit offset overflow")
            })?,
            source.start.checked_add(end).ok_or_else(|| {
                AdapterError::new("malformed_tool_request", "edit offset overflow")
            })?,
        )),
        (None, None) => Err(AdapterError::new(
            "malformed_tool_request",
            "edit references require explicit offsets until read",
        )),
        _ => Err(AdapterError::new(
            "malformed_tool_request",
            "edit start/end must both exist inside the referenced range",
        )),
    }
}

fn create(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    args: CreateArgs,
) -> Result<CompactResponse, AdapterError> {
    if let Err(error) = validate_client_path(&args.path, "create") {
        return Ok(CompactResponse::failure(&error, CompactMetrics::default()));
    }
    match call(
        transport,
        RequestOperation::Create {
            relative_path: args.path,
            content: args.content.into_bytes(),
            mkdir_parents: args.mkdir_parents,
        },
    )? {
        EngineCall::Success(ResponseResult::Mutation(result), transport_metrics) => {
            state.invalidate_after_mutation(
                &MutationScope::Files(vec![MutatedIdentity {
                    file_id: None,
                    path: result
                        .relative_path
                        .as_ref()
                        .map_or(String::new(), |path| path.to_string_lossy().into_owned()),
                }]),
                Some(result.index_generation),
            );
            let mut metrics = CompactMetrics::default();
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::success(
                object(&json!({"changed": 1})),
                metrics,
            ))
        }
        other => finish_unexpected(other),
    }
}

fn delete(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    args: &ReferenceArgs,
) -> Result<CompactResponse, AdapterError> {
    let source = state.resolve(&args.reference)?;
    let file_id = parse_file_id(required(
        source.file_id.as_deref(),
        "reference has no file identity",
    )?)?;
    let operation = RequestOperation::Delete {
        file_id,
        expected_hash: parse_hash(required(
            source.hash.as_deref(),
            "reference has no content hash",
        )?)?,
    };
    mutation(
        transport,
        state,
        operation,
        &MutationScope::Files(vec![MutatedIdentity {
            file_id: Some(file_id.to_string()),
            path: source.path,
        }]),
    )
}

fn rename(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    args: DestinationArgs,
) -> Result<CompactResponse, AdapterError> {
    if let Err(error) = validate_client_path(&args.to, "rename destination") {
        return Ok(CompactResponse::failure(&error, CompactMetrics::default()));
    }
    let source = state.resolve(&args.reference)?;
    let file_id = parse_file_id(required(
        source.file_id.as_deref(),
        "reference has no file identity",
    )?)?;
    let operation = RequestOperation::Rename {
        file_id,
        expected_hash: parse_hash(required(
            source.hash.as_deref(),
            "reference has no content hash",
        )?)?,
        destination: args.to.clone(),
    };
    mutation(
        transport,
        state,
        operation,
        &MutationScope::Files(vec![
            MutatedIdentity {
                file_id: Some(file_id.to_string()),
                path: source.path,
            },
            MutatedIdentity {
                file_id: Some(file_id.to_string()),
                path: args.to,
            },
        ]),
    )
}

fn mutation(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    operation: RequestOperation,
    scope: &MutationScope,
) -> Result<CompactResponse, AdapterError> {
    match call(transport, operation)? {
        EngineCall::Success(ResponseResult::Mutation(result), transport_metrics) => {
            state.invalidate_after_mutation(scope, Some(result.index_generation));
            let mut metrics = CompactMetrics::default();
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::success(
                object(&json!({"changed": 1})),
                metrics,
            ))
        }
        other => finish_unexpected(other),
    }
}

fn verify(
    transport: &mut dyn ZxTransport,
    state: &SessionState,
    args: &VerifyArgs,
) -> Result<CompactResponse, AdapterError> {
    let operation = resolve_verify_operation(state, args)?;
    match call(transport, operation)? {
        EngineCall::Success(ResponseResult::Verification(result), transport_metrics) => {
            let mut metrics = CompactMetrics {
                source_bytes: result.bytes_read,
                ..CompactMetrics::default()
            };
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::success(
                object(&json!({
                    "verified": result.files_verified,
                    "scope": "filesystem_and_index",
                    "bytes_read": result.bytes_read,
                    "index_generation": result.index_generation
                })),
                metrics,
            ))
        }
        other => finish_unexpected(other),
    }
}

fn resolve_verify_operation(
    state: &SessionState,
    args: &VerifyArgs,
) -> Result<RequestOperation, AdapterError> {
    if args.refs.is_empty() || args.refs.len() > 256 {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "verify requires 1..=256 references",
        ));
    }
    let states = args
        .refs
        .iter()
        .map(|reference| {
            let source = state.resolve(reference)?;
            Ok(ExpectedFileState {
                file_id: source.file_id.as_deref().map(parse_file_id).transpose()?,
                relative_path: PathBuf::from(source.path),
                content_hash: source.hash.as_deref().map(parse_hash).transpose()?,
                size: None,
                encoding: None,
                line_ending: None,
            })
        })
        .collect::<Result<Vec<_>, AdapterError>>()?;
    Ok(RequestOperation::Verify { states })
}

fn transaction(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    args: TransactionArgs,
) -> Result<CompactResponse, AdapterError> {
    if args.operations.is_empty() || args.operations.len() > 256 {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "transaction requires 1..=256 operations",
        ));
    }
    let mut operations = Vec::with_capacity(args.operations.len());
    for operation in args.operations {
        // The transaction surface also carries client-controlled paths and must
        // apply the same namespace policy before the request reaches the engine.
        let rejected = match &operation {
            CompactTransactionOperation::Create { path, .. } => {
                validate_client_path(path, "transaction create").err()
            }
            CompactTransactionOperation::Rename { to, .. } => {
                validate_client_path(to, "transaction rename destination").err()
            }
            CompactTransactionOperation::Edit { .. }
            | CompactTransactionOperation::Delete { .. } => None,
        };
        if let Some(error) = rejected {
            return Ok(CompactResponse::failure(&error, CompactMetrics::default()));
        }
        let resolved = transaction_operation(state, operation)?;
        if let TransactionOperation::Edit {
            file_id,
            expected_hash,
            edits,
        } = resolved
        {
            if let Some(existing) = operations.iter_mut().find(|candidate| {
                matches!(candidate, TransactionOperation::Edit { file_id: candidate_id, .. } if *candidate_id == file_id)
            }) {
                let TransactionOperation::Edit {
                    expected_hash: candidate_hash,
                    edits: candidate_edits,
                    ..
                } = existing
                else {
                    unreachable!("matched edit operation")
                };
                if *candidate_hash != expected_hash {
                    return Err(AdapterError::new(
                        "invalid_reference",
                        "transaction references disagree about file freshness",
                    ));
                }
                candidate_edits.extend(edits);
            } else {
                operations.push(TransactionOperation::Edit {
                    file_id,
                    expected_hash,
                    edits,
                });
            }
        } else {
            operations.push(resolved);
        }
    }
    match call(transport, RequestOperation::Transaction { operations })? {
        EngineCall::Success(ResponseResult::Transaction(result), transport_metrics) => {
            state.invalidate_after_mutation(&MutationScope::Global, None);
            let mut metrics = CompactMetrics::default();
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::success(
                object(&json!({
                    "changed": result.operations,
                    "verified": result.files_verified
                })),
                metrics,
            ))
        }
        other => finish_unexpected(other),
    }
}

fn transaction_operation(
    state: &SessionState,
    operation: CompactTransactionOperation,
) -> Result<TransactionOperation, AdapterError> {
    Ok(match operation {
        CompactTransactionOperation::Edit {
            reference,
            text,
            edits,
        } => {
            let source = state.resolve(&reference)?;
            let length = source.end.saturating_sub(source.start);
            let edits = match (text, edits.is_empty()) {
                (Some(text), true) => vec![ByteEdit {
                    start_byte: source.start,
                    end_byte: source.end,
                    replacement: text.into_bytes(),
                }],
                (None, false) => edits
                    .into_iter()
                    .map(|edit| {
                        if edit.start > edit.end || edit.end > length {
                            return Err(AdapterError::new(
                                "malformed_tool_request",
                                "transaction edit lies outside its reference",
                            ));
                        }
                        Ok(ByteEdit {
                            start_byte: source.start + edit.start,
                            end_byte: source.start + edit.end,
                            replacement: edit.text.into_bytes(),
                        })
                    })
                    .collect::<Result<Vec<_>, AdapterError>>()?,
                _ => {
                    return Err(AdapterError::new(
                        "malformed_tool_request",
                        "transaction edit requires exactly one of text or edits",
                    ));
                }
            };
            TransactionOperation::Edit {
                file_id: parse_file_id(required(
                    source.file_id.as_deref(),
                    "reference has no file identity",
                )?)?,
                expected_hash: parse_hash(required(
                    source.hash.as_deref(),
                    "reference has no content hash",
                )?)?,
                edits,
            }
        }
        CompactTransactionOperation::Create {
            path,
            content,
            mkdir_parents,
        } => TransactionOperation::Create {
            relative_path: PathBuf::from(path),
            content: content.into_bytes(),
            mkdir_parents,
        },
        CompactTransactionOperation::Delete { reference } => {
            let source = state.resolve(&reference)?;
            TransactionOperation::Delete {
                file_id: parse_file_id(required(
                    source.file_id.as_deref(),
                    "reference has no file identity",
                )?)?,
                expected_hash: parse_hash(required(
                    source.hash.as_deref(),
                    "reference has no content hash",
                )?)?,
            }
        }
        CompactTransactionOperation::Rename { reference, to } => {
            let source = state.resolve(&reference)?;
            TransactionOperation::Rename {
                file_id: parse_file_id(required(
                    source.file_id.as_deref(),
                    "reference has no file identity",
                )?)?,
                expected_hash: parse_hash(required(
                    source.hash.as_deref(),
                    "reference has no content hash",
                )?)?,
                destination: PathBuf::from(to),
            }
        }
    })
}

fn recover(transport: &mut dyn ZxTransport) -> Result<CompactResponse, AdapterError> {
    match call(transport, RequestOperation::RecoverTransactions)? {
        EngineCall::Success(ResponseResult::Recovery(results), transport_metrics) => {
            let mut metrics = CompactMetrics::default();
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::success(
                object(&json!({"recovered": results.len()})),
                metrics,
            ))
        }
        other => finish_unexpected(other),
    }
}

#[derive(Debug)]
enum NativeBatchKind {
    Search { exact_query: Option<Vec<u8>> },
    Read,
    Verify,
    Inspect,
}

fn batch(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    args: BatchArgs,
) -> Result<CompactResponse, AdapterError> {
    if args.operations.is_empty() || args.operations.len() > MAX_BATCH_OPERATIONS {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "batch requires 1..=16 operations",
        ));
    }
    let operations = args
        .operations
        .into_iter()
        .map(parse_request)
        .collect::<Result<Vec<_>, _>>()?;
    if operations
        .iter()
        .any(|operation| matches!(operation, CompactRequest::Batch(_)))
    {
        return Err(AdapterError::new(
            "malformed_tool_request",
            "nested batches are not supported",
        ));
    }

    if let Some(response) = try_native_agent_batch(transport, state, &operations)? {
        return Ok(response);
    }

    // Dependent batches and mutation-bearing batches retain the existing
    // deterministic sequential semantics. This also lets a later operation
    // consume a reference produced by an earlier compact operation. The
    // per-item contract is preserved: an engine or adapter failure stops
    // execution, but every submitted operation keeps an explicit outcome and
    // earlier successes are never discarded.
    let mut metrics = CompactMetrics::default();
    let mut results = Vec::with_capacity(operations.len());
    let mut failed = false;
    for operation in operations {
        if failed {
            results.push(not_executed_batch_value());
            continue;
        }
        match execute_request(transport, state, operation) {
            Ok(response) => {
                metrics.add(response.metrics());
                let item_failed = response.0["ok"] == Value::Bool(false);
                results.push(response.without_metrics());
                failed = item_failed;
            }
            Err(error) => {
                results.push(adapter_failure_batch_value(&error));
                failed = true;
            }
        }
    }
    Ok(CompactResponse::success(
        object(&json!({"results": results})),
        metrics,
    ))
}

fn try_native_agent_batch(
    transport: &mut dyn ZxTransport,
    state: &mut SessionState,
    operations: &[CompactRequest],
) -> Result<Option<CompactResponse>, AdapterError> {
    let mut protocol_operations = Vec::with_capacity(operations.len());
    let mut kinds = Vec::with_capacity(operations.len());
    for operation in operations {
        let Some((protocol, kind)) = prepare_native_batch_operation(state, operation)? else {
            return Ok(None);
        };
        protocol_operations.push(protocol);
        kinds.push(kind);
    }

    let call_result = call(
        transport,
        RequestOperation::AgentBatch {
            operations: protocol_operations,
        },
    )?;
    let (outcomes, transport_metrics) = match call_result {
        EngineCall::Success(ResponseResult::AgentBatch(outcomes), metrics) => (outcomes, metrics),
        other => return finish_unexpected(other).map(Some),
    };
    if outcomes.len() != kinds.len() {
        return Err(AdapterError::new(
            "protocol_failure",
            "runtime agent batch result count does not match request count",
        ));
    }

    let indexed = if kinds
        .iter()
        .any(|kind| matches!(kind, NativeBatchKind::Search { .. }))
    {
        transport.indexed_files().unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut metrics = CompactMetrics::default();
    metrics.add_transport(transport_metrics);
    let mut results = Vec::with_capacity(outcomes.len());
    for (kind, outcome) in kinds.into_iter().zip(outcomes) {
        match outcome {
            BatchItemOutcome::Failure(error) => results.push(agent_failure_value(&error)),
            BatchItemOutcome::Success(result) => {
                let (value, item_metrics) =
                    render_native_batch_item(state, kind, result, &indexed)?;
                metrics.source_bytes = metrics
                    .source_bytes
                    .saturating_add(item_metrics.source_bytes);
                metrics.duplicate_bytes = metrics
                    .duplicate_bytes
                    .saturating_add(item_metrics.duplicate_bytes);
                results.push(value);
            }
        }
    }
    Ok(Some(CompactResponse::success(
        object(&json!({"results": results})),
        metrics,
    )))
}

fn prepare_native_batch_operation(
    state: &SessionState,
    operation: &CompactRequest,
) -> Result<Option<(RequestOperation, NativeBatchKind)>, AdapterError> {
    Ok(match operation {
        CompactRequest::Search(args) => Some((
            resolve_search_operation(args)?,
            NativeBatchKind::Search {
                exact_query: (!args.ci).then(|| args.q.as_bytes().to_vec()),
            },
        )),
        CompactRequest::Inspect(args) => {
            Some((resolve_inspect_operation(args)?, NativeBatchKind::Inspect))
        }
        CompactRequest::Read(args) => match resolve_read_operation(state, args, false) {
            Ok(operation) => Some((operation, NativeBatchKind::Read)),
            Err(error) if error.code == "invalid_reference" => None,
            Err(error) => return Err(error),
        },
        CompactRequest::Context(args) => match resolve_context_operation(state, args) {
            Ok(operation) => Some((operation, NativeBatchKind::Read)),
            Err(error) if error.code == "invalid_reference" => None,
            Err(error) => return Err(error),
        },
        CompactRequest::Verify(args) => match resolve_verify_operation(state, args) {
            Ok(operation) => Some((operation, NativeBatchKind::Verify)),
            Err(error) if error.code == "invalid_reference" => None,
            Err(error) => return Err(error),
        },
        CompactRequest::Help
        | CompactRequest::Project
        | CompactRequest::ResolvePath(_)
        | CompactRequest::Bugs(_)
        | CompactRequest::ReadMany(_)
        | CompactRequest::Edit(_)
        | CompactRequest::Create(_)
        | CompactRequest::Delete(_)
        | CompactRequest::Rename(_)
        | CompactRequest::Move(_)
        | CompactRequest::Transaction(_)
        | CompactRequest::Recover
        | CompactRequest::Batch(_) => None,
    })
}

fn resolve_context_operation(
    state: &SessionState,
    args: &ContextArgs,
) -> Result<RequestOperation, AdapterError> {
    let source = state.resolve(&args.reference)?;
    let start_line = source.start_line.ok_or_else(|| {
        AdapterError::new("invalid_reference", "context requires a search reference")
    })?;
    let end_line = source.end_line.ok_or_else(|| {
        AdapterError::new("invalid_reference", "context requires a search reference")
    })?;
    let before = args.before.min(50);
    let after = args.after.min(50);
    let requested_last = end_line.saturating_add(after);
    let read_args = ReadArgs {
        reference: Some(args.reference.clone()),
        file_id: None,
        hash: None,
        start: None,
        end: None,
        generation: None,
        path: None,
        full: false,
        fresh: false,
        lines: Some(LineRange {
            first: start_line.saturating_sub(before).max(1),
            last: source.file_lines.map_or(requested_last, |lines| {
                requested_last.min(lines.max(end_line))
            }),
        }),
    };
    resolve_read_operation(state, &read_args, true)
}

fn render_native_batch_item(
    state: &mut SessionState,
    kind: NativeBatchKind,
    result: ResponseResult,
    indexed: &[crate::IndexedFile],
) -> Result<(Value, CompactMetrics), AdapterError> {
    match (kind, result) {
        (NativeBatchKind::Search { exact_query }, ResponseResult::Search(result)) => Ok(
            render_search_result(state, result, exact_query.as_deref(), indexed),
        ),
        (NativeBatchKind::Read, ResponseResult::Read(result)) => Ok(render_read_result(
            state,
            &result,
            false,
            ReadScope {
                kind: ReadScopeKind::Full,
                lines: None,
                file_lines: None,
            },
        )),
        (NativeBatchKind::Verify, ResponseResult::Verification(result)) => Ok((
            json!({
                "ok": true,
                "verified": result.files_verified,
                "scope": "filesystem_and_index",
                "bytes_read": result.bytes_read,
                "index_generation": result.index_generation
            }),
            CompactMetrics {
                source_bytes: result.bytes_read,
                ..CompactMetrics::default()
            },
        )),
        (NativeBatchKind::Inspect, ResponseResult::SearchAndRead(result)) => {
            Ok(render_inspect_result(state, result))
        }
        _ => Err(AdapterError::new(
            "protocol_failure",
            "runtime returned an unexpected native batch result kind",
        )),
    }
}

fn finish_unexpected(call: EngineCall) -> Result<CompactResponse, AdapterError> {
    match call {
        EngineCall::Failure(error, transport_metrics) => {
            let mut metrics = CompactMetrics::default();
            metrics.add_transport(transport_metrics);
            Ok(CompactResponse::failure(&error, metrics))
        }
        EngineCall::Success(_, _) => Err(AdapterError::new(
            "protocol_failure",
            "runtime returned an unexpected result kind",
        )),
    }
}

/// Agent-facing classification of a protocol error.
///
/// # Fields
///
/// - `label` is a stable short uppercase token (for example `STALE` or `CONFLICT`)
///   suitable for AI agents to branch on.
/// - `retryable` states whether the agent may retry the same request.
/// - `fs_changed` is `Some` only when the adapter knows the filesystem outcome
///   for the failing operation; absent means "unknown".
pub(crate) struct AgentErrorClass {
    pub label: &'static str,
    pub retryable: bool,
    pub fs_changed: Option<bool>,
}

impl AgentErrorClass {
    fn for_error(error: &ProtocolError) -> Self {
        // Retryability follows the engine's recoverability contract so the
        // `retryable` field can never contradict the `recover` field: `Retry`
        // and `Refresh` mean the same request may succeed after revalidation.
        // The single documented exception is a deterministic edit conflict
        // (the destination still exists), where `recover: refresh` tells the
        // agent to refresh state before replanning, not to repeat the request.
        let retryable = matches!(
            error.recoverability,
            Recoverability::Retry | Recoverability::Refresh
        ) && error.code != ProtocolErrorCode::EditConflict;
        let baseline = match error.code {
            ProtocolErrorCode::InvalidProtocolVersion => "PROTOCOL_VERSION",
            ProtocolErrorCode::MalformedRequest => "MALFORMED",
            ProtocolErrorCode::UnknownOperation | ProtocolErrorCode::UnsupportedOperation => {
                "UNSUPPORTED_OP"
            }
            ProtocolErrorCode::InvalidArguments => "INVALID_ARGUMENT",
            ProtocolErrorCode::RequestTooLarge => "REQUEST_TOO_LARGE",
            ProtocolErrorCode::ResponseTooLarge => "RESPONSE_TOO_LARGE",
            ProtocolErrorCode::InvalidIdentifier => "INVALID_IDENTIFIER",
            ProtocolErrorCode::StaleIndex => "STALE_INDEX",
            ProtocolErrorCode::StaleFile => "STALE",
            ProtocolErrorCode::EditConflict => "CONFLICT",
            ProtocolErrorCode::TransactionFailure => "TRANSACTION",
            ProtocolErrorCode::VerificationFailure => "VERIFY_FAILED",
            ProtocolErrorCode::FilesystemSecurityFailure => "SECURITY",
            ProtocolErrorCode::Canceled => "CANCELED",
            ProtocolErrorCode::InternalEngineFailure => "ENGINE",
        };
        let fs_changed = match error.code {
            // The failing operation completed its filesystem mutation; the
            // adapter cannot know whether rollback restored the previous state.
            //
            // `TransactionFailure` falls through to this same unknown default:
            // commit-stage failures range from "nothing published" to "an
            // unprovable rollback", which the adapter cannot distinguish.
            ProtocolErrorCode::StaleFile
            | ProtocolErrorCode::StaleIndex
            | ProtocolErrorCode::EditConflict
            | ProtocolErrorCode::FilesystemSecurityFailure
            | ProtocolErrorCode::RequestTooLarge
            | ProtocolErrorCode::ResponseTooLarge
            | ProtocolErrorCode::InvalidArguments
            | ProtocolErrorCode::InvalidIdentifier
            | ProtocolErrorCode::MalformedRequest
            | ProtocolErrorCode::InvalidProtocolVersion
            // Cooperative cancellation stops at safe checkpoints: searches,
            // scans, and verification are read-only, aborted transactions
            // never published, and a canceled commit rolls back its applied
            // prefix before surfacing `Canceled`. Final files are unchanged.
            | ProtocolErrorCode::Canceled => Some(false),
            _ => None,
        };
        Self {
            label: baseline,
            retryable,
            fs_changed,
        }
    }
}

/// Builds a stable, structured agent-facing failure payload for one item.
///
/// # Fields
///
/// - `error` labels, `detail` message, `retryable`, `fs_changed`, `recover`.
pub(crate) fn agent_failure_value(error: &ProtocolError) -> Value {
    let class = AgentErrorClass::for_error(error);
    json!({
        "ok": false,
        "error": class.label,
        "detail": error.message,
        "engine_code": error.engine_code.map(|code| format!("{code:?}")),
        "retryable": class.retryable,
        "fs_changed": class.fs_changed,
        "recover": error.recoverability.as_token(),
    })
}

/// Per-item failure for an adapter rejection that happens before an engine
/// call (for example an unknown or expired session reference inside a batch).
fn adapter_failure_batch_value(error: &AdapterError) -> Value {
    json!({
        "ok": false,
        "error": error.code.to_ascii_uppercase(),
        "detail": error.message,
        "retryable": false,
        "fs_changed": false,
        "recover": "denied",
    })
}

/// Per-item outcome for an operation that the compact batch contract did not
/// execute because an earlier item failed.
fn not_executed_batch_value() -> Value {
    json!({
        "ok": false,
        "error": "NOT_EXECUTED",
        "detail": "operation was not executed because an earlier batch item failed",
        "retryable": true,
        "fs_changed": false,
        "recover": "retry",
    })
}

fn required<'a>(value: Option<&'a str>, message: &str) -> Result<&'a str, AdapterError> {
    value.ok_or_else(|| AdapterError::new("invalid_reference", message))
}

fn object(value: &Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}
