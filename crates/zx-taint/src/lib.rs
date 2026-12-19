//! Agent-first, bounded deep bug-search foundation for ZX.
//!
//! This crate deliberately separates defect discovery from repair. It emits
//! compact, source-state-bound findings and evidence that an AI agent can
//! inspect before editing through ZX's transactional mutation layer.

// The taint engine is the public face of this crate. The crate is also
// addressed as `zx_taint` from within itself and from its consumers, so the
// alias keeps `zx_taint::…` paths resolvable in every dependent crate.
extern crate self as zx_taint;

pub mod compact_evidence;
pub mod path_feasibility;
pub mod semantic_cache;
pub mod semantic_state;
pub mod taint;
pub use compact_evidence::{
    CompactEvidence, CompactEvidenceBudget, CompactEvidenceContext, CompactEvidenceExpansion,
    CompactExpansionHandle, CompactPathStep, CompactProofReference, CompactSourceBinaryMapping,
    CompactUncertainty, compact_finding_evidence, expand_compact_finding_evidence,
};

pub use path_feasibility::{
    FeasibilityMetrics, FindingFeasibilityStatus, PathBounds, evaluate_taint_path,
};
pub use semantic_cache::{CacheMode, PersistentLookupState, PersistentSemanticCache};
pub use semantic_state::{
    SemanticContextHashes, build_semantic_index_snapshot, dependency_closure_hashes,
    discover_dependencies, language_fallback_hashes, refresh_dependencies_from_previous,
    semantic_context_hashes, semantic_fingerprint,
};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering as AtomicOrdering},
    },
};
pub use taint::{
    CWE_CODE_INJECTION, CWE_COMMAND_INJECTION, CWE_DESERIALIZATION, CWE_PATH_TRAVERSAL,
    CWE_SQL_INJECTION, CWE_XSS, TaintLabel, TaintMetrics, TaintOptions, TaintPath, TaintReport,
    TaintSeverity, analyze_with_alias,
};
use zx_compiler_frontends::{
    FrontendContext, FrontendMode, analyze_source_with_context, compiler_frontend_supported,
    context_from_compile_commands_json,
};
use zx_index::{
    FileRecord, ProjectIndex, SemanticDependencyRecord, SemanticIndexSnapshot, SemanticIndexStore,
    plan_semantic_invalidation,
};
use zx_semantic_ir::{CompilerValidationStatus, SemanticFile, SemanticProgram};
use zx_types::{
    ContentHash, Deadline, EncodingKind, ErrorCode, FileId, FileKind, LanguageKind, Recoverability,
    SymbolId, ZxError, ZxResult,
};

const HARD_MAX_FILES: usize = 100_000;
const HARD_MAX_BYTES: u64 = 512 * 1024 * 1024;
const HARD_MAX_FINDINGS: usize = 1_000;
const HARD_MAX_CONTRACT_FACTS: usize = 50_000;
const HARD_MAX_SINGLE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_EVIDENCE_PER_FINDING: usize = 8;
const MAX_SUMMARY_BYTES: usize = 320;
const MAX_INVARIANT_BYTES: usize = 320;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BugSearchDepth {
    Fast,
    Deep,
    Exhaustive,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BugSearchScope {
    Project,
    Directory(PathBuf),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BugSearchBudget {
    pub max_files: usize,
    pub max_bytes: u64,
    pub max_findings: usize,
}

impl BugSearchBudget {
    #[must_use]
    pub const fn for_depth(depth: BugSearchDepth) -> Self {
        match depth {
            BugSearchDepth::Fast => Self {
                max_files: 1_000,
                max_bytes: 32 * 1024 * 1024,
                max_findings: 64,
            },
            BugSearchDepth::Deep => Self {
                max_files: 10_000,
                max_bytes: 192 * 1024 * 1024,
                max_findings: 256,
            },
            BugSearchDepth::Exhaustive => Self {
                max_files: 50_000,
                max_bytes: HARD_MAX_BYTES,
                max_findings: 512,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SemanticMode {
    StaticSafe,
    CompilerAssisted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BugSearchRequest {
    pub scope: BugSearchScope,
    pub depth: BugSearchDepth,
    pub budget: BugSearchBudget,
    pub include_low_confidence: bool,
    pub semantic_mode: SemanticMode,
}

impl BugSearchRequest {
    #[must_use]
    pub fn project(depth: BugSearchDepth) -> Self {
        Self {
            scope: BugSearchScope::Project,
            depth,
            budget: BugSearchBudget::for_depth(depth),
            include_low_confidence: false,
            semantic_mode: SemanticMode::StaticSafe,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProofTier {
    Observation,
    SemanticPath,
    Feasible,
    Reproduced,
    Counterexample,
    Proven,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingStatus {
    Proven,
    Reproducible,
    High,
    Hypothesis,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingConfidence {
    Certain,
    High,
    Medium,
    Low,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BugClass {
    VerificationBlindSpot,
    IncompleteBehavior,
    UnsafeInvariantGap,
    SilentFailureDiscard,
    SuppressedFailure,
    CrossFileContractDrift,
    SecurityTaintedFlow,
    ConcurrencyRisk,
    VulnerableDependency,
    BinaryRisk,
    /// Evidence handed over verbatim by a language toolchain (compiler or
    /// analyzer frontend); positions and text are the producer's own.
    CompilerDiagnostic,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceSite {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub content_hash: ContentHash,
    pub start_byte: u64,
    pub end_byte: u64,
    pub line: u64,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FindingAnalysisEvidence {
    pub taint_cwe: Option<String>,
    pub taint_source_model: Option<String>,
    pub taint_sink_model: Option<String>,
    pub call_path: Vec<String>,
    pub dataflow_path: Vec<String>,
    pub alias_hops: usize,
    pub alias_evidence: Vec<String>,
    pub sanitizers: Vec<String>,
    pub branch_constraints: Vec<String>,
    pub path_status: String,
    pub solver_status: Option<String>,
    pub proof_references: Vec<String>,
    pub unresolved_edges: Vec<String>,
    pub complete: bool,
    pub ambiguous: bool,
    pub unresolved: bool,
    pub truncated: bool,
    pub uncertainty: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BugFinding {
    pub id: String,
    pub rule: String,
    pub class: BugClass,
    pub status: FindingStatus,
    pub severity: FindingSeverity,
    pub confidence: FindingConfidence,
    pub proof_tier: ProofTier,
    pub summary: String,
    pub invariant: String,
    pub evidence: Vec<EvidenceSite>,
    pub analysis: Option<FindingAnalysisEvidence>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProgramGraphSummary {
    pub generation: u64,
    pub file_nodes: usize,
    pub fact_nodes: usize,
    pub relation_edges: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BugSearchCoverage {
    pub candidate_files: usize,
    pub scanned_files: usize,
    pub skipped_binary: usize,
    pub unsupported_encoding: usize,
    pub source_bytes: u64,
    pub unique_detectors: usize,
    pub rules_evaluated: usize,
    pub findings_emitted: usize,
    pub semantic_files: usize,
    pub compiler_assisted_files: usize,
    pub compiler_frontend_failures: usize,
    /// Sources whose compiler-assisted attempt could not run at all (missing
    /// tool, sandbox failure, infrastructure timeout). Unlike frontend
    /// failures these never carry producer diagnostics.
    pub compiler_unavailable_files: usize,
    /// Structured producer diagnostics that were converted into findings.
    pub compiler_diagnostic_findings: usize,
    /// Producer diagnostics whose evidence could not be emitted inside the
    /// per-file conversion budget (still retained in the semantic facts).
    pub compiler_diagnostics_dropped: usize,
    /// Sites where the literal-zero divisor rule matched.
    pub division_by_literal_zero_sites: usize,
    /// Sites where the one-hop constant-zero divisor rule matched.
    pub division_by_const_zero_sites: usize,
    /// Sites where the self-comparison rule matched.
    pub self_comparison_sites: usize,
    /// Sites where the unreachable-statement rule matched.
    pub unreachable_statement_sites: usize,
    pub semantic_cache_hits: usize,
    pub semantic_cache_misses: usize,
    pub semantic_memory_hits: usize,
    pub semantic_persistent_hits: usize,
    pub semantic_cache_stale: usize,
    pub semantic_cache_corrupt: usize,
    pub semantic_cache_persist_failures: usize,
    pub semantic_units_invalidated: usize,
    pub semantic_units_reused: usize,
    pub semantic_units_reanalyzed: usize,
    pub semantic_workspace_units_total: usize,
    pub semantic_functions: usize,
    pub semantic_operations: usize,
    pub cfg_edges: usize,
    pub dataflow_nodes: usize,
    pub dataflow_edges: usize,
    pub resolved_calls: usize,
    pub ambiguous_calls: usize,
    pub unresolved_calls: usize,
    pub alias_points_to_sets: usize,
    pub alias_must_pairs: usize,
    pub alias_strong_updates: usize,
    pub alias_weak_updates: usize,
    pub alias_truncated: usize,
    pub abstract_iterations: usize,
    pub taint_sources: usize,
    pub taint_sinks: usize,
    pub taint_paths_explored: usize,
    pub taint_paths_found: usize,
    pub taint_alias_hops: usize,
    pub taint_sanitizer_suppressions: usize,
    pub taint_uncertain_edges: usize,
    pub semantic_paths_generated: usize,
    pub semantic_paths_truncated: usize,
    pub smt_queries: usize,
    pub smt_sat: usize,
    pub smt_unsat: usize,
    pub smt_unknown: usize,
    pub smt_timeout: usize,
    pub smt_unsupported: usize,
    pub smt_unavailable: usize,
    pub paths_pruned_unsat: usize,
    pub findings_feasible: usize,
    pub findings_unknown: usize,
    pub solver_time_ms: u64,
    pub query_bytes: u64,
    pub concurrency_findings: usize,
    pub concurrency_happens_before_facts: usize,
    pub concurrency_lock_edges: usize,
    pub concurrency_spawn_sites: usize,
    pub concurrency_await_sites: usize,
    pub concurrency_join_sites: usize,
    pub concurrency_channel_ops: usize,
    pub concurrency_atomic_ops: usize,
    pub concurrency_race_candidates: usize,
    pub external_solver_available: usize,
    pub binary_files_analyzed: usize,
    pub binary_functions: usize,
    pub binary_instructions: usize,
    pub firmware_profiles: usize,
    pub sca_packages: usize,
    pub sca_advisory_matches: usize,
    pub sca_reachable_advisories: usize,
    pub sca_not_proven_reachable: usize,
    pub sca_unknown_reachability: usize,
    pub proof_backends_available: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnexploredKind {
    FileBudget,
    ByteBudget,
    FindingBudget,
    GraphBudget,
    UnsupportedEncoding,
    SemanticFrontend,
    CrossScopeDependencies,
    DeepLocalAnalysis,
    CrossFileContracts,
    AdvancedSymbolic,
    AdvancedConcurrency,
    DynamicProof,
    WebResearch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnexploredArea {
    pub kind: UnexploredKind,
    pub count: usize,
    pub detail: String,
}

/// Explicit completion semantics for one `bugs()` run. These states prevent a
/// failed analyzer from being reported as a successful clean scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnalysisCompleteness {
    /// Analysis finished inside scope and produced findings.
    CompleteWithFindings,
    /// Analysis finished inside scope and found no defects: no budget cutoff
    /// and no failing component reported.
    CompleteWithoutFindings,
    /// Analysis produced results while blocks of the scope were skipped; the
    /// unexplored list says what was not examined.
    Partial,
    /// A requested analysis component failed or was unavailable for at least
    /// one in-scope source; the run is NOT a certified clean scan.
    FailedComponents,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BugSearchReport {
    pub generation: u64,
    pub depth: BugSearchDepth,
    pub graph: ProgramGraphSummary,
    pub coverage: BugSearchCoverage,
    pub findings: Vec<BugFinding>,
    pub unexplored: Vec<UnexploredArea>,
    pub truncated: bool,
    pub completeness: AnalysisCompleteness,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ScanProfile {
    Standard,
    ProductionSelfScan,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CacheKey {
    generation: u64,
    request: BugSearchRequest,
    profile: ScanProfile,
}

#[derive(Clone, Debug)]
struct CachedReport {
    key: CacheKey,
    report: BugSearchReport,
}

#[derive(Clone, Debug)]
struct CachedSemanticFile {
    content_hash: ContentHash,
    semantic_fingerprint: ContentHash,
    mode: SemanticMode,
    file: Arc<SemanticFile>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SemanticReuse {
    Memory,
    Persistent,
    Reanalyzed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SemanticLookupMetrics {
    reuse: SemanticReuse,
    persistent_state: PersistentLookupState,
    persistence_failed: bool,
}

#[derive(Debug)]
pub struct BugSearchEngine {
    index: Arc<ProjectIndex>,
    cache: Mutex<Option<CachedReport>>,
    semantic_cache: Mutex<BTreeMap<FileId, CachedSemanticFile>>,
    persistent_semantic_cache: PersistentSemanticCache,
    semantic_index: Mutex<Option<Arc<SemanticIndexStore>>>,
    /// BUGS-DEFAULT-CACHE instrumentation: warm cache hits served without
    /// re-analysis and total analysis runs observed by this engine.
    stat_report_cache_hits: AtomicU64,
    stat_analysis_runs: AtomicU64,
}

impl BugSearchEngine {
    #[must_use]
    pub fn new(index: Arc<ProjectIndex>) -> Self {
        let filesystem = index.filesystem();
        Self {
            index,
            cache: Mutex::new(None),
            semantic_cache: Mutex::new(BTreeMap::new()),
            persistent_semantic_cache: PersistentSemanticCache::new(filesystem),
            semantic_index: Mutex::new(None),
            stat_report_cache_hits: AtomicU64::new(0),
            stat_analysis_runs: AtomicU64::new(0),
        }
    }

    /// BUGS-DEFAULT-CACHE instrumentation: `(cache hits, analysis runs)`
    /// observed by this engine instance. A cache hit never bypasses the
    /// freshness walk; it only avoids repeated analysis of an unchanged,
    /// proven-current generation.
    #[must_use]
    pub fn report_cache_statistics(&self) -> (u64, u64) {
        (
            self.stat_report_cache_hits.load(AtomicOrdering::Relaxed),
            self.stat_analysis_runs.load(AtomicOrdering::Relaxed),
        )
    }

    /// Scans the current indexed workspace state and returns bounded findings.
    ///
    /// The engine never edits project source. Every evidence item is tied to the
    /// exact indexed file identity/hash/generation that was analyzed.
    ///
    /// # Errors
    ///
    /// Returns invalid-scope/budget, index, stale-state, encoding, containment,
    /// or filesystem errors. A stale file never yields evidence for old bytes.
    pub fn search(&self, request: &BugSearchRequest) -> ZxResult<BugSearchReport> {
        self.search_profile(request, ScanProfile::Standard, true, &Deadline::unbounded())
    }

    /// Same as [`Self::search`] with cooperative deadline cancellation at
    /// per-file checkpoints (workspace scan included).
    ///
    /// # Errors
    ///
    /// Returns the same errors plus `Canceled` when the deadline expired
    /// before a checkpoint.
    pub fn search_with_deadline(
        &self,
        request: &BugSearchRequest,
        deadline: &Deadline,
    ) -> ZxResult<BugSearchReport> {
        self.search_profile(request, ScanProfile::Standard, true, deadline)
    }

    /// Runs analysis against the already-published project generation without
    /// rediscovering the workspace namespace.
    ///
    /// This is the warm path for callers that already own freshness evidence,
    /// for example immediately after a ZX transaction published its verified
    /// index generation. It deliberately does not pretend to detect arbitrary
    /// external file creation/deletion; callers without such freshness evidence
    /// must use [`Self::search`]. Every file that is read remains hash-bound to
    /// the published generation.
    ///
    /// # Errors
    ///
    /// Returns the same semantic/filesystem errors as [`Self::search`].
    pub fn search_published_generation(
        &self,
        request: &BugSearchRequest,
    ) -> ZxResult<BugSearchReport> {
        self.search_profile(
            request,
            ScanProfile::Standard,
            false,
            &Deadline::unbounded(),
        )
    }

    /// Runs the same deterministic analysis as [`Self::search`] while excluding
    /// intentional dogfood fixtures from the production source population.
    ///
    /// This is the entry point for ZX production self-scan reporting. Findings
    /// from `dogfood_cases/` therefore cannot be counted as production defects.
    ///
    /// # Errors
    ///
    /// Returns the same validation/index/filesystem errors as [`Self::search`].
    pub fn search_production(&self, request: &BugSearchRequest) -> ZxResult<BugSearchReport> {
        self.search_profile(
            request,
            ScanProfile::ProductionSelfScan,
            true,
            &Deadline::unbounded(),
        )
    }

    /// Builds bounded deterministic evidence slices from the same semantic
    /// generation used by bug search. It never rescans project source.
    ///
    /// # Errors
    ///
    /// Returns stale-state errors if the report no longer matches the published
    /// workspace generation, or semantic-index filesystem errors.
    pub fn compact_evidence(
        &self,
        report: &BugSearchReport,
        budget: CompactEvidenceBudget,
    ) -> ZxResult<Vec<CompactEvidence>> {
        let workspace = self.index.snapshot();
        Self::ensure_report_generation(report, workspace.generation())?;
        let semantic = self.semantic_store()?.snapshot();
        Ok(report
            .findings
            .iter()
            .map(|finding| {
                let context = compact_context_for_finding(
                    finding,
                    workspace.as_ref(),
                    semantic.as_ref(),
                    report.generation,
                );
                compact_finding_evidence(finding, &context, budget)
            })
            .collect())
    }

    /// Resolves a deterministic compact-evidence expansion handle without
    /// scanning or reanalyzing source.
    ///
    /// # Errors
    ///
    /// Returns stale-state errors if the report does not match the current
    /// published workspace generation.
    pub fn expand_compact_evidence(
        &self,
        report: &BugSearchReport,
        handle: &str,
    ) -> ZxResult<Option<CompactEvidenceExpansion>> {
        let workspace = self.index.snapshot();
        Self::ensure_report_generation(report, workspace.generation())?;
        let semantic = self.semantic_store()?.snapshot();
        for finding in &report.findings {
            let context = compact_context_for_finding(
                finding,
                workspace.as_ref(),
                semantic.as_ref(),
                report.generation,
            );
            if let Some(expansion) = expand_compact_finding_evidence(finding, &context, handle) {
                return Ok(Some(expansion));
            }
        }
        Ok(None)
    }

    fn ensure_report_generation(report: &BugSearchReport, current_generation: u64) -> ZxResult<()> {
        if report.generation == current_generation {
            return Ok(());
        }
        Err(ZxError::new(
            ErrorCode::StaleVersion,
            format!(
                "bug-search report generation {} is stale; current generation is {}",
                report.generation, current_generation
            ),
            Recoverability::Refresh,
        ))
    }

    fn search_profile(
        &self,
        request: &BugSearchRequest,
        profile: ScanProfile,
        refresh_workspace: bool,
        deadline: &Deadline,
    ) -> ZxResult<BugSearchReport> {
        validate_request(request)?;
        if refresh_workspace {
            self.index.scan_with_deadline(deadline)?;
        }
        let snapshot = self.index.snapshot();
        let key = CacheKey {
            generation: snapshot.generation(),
            request: request.clone(),
            profile,
        };
        if let Some(report) = self.cached(&key) {
            self.stat_report_cache_hits
                .fetch_add(1, AtomicOrdering::Relaxed);
            return Ok(report);
        }

        self.stat_analysis_runs
            .fetch_add(1, AtomicOrdering::Relaxed);
        let mut report = self.analyze_snapshot(request, snapshot.as_ref(), profile, deadline)?;
        if !request.include_low_confidence {
            report
                .findings
                .retain(|finding| finding.confidence != FindingConfidence::Low);
        }
        rank_and_bound(&mut report, request.budget.max_findings);
        self.store_cache(key, report.clone());
        Ok(report)
    }

    fn cached(&self, key: &CacheKey) -> Option<BugSearchReport> {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|cached| cached.key == *key)
            .map(|cached| cached.report.clone())
    }

    fn store_cache(&self, key: CacheKey, report: BugSearchReport) {
        *self.cache.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(CachedReport { key, report });
    }

    fn semantic_store(&self) -> ZxResult<Arc<SemanticIndexStore>> {
        let mut store = self
            .semantic_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = store.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let opened = Arc::new(SemanticIndexStore::open(self.index.filesystem())?);
        *store = Some(Arc::clone(&opened));
        Ok(opened)
    }

    #[allow(clippy::too_many_lines)]
    fn semantic_file(
        &self,
        snapshot: &zx_index::IndexSnapshot,
        record: &FileRecord,
        text: &str,
        mode: SemanticMode,
        semantic_fingerprint: ContentHash,
        force_reanalysis: bool,
    ) -> ZxResult<(Arc<SemanticFile>, SemanticLookupMetrics)> {
        if !force_reanalysis {
            let cache = self
                .semantic_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = cache.get(&record.id)
                && cached.content_hash == record.content_hash
                && cached.semantic_fingerprint == semantic_fingerprint
                && cached.mode == mode
                && compiler_evidence_is_reusable(&cached.file, mode)
            {
                return Ok((
                    Arc::clone(&cached.file),
                    SemanticLookupMetrics {
                        reuse: SemanticReuse::Memory,
                        persistent_state: PersistentLookupState::Hit,
                        persistence_failed: false,
                    },
                ));
            }
        }

        let cache_mode = match mode {
            SemanticMode::StaticSafe => CacheMode::StaticSafe,
            SemanticMode::CompilerAssisted => CacheMode::CompilerAssisted,
        };
        let persistent = if force_reanalysis {
            None
        } else {
            Some(self.persistent_semantic_cache.load(
                record.id,
                cache_mode,
                semantic_fingerprint,
                record.content_hash,
            ))
        };
        if let Some(persistent) = persistent.as_ref()
            && persistent.state == PersistentLookupState::Hit
            && let Some(file) = persistent.file.as_ref()
            && compiler_evidence_is_reusable(file, mode)
        {
            let file = Arc::new(file.clone());
            self.semantic_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(
                    record.id,
                    CachedSemanticFile {
                        content_hash: record.content_hash,
                        semantic_fingerprint,
                        mode,
                        file: Arc::clone(&file),
                    },
                );
            return Ok((
                file,
                SemanticLookupMetrics {
                    reuse: SemanticReuse::Persistent,
                    persistent_state: PersistentLookupState::Hit,
                    persistence_failed: false,
                },
            ));
        }

        let frontend_mode = match mode {
            SemanticMode::StaticSafe => FrontendMode::StaticSafe,
            SemanticMode::CompilerAssisted => FrontendMode::CompilerAssisted,
        };
        let frontend_context = if matches!(mode, SemanticMode::CompilerAssisted) {
            self.frontend_context(snapshot, record)?
        } else {
            FrontendContext::default()
        };
        let result = analyze_source_with_context(
            record.id,
            &record.relative_path,
            record.language,
            record.content_hash,
            text,
            frontend_mode,
            &frontend_context,
        );
        let file = Arc::new(result.semantic);
        let persistence_failed = self
            .persistent_semantic_cache
            .store(cache_mode, semantic_fingerprint, &file)
            .is_err();
        self.semantic_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                record.id,
                CachedSemanticFile {
                    content_hash: record.content_hash,
                    semantic_fingerprint,
                    mode,
                    file: Arc::clone(&file),
                },
            );
        Ok((
            file,
            SemanticLookupMetrics {
                reuse: SemanticReuse::Reanalyzed,
                persistent_state: persistent
                    .as_ref()
                    .map_or(PersistentLookupState::Miss, |lookup| lookup.state),
                persistence_failed,
            },
        ))
    }

    fn frontend_context(
        &self,
        snapshot: &zx_index::IndexSnapshot,
        record: &FileRecord,
    ) -> ZxResult<FrontendContext> {
        if !matches!(
            record.language,
            LanguageKind::C | LanguageKind::Cpp | LanguageKind::ObjectiveC
        ) {
            return Ok(FrontendContext::default());
        }

        let mut contexts = Vec::<FrontendContext>::new();
        for commands in snapshot.files().filter(|candidate| {
            candidate
                .relative_path
                .file_name()
                .is_some_and(|name| name == "compile_commands.json")
                && matches!(
                    candidate.encoding,
                    EncodingKind::Utf8 | EncodingKind::Utf8Bom
                )
        }) {
            let bytes = self.index.read_file_state(
                commands.id,
                &commands.relative_path,
                commands.content_hash,
            )?;
            let Some(context) = context_from_compile_commands_json(
                &bytes,
                self.index.filesystem().root(),
                &record.relative_path,
            ) else {
                continue;
            };
            if !contexts.contains(&context) {
                contexts.push(context);
            }
            if contexts.len() > 1 {
                // Multiple different compile contexts for one source are
                // semantically ambiguous. Do not silently choose one.
                return Ok(FrontendContext::default());
            }
        }

        Ok(contexts.pop().unwrap_or_default())
    }

    fn prune_semantic_cache(&self, live: &BTreeSet<FileId>) {
        self.semantic_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|file_id, _| live.contains(file_id));
    }

    #[allow(clippy::too_many_lines)]
    fn analyze_snapshot(
        &self,
        request: &BugSearchRequest,
        snapshot: &zx_index::IndexSnapshot,
        profile: ScanProfile,
        deadline: &Deadline,
    ) -> ZxResult<BugSearchReport> {
        let fast_mode = matches!(request.depth, BugSearchDepth::Fast);
        let records = snapshot
            .files()
            .filter(|record| in_scope(&request.scope, &record.relative_path))
            .filter(|record| included_by_profile(profile, &record.relative_path))
            .cloned()
            .collect::<Vec<_>>();
        // Fast scans do not consume semantic cache entries. Avoid cloning the
        // entire workspace just to prune that cache on every lightweight run.
        let all_records = if fast_mode {
            Vec::new()
        } else {
            snapshot.files().cloned().collect::<Vec<_>>()
        };
        if !fast_mode {
            let live_ids = all_records
                .iter()
                .map(|record| record.id)
                .collect::<BTreeSet<_>>();
            self.prune_semantic_cache(&live_ids);
        }

        let (all_record_by_id, all_record_by_path, fallback_hashes, semantic_context) =
            if matches!(request.depth, BugSearchDepth::Fast) {
                // Fast does not enter dependency/data-flow analysis. Avoid
                // cloning the complete workspace into several semantic maps.
                // The element types are spelled out because an unannotated
                // `BTreeMap::new()` gives the compiler no way to unify this
                // branch with the Deep/Exhaustive branch below.
                (
                    BTreeMap::<FileId, FileRecord>::new(),
                    BTreeMap::<PathBuf, FileRecord>::new(),
                    BTreeMap::<LanguageKind, ContentHash>::new(),
                    // Never read on the Fast path: every consumer of
                    // `semantic_context` is gated behind a non-Fast check.
                    SemanticContextHashes::default(),
                )
            } else {
                (
                    all_records
                        .iter()
                        .cloned()
                        .map(|record| (record.id, record))
                        .collect::<BTreeMap<_, _>>(),
                    all_records
                        .iter()
                        .cloned()
                        .map(|record| (record.relative_path.clone(), record))
                        .collect::<BTreeMap<_, _>>(),
                    language_fallback_hashes(&all_records),
                    semantic_context_hashes(snapshot, request.semantic_mode),
                )
            };
        let semantic_store = if matches!(request.depth, BugSearchDepth::Fast) {
            None
        } else {
            Some(self.semantic_store()?)
        };
        let previous_semantic = semantic_store.as_ref().map(|store| store.snapshot());
        // The semantic dependency pre-pass is only part of Deep/Exhaustive.
        // Fast is deliberately syntax/rule-only; previously it still read and
        // parsed every semantic candidate here even though no semantic pass
        // would run later, making the advertised fast path unexpectedly slow.
        let semantic_workspace_records = if matches!(request.depth, BugSearchDepth::Fast) {
            Vec::new()
        } else {
            // Mirror the main scan's file and byte budget before any source
            // reads. This prevents dependency discovery from exceeding the
            // caller's declared work budget before the main loop starts.
            let mut eligible_ids = BTreeSet::new();
            let mut planned_files = 0usize;
            let mut planned_bytes = 0u64;
            for record in &records {
                if planned_files >= request.budget.max_files {
                    break;
                }
                planned_files = planned_files.saturating_add(1);
                if matches!(record.file_kind, FileKind::Directory | FileKind::Special) {
                    continue;
                }
                let next_bytes = planned_bytes.saturating_add(record.size);
                if record.size > HARD_MAX_SINGLE_FILE_BYTES || next_bytes > request.budget.max_bytes
                {
                    continue;
                }
                planned_bytes = next_bytes;
                eligible_ids.insert(record.id);
            }
            records
                .iter()
                .filter(|record| {
                    eligible_ids.contains(&record.id)
                        && semantic_candidate(record.language)
                        && !matches!(
                            record.file_kind,
                            FileKind::Binary | FileKind::Directory | FileKind::Special
                        )
                        && matches!(record.encoding, EncodingKind::Utf8 | EncodingKind::Utf8Bom)
                })
                .cloned()
                .collect::<Vec<_>>()
        };

        // Prepare the current semantic dependency graph before any cache lookup.
        // If source bytes are unchanged, prior dependency declarations may be
        // reused as a parse shortcut, but their targets are resolved again
        // against the current namespace. Changed/new files are reparsed from
        // current bytes. This makes transitive invalidation independent of file
        // traversal order and prevents stale A -> B -> C semantic reuse.
        let mut prepared_dependencies = BTreeMap::<FileId, Vec<SemanticDependencyRecord>>::new();
        for record in &semantic_workspace_records {
            deadline.check()?;
            let can_reuse_dependency_shape = previous_semantic
                .as_ref()
                .and_then(|previous| previous.fingerprint(record.id))
                .is_some_and(|fingerprint| fingerprint.inputs.source == record.content_hash);
            let dependencies = if can_reuse_dependency_shape {
                let previous = previous_semantic
                    .as_ref()
                    .map(|snapshot| {
                        snapshot
                            .dependencies_for(record.id)
                            .into_iter()
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                refresh_dependencies_from_previous(record, &previous, &all_record_by_path)
            } else {
                let bytes = self.index.read_file_state(
                    record.id,
                    &record.relative_path,
                    record.content_hash,
                )?;
                let (text, _) = decode_utf8_source(record, &bytes)?;
                discover_dependencies(record, text, &all_record_by_path)
            };
            prepared_dependencies.insert(record.id, dependencies);
        }

        let current_dependencies = prepared_dependencies
            .values()
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        let dependency_closures =
            dependency_closure_hashes(&all_record_by_id, &current_dependencies, &fallback_hashes);
        let prepared_fingerprints = semantic_workspace_records
            .iter()
            .map(|record| {
                let dependencies = prepared_dependencies
                    .get(&record.id)
                    .map_or(&[][..], Vec::as_slice);
                semantic_fingerprint(
                    record,
                    dependencies,
                    &all_record_by_id,
                    &fallback_hashes,
                    &dependency_closures,
                    &semantic_context,
                )
            })
            .collect::<Vec<_>>();
        let invalidation_plan = previous_semantic.as_ref().map_or_else(
            || {
                plan_semantic_invalidation(
                    &zx_index::SemanticIndexSnapshot::default(),
                    &prepared_fingerprints,
                )
            },
            |previous| plan_semantic_invalidation(previous, &prepared_fingerprints),
        );
        let invalidated_semantic_files = invalidation_plan
            .invalidated_files
            .keys()
            .copied()
            .collect::<BTreeSet<_>>();
        let prepared_fingerprints = prepared_fingerprints
            .into_iter()
            .map(|fingerprint| (fingerprint.file_id, fingerprint))
            .collect::<BTreeMap<_, _>>();

        let (record_by_id, record_by_path) = if matches!(request.depth, BugSearchDepth::Fast) {
            (BTreeMap::new(), BTreeMap::new())
        } else {
            (
                records
                    .iter()
                    .cloned()
                    .map(|record| (record.id, record))
                    .collect::<BTreeMap<_, _>>(),
                records
                    .iter()
                    .cloned()
                    .map(|record| (record.relative_path.clone(), record))
                    .collect::<BTreeMap<_, _>>(),
            )
        };

        let mut coverage = BugSearchCoverage {
            candidate_files: records.len(),
            semantic_workspace_units_total: semantic_workspace_records.len(),
            semantic_units_invalidated: invalidated_semantic_files.len(),
            unique_detectors: if matches!(request.depth, BugSearchDepth::Fast) {
                5
            } else {
                11
            },
            ..BugSearchCoverage::default()
        };
        let mut findings = FindingSink::default();
        let mut constants = ContractFactStore::default();
        let mut unexplored = Vec::new();
        let mut truncated = false;
        let mut visited_files = 0usize;
        let mut analysis_bytes_consumed = 0u64;
        let mut file_budget_hit = false;
        let mut byte_budget_skips = 0usize;
        let mut compiler_context_incomplete_files = 0usize;
        let mut semantic_files = Vec::<SemanticFile>::new();
        let mut semantic_dependencies = Vec::<SemanticDependencyRecord>::new();
        let mut sca_packages = Vec::<zx_sca::Package>::new();
        let mut advisory_documents = Vec::<String>::new();

        for record in &records {
            deadline.check()?;
            if visited_files >= request.budget.max_files {
                truncated = true;
                file_budget_hit = true;
                break;
            }
            visited_files = visited_files.saturating_add(1);

            if record.file_kind == FileKind::Directory || record.file_kind == FileKind::Special {
                continue;
            }
            let next_analysis_bytes = analysis_bytes_consumed.saturating_add(record.size);
            if record.size > HARD_MAX_SINGLE_FILE_BYTES
                || next_analysis_bytes > request.budget.max_bytes
            {
                truncated = true;
                byte_budget_skips = byte_budget_skips.saturating_add(1);
                continue;
            }
            // Count every inspected payload, including binary files. Previously
            // only UTF-8 source bytes were added to coverage.source_bytes, so a
            // workspace with many binaries could bypass the aggregate byte cap.
            analysis_bytes_consumed = next_analysis_bytes;

            if record.file_kind == FileKind::Binary {
                if matches!(request.depth, BugSearchDepth::Fast) {
                    coverage.skipped_binary = coverage.skipped_binary.saturating_add(1);
                    continue;
                }
                let bytes = self.index.read_file_state(
                    record.id,
                    &record.relative_path,
                    record.content_hash,
                )?;
                let binary = if matches!(request.depth, BugSearchDepth::Exhaustive) {
                    let (binary, machine_semantic) = zx_binary::lift_to_semantic(
                        record.id,
                        &record.relative_path,
                        record.content_hash,
                        &bytes,
                        100_000,
                    );
                    if !machine_semantic.functions.is_empty() {
                        coverage.semantic_files = coverage.semantic_files.saturating_add(1);
                        coverage.semantic_functions = coverage
                            .semantic_functions
                            .saturating_add(machine_semantic.functions.len());
                        coverage.semantic_operations = coverage.semantic_operations.saturating_add(
                            machine_semantic
                                .functions
                                .iter()
                                .map(|function| function.operations.len())
                                .sum::<usize>(),
                        );
                        coverage.cfg_edges = coverage.cfg_edges.saturating_add(
                            machine_semantic
                                .functions
                                .iter()
                                .map(|function| function.cfg_edges.len())
                                .sum::<usize>(),
                        );
                        semantic_files.push(machine_semantic);
                    }
                    binary
                } else {
                    zx_binary::inspect(&bytes)
                };
                coverage.binary_files_analyzed = coverage.binary_files_analyzed.saturating_add(1);
                coverage.binary_functions = coverage
                    .binary_functions
                    .saturating_add(binary.functions.len());
                coverage.binary_instructions = coverage
                    .binary_instructions
                    .saturating_add(binary.instruction_count);
                if binary.format == zx_binary::BinaryFormat::Raw {
                    let firmware = zx_firmware::analyze(&bytes);
                    if firmware.architecture != zx_binary::Architecture::Unknown {
                        coverage.firmware_profiles = coverage.firmware_profiles.saturating_add(1);
                    }
                }
                continue;
            }

            if !matches!(record.encoding, EncodingKind::Utf8 | EncodingKind::Utf8Bom) {
                coverage.unsupported_encoding = coverage.unsupported_encoding.saturating_add(1);
                continue;
            }

            let bytes = self.index.read_file_state(
                record.id,
                &record.relative_path,
                record.content_hash,
            )?;
            let (text, base_offset) = decode_utf8_source(record, &bytes)?;
            coverage.scanned_files = coverage.scanned_files.saturating_add(1);
            coverage.source_bytes = coverage
                .source_bytes
                .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));

            scan_visibility_rules(record, text, base_offset, &mut findings, &mut coverage);
            scan_arithmetic_flow_rules(record, text, base_offset, &mut findings, &mut coverage);
            if !matches!(request.depth, BugSearchDepth::Fast) {
                scan_deep_local_rules(
                    record,
                    text,
                    base_offset,
                    &mut findings,
                    &mut constants,
                    &mut coverage,
                );

                sca_packages.extend(zx_sca::parse_manifest(&record.relative_path, text));
                if looks_like_advisory_document(&record.relative_path) {
                    advisory_documents.push(text.to_owned());
                }

                if semantic_candidate(record.language) {
                    let dependencies = prepared_dependencies
                        .get(&record.id)
                        .cloned()
                        .unwrap_or_else(|| {
                            discover_dependencies(record, text, &all_record_by_path)
                        });
                    let fingerprint = prepared_fingerprints
                        .get(&record.id)
                        .cloned()
                        .unwrap_or_else(|| {
                            semantic_fingerprint(
                                record,
                                &dependencies,
                                &all_record_by_id,
                                &fallback_hashes,
                                &dependency_closures,
                                &semantic_context,
                            )
                        });
                    let combined_fingerprint = fingerprint.combined();
                    let (semantic, lookup) = self.semantic_file(
                        snapshot,
                        record,
                        text,
                        request.semantic_mode,
                        combined_fingerprint,
                        invalidated_semantic_files.contains(&record.id),
                    )?;
                    match lookup.reuse {
                        SemanticReuse::Memory => {
                            coverage.semantic_memory_hits =
                                coverage.semantic_memory_hits.saturating_add(1);
                            coverage.semantic_cache_hits =
                                coverage.semantic_cache_hits.saturating_add(1);
                            coverage.semantic_units_reused =
                                coverage.semantic_units_reused.saturating_add(1);
                        }
                        SemanticReuse::Persistent => {
                            coverage.semantic_persistent_hits =
                                coverage.semantic_persistent_hits.saturating_add(1);
                            coverage.semantic_cache_hits =
                                coverage.semantic_cache_hits.saturating_add(1);
                            coverage.semantic_units_reused =
                                coverage.semantic_units_reused.saturating_add(1);
                        }
                        SemanticReuse::Reanalyzed => {
                            coverage.semantic_cache_misses =
                                coverage.semantic_cache_misses.saturating_add(1);
                            coverage.semantic_units_reanalyzed =
                                coverage.semantic_units_reanalyzed.saturating_add(1);
                        }
                    }
                    match lookup.persistent_state {
                        PersistentLookupState::Stale => {
                            coverage.semantic_cache_stale =
                                coverage.semantic_cache_stale.saturating_add(1);
                        }
                        PersistentLookupState::Corrupt => {
                            coverage.semantic_cache_corrupt =
                                coverage.semantic_cache_corrupt.saturating_add(1);
                        }
                        PersistentLookupState::Hit | PersistentLookupState::Miss => {}
                    }
                    coverage.semantic_cache_persist_failures = coverage
                        .semantic_cache_persist_failures
                        .saturating_add(usize::from(lookup.persistence_failed));
                    coverage.semantic_files = coverage.semantic_files.saturating_add(1);
                    if semantic.compiler_validated {
                        coverage.compiler_assisted_files =
                            coverage.compiler_assisted_files.saturating_add(1);
                    } else if request.semantic_mode == SemanticMode::CompilerAssisted
                        && compiler_frontend_supported(record.language)
                    {
                        match semantic.compiler_status {
                            CompilerValidationStatus::Rejected => {
                                coverage.compiler_frontend_failures =
                                    coverage.compiler_frontend_failures.saturating_add(1);
                            }
                            CompilerValidationStatus::ContextIncomplete => {
                                compiler_context_incomplete_files =
                                    compiler_context_incomplete_files.saturating_add(1);
                            }
                            CompilerValidationStatus::Unavailable => {
                                coverage.compiler_unavailable_files =
                                    coverage.compiler_unavailable_files.saturating_add(1);
                            }
                            CompilerValidationStatus::Validated
                            | CompilerValidationStatus::NotAttempted => {}
                        }
                    }
                    if request.semantic_mode == SemanticMode::CompilerAssisted
                        && !semantic.compiler_diagnostics.is_empty()
                    {
                        emit_compiler_diagnostic_findings(
                            record,
                            text,
                            base_offset,
                            &semantic.compiler_diagnostics,
                            &mut findings,
                            &mut coverage,
                        );
                    }
                    coverage.semantic_functions = coverage
                        .semantic_functions
                        .saturating_add(semantic.functions.len());
                    coverage.semantic_operations = coverage.semantic_operations.saturating_add(
                        semantic
                            .functions
                            .iter()
                            .map(|function| function.operations.len())
                            .sum::<usize>(),
                    );
                    coverage.cfg_edges = coverage.cfg_edges.saturating_add(
                        semantic
                            .functions
                            .iter()
                            .map(|function| function.cfg_edges.len())
                            .sum::<usize>(),
                    );
                    semantic_dependencies.extend(dependencies);
                    semantic_files.push((*semantic).clone());
                }
            }
        }

        if !matches!(request.depth, BugSearchDepth::Fast) {
            coverage.rules_evaluated = coverage.rules_evaluated.saturating_add(1);
            emit_constant_drift(&constants, &mut findings);

            if semantic_files.is_empty() {
                run_sca_advisories(
                    &sca_packages,
                    advisory_documents,
                    &zx_sca::ReachabilityGraph::default(),
                    &record_by_path,
                    &mut coverage,
                    &mut findings,
                );
            } else {
                coverage.unique_detectors = coverage.unique_detectors.saturating_add(2);
                let program = SemanticProgram {
                    files: semantic_files,
                };
                if profile == ScanProfile::Standard
                    && matches!(&request.scope, BugSearchScope::Project)
                    && !truncated
                    && let Some(store) = semantic_store.as_ref()
                {
                    let final_closure_hashes = dependency_closure_hashes(
                        &all_record_by_id,
                        &semantic_dependencies,
                        &fallback_hashes,
                    );
                    let dependencies_by_owner = semantic_dependencies.iter().cloned().fold(
                        BTreeMap::<FileId, Vec<SemanticDependencyRecord>>::new(),
                        |mut out, dependency| {
                            out.entry(dependency.owner_file)
                                .or_default()
                                .push(dependency);
                            out
                        },
                    );
                    let semantic_fingerprints = program
                        .files
                        .iter()
                        .filter_map(|file| all_record_by_id.get(&file.file_id))
                        .map(|record| {
                            semantic_fingerprint(
                                record,
                                dependencies_by_owner
                                    .get(&record.id)
                                    .map_or(&[][..], Vec::as_slice),
                                &all_record_by_id,
                                &fallback_hashes,
                                &final_closure_hashes,
                                &semantic_context,
                            )
                        })
                        .collect();
                    let successor = build_semantic_index_snapshot(
                        snapshot.generation(),
                        &program,
                        semantic_dependencies,
                        semantic_fingerprints,
                    );
                    let prior = store.snapshot();
                    let fingerprints_changed = prior.fingerprint_count()
                        != successor.fingerprint_count()
                        || successor.fingerprints().any(|fingerprint| {
                            prior.fingerprint(fingerprint.file_id) != Some(fingerprint)
                        });
                    if prior.workspace_generation() != snapshot.generation() || fingerprints_changed
                    {
                        store.publish(successor)?;
                    }
                }
                let dataflow = zx_dataflow::build(&program);
                coverage.dataflow_nodes = dataflow.metrics.nodes;
                coverage.dataflow_edges = dataflow.metrics.edges;
                coverage.resolved_calls = dataflow.metrics.resolved_calls;
                coverage.ambiguous_calls = dataflow.metrics.ambiguous_calls;
                coverage.unresolved_calls = dataflow.metrics.unresolved_calls;

                let alias = zx_alias::analyze(&program);
                coverage.alias_points_to_sets = alias.points_to.len();
                coverage.alias_must_pairs = alias.must_alias_pairs;
                coverage.alias_strong_updates = alias.metrics.strong_updates;
                coverage.alias_weak_updates = alias.metrics.weak_updates;
                coverage.alias_truncated = usize::from(alias.metrics.truncated);

                let abstract_report = zx_abstract::analyze(&program);
                coverage.abstract_iterations = abstract_report.iterations;

                let taint = zx_taint::analyze_with_alias(
                    &program,
                    &dataflow,
                    &alias,
                    zx_taint::TaintOptions {
                        max_paths: request.budget.max_findings,
                        ..zx_taint::TaintOptions::default()
                    },
                );
                coverage.taint_sources = taint.metrics.sources;
                coverage.taint_sinks = taint.metrics.sinks;
                coverage.taint_paths_explored = taint.metrics.paths_explored;
                coverage.taint_paths_found = taint.metrics.paths_found;
                coverage.taint_alias_hops = taint.paths.iter().map(|path| path.alias_hops).sum();
                coverage.taint_sanitizer_suppressions = taint.metrics.sanitizer_suppressed_paths;
                coverage.taint_uncertain_edges = taint.metrics.uncertain_edges;
                let path_bounds = match request.depth {
                    BugSearchDepth::Fast => PathBounds::fast(),
                    BugSearchDepth::Deep => PathBounds::deep(),
                    BugSearchDepth::Exhaustive => PathBounds::exhaustive(),
                };
                let semantic_fingerprints = prepared_fingerprints
                    .iter()
                    .map(|(file_id, fingerprint)| (*file_id, fingerprint.combined()))
                    .collect::<BTreeMap<_, _>>();
                emit_taint_findings(
                    &taint,
                    snapshot.generation(),
                    &program,
                    &dataflow,
                    &abstract_report,
                    &semantic_fingerprints,
                    self.index.filesystem().as_ref(),
                    path_bounds,
                    &record_by_id,
                    &mut coverage,
                    &mut findings,
                )?;

                let concurrency = zx_concurrency::analyze(&program);
                coverage.concurrency_findings = concurrency.findings.len();
                coverage.concurrency_happens_before_facts = concurrency.happens_before.len();
                coverage.concurrency_lock_edges = concurrency.lock_edges.len();
                coverage.concurrency_spawn_sites = concurrency.spawn_sites;
                coverage.concurrency_await_sites = concurrency.await_sites;
                coverage.concurrency_join_sites = concurrency.join_sites;
                coverage.concurrency_channel_ops = concurrency.channel_ops;
                coverage.concurrency_atomic_ops = concurrency.atomic_ops;
                coverage.concurrency_race_candidates = concurrency.race_candidates;
                emit_concurrency_findings(&concurrency, &record_by_id, &mut findings);

                // Proof backend discovery includes Z3 and cvc5. Reuse that
                // single cached capability snapshot instead of launching the
                // same solver probes again through zx-path on every deep scan.
                let proof_backends = zx_proof::discover();
                coverage.external_solver_available =
                    usize::from(proof_backends.iter().any(|backend| {
                        backend.available
                            && matches!(
                                backend.backend,
                                zx_proof::ProofBackend::Z3 | zx_proof::ProofBackend::Cvc5
                            )
                    }));
                coverage.proof_backends_available = proof_backends
                    .iter()
                    .filter(|backend| backend.available)
                    .count();

                let sca_graph = sca_reachability_graph(&program, &dataflow);
                run_sca_advisories(
                    &sca_packages,
                    advisory_documents,
                    &sca_graph,
                    &record_by_path,
                    &mut coverage,
                    &mut findings,
                );
            }
        }

        if coverage.unsupported_encoding > 0 {
            unexplored.push(UnexploredArea {
                kind: UnexploredKind::UnsupportedEncoding,
                count: coverage.unsupported_encoding,
                detail: "source files with non-UTF-8 text were not semantically scanned".to_owned(),
            });
        }
        if file_budget_hit {
            unexplored.push(UnexploredArea {
                kind: UnexploredKind::FileBudget,
                count: coverage.candidate_files.saturating_sub(visited_files),
                detail: "candidate files remain outside the declared file budget".to_owned(),
            });
        }
        if byte_budget_skips > 0 {
            unexplored.push(UnexploredArea {
                kind: UnexploredKind::ByteBudget,
                count: byte_budget_skips,
                detail: "source files were skipped because they exceeded the aggregate or per-file source-byte bound".to_owned(),
            });
        }
        if findings.saturated {
            truncated = true;
            unexplored.push(UnexploredArea {
                kind: UnexploredKind::FindingBudget,
                count: findings.dropped,
                detail: "candidate reservoir reached its hard bound; lower-ranked candidates were discarded while higher-ranked findings were retained".to_owned(),
            });
        }
        if constants.saturated {
            truncated = true;
            unexplored.push(UnexploredArea {
                kind: UnexploredKind::GraphBudget,
                count: constants.dropped,
                detail: "cross-file contract fact storage reached its hard bound; additional contract facts were not retained".to_owned(),
            });
        }
        if matches!(&request.scope, BugSearchScope::Directory(_)) {
            unexplored.push(UnexploredArea {
                kind: UnexploredKind::CrossScopeDependencies,
                count: 1,
                detail: "directory scope is strict; inbound/outbound dependency expansion is not yet widened beyond the selected scope".to_owned(),
            });
        }
        if coverage.compiler_frontend_failures > 0 {
            unexplored.push(UnexploredArea {
                kind: UnexploredKind::SemanticFrontend,
                count: coverage.compiler_frontend_failures,
                detail: "the compiler frontend rejected sources for this scan; those files are covered only by static lowering and the recorded producer diagnostics".to_owned(),
            });
        }
        if coverage.compiler_unavailable_files > 0 {
            unexplored.push(UnexploredArea {
                kind: UnexploredKind::SemanticFrontend,
                count: coverage.compiler_unavailable_files,
                detail: "no usable compiler frontend was available for some in-scope sources; no compiler evidence exists for them in this run".to_owned(),
            });
        }
        if compiler_context_incomplete_files > 0 {
            unexplored.push(UnexploredArea {
                kind: UnexploredKind::SemanticFrontend,
                count: compiler_context_incomplete_files,
                detail: "compiler-assisted Rust probes ran without the project's Cargo dependency/module context; unresolved-name results from those probes are not reported as source defects and require a Cargo-aware check".to_owned(),
            });
        }
        append_deferred_engines(request.depth, &coverage, &mut unexplored);

        let findings = findings.into_vec();
        let fact_nodes = findings
            .len()
            .saturating_add(constants.len)
            .saturating_add(coverage.semantic_operations)
            .saturating_add(coverage.dataflow_nodes);
        let relation_edges = findings
            .len()
            .saturating_add(constants.len)
            .saturating_add(coverage.cfg_edges)
            .saturating_add(coverage.dataflow_edges);
        coverage.findings_emitted = findings.len();
        let completeness = analysis_completeness(
            findings.len(),
            truncated,
            &unexplored,
            coverage.compiler_frontend_failures,
            coverage.compiler_unavailable_files,
            compiler_context_incomplete_files,
        );

        Ok(BugSearchReport {
            generation: snapshot.generation(),
            depth: request.depth,
            graph: ProgramGraphSummary {
                generation: snapshot.generation(),
                file_nodes: coverage
                    .scanned_files
                    .saturating_add(coverage.binary_files_analyzed),
                fact_nodes,
                relation_edges,
            },
            coverage,
            findings,
            unexplored,
            truncated,
            completeness,
        })
    }
}

fn semantic_candidate(language: LanguageKind) -> bool {
    !matches!(
        language,
        LanguageKind::Generic
            | LanguageKind::Unknown
            | LanguageKind::Json
            | LanguageKind::Yaml
            | LanguageKind::Toml
            | LanguageKind::Xml
            | LanguageKind::Html
            | LanguageKind::Css
            | LanguageKind::Hcl
            | LanguageKind::Dockerfile
            | LanguageKind::Make
            | LanguageKind::CMake
            | LanguageKind::JvmBytecode
            | LanguageKind::Cil
            | LanguageKind::Firmware
    )
}

fn looks_like_advisory_document(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    (name.contains("osv") || name.contains("advis"))
        && path
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

fn semantic_evidence(
    records: &BTreeMap<FileId, FileRecord>,
    span: &zx_semantic_ir::SourceSpan,
) -> Option<EvidenceSite> {
    let record = records.get(&span.file_id)?;
    let base = u64::from(record.encoding == EncodingKind::Utf8Bom) * 3;
    Some(EvidenceSite {
        file_id: record.id,
        relative_path: record.relative_path.clone(),
        content_hash: record.content_hash,
        start_byte: span.start_byte.saturating_add(base).min(record.size),
        end_byte: span.end_byte.saturating_add(base).min(record.size),
        line: span.line,
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_taint_findings(
    report: &zx_taint::TaintReport,
    generation: u64,
    program: &SemanticProgram,
    dataflow: &zx_dataflow::DataflowGraph,
    abstract_report: &zx_abstract::AbstractReport,
    semantic_fingerprints: &BTreeMap<FileId, ContentHash>,
    workspace: &zx_fs::WorkspaceFs,
    bounds: PathBounds,
    records: &BTreeMap<FileId, FileRecord>,
    coverage: &mut BugSearchCoverage,
    findings: &mut FindingSink,
) -> ZxResult<()> {
    for path in &report.paths {
        let evidence = [
            semantic_evidence(records, &path.source),
            semantic_evidence(records, &path.sink),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        if evidence.is_empty() {
            continue;
        }
        let severity = match path.severity {
            zx_taint::TaintSeverity::Critical => FindingSeverity::Critical,
            zx_taint::TaintSeverity::High => FindingSeverity::High,
            zx_taint::TaintSeverity::Medium => FindingSeverity::Medium,
            zx_taint::TaintSeverity::Low => FindingSeverity::Low,
        };
        let rule = match path.cwe {
            "CWE-78" => "zx.security.command_injection_flow.v1",
            "CWE-89" => "zx.security.sql_injection_flow.v1",
            "CWE-95" => "zx.security.code_injection_flow.v1",
            "CWE-22" => "zx.security.path_flow.v1",
            "CWE-79" => "zx.security.xss_flow.v1",
            _ => "zx.security.tainted_flow.v1",
        };
        let mut finding = make_finding(
            FindingSpec {
                rule,
                class: BugClass::SecurityTaintedFlow,
                status: FindingStatus::High,
                severity,
                confidence: FindingConfidence::High,
                summary: format!(
                    "{} data reaches {} through an interprocedural semantic data-flow path ({})",
                    path.source_model, path.sink_model, path.cwe
                ),
                invariant: "untrusted data should not reach a security-sensitive sink without a sink-appropriate validation/sanitization policy",
            },
            evidence,
        );
        let feasibility = evaluate_taint_path(
            &finding.id,
            path,
            generation,
            program,
            dataflow,
            abstract_report,
            semantic_fingerprints,
            workspace,
            bounds,
        )?;
        merge_feasibility_coverage(coverage, feasibility.metrics);
        let path_status = match feasibility.status {
            FindingFeasibilityStatus::Feasible => "Feasible",
            FindingFeasibilityStatus::Infeasible => "Infeasible",
            FindingFeasibilityStatus::Unknown => "Unknown",
        };
        finding.analysis = Some(FindingAnalysisEvidence {
            taint_cwe: Some(path.cwe.to_owned()),
            taint_source_model: Some(path.source_model.clone()),
            taint_sink_model: Some(path.sink_model.clone()),
            call_path: bounded_strings(feasibility.call_path, 64),
            dataflow_path: bounded_strings(feasibility.dataflow_path, 128),
            alias_hops: path.alias_hops,
            alias_evidence: bounded_strings(path.alias_evidence.clone(), 64),
            sanitizers: bounded_strings(path.sanitizers.clone(), 16),
            branch_constraints: bounded_strings(feasibility.branch_constraints, 128),
            path_status: path_status.into(),
            solver_status: Some(feasibility.solver_status),
            proof_references: bounded_strings(feasibility.proof_references, 64),
            unresolved_edges: bounded_strings(feasibility.unresolved_edges, 64),
            complete: feasibility.complete,
            ambiguous: feasibility.ambiguous,
            unresolved: feasibility.unresolved,
            truncated: feasibility.truncated,
            uncertainty: bounded_strings(feasibility.uncertainty, 64),
        });
        match feasibility.status {
            FindingFeasibilityStatus::Feasible => {
                finding.proof_tier = ProofTier::Feasible;
                coverage.findings_feasible = coverage.findings_feasible.saturating_add(1);
                findings.push(finding);
            }
            FindingFeasibilityStatus::Infeasible => {
                // Every enumerated semantic path was soundly UNSAT and there was no
                // unresolved/truncated alternative. The taint candidate is pruned.
            }
            FindingFeasibilityStatus::Unknown => {
                finding.proof_tier = ProofTier::SemanticPath;
                coverage.findings_unknown = coverage.findings_unknown.saturating_add(1);
                findings.push(finding);
            }
        }
    }
    Ok(())
}

fn merge_feasibility_coverage(coverage: &mut BugSearchCoverage, metrics: FeasibilityMetrics) {
    coverage.semantic_paths_generated = coverage
        .semantic_paths_generated
        .saturating_add(metrics.semantic_paths_generated);
    coverage.semantic_paths_truncated = coverage
        .semantic_paths_truncated
        .saturating_add(metrics.semantic_paths_truncated);
    coverage.smt_queries = coverage.smt_queries.saturating_add(metrics.smt_queries);
    coverage.smt_sat = coverage.smt_sat.saturating_add(metrics.smt_sat);
    coverage.smt_unsat = coverage.smt_unsat.saturating_add(metrics.smt_unsat);
    coverage.smt_unknown = coverage.smt_unknown.saturating_add(metrics.smt_unknown);
    coverage.smt_timeout = coverage.smt_timeout.saturating_add(metrics.smt_timeout);
    coverage.smt_unsupported = coverage
        .smt_unsupported
        .saturating_add(metrics.smt_unsupported);
    coverage.smt_unavailable = coverage
        .smt_unavailable
        .saturating_add(metrics.smt_unavailable);
    coverage.paths_pruned_unsat = coverage
        .paths_pruned_unsat
        .saturating_add(metrics.paths_pruned_unsat);
    coverage.solver_time_ms = coverage
        .solver_time_ms
        .saturating_add(metrics.solver_time_ms);
    coverage.query_bytes = coverage.query_bytes.saturating_add(metrics.query_bytes);
}

fn bounded_strings(mut values: Vec<String>, maximum: usize) -> Vec<String> {
    values.truncate(maximum);
    values
}

fn emit_concurrency_findings(
    report: &zx_concurrency::ConcurrencyReport,
    records: &BTreeMap<FileId, FileRecord>,
    findings: &mut FindingSink,
) {
    for candidate in &report.findings {
        let Some(evidence) = semantic_evidence(records, &candidate.span) else {
            continue;
        };
        let (severity, summary) = match candidate.kind {
            zx_concurrency::ConcurrencyFindingKind::AwaitWhileLocked => (
                FindingSeverity::High,
                format!(
                    "lock may remain held across an await/suspension point: {}",
                    candidate.detail
                ),
            ),
            zx_concurrency::ConcurrencyFindingKind::UnlockWithoutLock
            | zx_concurrency::ConcurrencyFindingKind::UnmatchedJoin
            | zx_concurrency::ConcurrencyFindingKind::ChannelOrderRisk => {
                (FindingSeverity::Medium, candidate.detail.clone())
            }
            zx_concurrency::ConcurrencyFindingKind::PotentialDeadlockCycle
            | zx_concurrency::ConcurrencyFindingKind::PotentialDataRace => {
                (FindingSeverity::High, candidate.detail.clone())
            }
        };
        let mut finding = make_finding(
            FindingSpec {
                rule: "zx.concurrency.semantic_lock_state.v1",
                class: BugClass::ConcurrencyRisk,
                status: FindingStatus::Hypothesis,
                severity,
                confidence: FindingConfidence::Medium,
                summary,
                invariant: "concurrent state transitions and lock ordering should not permit suspension hazards, unmatched releases, or cyclic acquisition order",
            },
            vec![evidence],
        );
        finding.proof_tier = ProofTier::SemanticPath;
        findings.push(finding);
    }
}

fn sca_reachability_graph(
    program: &SemanticProgram,
    dataflow: &zx_dataflow::DataflowGraph,
) -> zx_sca::ReachabilityGraph {
    let mut graph = zx_sca::ReachabilityGraph::default();
    let mut indegree = BTreeMap::<String, usize>::new();

    for (_, function) in program.iter_functions() {
        indegree.entry(function.qualified_name.clone()).or_default();
        let lowered = function.qualified_name.to_ascii_lowercase();
        let dotted_main = lowered
            .rsplit_once('.')
            .is_some_and(|(_, suffix)| suffix == "main");
        if lowered == "main" || lowered.ends_with("::main") || dotted_main {
            graph.add_entry_point(&function.qualified_name);
        }
    }

    for edge in &dataflow.call_graph {
        graph.add_edge(&edge.caller_name, &edge.callee_name);
        *indegree.entry(edge.callee_name.clone()).or_default() += 1;
        indegree.entry(edge.caller_name.clone()).or_default();
    }

    if graph.entry_points.is_empty() {
        for (function, degree) in &indegree {
            if *degree == 0 {
                graph.add_entry_point(function);
            }
        }
    }

    graph.complete_for_scope = dataflow.metrics.unresolved_calls == 0
        && dataflow.metrics.ambiguous_calls == 0
        && program
            .files
            .iter()
            .all(|file| file.capabilities.calls == zx_semantic_ir::CapabilityLevel::Exact);
    graph
}

fn run_sca_advisories(
    packages: &[zx_sca::Package],
    advisory_documents: Vec<String>,
    reachability: &zx_sca::ReachabilityGraph,
    records: &BTreeMap<PathBuf, FileRecord>,
    coverage: &mut BugSearchCoverage,
    findings: &mut FindingSink,
) {
    coverage.sca_packages = packages.len();
    let mut detector_active = false;
    for advisory in advisory_documents {
        let matches = zx_sca::match_osv_json(packages, &advisory, reachability);
        coverage.sca_advisory_matches = coverage.sca_advisory_matches.saturating_add(matches.len());
        coverage.sca_reachable_advisories = coverage
            .sca_reachable_advisories
            .saturating_add(matches.iter().filter(|item| item.reachable()).count());
        coverage.sca_not_proven_reachable = coverage.sca_not_proven_reachable.saturating_add(
            matches
                .iter()
                .filter(|item| item.reachability == zx_sca::ReachabilityStatus::NotProvenReachable)
                .count(),
        );
        coverage.sca_unknown_reachability = coverage.sca_unknown_reachability.saturating_add(
            matches
                .iter()
                .filter(|item| item.reachability == zx_sca::ReachabilityStatus::Unknown)
                .count(),
        );
        detector_active |= !matches.is_empty();
        emit_sca_findings(&matches, records, findings);
    }
    if detector_active {
        coverage.unique_detectors = coverage.unique_detectors.saturating_add(1);
    }
}

fn emit_sca_findings(
    matches: &[zx_sca::AdvisoryMatch],
    records: &BTreeMap<PathBuf, FileRecord>,
    findings: &mut FindingSink,
) {
    for advisory in matches {
        let Some(record) = sca_manifest_record(records, &advisory.package.manifest) else {
            continue;
        };
        let evidence = site(record, 0, record.size.min(1), 1);
        let (status, severity, confidence, suffix, proof_tier) = match advisory.reachability {
            zx_sca::ReachabilityStatus::Reachable => (
                FindingStatus::High,
                FindingSeverity::High,
                FindingConfidence::High,
                format!(
                    "; affected symbol is reachable through semantic call path {}",
                    advisory.call_path.join(" -> ")
                ),
                ProofTier::SemanticPath,
            ),
            zx_sca::ReachabilityStatus::NotProvenReachable => (
                FindingStatus::Hypothesis,
                FindingSeverity::Medium,
                FindingConfidence::Medium,
                "; affected symbols were identified but no entrypoint call path was proven".into(),
                ProofTier::Observation,
            ),
            zx_sca::ReachabilityStatus::Unknown => (
                FindingStatus::Hypothesis,
                FindingSeverity::Medium,
                FindingConfidence::Medium,
                "; reachability is unknown because symbol mapping or call-graph completeness is insufficient".into(),
                ProofTier::Observation,
            ),
        };
        let mut finding = make_finding(
            FindingSpec {
                rule: "zx.sca.local_advisory_match.v2",
                class: BugClass::VulnerableDependency,
                status,
                severity,
                confidence,
                summary: format!(
                    "{} {} matches advisory {}{}",
                    advisory.package.name, advisory.package.version, advisory.advisory_id, suffix
                ),
                invariant: "a vulnerable package version must not be classified as reachable unless an entrypoint-to-affected-symbol semantic path is evidenced",
            },
            vec![evidence],
        );
        finding.proof_tier = proof_tier;
        findings.push(finding);
    }
}

fn sca_manifest_record<'a>(
    records: &'a BTreeMap<PathBuf, FileRecord>,
    manifest: &Path,
) -> Option<&'a FileRecord> {
    records.get(manifest).or_else(|| {
        let target = sca_path_key(manifest);
        records
            .iter()
            .find(|(path, _)| sca_path_key(path) == target)
            .map(|(_, record)| record)
    })
}

fn sca_path_key(path: &Path) -> String {
    let key = path
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_owned();
    #[cfg(windows)]
    {
        key.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        key
    }
}

#[derive(Debug, Default)]
struct FindingSink {
    findings: Vec<BugFinding>,
    saturated: bool,
    dropped: usize,
}

impl FindingSink {
    fn push(&mut self, finding: BugFinding) {
        if self.findings.len() < HARD_MAX_FINDINGS {
            self.findings.push(finding);
            return;
        }
        self.saturated = true;
        self.dropped = self.dropped.saturating_add(1);
        let Some((worst_index, worst)) = self
            .findings
            .iter()
            .enumerate()
            .max_by(|(_, left), (_, right)| compare_findings(left, right))
        else {
            return;
        };
        if compare_findings(&finding, worst) == Ordering::Less {
            self.findings[worst_index] = finding;
        }
    }

    fn into_vec(self) -> Vec<BugFinding> {
        self.findings
    }
}

#[derive(Debug, Default)]
struct ContractFactStore {
    by_key: BTreeMap<(String, String), Vec<ConstantFact>>,
    len: usize,
    saturated: bool,
    dropped: usize,
}

impl ContractFactStore {
    fn insert(&mut self, key: (String, String), fact: ConstantFact) {
        if self.len >= HARD_MAX_CONTRACT_FACTS {
            self.saturated = true;
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.by_key.entry(key).or_default().push(fact);
        self.len = self.len.saturating_add(1);
    }
}

#[derive(Clone, Debug)]
struct ConstantFact {
    value: String,
    site: EvidenceSite,
}

#[allow(clippy::too_many_lines)]
fn compact_context_for_finding(
    finding: &BugFinding,
    workspace: &zx_index::IndexSnapshot,
    semantic: &SemanticIndexSnapshot,
    expected_generation: u64,
) -> CompactEvidenceContext {
    const MAX_CONTEXT_REFERENCES: usize = 2_048;
    let mut context = CompactEvidenceContext::default();
    if semantic.workspace_generation() != expected_generation {
        context.uncertainty.push(CompactUncertainty {
            category: "semantic-index-generation".into(),
            detail: format!(
                "semantic index generation {} does not match finding generation {}",
                semantic.workspace_generation(),
                expected_generation
            ),
        });
        return context;
    }

    let source_symbol = finding
        .evidence
        .first()
        .and_then(|site| symbol_for_site(semantic, site));
    let sink_symbol = finding
        .evidence
        .last()
        .and_then(|site| symbol_for_site(semantic, site));

    if let Some(symbol_id) = source_symbol
        && let Some(symbol) = semantic.symbol(symbol_id)
    {
        context.symbol = Some(symbol.qualified_name.clone());
        for reference in symbol.references.iter().take(MAX_CONTEXT_REFERENCES) {
            if let Some(site) = semantic_location_to_site(workspace, &reference.location) {
                context.relevant_references.push(site);
            }
        }
        if symbol.references.len() > MAX_CONTEXT_REFERENCES {
            context.uncertainty.push(CompactUncertainty {
                category: "reference-context-bound".into(),
                detail: format!(
                    "{} additional semantic reference(s) require targeted expansion",
                    symbol.references.len() - MAX_CONTEXT_REFERENCES
                ),
            });
        }
        for edge in semantic.outgoing_calls(symbol_id) {
            if edge.callee.is_none() {
                context.unresolved_edges.push(format!(
                    "{}: {}",
                    edge.target_hint,
                    edge.unresolved_reason.as_deref().unwrap_or("unresolved")
                ));
            }
        }
        context.unresolved_edges.sort();
        context.unresolved_edges.dedup();
    }

    if let (Some(source), Some(target)) = (source_symbol, sink_symbol) {
        context.call_path = semantic_call_path(semantic, workspace, source, target, 256);
    }
    if finding.class == BugClass::SecurityTaintedFlow {
        if let Some(analysis) = finding.analysis.as_ref() {
            context.call_path = analysis
                .call_path
                .iter()
                .cloned()
                .map(|label| CompactPathStep {
                    label,
                    evidence: None,
                })
                .collect();
            context.dataflow_path = analysis
                .dataflow_path
                .iter()
                .cloned()
                .map(|label| CompactPathStep {
                    label,
                    evidence: None,
                })
                .collect();
            context.path_feasibility = Some(analysis.path_status.clone());
            context
                .unresolved_edges
                .extend(analysis.unresolved_edges.iter().cloned());
            if let Some(cwe) = analysis.taint_cwe.as_ref() {
                context.analysis_facts.push(format!("cwe={cwe}"));
            }
            if let Some(source) = analysis.taint_source_model.as_ref() {
                context
                    .analysis_facts
                    .push(format!("taint_source={source}"));
            }
            if let Some(sink) = analysis.taint_sink_model.as_ref() {
                context.analysis_facts.push(format!("taint_sink={sink}"));
            }
            context
                .analysis_facts
                .push(format!("alias_hops={}", analysis.alias_hops));
            context.analysis_facts.extend(
                analysis
                    .alias_evidence
                    .iter()
                    .map(|value| format!("alias:{value}")),
            );
            context.analysis_facts.extend(
                analysis
                    .sanitizers
                    .iter()
                    .map(|value| format!("sanitizer:{value}")),
            );
            context.analysis_facts.extend(
                analysis
                    .branch_constraints
                    .iter()
                    .map(|value| format!("constraint:{value}")),
            );
            if let Some(status) = analysis.solver_status.as_ref() {
                context
                    .analysis_facts
                    .push(format!("solver_status={status}"));
            }
            context.analysis_facts.sort();
            context.analysis_facts.dedup();
            if analysis.truncated {
                context.uncertainty.push(CompactUncertainty {
                    category: "taint-path-truncated".into(),
                    detail: "semantic path enumeration hit a configured bound".into(),
                });
            }
            if analysis.ambiguous {
                context.uncertainty.push(CompactUncertainty {
                    category: "taint-path-ambiguous".into(),
                    detail: "one or more semantic/alias choices remain ambiguous".into(),
                });
            }
            if analysis.unresolved {
                context.uncertainty.push(CompactUncertainty {
                    category: "taint-path-unresolved".into(),
                    detail: "one or more path edges remain explicitly unresolved".into(),
                });
            }
            context
                .uncertainty
                .extend(
                    analysis
                        .uncertainty
                        .iter()
                        .cloned()
                        .map(|detail| CompactUncertainty {
                            category: "taint-path-feasibility".into(),
                            detail,
                        }),
                );
            context
                .proof_references
                .extend(analysis.proof_references.iter().cloned().map(|reference| {
                    CompactProofReference {
                        tier: finding.proof_tier,
                        reference,
                    }
                }));
        } else {
            context.dataflow_path = finding
                .evidence
                .iter()
                .enumerate()
                .map(|(index, site)| CompactPathStep {
                    label: format!("taint-evidence-{}", index.saturating_add(1)),
                    evidence: Some(site.clone()),
                })
                .collect();
            context.path_feasibility = match finding.proof_tier {
                ProofTier::SemanticPath => Some("Unknown".into()),
                ProofTier::Feasible => Some("Feasible".into()),
                ProofTier::Observation
                | ProofTier::Reproduced
                | ProofTier::Counterexample
                | ProofTier::Proven => None,
            };
        }
    }
    context.unresolved_edges.sort();
    context.unresolved_edges.dedup();
    context
        .proof_references
        .sort_by(|left, right| left.reference.cmp(&right.reference));
    context
        .proof_references
        .dedup_by(|left, right| left.reference == right.reference);
    if matches!(
        finding.proof_tier,
        ProofTier::Counterexample | ProofTier::Proven
    ) && context.proof_references.is_empty()
    {
        context.uncertainty.push(CompactUncertainty {
            category: "proof-reference".into(),
            detail: "proof tier is present, but this report carries no proof-artifact reference"
                .into(),
        });
    }
    context
}

fn symbol_for_site(semantic: &SemanticIndexSnapshot, site: &EvidenceSite) -> Option<SymbolId> {
    semantic
        .symbols()
        .filter(|symbol| symbol.definition.file_id == site.file_id)
        .filter_map(|symbol| {
            let contains = symbol.definition.byte_start <= site.start_byte
                && site.start_byte <= symbol.definition.byte_end;
            let precedes = symbol.definition.byte_start <= site.start_byte;
            if !contains && !precedes {
                return None;
            }
            let span = symbol
                .definition
                .byte_end
                .saturating_sub(symbol.definition.byte_start);
            let distance = site.start_byte.saturating_sub(symbol.definition.byte_start);
            Some((!contains, distance, span, symbol.id))
        })
        .min()
        .map(|(_, _, _, id)| id)
}

fn semantic_location_to_site(
    workspace: &zx_index::IndexSnapshot,
    location: &zx_index::SemanticLocation,
) -> Option<EvidenceSite> {
    let record = workspace.file(location.file_id)?;
    Some(EvidenceSite {
        file_id: record.id,
        relative_path: record.relative_path.clone(),
        content_hash: record.content_hash,
        start_byte: location.byte_start,
        end_byte: location.byte_end,
        line: line_for_byte(&record.line_starts, location.byte_start),
    })
}

fn line_for_byte(line_starts: &[u64], byte: u64) -> u64 {
    if line_starts.is_empty() {
        return 1;
    }
    let line = line_starts.partition_point(|start| *start <= byte);
    u64::try_from(line.max(1)).unwrap_or(u64::MAX)
}

fn semantic_call_path(
    semantic: &SemanticIndexSnapshot,
    workspace: &zx_index::IndexSnapshot,
    source: SymbolId,
    target: SymbolId,
    max_symbols: usize,
) -> Vec<CompactPathStep> {
    if source == target {
        return Vec::new();
    }
    let mut queue = VecDeque::from([source]);
    let mut visited = BTreeSet::from([source]);
    let mut parent = BTreeMap::<SymbolId, SymbolId>::new();
    while let Some(current) = queue.pop_front() {
        if visited.len() >= max_symbols {
            break;
        }
        for edge in semantic.outgoing_calls(current) {
            let Some(next) = edge.callee else {
                continue;
            };
            if !visited.insert(next) {
                continue;
            }
            parent.insert(next, current);
            if next == target {
                queue.clear();
                break;
            }
            queue.push_back(next);
        }
    }
    if !visited.contains(&target) {
        return Vec::new();
    }
    let mut ids = vec![target];
    let mut cursor = target;
    while cursor != source {
        let Some(previous) = parent.get(&cursor).copied() else {
            return Vec::new();
        };
        ids.push(previous);
        cursor = previous;
    }
    ids.reverse();
    ids.windows(2)
        .filter_map(|pair| {
            let from = semantic.symbol(pair[0])?;
            let to = semantic.symbol(pair[1])?;
            Some(CompactPathStep {
                label: format!("{} -> {}", from.qualified_name, to.qualified_name),
                evidence: semantic_location_to_site(workspace, &to.definition),
            })
        })
        .collect()
}

fn validate_request(request: &BugSearchRequest) -> ZxResult<()> {
    if request.budget.max_files == 0 || request.budget.max_files > HARD_MAX_FILES {
        return Err(invalid("bug-search max_files is outside hard bounds"));
    }
    if request.budget.max_bytes == 0 || request.budget.max_bytes > HARD_MAX_BYTES {
        return Err(invalid("bug-search max_bytes is outside hard bounds"));
    }
    if request.budget.max_findings == 0 || request.budget.max_findings > HARD_MAX_FINDINGS {
        return Err(invalid("bug-search max_findings is outside hard bounds"));
    }
    if let BugSearchScope::Directory(path) = &request.scope {
        validate_relative_scope(path)?;
    }
    Ok(())
}

fn validate_relative_scope(path: &Path) -> ZxResult<()> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(invalid(
            "bug-search directory scope must be a non-empty relative path",
        ));
    }
    if path.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(invalid("bug-search directory scope escapes the workspace"));
    }
    // The engine's own metadata namespace is reserved. The mutation surface
    // rejects it, and undo/staging files hold source bytes, so a bug-search
    // scope must not be able to name it either.
    if path.components().any(|component| {
        matches!(component, Component::Normal(part) if is_reserved_metadata_component(part))
    }) {
        return Err(invalid(
            "bug-search directory scope must not enter the engine metadata namespace",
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

fn included_by_profile(profile: ScanProfile, path: &Path) -> bool {
    match profile {
        ScanProfile::Standard => true,
        ScanProfile::ProductionSelfScan => !path.starts_with("dogfood_cases"),
    }
}

fn in_scope(scope: &BugSearchScope, path: &Path) -> bool {
    match scope {
        BugSearchScope::Project => true,
        BugSearchScope::Directory(directory) => path.starts_with(directory),
    }
}

fn decode_utf8_source<'a>(record: &FileRecord, bytes: &'a [u8]) -> ZxResult<(&'a str, u64)> {
    match record.encoding {
        EncodingKind::Utf8 => std::str::from_utf8(bytes)
            .map(|text| (text, 0))
            .map_err(|_| invalid("indexed UTF-8 source no longer decodes as UTF-8")),
        EncodingKind::Utf8Bom => {
            let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).ok_or_else(|| {
                invalid("indexed UTF-8 BOM source no longer contains the expected BOM")
            })?;
            std::str::from_utf8(body)
                .map(|text| (text, 3))
                .map_err(|_| invalid("indexed UTF-8 BOM source no longer decodes as UTF-8"))
        }
        _ => Err(invalid("unsupported text encoding reached UTF-8 scanner")),
    }
}

/// Wire frame for the always-on arithmetic/logic local families:
/// 1. division or modulo by a provable constant zero,
/// 2. self-comparison with both operands spelled identically,
/// 3. statement placed after a terminating statement in the same block.
fn scan_arithmetic_flow_rules(
    record: &FileRecord,
    text: &str,
    base_offset: u64,
    findings: &mut FindingSink,
    coverage: &mut BugSearchCoverage,
) {
    coverage.rules_evaluated = coverage.rules_evaluated.saturating_add(3);
    if !statement_language(record.language) {
        return;
    }
    let lines: Vec<SourceLine<'_>> = source_lines(text, base_offset).collect();
    emit_division_by_zero_rules(record, &lines, findings, coverage);
    emit_self_comparison_rules(record, &lines, findings, coverage);
    emit_unreachable_statement_rules(record, &lines, findings, coverage);
}

fn statement_language(language: LanguageKind) -> bool {
    matches!(
        language,
        LanguageKind::Rust
            | LanguageKind::C
            | LanguageKind::Cpp
            | LanguageKind::ObjectiveC
            | LanguageKind::CSharp
            | LanguageKind::Java
            | LanguageKind::Kotlin
            | LanguageKind::JavaScript
            | LanguageKind::TypeScript
            | LanguageKind::Go
            | LanguageKind::Swift
            | LanguageKind::Python
    )
}

/// Comment/string-blind text for one source line. Keeps the arithmetic and
/// logic detectors from reacting to string contents or commented code.
fn plain_code_view(line: &str, language: LanguageKind) -> String {
    let comment_marker = if language == LanguageKind::Python {
        "#"
    } else {
        "//"
    };
    let mut output = String::with_capacity(line.len());
    let mut characters = line.chars().peekable();
    let mut quote = None::<char>;
    let mut escaped = false;
    while let Some(character) = characters.next() {
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == active {
                quote = None;
            }
            output.push(' ');
            continue;
        }
        match character {
            '"' | '\'' => {
                quote = Some(character);
                output.push(' ');
            }
            '/' if characters.peek() == Some(&'/') && comment_marker == "//" => break,
            '#' if comment_marker == "#" => break,
            '/' if characters.peek() == Some(&'/') => break,
            _ => output.push(character),
        }
    }
    output
}

fn operand_is_numeric_literal(operand: &str) -> bool {
    operand
        .chars()
        .next()
        .is_some_and(|character| character.is_ascii_digit())
}

/// Trims one balanced leading group such as `( 0 )` into `0`, iteratively.
fn strip_outer_parentheses(mut operand: &str) -> &str {
    loop {
        let trimmed = operand.trim();
        if trimmed.len() >= 2
            && trimmed.starts_with('(')
            && trimmed.ends_with(')')
            && balanced_single_group(trimmed)
        {
            operand = &trimmed[1..trimmed.len() - 1];
        } else {
            return trimmed;
        }
    }
}

fn balanced_single_group(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 && index != bytes.len() - 1 {
                    return false;
                }
                if depth == 0 {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Detects `expr / 0` and `expr % 0` divisions where the divisor is a literal
/// zero, plus the one-hop `divisor` case: an identifier that is bound to a
/// literal zero in this file and is never reassigned anywhere else.
fn emit_division_by_zero_rules(
    record: &FileRecord,
    lines: &[SourceLine<'_>],
    findings: &mut FindingSink,
    coverage: &mut BugSearchCoverage,
) {
    // (line index, divisor text)
    let mut sites: Vec<(usize, String)> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let code = plain_code_view(line.text, record.language);
        let characters: Vec<char> = code.chars().collect();
        for position in 1..characters.len().saturating_sub(1) {
            // Comment and string stripping already happened in the code view,
            // so any remaining `/` or `%` is a division operator. The only
            // residual guard is the accidental comment-introducer pair; the
            // dividend may be any operand text (`7`, `(x)`, `a.b`, ...) so no
            // alphanumeric `prev` restriction is applied.
            let operator = characters[position];
            if operator != '/' && operator != '%' {
                continue;
            }
            if operator == '/' && characters[position - 1] == '/' {
                continue;
            }
            let after: String = characters[position + 1..].iter().collect();
            let divisor = divisor_operand_work(&after);
            if divisor.is_empty() {
                continue;
            }
            let trimmed = strip_outer_parentheses(divisor.trim());
            if trimmed.is_empty() {
                continue;
            }
            let normalized = numeric_zero_literal(trimmed) || identifier_shape(trimmed);
            if normalized {
                sites.push((index, trimmed.to_owned()));
            }
        }
    }
    if sites.is_empty() {
        return;
    }
    // One-hop constant binding: `NAME` bound to literal zero exactly once, in
    // a plain stand-alone assignment, without any later reassignment.
    for (index, divisor) in sites {
        if numeric_zero_literal(&divisor) {
            let line = &lines[index];
            coverage.division_by_literal_zero_sites =
                coverage.division_by_literal_zero_sites.saturating_add(1);
            findings.push(make_finding(
                FindingSpec {
                    rule: "zx.correctness.division_by_literal_zero.v1",
                    class: BugClass::CompilerDiagnostic,
                    status: FindingStatus::Reproducible,
                    severity: FindingSeverity::High,
                    confidence: FindingConfidence::Certain,
                    summary: format!(
                        "division or remainder operation divides by the constant zero expression `{divisor}`"
                    ),
                    invariant: "integer division and remainder by zero are runtime faults in every statement language; the divisor must be proven non-zero",
                },
                vec![site(record, line.start, line.end, line.number)],
            ));
            continue;
        }
        if is_one_hop_const_zero_binding(&divisor, lines, index, record.language) {
            let line = &lines[index];
            coverage.division_by_const_zero_sites =
                coverage.division_by_const_zero_sites.saturating_add(1);
            findings.push(make_finding(
                FindingSpec {
                    rule: "zx.correctness.division_by_const_zero.v1",
                    class: BugClass::CompilerDiagnostic,
                    status: FindingStatus::Reproducible,
                    severity: FindingSeverity::High,
                    confidence: FindingConfidence::High,
                    summary: format!(
                        "division or remainder uses `{divisor}`, bound to a constant zero somewhere in this source and never reassigned"
                    ),
                    invariant: "integer division and remainder by zero are runtime faults in every statement language; the divisor must be proven non-zero",
                },
                vec![site(record, line.start, line.end, line.number)],
            ));
        }
    }
}

/// Extracts the divisor operand: the next plain token (identifier or numeric
/// literal) after the operator, without running a full expression parser.
fn divisor_operand_work(after: &str) -> &str {
    let trimmed_start = after.trim_start();
    let offset = after.len() - trimmed_start.len();
    let mut end = 0usize;
    for (index, character) in trimmed_start.char_indices() {
        if character.is_ascii_alphanumeric() || character == '_' || character == '.' {
            end = index + character.len_utf8();
        } else {
            break;
        }
    }
    &after[offset..offset + end]
}

fn numeric_zero_literal(operand: &str) -> bool {
    // The zero spellings accepted across the supported statement languages:
    // bare zero, decimal float zero, and the radix zero forms.
    const ZERO_CORES: [&str; 5] = ["0", "0.0", "0x0", "0o0", "0b0"];
    // Optional literal suffixes (C, Java, and Rust style). Longer suffixes are
    // stripped first so `0u32` reduces to `0` rather than `u`.
    const ZERO_SUFFIXES: [&str; 21] = [
        "ull", "ul", "ll", "u", "l", "f32", "f64", "f", "d", "i8", "i16", "i32", "i64", "i128",
        "isize", "u8", "u16", "u32", "u64", "u128", "usize",
    ];
    let normalized = operand.to_ascii_lowercase();
    if ZERO_CORES.contains(&normalized.as_str()) {
        return true;
    }
    ZERO_SUFFIXES.iter().any(|suffix| {
        normalized
            .strip_suffix(suffix)
            .is_some_and(|core| ZERO_CORES.contains(&core))
    })
}

fn identifier_shape(operand: &str) -> bool {
    !operand.is_empty()
        && !operand_is_numeric_literal(operand)
        && operand
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
        && !operand.chars().next().unwrap_or('_').is_ascii_digit()
        && !matches!(
            operand,
            "true" | "false" | "null" | "none" | "undefined" | "self" | "this"
        )
}

/// True when `name` is assigned the literal zero by a plain declaration in
/// this file, and no other assignment token to `name` exists.
///
/// The binding must belong to the same enclosing function as the division and
/// may not be a parameter of that function: a `let count = 0` in one function
/// says nothing about a `count` parameter or local of another function.
fn is_one_hop_const_zero_binding(
    name: &str,
    lines: &[SourceLine<'_>],
    division_index: usize,
    language: LanguageKind,
) -> bool {
    let function_start = enclosing_function_start(lines, division_index, language);
    if function_header_declares_parameter(lines, function_start, name, language) {
        return false;
    }
    let mut zero_binding: Option<usize> = None;
    let mut other_assignment = false;
    for (index, line) in lines
        .iter()
        .enumerate()
        .take(division_index)
        .skip(function_start)
    {
        let code = line.text.trim();
        if index > function_start && is_function_header(code, language) {
            // A nested function starts before the division: its bindings are a
            // different scope and cannot prove this site's divisor.
            return false;
        }
        if !code.contains(name) {
            continue;
        }
        let declaration_zero = (code.contains("let ") || code.contains("const "))
            && code.contains(name)
            && zero_assigns(code, name);
        let reassignment = !declaration_zero && code.contains(&format!("{name} ="));
        if declaration_zero {
            zero_binding.get_or_insert(index);
        } else if reassignment {
            other_assignment = true;
        }
    }
    zero_binding.is_some() && !other_assignment
}

/// Byte-accurate brace depth at the start of every line, using the same
/// comment/string-blind view as the detectors.
fn brace_depths(lines: &[SourceLine<'_>], language: LanguageKind) -> Vec<i64> {
    let mut depth: i64 = 0;
    let mut depths = Vec::with_capacity(lines.len());
    for line in lines {
        depths.push(depth);
        let code = plain_code_view(line.text, language);
        let opens = code.matches('{').count();
        let closes = code.matches('}').count();
        depth = depth
            .saturating_add(i64::try_from(opens).unwrap_or(0))
            .saturating_sub(i64::try_from(closes).unwrap_or(0));
    }
    depths
}

/// Index of the nearest enclosing function/class header for `index`, used to
/// keep one-hop facts inside one lexical body. Returns `0` when no header is
/// found before the site.
fn enclosing_function_start(
    lines: &[SourceLine<'_>],
    index: usize,
    language: LanguageKind,
) -> usize {
    if language == LanguageKind::Python {
        let indentation = indent_width(lines.get(index).map_or("", |line| line.text));
        for candidate in (0..index).rev() {
            let code = plain_code_view(lines[candidate].text, language);
            let trimmed = code.trim();
            if trimmed.is_empty() {
                continue;
            }
            if indent_width(lines[candidate].text) < indentation
                && is_function_header(trimmed, language)
            {
                return candidate;
            }
        }
        return 0;
    }
    let depths = brace_depths(lines, language);
    let site_depth = depths.get(index).copied().unwrap_or(0);
    for candidate in (0..index).rev() {
        let code = plain_code_view(lines[candidate].text, language);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if depths.get(candidate).copied().unwrap_or(0) <= site_depth
            && is_function_header(trimmed, language)
        {
            return candidate;
        }
    }
    0
}

fn indent_width(text: &str) -> usize {
    text.len() - text.trim_start().len()
}

fn is_function_header(code: &str, language: LanguageKind) -> bool {
    let trimmed = code.trim();
    if trimmed.is_empty() || trimmed.starts_with('}') || trimmed.starts_with(')') {
        return false;
    }
    if language == LanguageKind::Python {
        return trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.starts_with("class ");
    }
    [
        "fn ",
        "def ",
        "function ",
        "func ",
        "class ",
        "pub fn ",
        "pub(crate) fn ",
    ]
    .iter()
    .any(|keyword| trimmed.contains(keyword))
        || (trimmed.contains("=>") && trimmed.ends_with('{'))
}

/// True when `name` appears inside the parameter list of the function header
/// starting at `start`, in which case the parameter shadows any outer binding.
fn function_header_declares_parameter(
    lines: &[SourceLine<'_>],
    start: usize,
    name: &str,
    language: LanguageKind,
) -> bool {
    let Some(first) = lines.get(start) else {
        return false;
    };
    let mut text = String::new();
    for line in lines.iter().skip(start).take(16) {
        text.push_str(line.text);
        text.push(' ');
        if line.text.contains('{')
            || (language == LanguageKind::Python && line.text.trim_end().ends_with(':'))
        {
            break;
        }
    }
    if !is_function_header(plain_code_view(first.text, language).trim(), language) {
        return false;
    }
    let Some(open) = text.find('(') else {
        return false;
    };
    let parameters = &text[open + 1..];
    let end = parameters.find(')').unwrap_or(parameters.len());
    parameters[..end]
        .split(|character: char| !(character.is_alphanumeric() || character == '_'))
        .any(|token| token == name)
}

fn zero_assigns(code: &str, name: &str) -> bool {
    let Some(assign_index) = code.find('=') else {
        return false;
    };
    if assign_index == 0 || code.as_bytes().get(assign_index + 1) == Some(&b'=') {
        return false;
    }
    // The left side must mention only this exact name; cheap conservative
    // check: the declaration contains `name` then a colon/type then `= 0`.
    let left = &code[..assign_index];
    let right = strip_outer_parentheses(&code[assign_index + 1..]);
    let right_value = right.trim().trim_end_matches([';', ',']).trim();
    numeric_zero_literal(right_value)
        && left
            .split_whitespace()
            .any(|word| word.trim_end_matches(',') == name)
}

/// Detects `x == x` and `x != x` where the two adjacent operands are spelled
/// identically. Comparisons between bare numeric literals (`0 == 0`) are
/// intentionally ignored: they appear in test assertions and vaccine code.
fn emit_self_comparison_rules(
    record: &FileRecord,
    lines: &[SourceLine<'_>],
    findings: &mut FindingSink,
    coverage: &mut BugSearchCoverage,
) {
    for line in lines {
        let code = plain_code_view(line.text, record.language);
        let mut tokens = code.split_whitespace().peekable();
        let mut previous = "";
        while let Some(operator_token) = tokens.next() {
            let Some(&next) = tokens.peek() else {
                break;
            };
            if !matches!(operator_token, "==" | "!=") {
                previous = operator_token;
                continue;
            }
            let left = strip_outer_parentheses(previous);
            let right = strip_outer_parentheses(next.trim_end_matches([';', ',']));
            if left.is_empty()
                || left != right
                || operand_is_numeric_literal(left)
                || operand_is_numeric_literal(right)
            {
                previous = operator_token;
                continue;
            }
            coverage.self_comparison_sites = coverage.self_comparison_sites.saturating_add(1);
            findings.push(make_finding(
                FindingSpec {
                    rule: "zx.correctness.self_comparison.v1",
                    class: BugClass::CompilerDiagnostic,
                    status: FindingStatus::Hypothesis,
                    severity: FindingSeverity::Medium,
                    confidence: FindingConfidence::High,
                    summary: format!(
                        "comparison of a value with itself: `{left} {operator_token} {right}`"
                    ),
                    invariant: "a value compared with itself yields a constant outcome and cannot express the intended relation; the two operands should be distinct observations",
                },
                vec![site(record, line.start, line.end, line.number)],
            ));
            // One provable spelling per line keeps bounded findings behavior
            // for dense fixture files.
            break;
        }
    }
}

/// Detects statements that follow `return`/`throw`/`break`/`continue`-class
/// terminators inside the same lexical block: brace languages (block identity)
/// and Python (indentation suites).
///
/// Brace depth alone is not a block identity: `} else {` and adjacent `match`
/// arms re-enter the same depth in a different block. Tracking the opened block
/// prevents those reachable siblings from being reported as dead code.
fn emit_unreachable_statement_rules(
    record: &FileRecord,
    lines: &[SourceLine<'_>],
    findings: &mut FindingSink,
    coverage: &mut BugSearchCoverage,
) {
    if record.language == LanguageKind::Python {
        emit_python_unreachable_rules(record, lines, findings, coverage);
    } else {
        emit_braced_unreachable_rules(record, lines, findings, coverage);
    }
}

#[allow(clippy::too_many_lines)]
fn emit_braced_unreachable_rules(
    record: &FileRecord,
    lines: &[SourceLine<'_>],
    findings: &mut FindingSink,
    coverage: &mut BugSearchCoverage,
) {
    // `block_ids[depth]` identifies the lexical block at that depth. A `}`
    // closes the block recorded at the current depth, not merely a brace.
    let mut depth = 0usize;
    let mut next_block_id = 1u64;
    let mut block_ids = vec![0u64];
    let mut terminated: Option<(u64, usize)> = None; // (block id, terminator line)
    // A terminator whose expression continues on the following lines (for
    // example `return (` or a JSX `return (`) must not arm termination until
    // its balanced delimiters close. (block id, terminator line, open nesting)
    let mut pending_terminator: Option<(u64, usize, i64)> = None;
    let mut macro_body_depth: Option<usize> = None;
    let mut reported: BTreeSet<usize> = BTreeSet::new();

    for (index, line) in lines.iter().enumerate() {
        let code = plain_code_view(line.text, record.language);
        let trimmed = code.trim();
        let statement_depth = depth;
        let statement_block = block_ids.get(statement_depth).copied().unwrap_or(0);
        let inside_macro =
            macro_body_depth.is_some_and(|macro_depth| statement_depth >= macro_depth);
        let sibling_label = is_switch_label(trimmed);
        let preprocessor = record.language != LanguageKind::Rust && trimmed.starts_with('#');
        let rust_attribute = record.language == LanguageKind::Rust && trimmed.starts_with('#');
        let rust_item = record.language == LanguageKind::Rust && is_rust_item_declaration(trimmed);
        let in_terminator_continuation = pending_terminator.is_some();

        // Case/default labels are sibling entry points, not statements inside
        // the previous case; preprocessor branches are separate flows.
        if sibling_label || preprocessor {
            terminated = None;
        }

        let mut reported_here = false;
        if !trimmed.is_empty()
            && !trimmed.starts_with('}')
            && !inside_macro
            && !rust_attribute
            && !rust_item
            && !sibling_label
            && !preprocessor
            && !in_terminator_continuation
            && let Some((terminated_block, terminator_index)) = terminated
            && terminated_block == statement_block
        {
            report_unreachable(
                record,
                lines,
                index,
                terminator_index,
                findings,
                coverage,
                &mut reported,
            );
            terminated = None;
            reported_here = true;
        }

        let mut macro_open_depth = None;
        for character in code.chars() {
            match character {
                '{' => {
                    depth = depth.saturating_add(1);
                    if block_ids.len() <= depth {
                        block_ids.push(next_block_id);
                    } else {
                        block_ids[depth] = next_block_id;
                    }
                    next_block_id = next_block_id.saturating_add(1);
                    if macro_open_depth.is_none() && code.contains("macro_rules!") {
                        macro_open_depth = Some(depth);
                    }
                }
                '}' => {
                    if depth > 0 {
                        let closed_block = block_ids[depth];
                        if terminated.is_some_and(|(block, _)| block == closed_block) {
                            terminated = None;
                        }
                        if pending_terminator.is_some_and(|(block, _, _)| block == closed_block) {
                            pending_terminator = None;
                        }
                        depth -= 1;
                    }
                    if macro_body_depth.is_some_and(|macro_depth| depth < macro_depth) {
                        macro_body_depth = None;
                    }
                }
                _ => {}
            }
        }
        if let Some(open_depth) = macro_open_depth {
            macro_body_depth = Some(open_depth);
        }

        if let Some((block, terminator_index, nesting)) = pending_terminator {
            let nesting = nesting.saturating_add(delimiter_balance(&code));
            if nesting <= 0 && !code.contains('}') {
                terminated = Some((block, terminator_index));
                pending_terminator = None;
            } else if nesting <= 0 {
                pending_terminator = None;
            } else {
                pending_terminator = Some((block, terminator_index, nesting));
            }
        } else if !reported_here
            && !inside_macro
            && statement_is_terminator(&code, record.language)
            && !code.contains('{')
            // A terminator that also closes its block terminates the enclosing
            // flow, not the block that follows it.
            && !code.contains('}')
        {
            let block = block_ids.get(depth).copied().unwrap_or(0);
            let nesting = delimiter_balance(&code);
            if nesting > 0 {
                // The terminator's expression continues on a later line; only
                // arm termination once its delimiters balance again.
                pending_terminator = Some((block, index, nesting));
            } else {
                terminated = Some((block, index));
            }
        }
    }
}

/// Net count of unclosed expression delimiters on one code-only line. Braces
/// are tracked separately as block identity, so only parentheses/brackets are
/// counted here; `plain_code_view` has already blanked strings and comments.
fn delimiter_balance(code: &str) -> i64 {
    code.chars()
        .fold(0_i64, |balance, character| match character {
            '(' | '[' => balance.saturating_add(1),
            ')' | ']' => balance.saturating_sub(1),
            _ => balance,
        })
}

fn emit_python_unreachable_rules(
    record: &FileRecord,
    lines: &[SourceLine<'_>],
    findings: &mut FindingSink,
    coverage: &mut BugSearchCoverage,
) {
    let mut terminated: Option<(usize, usize)> = None; // (suite indentation, line)
    let mut reported: BTreeSet<usize> = BTreeSet::new();

    for (index, line) in lines.iter().enumerate() {
        let code = plain_code_view(line.text, LanguageKind::Python);
        if code.trim().is_empty() {
            continue;
        }
        let statement_indent = indent_width(line.text);
        let mut reported_here = false;
        if let Some((terminated_indent, terminator_index)) = terminated {
            if statement_indent < terminated_indent {
                // A dedent leaves the suite that contained the terminator.
                terminated = None;
            } else if statement_indent == terminated_indent {
                report_unreachable(
                    record,
                    lines,
                    index,
                    terminator_index,
                    findings,
                    coverage,
                    &mut reported,
                );
                terminated = None;
                reported_here = true;
            }
        }
        if !reported_here
            && statement_is_terminator(&code, LanguageKind::Python)
            && !statement_continues_block(&code)
        {
            terminated = Some((statement_indent, index));
        }
    }
}

fn is_switch_label(code: &str) -> bool {
    statement_starts_with_keyword(code, "case")
        || code.starts_with("default:")
        || code.starts_with("default :")
}

/// Rust item declarations are legal after a terminator and are not reported by
/// the compiler's `unreachable_code` lint. They also open their own block, so
/// the terminated outer block remains active until a real statement appears.
fn is_rust_item_declaration(code: &str) -> bool {
    let tokens = code.split_whitespace().collect::<Vec<_>>();
    let mut index = 0usize;
    while index < tokens.len() {
        let token = tokens[index];
        if let Some(rest) = token.strip_prefix("pub(") {
            if rest.ends_with(')') {
                index += 1;
                continue;
            }
            // Visibility groups such as `pub(in crate::api)` may contain
            // whitespace, so skip the remaining tokens of the group.
            index += 1;
            while index < tokens.len() {
                let closes = tokens[index].ends_with(')');
                index += 1;
                if closes {
                    break;
                }
            }
            continue;
        }
        if token == "pub" {
            index += 1;
            continue;
        }
        if matches!(token, "unsafe" | "async" | "default")
            && tokens
                .get(index + 1)
                .is_some_and(|next| matches!(*next, "fn" | "impl" | "trait"))
        {
            return true;
        }
        return matches!(
            token,
            "fn" | "struct"
                | "enum"
                | "union"
                | "impl"
                | "trait"
                | "mod"
                | "use"
                | "const"
                | "static"
                | "type"
                | "extern"
                | "macro_rules!"
                | "macro"
        );
    }
    false
}

fn report_unreachable(
    record: &FileRecord,
    lines: &[SourceLine<'_>],
    index: usize,
    terminator_index: usize,
    findings: &mut FindingSink,
    coverage: &mut BugSearchCoverage,
    reported: &mut BTreeSet<usize>,
) {
    let line = &lines[index];
    let terminator = lines
        .get(terminator_index)
        .map(|terminator| terminator.number);
    reported.insert(index);
    coverage.unreachable_statement_sites = coverage.unreachable_statement_sites.saturating_add(1);
    findings.push(make_finding(
        FindingSpec {
            rule: "zx.correctness.unreachable_statement.v1",
            class: BugClass::IncompleteBehavior,
            status: FindingStatus::Hypothesis,
            severity: FindingSeverity::Medium,
            confidence: FindingConfidence::High,
            summary: if let Some(terminator_number) = terminator {
                format!("statement after the terminating statement at line {terminator_number} is unreachable inside the same block")
            } else {
                "statement placed after a terminating statement is unreachable inside the same block".to_owned()
            },
            invariant: "control flow that provably never reaches a statement cannot execute; the dead statement must be removed or made reachable",
        },
        vec![site(record, line.start, line.end, line.number)],
    ));
}

fn statement_is_terminator(code: &str, language: LanguageKind) -> bool {
    let trimmed = code.trim();
    match language {
        LanguageKind::Python => {
            statement_starts_with_keyword(trimmed, "return")
                || statement_starts_with_keyword(trimmed, "raise")
                || statement_starts_with_keyword(trimmed, "break")
                || statement_starts_with_keyword(trimmed, "continue")
                || trimmed.starts_with("exit(")
                || trimmed.starts_with("os._exit(")
        }
        _ => {
            statement_starts_with_keyword(trimmed, "return")
                || statement_starts_with_keyword(trimmed, "break")
                || statement_starts_with_keyword(trimmed, "continue")
                || statement_starts_with_keyword(trimmed, "throw")
                || trimmed.starts_with("panic!")
                || trimmed.starts_with("System.exit(")
                || trimmed.starts_with("Exit(")
                || statement_starts_with_keyword(trimmed, "goto")
        }
    }
}

/// Returns true when `code` starts with `keyword` as a lexical word rather than
/// as the prefix of a longer identifier (for example, `return_value`).
fn statement_starts_with_keyword(code: &str, keyword: &str) -> bool {
    code.strip_prefix(keyword).is_some_and(|rest| {
        rest.chars()
            .next()
            .is_none_or(|character| !character.is_alphanumeric() && character != '_')
    })
}

/// Python-only guard: a terminator line that ends in an explicit continuation
/// (`,` `.` `(` `:` or `\`) is not the end of the flow; the suite continues.
fn statement_continues_block(code: &str) -> bool {
    let trimmed = code.trim();
    trimmed.ends_with(',')
        || trimmed.ends_with('.')
        || trimmed.ends_with('(')
        || trimmed.ends_with(':')
        || trimmed.ends_with('\\')
}

/// Converts structured compiler diagnostics of one source state into
/// ready-to-consume findings. Positions use the 1-based producer numbering,
/// and evidence is the producer's own message text (never synthesized).
fn emit_compiler_diagnostic_findings(
    record: &FileRecord,
    text: &str,
    base_offset: u64,
    diagnostics: &[zx_semantic_ir::CompilerDiagnostic],
    findings: &mut FindingSink,
    coverage: &mut BugSearchCoverage,
) {
    let per_file_emit_limit = 32usize;
    let mut emitted = 0usize;
    let mut seen = BTreeSet::new();
    for diagnostic in diagnostics {
        if emitted >= per_file_emit_limit {
            coverage.compiler_diagnostics_dropped = coverage
                .compiler_diagnostics_dropped
                .saturating_add(diagnostics.len().saturating_sub(emitted));
            break;
        }
        let Some(line_number) = diagnostic.line else {
            continue;
        };
        let dedupe_key = (
            line_number,
            diagnostic.column,
            diagnostic.code.clone(),
            diagnostic.message.clone(),
        );
        if !seen.insert(dedupe_key) {
            continue;
        }
        let Some(line) = source_lines(text, base_offset).find(|line| line.number == line_number)
        else {
            // The diagnostic does not resolve inside this exact source state,
            // for example a stale persisted fact; do not misplace evidence.
            continue;
        };
        let severity = match diagnostic.severity.as_str() {
            "error" | "failure-note" => FindingSeverity::Critical,
            "warning" => FindingSeverity::Medium,
            _ => FindingSeverity::Low,
        };
        let status = if matches!(diagnostic.severity.as_str(), "error" | "failure-note") {
            FindingStatus::Reproducible
        } else {
            FindingStatus::Hypothesis
        };
        let rule_id = match diagnostic.code.as_deref() {
            Some(code) => format!("zx.compiler.{code}.v1"),
            None => "zx.compiler.unclassified.v1".to_owned(),
        };
        let position = diagnostic
            .column
            .map_or_else(String::new, |column| format!(":{column}"));
        let code_text = diagnostic
            .code
            .as_deref()
            .map_or_else(String::new, |code| format!(" [{code}]"));
        findings.push(make_finding(
            FindingSpec {
                rule: rule_id.as_str(),
                class: BugClass::CompilerDiagnostic,
                status,
                severity,
                confidence: FindingConfidence::Certain,
                summary: format!(
                    "compiler diagnostic at line {line_number}{position}: {}{code_text}",
                    diagnostic.message
                ),
                invariant: "compiler diagnostics are authoritative evidence for parsing, typing, and lowering validity of this final source state",
            },
            vec![site(record, line.start, line.end, line.number)],
        ));
        emitted = emitted.saturating_add(1);
        coverage.compiler_diagnostic_findings =
            coverage.compiler_diagnostic_findings.saturating_add(1);
    }
}

/// A cached "compiler unavailable" verdict is an environmental observation,
/// not a stable property of the source bytes: installing, exposing, or
/// repairing a toolchain must let the next compiler-assisted run produce its
/// real diagnostics instead of replaying the stale unavailable state.
/// Validated and rejected verdicts remain reusable for the same source state
/// and toolchain context.
fn compiler_evidence_is_reusable(file: &SemanticFile, mode: SemanticMode) -> bool {
    !matches!(mode, SemanticMode::CompilerAssisted)
        || !matches!(
            file.compiler_status,
            CompilerValidationStatus::Unavailable | CompilerValidationStatus::ContextIncomplete
        )
}

/// Explicit completion semantics: component failures dominate, then real
/// reached-not-covered skips (declared budgets, undecodable sources), then
/// the finding outcome.
///
/// The by-design frontier disclosures (fast-mode reservations, engines that
/// intentionally never execute project code) do not block a certified
/// outcome; they stay visible in the payload as residual risk.
fn analysis_completeness(
    finding_count: usize,
    truncated: bool,
    unexplored: &[UnexploredArea],
    compiler_frontend_failures: usize,
    compiler_unavailable_files: usize,
    compiler_context_incomplete_files: usize,
) -> AnalysisCompleteness {
    if compiler_frontend_failures > 0
        || compiler_unavailable_files > 0
        || compiler_context_incomplete_files > 0
    {
        return AnalysisCompleteness::FailedComponents;
    }
    let scope_skipped = truncated
        || unexplored
            .iter()
            .any(|area| unexplored_blocks_completion(area.kind));
    if scope_skipped {
        return AnalysisCompleteness::Partial;
    }
    if finding_count > 0 {
        AnalysisCompleteness::CompleteWithFindings
    } else {
        AnalysisCompleteness::CompleteWithoutFindings
    }
}

/// Unexplored areas that represent blocks the run was asked to cover but did
/// not reach inside its declared bounds.
fn unexplored_blocks_completion(kind: UnexploredKind) -> bool {
    matches!(
        kind,
        UnexploredKind::FileBudget
            | UnexploredKind::ByteBudget
            | UnexploredKind::FindingBudget
            | UnexploredKind::GraphBudget
            | UnexploredKind::UnsupportedEncoding
    )
}

fn scan_visibility_rules(
    record: &FileRecord,
    text: &str,
    base_offset: u64,
    findings: &mut FindingSink,
    coverage: &mut BugSearchCoverage,
) {
    coverage.rules_evaluated = coverage.rules_evaluated.saturating_add(2);
    for line in source_lines(text, base_offset) {
        let lower = line.text.to_ascii_lowercase();
        if let Some(marker) = suppression_marker(record, &lower) {
            let site = site(record, line.start, line.end, line.number);
            findings.push(make_finding(
                FindingSpec {
                    rule: "zx.visibility.suppressed_diagnostic.v1",
                    class: BugClass::VerificationBlindSpot,
                    status: FindingStatus::Hypothesis,
                    severity: FindingSeverity::Info,
                    confidence: FindingConfidence::Certain,
                    summary: format!("diagnostic suppression reduces observability: {marker}"),
                    invariant: "verification signals should not be silently suppressed without an explicit reviewed reason",
                },
                vec![site],
            ));
        }
        if let Some(marker) = disabled_test_marker(record, &lower) {
            let site = site(record, line.start, line.end, line.number);
            findings.push(make_finding(
                FindingSpec {
                    rule: "zx.visibility.disabled_test.v1",
                    class: BugClass::VerificationBlindSpot,
                    status: FindingStatus::Hypothesis,
                    severity: FindingSeverity::Medium,
                    confidence: FindingConfidence::Certain,
                    summary: format!("test or CI verification path is disabled: {marker}"),
                    invariant: "critical verification paths should execute unless their exclusion is explicit and justified",
                },
                vec![site],
            ));
        }
    }
}

fn scan_deep_local_rules(
    record: &FileRecord,
    text: &str,
    base_offset: u64,
    findings: &mut FindingSink,
    constants: &mut ContractFactStore,
    coverage: &mut BugSearchCoverage,
) {
    coverage.rules_evaluated = coverage.rules_evaluated.saturating_add(5);
    scan_swallowed_failure_rules(record, text, base_offset, findings);
    let test_file = looks_like_test_path(&record.relative_path);
    let mut recent_safety = VecDeque::with_capacity(3);
    for line in source_lines(text, base_offset) {
        let lower = line.text.to_ascii_lowercase();
        let rust_code = (record.language == LanguageKind::Rust).then(|| rust_code_view(line.text));
        let code_lower = rust_code
            .as_deref()
            .unwrap_or(line.text)
            .to_ascii_lowercase();
        let has_nearby_safety = lower.contains("safety:") || recent_safety.contains(&true);
        if !test_file && unfinished_marker(record, &code_lower).is_some() {
            findings.push(make_finding(
                FindingSpec {
                    rule: "zx.correctness.unfinished_behavior.v1",
                    class: BugClass::IncompleteBehavior,
                    status: FindingStatus::Hypothesis,
                    severity: FindingSeverity::Medium,
                    confidence: FindingConfidence::High,
                    summary: "production source contains an explicit unfinished behavior path".to_owned(),
                    invariant: "reachable production behavior should not terminate through an unfinished placeholder",
                },
                vec![site(record, line.start, line.end, line.number)],
            ));
        }

        if record.language == LanguageKind::Rust
            && unsafe_marker(&code_lower).is_some()
            && !has_nearby_safety
            && !test_file
        {
            findings.push(make_finding(
                FindingSpec {
                    rule: "zx.correctness.unsafe_without_invariant.v1",
                    class: BugClass::UnsafeInvariantGap,
                    status: FindingStatus::Hypothesis,
                    severity: FindingSeverity::High,
                    confidence: FindingConfidence::Medium,
                    summary: "unsafe operation has no nearby documented safety invariant".to_owned(),
                    invariant: "unsafe behavior must be justified by a concrete invariant that callers and concurrent state cannot violate",
                },
                vec![site(record, line.start, line.end, line.number)],
            ));
        }

        if record.language == LanguageKind::Rust
            && discarded_failure_marker(&code_lower).is_some()
            && !test_file
        {
            findings.push(make_finding(
                FindingSpec {
                    rule: "zx.correctness.silent_failure_discard.v1",
                    class: BugClass::SilentFailureDiscard,
                    status: FindingStatus::Hypothesis,
                    severity: FindingSeverity::High,
                    confidence: FindingConfidence::Medium,
                    summary: "result from a failure-sensitive operation appears to be explicitly discarded"
                        .to_owned(),
                    invariant: "failure-sensitive I/O/process/transaction results should be observed or deliberately converted into an explicit policy",
                },
                vec![site(record, line.start, line.end, line.number)],
            ));
        }

        let contract_line = rust_code.as_deref().unwrap_or(line.text);
        if supports_contract_constants(record.language)
            && let Some((name, value)) = contract_constant(contract_line)
        {
            let group = relationship_group(&record.relative_path);
            constants.insert(
                (group, name),
                ConstantFact {
                    value,
                    site: site(record, line.start, line.end, line.number),
                },
            );
        }

        if recent_safety.len() == 3 {
            recent_safety.pop_front();
        }
        recent_safety.push_back(lower.contains("safety:"));
    }
}

fn scan_swallowed_failure_rules(
    record: &FileRecord,
    text: &str,
    base_offset: u64,
    findings: &mut FindingSink,
) {
    let lines = source_lines(text, base_offset).collect::<Vec<_>>();
    match record.language {
        LanguageKind::Python => scan_python_swallowed_failures(record, &lines, findings),
        LanguageKind::TypeScript
        | LanguageKind::JavaScript
        | LanguageKind::CSharp
        | LanguageKind::Cpp
        | LanguageKind::C
        | LanguageKind::ObjectiveC
        | LanguageKind::Java
        | LanguageKind::Kotlin
        | LanguageKind::Swift
        | LanguageKind::Dart
        | LanguageKind::Scala
        | LanguageKind::Groovy
        | LanguageKind::Go
        | LanguageKind::Php => scan_brace_swallowed_failures(record, &lines, findings),
        _ => {}
    }
}

fn scan_python_swallowed_failures(
    record: &FileRecord,
    lines: &[SourceLine<'_>],
    findings: &mut FindingSink,
) {
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.text.trim();
        if !(trimmed.starts_with("except:") || trimmed.starts_with("except ")) {
            continue;
        }
        let Some(next) = next_code_line(record.language, lines, index + 1) else {
            continue;
        };
        if next.text.trim() != "pass" {
            continue;
        }
        findings.push(make_finding(
            FindingSpec {
                rule: "zx.correctness.swallowed_exception.v1",
                class: BugClass::SuppressedFailure,
                status: FindingStatus::Hypothesis,
                severity: FindingSeverity::High,
                confidence: FindingConfidence::High,
                summary: "exception handler silently discards an error path".to_owned(),
                invariant: "unexpected failures should remain observable or be converted into an explicit recovery policy",
            },
            vec![
                site(record, line.start, line.end, line.number),
                site(record, next.start, next.end, next.number),
            ],
        ));
    }
}

fn scan_brace_swallowed_failures(
    record: &FileRecord,
    lines: &[SourceLine<'_>],
    findings: &mut FindingSink,
) {
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.text.trim();
        let catch_start = trimmed.starts_with("catch")
            || trimmed.starts_with("} catch")
            || trimmed.contains(" catch (")
            || trimmed.contains(" catch(");
        if !catch_start {
            continue;
        }
        let same_line_empty = trimmed.contains("{}") || trimmed.contains("{ }");
        let next_empty = next_code_line(record.language, lines, index + 1)
            .is_some_and(|next| matches!(next.text.trim(), "}" | "};"));
        if !(same_line_empty || next_empty) {
            continue;
        }
        findings.push(make_finding(
            FindingSpec {
                rule: "zx.correctness.empty_catch.v1",
                class: BugClass::SuppressedFailure,
                status: FindingStatus::Hypothesis,
                severity: FindingSeverity::High,
                confidence: FindingConfidence::Medium,
                summary: "catch handler appears to swallow a failure without an observable recovery action"
                    .to_owned(),
                invariant: "caught failures should remain observable or produce an explicit recovery/state transition",
            },
            vec![site(record, line.start, line.end, line.number)],
        ));
    }
}

fn next_code_line<'lines, 'text>(
    language: LanguageKind,
    lines: &'lines [SourceLine<'text>],
    start: usize,
) -> Option<&'lines SourceLine<'text>> {
    lines[start..].iter().find(|line| {
        let trimmed = line.text.trim_start();
        if trimmed.trim().is_empty() {
            return false;
        }
        match language {
            LanguageKind::Python
            | LanguageKind::Ruby
            | LanguageKind::Shell
            | LanguageKind::PowerShell
            | LanguageKind::Perl
            | LanguageKind::R
            | LanguageKind::Julia
            | LanguageKind::Yaml => !trimmed.starts_with('#'),
            LanguageKind::TypeScript
            | LanguageKind::JavaScript
            | LanguageKind::CSharp
            | LanguageKind::Cpp
            | LanguageKind::C
            | LanguageKind::ObjectiveC
            | LanguageKind::Java
            | LanguageKind::Kotlin
            | LanguageKind::Swift
            | LanguageKind::Dart
            | LanguageKind::Scala
            | LanguageKind::Groovy
            | LanguageKind::Go
            | LanguageKind::Php
            | LanguageKind::Rust => {
                !trimmed.starts_with("//")
                    && !trimmed.starts_with("/*")
                    && !trimmed.starts_with('*')
                    && !trimmed.starts_with("*/")
            }
            _ => true,
        }
    })
}

fn emit_constant_drift(constants: &ContractFactStore, findings: &mut FindingSink) {
    for ((group, name), facts) in &constants.by_key {
        let values = facts
            .iter()
            .map(|fact| fact.value.as_str())
            .collect::<BTreeSet<_>>();
        let files = facts
            .iter()
            .map(|fact| fact.site.relative_path.as_path())
            .collect::<BTreeSet<_>>();
        if values.len() < 2 || files.len() < 2 {
            continue;
        }
        let evidence = facts
            .iter()
            .take(MAX_EVIDENCE_PER_FINDING)
            .map(|fact| fact.site.clone())
            .collect::<Vec<_>>();
        findings.push(make_finding(
            FindingSpec {
                rule: "zx.contract.numeric_drift.v1",
                class: BugClass::CrossFileContractDrift,
                status: FindingStatus::Hypothesis,
                severity: FindingSeverity::Medium,
                confidence: FindingConfidence::Medium,
                summary: format!(
                    "contract-like constant {name} has {} different values across {} related files in {group}",
                    values.len(),
                    files.len()
                ),
                invariant: "one logical cross-file limit/version/budget should not silently drift between related implementations",
            },
            evidence,
        ));
    }
}

fn suppression_marker(record: &FileRecord, lower: &str) -> Option<&'static str> {
    let trimmed = lower.trim_start();
    match record.language {
        LanguageKind::Rust => {
            let marker = [
                ("#[allow(", "rust allow"),
                ("#![allow(", "rust crate allow"),
                ("#[expect(", "rust expected lint"),
                ("#![expect(", "rust crate expected lint"),
            ]
            .into_iter()
            .find_map(|(needle, label)| trimmed.starts_with(needle).then_some(label));
            let marker = marker?;
            let Some((_, body)) = trimmed.split_once('(') else {
                return Some(marker);
            };
            let Some((lints, _)) = body.split_once(')') else {
                return Some(marker);
            };
            let only_layout_lints = lints.split(',').all(|lint| {
                matches!(
                    lint.trim(),
                    "clippy::too_many_lines"
                        | "clippy::too_many_arguments"
                        | "clippy::similar_names"
                        | "clippy::collapsible_if"
                        | "clippy::struct_excessive_bools"
                        | "clippy::struct_field_names"
                        | "clippy::items_after_statements"
                )
            });
            (!only_layout_lints).then_some(marker)
        }
        LanguageKind::Python => [
            ("# noqa", "python noqa"),
            ("# type: ignore", "python type-ignore"),
        ]
        .into_iter()
        .find_map(|(needle, label)| lower.contains(needle).then_some(label)),
        LanguageKind::TypeScript | LanguageKind::JavaScript => [
            ("eslint-disable", "eslint disable"),
            ("@ts-ignore", "typescript ignore"),
            ("@ts-nocheck", "typescript nocheck"),
        ]
        .into_iter()
        .find_map(|(needle, label)| lower.contains(needle).then_some(label)),
        LanguageKind::CSharp => [
            ("suppressmessage(", "dotnet suppression"),
            ("#pragma warning disable", "dotnet warning disable"),
        ]
        .into_iter()
        .find_map(|(needle, label)| lower.contains(needle).then_some(label)),
        LanguageKind::Cpp | LanguageKind::C | LanguageKind::ObjectiveC => [
            ("#pragma warning(disable", "pragma warning disable"),
            ("diagnostic ignored", "compiler diagnostic suppression"),
            ("nolint", "compiler lint suppression"),
        ]
        .into_iter()
        .find_map(|(needle, label)| lower.contains(needle).then_some(label)),
        LanguageKind::Go => lower.contains("//nolint").then_some("go nolint"),
        LanguageKind::Java | LanguageKind::Kotlin | LanguageKind::Scala | LanguageKind::Groovy => {
            lower
                .contains("@suppresswarnings")
                .then_some("jvm warning suppression")
        }
        LanguageKind::Swift => lower
            .contains("swiftlint:disable")
            .then_some("swiftlint disable"),
        _ => generic_suppression_marker(record, lower),
    }
}

fn extension_lower(path: &Path) -> String {
    path.extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn generic_suppression_marker(record: &FileRecord, lower: &str) -> Option<&'static str> {
    let extension = extension_lower(&record.relative_path);
    if matches!(extension.as_str(), "yml" | "yaml") && lower.contains("continue-on-error: true") {
        return Some("ci continue-on-error");
    }
    if matches!(extension.as_str(), "sh" | "bash" | "zsh")
        && (lower.contains("|| true") || lower.trim() == "set +e")
    {
        return Some("shell failure suppression");
    }
    if extension == "ps1"
        && (lower.contains("-erroraction silentlycontinue")
            || (lower.contains("erroractionpreference") && lower.contains("silentlycontinue")))
    {
        return Some("powershell error suppression");
    }
    if extension == "go" && lower.contains("//nolint") {
        return Some("go nolint");
    }
    if matches!(extension.as_str(), "java" | "kt" | "kts") && lower.contains("@suppresswarnings") {
        return Some("jvm warning suppression");
    }
    if matches!(extension.as_str(), "c" | "cc" | "cpp" | "cxx" | "h" | "hpp")
        && lower.contains("diagnostic ignored")
    {
        return Some("compiler diagnostic suppression");
    }
    None
}

fn disabled_test_marker(record: &FileRecord, lower: &str) -> Option<&'static str> {
    match record.language {
        LanguageKind::Rust => [
            ("#[ignore]", "rust ignored test"),
            ("#[ignore =", "rust ignored test"),
        ]
        .into_iter()
        .find_map(|(needle, label)| lower.trim_start().starts_with(needle).then_some(label)),
        LanguageKind::Python => [
            ("@pytest.mark.skip", "pytest skipped test"),
            ("pytest.skip(", "pytest skipped test"),
        ]
        .into_iter()
        .find_map(|(needle, label)| lower.contains(needle).then_some(label)),
        LanguageKind::CSharp => lower.contains("[ignore]").then_some("dotnet ignored test"),
        LanguageKind::TypeScript | LanguageKind::JavaScript => [
            (".skip(", "skipped test"),
            ("xit(", "disabled test"),
            ("xdescribe(", "disabled suite"),
        ]
        .into_iter()
        .find_map(|(needle, label)| lower.contains(needle).then_some(label)),
        LanguageKind::Go => lower.contains("t.skip(").then_some("go skipped test"),
        LanguageKind::Java | LanguageKind::Kotlin | LanguageKind::Scala | LanguageKind::Groovy => {
            (lower.contains("@disabled") || lower.contains("@ignore")).then_some("jvm ignored test")
        }
        LanguageKind::Cpp | LanguageKind::C | LanguageKind::ObjectiveC => {
            (lower.contains("disabled_") && (lower.contains("test(") || lower.contains("test_f(")))
                .then_some("gtest disabled test")
        }
        _ => generic_disabled_test_marker(record, lower),
    }
}

fn generic_disabled_test_marker(record: &FileRecord, lower: &str) -> Option<&'static str> {
    let extension = extension_lower(&record.relative_path);
    if extension == "go" && lower.contains("t.skip(") {
        return Some("go skipped test");
    }
    if matches!(extension.as_str(), "java" | "kt" | "kts")
        && (lower.contains("@disabled") || lower.contains("@ignore"))
    {
        return Some("jvm ignored test");
    }
    if matches!(extension.as_str(), "cc" | "cpp" | "cxx")
        && lower.contains("disabled_")
        && (lower.contains("test(") || lower.contains("test_f("))
    {
        return Some("gtest disabled test");
    }
    None
}

fn unfinished_marker(record: &FileRecord, lower: &str) -> Option<&'static str> {
    match record.language {
        LanguageKind::Rust => ["todo!(", "unimplemented!("]
            .into_iter()
            .find(|marker| lower.contains(marker)),
        LanguageKind::Python => lower
            .contains("notimplementederror(")
            .then_some("notimplementederror("),
        LanguageKind::TypeScript | LanguageKind::JavaScript => (lower.contains("throw new error")
            && (lower.contains("not implemented") || lower.contains("todo")))
        .then_some("not-implemented throw"),
        LanguageKind::CSharp => lower
            .contains("notimplementedexception")
            .then_some("notimplementedexception"),
        LanguageKind::Go => (lower.contains("panic(")
            && (lower.contains("todo") || lower.contains("not implemented")))
        .then_some("go unfinished panic"),
        LanguageKind::Java | LanguageKind::Kotlin | LanguageKind::Scala | LanguageKind::Groovy => {
            (lower.contains("unsupportedoperationexception")
                || (lower.contains("throw new") && lower.contains("not implemented")))
            .then_some("jvm unfinished throw")
        }
        LanguageKind::Swift => (lower.contains("fatalerror(")
            && (lower.contains("todo") || lower.contains("not implemented")))
        .then_some("swift unfinished fatalerror"),
        LanguageKind::Dart => (lower.contains("unimplementederror")
            || (lower.contains("throw") && lower.contains("not implemented")))
        .then_some("dart unfinished behavior"),
        _ => None,
    }
}

fn unsafe_marker(lower: &str) -> Option<&'static str> {
    ["unsafe {", "unsafe fn ", "unsafe impl ", "unsafe trait "]
        .into_iter()
        .find(|marker| lower.contains(marker))
}

fn discarded_failure_marker(lower: &str) -> Option<&'static str> {
    const SENSITIVE: &[&str] = &[
        ".write(",
        ".write_all(",
        ".flush(",
        ".sync_all(",
        ".sync_data(",
        ".send(",
        ".recv(",
        ".join(",
        ".wait(",
        ".kill(",
        ".commit",
        ".verify(",
        ".recover",
        "remove_file(",
        "remove_dir",
        "rename(",
    ];
    for statement in lower.split(';') {
        let Some(discard_offset) = statement.find("let _ =") else {
            continue;
        };
        let rhs = &statement[discard_offset + "let _ =".len()..];
        if let Some(marker) = SENSITIVE
            .iter()
            .copied()
            .find(|marker| rhs.contains(marker))
        {
            return Some(marker);
        }
    }
    None
}

fn rust_code_view(line: &str) -> String {
    let mut output = String::with_capacity(line.len());
    let mut characters = line.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;
    while let Some(character) = characters.next() {
        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
                output.push('"');
            }
            continue;
        }
        if character == '"' {
            in_string = true;
            output.push('"');
            continue;
        }
        if character == '/' && characters.peek() == Some(&'/') {
            break;
        }
        output.push(character);
    }
    output
}

fn looks_like_test_path(path: &Path) -> bool {
    let normalized = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    normalized.contains("/tests/")
        || normalized.starts_with("tests/")
        || normalized.contains("/test/")
        || normalized.ends_with("_test.rs")
        || normalized.ends_with(".test.ts")
        || normalized.ends_with(".test.js")
        || normalized.ends_with("_test.py")
}

fn supports_contract_constants(language: LanguageKind) -> bool {
    matches!(
        language,
        LanguageKind::Rust
            | LanguageKind::TypeScript
            | LanguageKind::JavaScript
            | LanguageKind::Python
            | LanguageKind::CSharp
            | LanguageKind::Cpp
    )
}

fn relationship_group(path: &Path) -> String {
    let components = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => value.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>();
    // A root-level source filename is not a package boundary. Root siblings
    // share the workspace group just as src/a.rs and src/b.rs share src.
    if components.len() <= 1 {
        return ".".to_owned();
    }
    if components.first().is_some_and(|value| *value == "crates") && components.len() >= 2 {
        return format!("crates/{}", components[1]);
    }
    if components.first().is_some_and(|value| *value == "packages") && components.len() >= 2 {
        return format!("packages/{}", components[1]);
    }
    components
        .first()
        .map_or_else(|| ".".to_owned(), |value| (*value).to_owned())
}

fn contract_constant(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    let (name, rhs) = if let Some(index) = trimmed.find("const ") {
        let rest = &trimmed[index + "const ".len()..];
        let name_len = rest
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .count();
        if name_len == 0 {
            return None;
        }
        let name = &rest[..name_len];
        let equals = rest.find('=')?;
        (name, &rest[equals + 1..])
    } else {
        let equals = trimmed.find('=')?;
        let name = trimmed[..equals].trim();
        if name.is_empty()
            || !name
                .chars()
                .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
        {
            return None;
        }
        (name, &trimmed[equals + 1..])
    };
    if !contract_like_name(name) {
        return None;
    }
    let token = rhs
        .trim_start()
        .chars()
        .take_while(|ch| ch.is_ascii_hexdigit() || matches!(ch, 'x' | 'X' | '_'))
        .collect::<String>();
    if token.is_empty() || !token.chars().any(|ch| ch.is_ascii_digit()) {
        return None;
    }
    Some((name.to_owned(), token.replace('_', "").to_ascii_lowercase()))
}

fn contract_like_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "MAX", "MIN", "LIMIT", "VERSION", "TIMEOUT", "SIZE", "COUNT", "CAPACITY", "BUDGET",
        "PROTOCOL", "FRAME", "BUFFER", "DEPTH",
    ]
    .iter()
    .any(|part| upper.contains(part))
}

#[derive(Clone, Copy, Debug)]
struct SourceLine<'a> {
    text: &'a str,
    number: u64,
    start: u64,
    end: u64,
}

fn source_lines(text: &str, base_offset: u64) -> impl Iterator<Item = SourceLine<'_>> {
    let mut offset = base_offset;
    let mut number = 0u64;
    text.split_inclusive('\n').map(move |line| {
        number = number.saturating_add(1);
        let start = offset;
        offset = offset.saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
        SourceLine {
            text: line,
            number,
            start,
            end: offset,
        }
    })
}

fn site(record: &FileRecord, start: u64, end: u64, line: u64) -> EvidenceSite {
    EvidenceSite {
        file_id: record.id,
        relative_path: record.relative_path.clone(),
        content_hash: record.content_hash,
        start_byte: start,
        end_byte: end,
        line,
    }
}

struct FindingSpec<'a> {
    rule: &'a str,
    class: BugClass,
    status: FindingStatus,
    severity: FindingSeverity,
    confidence: FindingConfidence,
    summary: String,
    invariant: &'a str,
}

fn make_finding(spec: FindingSpec<'_>, mut evidence: Vec<EvidenceSite>) -> BugFinding {
    evidence.truncate(MAX_EVIDENCE_PER_FINDING);
    let summary = truncate_utf8(spec.summary, MAX_SUMMARY_BYTES);
    let invariant = truncate_utf8(spec.invariant.to_owned(), MAX_INVARIANT_BYTES);
    let id = finding_id(spec.rule, &summary, &evidence);
    BugFinding {
        id,
        rule: spec.rule.to_owned(),
        class: spec.class,
        status: spec.status,
        severity: spec.severity,
        confidence: spec.confidence,
        proof_tier: ProofTier::Observation,
        summary,
        invariant,
        evidence,
        analysis: None,
    }
}

fn finding_id(rule: &str, summary: &str, evidence: &[EvidenceSite]) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    feed_finding_hash(&mut hash, rule.as_bytes());
    feed_finding_hash(&mut hash, summary.as_bytes());
    for site in evidence {
        feed_finding_hash(&mut hash, site.relative_path.to_string_lossy().as_bytes());
        feed_finding_hash(&mut hash, site.content_hash.as_bytes());
        feed_finding_hash(&mut hash, &site.start_byte.to_le_bytes());
        feed_finding_hash(&mut hash, &site.end_byte.to_le_bytes());
    }
    format!("B{hash:016x}")
}

fn feed_finding_hash(hash: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *hash ^= u64::from(*byte);
        *hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
}

fn truncate_utf8(mut value: String, maximum: usize) -> String {
    if value.len() <= maximum {
        return value;
    }
    let mut boundary = maximum;
    while !value.is_char_boundary(boundary) {
        boundary = boundary.saturating_sub(1);
    }
    value.truncate(boundary);
    value
}

fn compare_findings(left: &BugFinding, right: &BugFinding) -> Ordering {
    rank_severity(left.severity)
        .cmp(&rank_severity(right.severity))
        .then_with(|| rank_status(left.status).cmp(&rank_status(right.status)))
        .then_with(|| rank_confidence(left.confidence).cmp(&rank_confidence(right.confidence)))
        .then_with(|| left.id.cmp(&right.id))
}

fn rank_and_bound(report: &mut BugSearchReport, max_findings: usize) {
    report.findings.sort_by(compare_findings);
    if report.findings.len() > max_findings {
        let omitted = report.findings.len().saturating_sub(max_findings);
        report.findings.truncate(max_findings);
        report.truncated = true;
        if let Some(area) = report
            .unexplored
            .iter_mut()
            .find(|area| area.kind == UnexploredKind::FindingBudget)
        {
            area.count = area.count.saturating_add(omitted);
        } else {
            report.unexplored.push(UnexploredArea {
                kind: UnexploredKind::FindingBudget,
                count: omitted,
                detail: "lower-ranked findings were omitted by the requested result bound"
                    .to_owned(),
            });
        }
    }
    report.coverage.findings_emitted = report.findings.len();
}

const fn rank_severity(value: FindingSeverity) -> u8 {
    match value {
        FindingSeverity::Critical => 0,
        FindingSeverity::High => 1,
        FindingSeverity::Medium => 2,
        FindingSeverity::Low => 3,
        FindingSeverity::Info => 4,
    }
}

const fn rank_status(value: FindingStatus) -> u8 {
    match value {
        FindingStatus::Proven => 0,
        FindingStatus::Reproducible => 1,
        FindingStatus::High => 2,
        FindingStatus::Hypothesis => 3,
    }
}

const fn rank_confidence(value: FindingConfidence) -> u8 {
    match value {
        FindingConfidence::Certain => 0,
        FindingConfidence::High => 1,
        FindingConfidence::Medium => 2,
        FindingConfidence::Low => 3,
    }
}

fn append_deferred_engines(
    depth: BugSearchDepth,
    coverage: &BugSearchCoverage,
    unexplored: &mut Vec<UnexploredArea>,
) {
    if matches!(depth, BugSearchDepth::Fast) {
        unexplored.push(UnexploredArea {
            kind: UnexploredKind::DeepLocalAnalysis,
            count: 1,
            detail: "fast mode intentionally skipped deep semantic/data-flow analysis".to_owned(),
        });
        unexplored.push(UnexploredArea {
            kind: UnexploredKind::CrossFileContracts,
            count: 1,
            detail: "fast mode intentionally skipped cross-file contract correlation".to_owned(),
        });
        unexplored.push(UnexploredArea {
            kind: UnexploredKind::SemanticFrontend,
            count: 1,
            detail: "fast mode intentionally skipped semantic frontend/data-flow analysis"
                .to_owned(),
        });
    }
    if !matches!(depth, BugSearchDepth::Fast) {
        unexplored.push(UnexploredArea {
            kind: UnexploredKind::SemanticFrontend,
            count: coverage
                .semantic_files
                .saturating_sub(coverage.compiler_assisted_files),
            detail: if coverage.compiler_assisted_files > 0 {
                "normalized semantic IR/dataflow executed; compiler-assisted validation covered only the reported subset, and full compiler type/dispatch semantics remain incomplete"
                    .to_owned()
            } else {
                "normalized semantic IR/dataflow executed in static-safe mode; compiler-resolved types, macro expansion and dynamic dispatch remain an explicit frontier"
                    .to_owned()
            },
        });
        unexplored.push(UnexploredArea {
            kind: UnexploredKind::AdvancedSymbolic,
            count: 1,
            detail: if coverage.external_solver_available > 0 {
                "external SMT backend is available, but only targeted slices should be submitted; this scan did not relabel semantic paths as solver-proven"
                    .to_owned()
            } else {
                "no external SMT backend was available; semantic paths were not relabeled as path-feasible/proven"
                    .to_owned()
            },
        });
        unexplored.push(UnexploredArea {
            kind: UnexploredKind::AdvancedConcurrency,
            count: 1,
            detail: "static lock-state/order analysis executed; scheduler/model-checker exploration was not executed".to_owned(),
        });
        unexplored.push(UnexploredArea {
            kind: UnexploredKind::DynamicProof,
            count: 1,
            detail: "proof/fuzz backends were discovered only; project code was not executed without explicit opt-in".to_owned(),
        });
        unexplored.push(UnexploredArea {
            kind: UnexploredKind::WebResearch,
            count: 1,
            detail: "local SCA/advisory analysis may execute; external network advisory/variant research is not part of an offline bug scan".to_owned(),
        });
    }
}

fn invalid(message: &str) -> ZxError {
    ZxError::new(ErrorCode::InvalidInput, message, Recoverability::Replan)
}
