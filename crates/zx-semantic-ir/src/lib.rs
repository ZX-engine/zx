//! Language-neutral semantic facts for ZX.
//!
//! The IR deliberately represents uncertainty. Frontends may populate only facts
//! they can justify; unresolved facts are first-class instead of being guessed.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zx_types::{ContentHash, FileId, LanguageKind};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub enum FactConfidence {
    Exact,
    High,
    Medium,
    Low,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Provenance {
    pub producer: String,
    pub producer_version: String,
    pub toolchain: Option<String>,
    pub confidence: FactConfidence,
    pub assumptions: Vec<String>,
}

impl Provenance {
    #[must_use]
    pub fn static_lowering(producer: &str) -> Self {
        Self {
            producer: producer.to_owned(),
            producer_version: env!("CARGO_PKG_VERSION").to_owned(),
            toolchain: None,
            confidence: FactConfidence::Medium,
            assumptions: vec![
                "syntax-level lowering; compiler resolution may refine this fact".into(),
            ],
        }
    }

    #[must_use]
    pub fn compiler(producer: &str, toolchain: String) -> Self {
        Self {
            producer: producer.to_owned(),
            producer_version: env!("CARGO_PKG_VERSION").to_owned(),
            toolchain: Some(toolchain),
            confidence: FactConfidence::High,
            assumptions: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CapabilityLevel {
    Exact,
    Partial,
    ValidationOnly,
    Unknown,
    Unsupported,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SemanticCapabilities {
    pub parsing: CapabilityLevel,
    pub types: CapabilityLevel,
    pub calls: CapabilityLevel,
    pub control_flow: CapabilityLevel,
    pub dataflow: CapabilityLevel,
    pub generics: CapabilityLevel,
    pub macro_provenance: CapabilityLevel,
    pub debug_source_correlation: CapabilityLevel,
    pub interprocedural: CapabilityLevel,
    pub concurrency: CapabilityLevel,
    pub binary_correlation: CapabilityLevel,
    pub evidence_source: String,
    pub known_limits: Vec<String>,
}

impl Default for SemanticCapabilities {
    fn default() -> Self {
        Self {
            parsing: CapabilityLevel::Partial,
            types: CapabilityLevel::Unknown,
            calls: CapabilityLevel::Partial,
            control_flow: CapabilityLevel::Partial,
            dataflow: CapabilityLevel::Partial,
            generics: CapabilityLevel::Unknown,
            macro_provenance: CapabilityLevel::Unknown,
            debug_source_correlation: CapabilityLevel::Unsupported,
            interprocedural: CapabilityLevel::Partial,
            concurrency: CapabilityLevel::Unknown,
            binary_correlation: CapabilityLevel::Unsupported,
            evidence_source: "syntax lowering".into(),
            known_limits: vec!["compiler-derived semantics not available for this fact set".into()],
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SourceSpan {
    pub file_id: FileId,
    pub start_byte: u64,
    pub end_byte: u64,
    pub line: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ControlEdgeKind {
    Next,
    TrueBranch,
    FalseBranch,
    LoopBack,
    Break,
    Continue,
    Exceptional,
    Return,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ControlEdge {
    pub from: u32,
    pub to: u32,
    pub kind: ControlEdgeKind,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum SemanticOpKind {
    Statement,
    Assign,
    Call,
    Return,
    Branch,
    Load,
    Store,
    Allocate,
    Lock,
    Unlock,
    Await,
    Spawn,
    Join,
    Atomic,
    UnsafeBoundary,
    FfiBoundary,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CallSite {
    pub target: String,
    pub receiver: Option<String>,
    pub receiver_type: Option<String>,
    pub arguments: Vec<Vec<String>>,
    pub resolved_targets: Vec<String>,
    pub span: SourceSpan,
    pub provenance: Provenance,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SemanticOp {
    pub id: u32,
    pub kind: SemanticOpKind,
    pub defines: Vec<String>,
    pub uses: Vec<String>,
    pub calls: Vec<CallSite>,
    pub text_hint: String,
    pub span: SourceSpan,
    pub provenance: Provenance,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SemanticFunction {
    pub id: u32,
    pub qualified_name: String,
    pub parameters: Vec<String>,
    pub operations: Vec<SemanticOp>,
    pub cfg_edges: Vec<ControlEdge>,
    pub span: SourceSpan,
    pub provenance: Provenance,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FfiBoundary {
    pub symbol: String,
    pub abi: Option<String>,
    pub imported: bool,
    pub span: SourceSpan,
    pub provenance: Provenance,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FrontendDiagnostic {
    pub message: String,
    pub fatal: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SemanticFile {
    pub file_id: FileId,
    pub relative_path: PathBuf,
    pub language: LanguageKind,
    pub content_hash: ContentHash,
    pub compiler_validated: bool,
    pub functions: Vec<SemanticFunction>,
    pub ffi_boundaries: Vec<FfiBoundary>,
    pub diagnostics: Vec<FrontendDiagnostic>,
    pub capabilities: SemanticCapabilities,
    pub provenance: Provenance,
    /// Structured compiler evidence captured by a failed or completed compiler
    /// validation. Sources may omit it; persisted facts without the field keep
    /// deserializing under `serde(default)`.
    #[serde(default)]
    pub compiler_diagnostics: Vec<CompilerDiagnostic>,
    /// Outcome of a compiler-assisted validation attempt. Previously
    /// indistinguishable failure and tool-unavailability both looked like
    /// `compiler_validated:false`. Omitted facts deserialize as `NotAttempted`
    /// so older persisted payloads stay readable.
    #[serde(default)]
    pub compiler_status: CompilerValidationStatus,
}

/// Distinguishes why a source was not compiler-validated: the tool reported a
/// rejection with diagnostics, the isolated probe lacked project/dependency
/// context, or no tool/failure occurred.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub enum CompilerValidationStatus {
    /// No compiler-assisted attempt was made for this source in this mode.
    #[default]
    NotAttempted,
    /// The compiler completed and validated the source.
    Validated,
    /// The compiler ran and rejected the source (structured diagnostics exist).
    Rejected,
    /// The compiler ran, but the probe did not have the project's dependency or
    /// module context. Unresolved-name diagnostics from this outcome are not
    /// source verdicts and must not be published as confirmed findings.
    ContextIncomplete,
    /// No usable compiler was found, or the attempt never completed cleanly.
    Unavailable,
}

/// One structured compiler diagnostic associated with one source position.
///
/// `line`/`column` are 1-based values from the producer tool when available.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CompilerDiagnostic {
    /// Producer severity vocabulary, e.g. `error`, `warning`, `note`.
    pub severity: String,
    /// Producer message text, truncated to the display bound.
    pub message: String,
    /// Identifier such as `E0499`, `unconditional_panic` or `E0080`.
    pub code: Option<String>,
    pub line: Option<u64>,
    pub column: Option<u64>,
    pub end_line: Option<u64>,
    pub end_column: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct SemanticProgram {
    pub files: Vec<SemanticFile>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SemanticMetrics {
    pub files: usize,
    pub compiler_validated_files: usize,
    pub functions: usize,
    pub operations: usize,
    pub cfg_edges: usize,
    pub calls: usize,
    pub ffi_boundaries: usize,
    pub diagnostics: usize,
}

impl SemanticProgram {
    #[must_use]
    pub fn metrics(&self) -> SemanticMetrics {
        let mut out = SemanticMetrics {
            files: self.files.len(),
            ..SemanticMetrics::default()
        };
        for file in &self.files {
            out.compiler_validated_files += usize::from(file.compiler_validated);
            out.functions += file.functions.len();
            out.ffi_boundaries += file.ffi_boundaries.len();
            out.diagnostics += file.diagnostics.len();
            for function in &file.functions {
                out.operations += function.operations.len();
                out.cfg_edges += function.cfg_edges.len();
                out.calls += function
                    .operations
                    .iter()
                    .map(|op| op.calls.len())
                    .sum::<usize>();
            }
        }
        out
    }

    pub fn iter_functions(&self) -> impl Iterator<Item = (&SemanticFile, &SemanticFunction)> {
        self.files
            .iter()
            .flat_map(|file| file.functions.iter().map(move |function| (file, function)))
    }
}
