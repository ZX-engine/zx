//! Interprocedural taint analysis over the ZX Semantic IR.
//!
//! The engine answers one question: can untrusted input reach a
//! security-sensitive sink without passing a sanitizer that actually
//! protects that sink class?
//!
//! Sources and sinks are recognised from the call shape and the lowered
//! source text of every semantic operation. Propagation reuses the shared
//! interprocedural data-flow graph, so a value that crosses a call boundary
//! is followed into the callee and back out to the caller.
//!
//! The engine never claims a flow is safe. It reports what it observed and
//! marks uncertainty explicitly: a sanitizer that does not protect the sink
//! class does not suppress the path, and may-alias evidence is surfaced
//! instead of being silently resolved.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use zx_alias::AliasReport;
use zx_dataflow::{DataflowEdgeKind, DataflowGraph, FlowNodeId};
use zx_semantic_ir::{SemanticOp, SemanticProgram, SourceSpan};
use zx_types::FileId;

/// CWE class for command/shell injection.
pub const CWE_COMMAND_INJECTION: &str = "CWE-78";
/// CWE class for SQL injection.
pub const CWE_SQL_INJECTION: &str = "CWE-89";
/// CWE class for code injection.
pub const CWE_CODE_INJECTION: &str = "CWE-95";
/// CWE class for path traversal.
pub const CWE_PATH_TRAVERSAL: &str = "CWE-22";
/// CWE class for cross-site scripting.
pub const CWE_XSS: &str = "CWE-79";
/// CWE class for unsafe deserialization.
pub const CWE_DESERIALIZATION: &str = "CWE-502";

/// Origin category of a tainted value.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TaintLabel {
    /// Value originates from a request, command line, or user input.
    User,
    /// Value originates from the process environment.
    Environment,
    /// Value originates from the filesystem.
    File,
    /// Value originates from a network peer.
    Network,
    /// Value originates from a database or other external store.
    Database,
    /// Value originates from process memory.
    Memory,
}

/// Severity of a confirmed source-to-sink flow.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TaintSeverity {
    /// Remote code execution potential.
    Critical,
    /// Data exposure or arbitrary file access potential.
    High,
    /// Context-dependent injection potential.
    Medium,
    /// Weak or situational injection potential.
    Low,
}

/// Bounds and switches for one taint run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaintOptions {
    /// Maximum number of reported paths.
    pub max_paths: usize,
    /// Maximum number of data-flow nodes followed for one path.
    pub max_flow_nodes: usize,
    /// Maximum number of sanitizer names recorded on one path.
    pub max_sanitizers: usize,
    /// Maximum number of alias evidence entries recorded on one path.
    pub max_alias_evidence: usize,
}

impl Default for TaintOptions {
    fn default() -> Self {
        Self {
            max_paths: 64,
            max_flow_nodes: 256,
            max_sanitizers: 16,
            max_alias_evidence: 32,
        }
    }
}

/// Counters describing what the engine observed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TaintMetrics {
    /// Distinct operations recognised as untrusted-input sources.
    pub sources: usize,
    /// Distinct operations recognised as security-sensitive sinks.
    pub sinks: usize,
    /// Distinct source/sink pairs that were proven reachable.
    pub paths_explored: usize,
    /// Paths actually reported.
    pub paths_found: usize,
    /// Paths dropped because a protecting sanitizer stood on the flow.
    pub sanitizer_suppressed_paths: usize,
    /// Flow edges crossed where alias precision was lost.
    pub uncertain_edges: usize,
}

/// One proven source-to-sink flow.
#[derive(Clone, Debug)]
pub struct TaintPath {
    /// CWE class of the sink.
    pub cwe: &'static str,
    /// Severity derived from the sink class.
    pub severity: TaintSeverity,
    /// Origin category of the source.
    pub label: TaintLabel,
    /// Source position.
    pub source: SourceSpan,
    /// Sink position.
    pub sink: SourceSpan,
    /// Data-flow nodes from source to sink, in order.
    pub flow: Vec<FlowNodeId>,
    /// Human readable source description.
    pub source_model: String,
    /// Human readable sink description.
    pub sink_model: String,
    /// True when no sanitizer stood on the flow at all.
    pub sanitizer_free: bool,
    /// Sanitizers observed on the flow.
    pub sanitizers: Vec<String>,
    /// Number of call boundaries the value crossed.
    pub alias_hops: usize,
    /// Alias observations supporting the flow.
    pub alias_evidence: Vec<String>,
    /// True when alias precision was lost somewhere on the flow.
    pub alias_uncertain: bool,
    /// True when propagation was cut short by a bound.
    pub truncated: bool,
}

/// Result of one taint run.
#[derive(Clone, Debug, Default)]
pub struct TaintReport {
    /// What the engine observed.
    pub metrics: TaintMetrics,
    /// The reported flows.
    pub paths: Vec<TaintPath>,
}

/// A recognised untrusted-input origin.
#[derive(Clone, Copy, Debug)]
struct SourceRule {
    /// Simple call target that identifies the origin.
    target: &'static str,
    /// Receiver that must match, when the rule is receiver specific.
    receiver: Option<&'static str>,
    /// Origin category assigned to matching sources.
    label: TaintLabel,
}

/// A recognised security-sensitive sink.
#[derive(Clone, Copy, Debug)]
struct SinkRule {
    /// Simple call target that identifies the sink.
    target: &'static str,
    /// Receiver that must match, when the rule is receiver specific.
    receiver: Option<&'static str>,
    /// CWE class of the sink.
    cwe: &'static str,
    /// Severity of the sink class.
    severity: TaintSeverity,
}

/// A recognised sanitizer and the sink classes it protects.
#[derive(Clone, Copy, Debug)]
struct SanitizerRule {
    /// Simple call target that identifies the sanitizer.
    target: &'static str,
    /// Receiver that must match, when the rule is receiver specific.
    receiver: Option<&'static str>,
    /// Sink classes this sanitizer neutralises.
    protects: &'static [&'static str],
}

/// Receivers and targets that introduce untrusted data.
const SOURCE_RULES: &[SourceRule] = &[
    SourceRule {
        target: "input",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "raw_input",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "readline",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "read_line",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "readlines",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "getenv",
        receiver: None,
        label: TaintLabel::Environment,
    },
    SourceRule {
        target: "var",
        receiver: Some("env"),
        label: TaintLabel::Environment,
    },
    SourceRule {
        target: "var_os",
        receiver: Some("env"),
        label: TaintLabel::Environment,
    },
    SourceRule {
        target: "args",
        receiver: Some("env"),
        label: TaintLabel::User,
    },
    SourceRule {
        target: "read_line",
        receiver: Some("stdin"),
        label: TaintLabel::User,
    },
    SourceRule {
        target: "read_to_string",
        receiver: Some("stdin"),
        label: TaintLabel::User,
    },
    SourceRule {
        target: "get",
        receiver: Some("env"),
        label: TaintLabel::Environment,
    },
    SourceRule {
        target: "get",
        receiver: Some("environ"),
        label: TaintLabel::Environment,
    },
    SourceRule {
        target: "getparameter",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "get_parameter",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "getformvalue",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "getqueryparam",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "getquery",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "query",
        receiver: Some("request"),
        label: TaintLabel::User,
    },
    SourceRule {
        target: "get",
        receiver: Some("request"),
        label: TaintLabel::User,
    },
    SourceRule {
        target: "gets",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "fgets",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "scanf",
        receiver: None,
        label: TaintLabel::User,
    },
    SourceRule {
        target: "argv",
        receiver: None,
        label: TaintLabel::User,
    },
];

/// Receivers and targets that consume data in a security-sensitive way.
const SINK_RULES: &[SinkRule] = &[
    SinkRule {
        target: "system",
        receiver: None,
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "popen",
        receiver: None,
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "execv",
        receiver: None,
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "execve",
        receiver: None,
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "spawn",
        receiver: Some("child_process"),
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "exec",
        receiver: Some("child_process"),
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "exec",
        receiver: None,
        cwe: CWE_CODE_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "system",
        receiver: Some("os"),
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "run",
        receiver: Some("subprocess"),
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "call",
        receiver: Some("subprocess"),
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "check_output",
        receiver: Some("subprocess"),
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "shell_exec",
        receiver: None,
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "new",
        receiver: Some("command"),
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "arg",
        receiver: Some("command"),
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "args",
        receiver: Some("command"),
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "exec",
        receiver: Some("runtime"),
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "passthru",
        receiver: None,
        cwe: CWE_COMMAND_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "execute",
        receiver: None,
        cwe: CWE_SQL_INJECTION,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "executemany",
        receiver: None,
        cwe: CWE_SQL_INJECTION,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "query",
        receiver: None,
        cwe: CWE_SQL_INJECTION,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "raw",
        receiver: None,
        cwe: CWE_SQL_INJECTION,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "eval",
        receiver: None,
        cwe: CWE_CODE_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "compile",
        receiver: None,
        cwe: CWE_CODE_INJECTION,
        severity: TaintSeverity::Critical,
    },
    SinkRule {
        target: "open",
        receiver: None,
        cwe: CWE_PATH_TRAVERSAL,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "openfile",
        receiver: None,
        cwe: CWE_PATH_TRAVERSAL,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "readfile",
        receiver: None,
        cwe: CWE_PATH_TRAVERSAL,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "writefile",
        receiver: None,
        cwe: CWE_PATH_TRAVERSAL,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "createreadstream",
        receiver: None,
        cwe: CWE_PATH_TRAVERSAL,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "unlink",
        receiver: None,
        cwe: CWE_PATH_TRAVERSAL,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "remove",
        receiver: None,
        cwe: CWE_PATH_TRAVERSAL,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "loads",
        receiver: Some("pickle"),
        cwe: CWE_DESERIALIZATION,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "load",
        receiver: Some("yaml"),
        cwe: CWE_DESERIALIZATION,
        severity: TaintSeverity::High,
    },
    SinkRule {
        target: "unsafe_load",
        receiver: None,
        cwe: CWE_DESERIALIZATION,
        severity: TaintSeverity::High,
    },
];

/// Call targets that neutralise tainted data for specific sink classes.
const SANITIZER_RULES: &[SanitizerRule] = &[
    SanitizerRule {
        target: "quote",
        receiver: Some("shlex"),
        protects: &[CWE_COMMAND_INJECTION],
    },
    SanitizerRule {
        target: "escapeshellarg",
        receiver: None,
        protects: &[CWE_COMMAND_INJECTION],
    },
    SanitizerRule {
        target: "escapeshellcmd",
        receiver: None,
        protects: &[CWE_COMMAND_INJECTION],
    },
    SanitizerRule {
        target: "addslashes",
        receiver: None,
        protects: &[CWE_COMMAND_INJECTION],
    },
    SanitizerRule {
        target: "escape",
        receiver: Some("html"),
        protects: &[CWE_XSS],
    },
    SanitizerRule {
        target: "escape",
        receiver: Some("markupsafe"),
        protects: &[CWE_XSS],
    },
    SanitizerRule {
        target: "clean",
        receiver: Some("bleach"),
        protects: &[CWE_XSS],
    },
    SanitizerRule {
        target: "htmlspecialchars",
        receiver: None,
        protects: &[CWE_XSS],
    },
    SanitizerRule {
        target: "basename",
        receiver: Some("path"),
        protects: &[CWE_PATH_TRAVERSAL],
    },
    SanitizerRule {
        target: "secure_filename",
        receiver: None,
        protects: &[CWE_PATH_TRAVERSAL],
    },
    SanitizerRule {
        target: "urlencode",
        receiver: None,
        protects: &[CWE_PATH_TRAVERSAL],
    },
    SanitizerRule {
        target: "quote_plus",
        receiver: None,
        protects: &[CWE_PATH_TRAVERSAL],
    },
    SanitizerRule {
        target: "prepare",
        receiver: None,
        protects: &[CWE_SQL_INJECTION],
    },
    SanitizerRule {
        target: "int",
        receiver: None,
        protects: &[CWE_COMMAND_INJECTION, CWE_SQL_INJECTION, CWE_CODE_INJECTION],
    },
    SanitizerRule {
        target: "float",
        receiver: None,
        protects: &[CWE_COMMAND_INJECTION, CWE_SQL_INJECTION, CWE_CODE_INJECTION],
    },
    SanitizerRule {
        target: "parseint",
        receiver: None,
        protects: &[CWE_COMMAND_INJECTION, CWE_SQL_INJECTION, CWE_CODE_INJECTION],
    },
    SanitizerRule {
        target: "parsefloat",
        receiver: None,
        protects: &[CWE_COMMAND_INJECTION, CWE_SQL_INJECTION, CWE_CODE_INJECTION],
    },
    SanitizerRule {
        target: "atoi",
        receiver: None,
        protects: &[CWE_COMMAND_INJECTION, CWE_SQL_INJECTION, CWE_CODE_INJECTION],
    },
    SanitizerRule {
        target: "sanitize",
        receiver: None,
        protects: &[
            CWE_COMMAND_INJECTION,
            CWE_SQL_INJECTION,
            CWE_CODE_INJECTION,
            CWE_PATH_TRAVERSAL,
            CWE_XSS,
            CWE_DESERIALIZATION,
        ],
    },
    SanitizerRule {
        target: "sanitize_input",
        receiver: None,
        protects: &[
            CWE_COMMAND_INJECTION,
            CWE_SQL_INJECTION,
            CWE_CODE_INJECTION,
            CWE_PATH_TRAVERSAL,
            CWE_XSS,
            CWE_DESERIALIZATION,
        ],
    },
];

/// Lowercase text markers that introduce untrusted data, with their origin.
const TEXT_SOURCE_MARKERS: &[(&str, TaintLabel)] = &[
    ("request.args", TaintLabel::User),
    ("request.form", TaintLabel::User),
    ("request.get_json", TaintLabel::User),
    ("request.json", TaintLabel::User),
    ("req.query", TaintLabel::User),
    ("req.body", TaintLabel::User),
    ("req.params", TaintLabel::User),
    ("process.argv", TaintLabel::User),
    ("process.env", TaintLabel::Environment),
    ("os.environ", TaintLabel::Environment),
    ("sys.argv", TaintLabel::User),
    ("sys.stdin", TaintLabel::User),
    ("$_get", TaintLabel::User),
    ("$_post", TaintLabel::User),
    ("$_request", TaintLabel::User),
    ("$_cookie", TaintLabel::User),
    ("r.formvalue", TaintLabel::User),
    ("r.url.query", TaintLabel::User),
    ("http.request", TaintLabel::Network),
    ("stdin()", TaintLabel::User),
];

/// Lowercase text markers that consume data in a security-sensitive way.
const TEXT_SINK_MARKERS: &[(&str, &str, TaintSeverity)] = &[
    ("innerhtml", CWE_XSS, TaintSeverity::Medium),
    ("document.write", CWE_XSS, TaintSeverity::Medium),
    ("dangerouslysetinnerhtml", CWE_XSS, TaintSeverity::Medium),
    (
        "render_template_string",
        CWE_CODE_INJECTION,
        TaintSeverity::Critical,
    ),
    ("mark_safe", CWE_XSS, TaintSeverity::Medium),
    ("|safe", CWE_XSS, TaintSeverity::Medium),
];

/// Lowercase text markers that neutralise tainted data.
const TEXT_SANITIZER_MARKERS: &[(&str, &[&str])] = &[
    ("shlex.quote", &[CWE_COMMAND_INJECTION]),
    ("html.escape", &[CWE_XSS]),
    ("markupsafe.escape", &[CWE_XSS]),
    ("os.path.basename", &[CWE_PATH_TRAVERSAL]),
    (
        "re.escape",
        &[
            CWE_COMMAND_INJECTION,
            CWE_SQL_INJECTION,
            CWE_CODE_INJECTION,
            CWE_PATH_TRAVERSAL,
        ],
    ),
    ("prepared", &[CWE_SQL_INJECTION]),
];

/// A source recognised on one operation.
#[derive(Clone, Debug)]
struct SourceFact {
    /// Origin category.
    label: TaintLabel,
    /// Human readable origin description.
    model: String,
}

/// A sink recognised on one operation.
#[derive(Clone, Debug)]
struct SinkFact {
    /// CWE class of the sink.
    cwe: &'static str,
    /// Severity of the sink class.
    severity: TaintSeverity,
    /// Human readable sink description.
    model: String,
}

/// A sanitizer recognised on one operation.
#[derive(Clone, Debug)]
struct SanitizerFact {
    /// Human readable sanitizer name.
    name: String,
    /// Sink classes the sanitizer neutralises.
    protects: &'static [&'static str],
}

/// Everything the engine recognised about one data-flow node.
#[derive(Clone, Debug, Default)]
struct NodeFacts {
    /// Source recognised on this node.
    source: Option<SourceFact>,
    /// Sink recognised on this node.
    sink: Option<SinkFact>,
    /// Sanitizer recognised on this node.
    sanitizer: Option<SanitizerFact>,
}

/// Recognised facts for every node of the data-flow graph.
#[derive(Clone, Debug, Default)]
struct FactIndex {
    /// Facts per node.
    nodes: BTreeMap<FlowNodeId, NodeFacts>,
}

impl FactIndex {
    /// Facts recorded for one node.
    fn get(&self, node: FlowNodeId) -> Option<&NodeFacts> {
        self.nodes.get(&node)
    }
}

/// Analyse one program for untrusted-input flows into security-sensitive sinks.
///
/// Propagation follows the shared interprocedural data-flow graph, so flows
/// that cross a call boundary are reported as interprocedural paths.
#[must_use]
pub fn analyze_with_alias(
    program: &SemanticProgram,
    dataflow: &DataflowGraph,
    alias: &AliasReport,
    options: TaintOptions,
) -> TaintReport {
    let facts = build_facts(program, dataflow);
    let mut report = TaintReport::default();

    let sources = facts
        .nodes
        .iter()
        .filter(|(_, entry)| entry.source.is_some())
        .map(|(node, _)| *node)
        .collect::<Vec<_>>();
    let sinks = facts
        .nodes
        .iter()
        .filter(|(_, entry)| entry.sink.is_some())
        .map(|(node, _)| *node)
        .collect::<Vec<_>>();
    report.metrics.sources = sources.len();
    report.metrics.sinks = sinks.len();

    let context = AliasContext::new(dataflow, alias);
    for source_node in sources {
        let reached = propagate(dataflow, source_node, options.max_flow_nodes);
        for sink_node in reached {
            if report.paths.len() >= options.max_paths {
                return report;
            }
            let Some(entry) = facts.get(source_node) else {
                continue;
            };
            let Some(source_fact) = entry.source.clone() else {
                continue;
            };
            let Some(sink_fact) = facts.get(sink_node).and_then(|entry| entry.sink.clone()) else {
                continue;
            };
            let flow = AliasContext::reconstruct(source_node, sink_node, dataflow);
            let Some(flow) = flow else {
                continue;
            };
            report.metrics.paths_explored = report.metrics.paths_explored.saturating_add(1);

            let alias_view = context.inspect(&flow, dataflow);
            let sanitizers = collect_sanitizers(&facts, &flow, options.max_sanitizers);
            let protecting = protects_class(&facts, &flow, sink_fact.cwe);
            if protecting {
                report.metrics.sanitizer_suppressed_paths =
                    report.metrics.sanitizer_suppressed_paths.saturating_add(1);
                continue;
            }

            let truncated = flow.len() >= options.max_flow_nodes;
            report.metrics.uncertain_edges = report
                .metrics
                .uncertain_edges
                .saturating_add(alias_view.uncertain_edges);
            report.paths.push(TaintPath {
                cwe: sink_fact.cwe,
                severity: sink_fact.severity,
                label: source_fact.label,
                source: span_of(dataflow, source_node),
                sink: span_of(dataflow, sink_node),
                flow: flow.clone(),
                source_model: source_fact.model,
                sink_model: sink_fact.model,
                sanitizer_free: sanitizers.is_empty(),
                sanitizers: sanitizers.into_iter().map(|(_, name)| name).collect(),
                alias_hops: alias_view.hops,
                alias_evidence: alias_view.evidence,
                alias_uncertain: alias_view.uncertain,
                truncated,
            });
            report.metrics.paths_found = report.metrics.paths_found.saturating_add(1);
        }
    }
    report
}

/// Alias observations gathered for one flow.
#[derive(Clone, Debug, Default)]
struct AliasView {
    /// Number of call boundaries crossed.
    hops: usize,
    /// Supporting observations.
    evidence: Vec<String>,
    /// True when precision was lost.
    uncertain: bool,
    /// Number of flow edges crossed with reduced precision.
    uncertain_edges: usize,
}

/// Alias facts needed while inspecting flows.
struct AliasContext<'a> {
    /// Parameter index of every parameter node.
    parameter_index: BTreeMap<(FileId, u32, FlowNodeId), usize>,
    /// Alias summary per function name.
    summaries: &'a BTreeMap<String, zx_alias::FunctionAliasSummary>,
    /// True when the alias analysis itself was truncated.
    alias_truncated: bool,
}

impl<'a> AliasContext<'a> {
    /// Build the context from the data-flow graph and alias report.
    fn new(dataflow: &DataflowGraph, alias: &'a AliasReport) -> Self {
        let mut parameter_index = BTreeMap::new();
        for (key, node) in &dataflow.parameter_nodes {
            parameter_index.insert((key.0, key.1, *node), key.2);
        }
        Self {
            parameter_index,
            summaries: &alias.summaries,
            alias_truncated: alias.metrics.truncated,
        }
    }

    /// Rebuild the node sequence from source to sink.
    fn reconstruct(
        source: FlowNodeId,
        sink: FlowNodeId,
        dataflow: &DataflowGraph,
    ) -> Option<Vec<FlowNodeId>> {
        if source == sink {
            return Some(vec![source]);
        }
        let mut path = vec![sink];
        let mut current = sink;
        let mut guard = 0usize;
        while current != source {
            guard += 1;
            if guard > dataflow.nodes.len().saturating_add(1) {
                return None;
            }
            let parents = dataflow.incoming.get(&current)?;
            let parent = parents
                .iter()
                .copied()
                .find(|candidate| *candidate != current)?;
            path.push(parent);
            current = parent;
        }
        path.reverse();
        Some(path)
    }

    /// Gather alias observations for one flow.
    fn inspect(&self, flow: &[FlowNodeId], dataflow: &DataflowGraph) -> AliasView {
        let mut view = AliasView {
            uncertain: self.alias_truncated,
            ..AliasView::default()
        };
        if self.alias_truncated {
            view.evidence
                .push("alias analysis was truncated; may-alias precision is incomplete".into());
        }
        for window in flow.windows(2) {
            let Some(edge) = dataflow
                .edges
                .iter()
                .find(|edge| edge.from == window[0] && edge.to == window[1])
            else {
                continue;
            };
            if !matches!(
                edge.kind,
                DataflowEdgeKind::ArgumentToParameter | DataflowEdgeKind::ReturnToCall
            ) {
                continue;
            }
            view.hops += 1;
            let target = dataflow.node(window[1]);
            if let Some(node) = target {
                let evidence = self.parameter_evidence(
                    &node.function_name,
                    node.file_id,
                    node.function_id,
                    window[1],
                );
                for line in evidence {
                    view.evidence.push(line);
                }
                if self.parameter_uncertain(
                    &node.function_name,
                    node.file_id,
                    node.function_id,
                    window[1],
                ) {
                    view.uncertain = true;
                    view.uncertain_edges += 1;
                }
            }
        }
        view
    }

    /// Alias observations for one parameter node.
    fn parameter_evidence(
        &self,
        function: &str,
        file_id: FileId,
        function_id: u32,
        node: FlowNodeId,
    ) -> Vec<String> {
        let Some(index) = self.parameter_index.get(&(file_id, function_id, node)) else {
            return Vec::new();
        };
        let Some(summary) = self.summaries.get(function) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if summary.writes_through_parameters.contains(index) {
            out.push(format!(
                "callee may write through parameter #{index}; the bound value may be aliased"
            ));
        }
        if let Some(locations) = summary.parameter_points_to.get(index)
            && locations.len() > 1
        {
            out.push(format!(
                "parameter #{index} may-alias {} abstract locations",
                locations.len()
            ));
        }
        out
    }

    /// True when the parameter node may alias more than one object.
    fn parameter_uncertain(
        &self,
        function: &str,
        file_id: FileId,
        function_id: u32,
        node: FlowNodeId,
    ) -> bool {
        let Some(index) = self.parameter_index.get(&(file_id, function_id, node)) else {
            return false;
        };
        self.summaries
            .get(function)
            .and_then(|summary| summary.parameter_points_to.get(index))
            .is_some_and(|locations| locations.len() > 1)
    }
}

/// Classify every operation of the program.
fn build_facts(program: &SemanticProgram, dataflow: &DataflowGraph) -> FactIndex {
    let mut index = FactIndex::default();
    for file in &program.files {
        for function in &file.functions {
            for op in &function.operations {
                let Some(node) = dataflow
                    .op_nodes
                    .get(&(file.file_id, function.id, op.id))
                    .copied()
                else {
                    continue;
                };
                let entry = index.nodes.entry(node).or_default();
                if entry.source.is_none() {
                    entry.source = classify_source(op);
                }
                if entry.sink.is_none() {
                    entry.sink = classify_sink(op);
                }
                if entry.sanitizer.is_none() {
                    entry.sanitizer = classify_sanitizer(op);
                }
            }
        }
    }
    index
}

/// Recognise an untrusted-input origin on one operation.
fn classify_source(op: &SemanticOp) -> Option<SourceFact> {
    for call in &op.calls {
        for rule in SOURCE_RULES {
            if !call_matches(
                call.target.as_str(),
                call.receiver.as_deref(),
                rule.target,
                rule.receiver,
            ) {
                continue;
            }
            return Some(SourceFact {
                label: rule.label,
                model: call_model(call.receiver.as_deref(), &call.target),
            });
        }
    }
    let lowered = op.text_hint.to_ascii_lowercase();
    for (marker, label) in TEXT_SOURCE_MARKERS {
        if lowered.contains(marker) {
            return Some(SourceFact {
                label: *label,
                model: (*marker).to_owned(),
            });
        }
    }
    for marker in [
        "input(",
        "readline(",
        "getenv(",
        "getparameter(",
        "scanf(",
        "fgets(",
    ] {
        if contains_token(&lowered, marker) {
            return Some(SourceFact {
                label: TaintLabel::User,
                model: marker.trim_end_matches('(').to_owned(),
            });
        }
    }
    None
}

/// Recognise a security-sensitive sink on one operation.
fn classify_sink(op: &SemanticOp) -> Option<SinkFact> {
    let mut best: Option<(&SinkRule, bool)> = None;
    for call in &op.calls {
        for rule in SINK_RULES {
            if !call_matches(
                call.target.as_str(),
                call.receiver.as_deref(),
                rule.target,
                rule.receiver,
            ) {
                continue;
            }
            let specific = rule.receiver.is_some();
            if best.is_none_or(|(_, best_specific)| specific && !best_specific) {
                best = Some((rule, specific));
            }
        }
    }
    if let Some((rule, _)) = best {
        let model = op
            .calls
            .iter()
            .find(|call| {
                call_matches(
                    call.target.as_str(),
                    call.receiver.as_deref(),
                    rule.target,
                    rule.receiver,
                )
            })
            .map_or_else(
                || rule.target.to_owned(),
                |call| call_model(call.receiver.as_deref(), &call.target),
            );
        return Some(SinkFact {
            cwe: rule.cwe,
            severity: rule.severity,
            model,
        });
    }
    let lowered = op.text_hint.to_ascii_lowercase();
    for (marker, cwe, severity) in TEXT_SINK_MARKERS {
        if lowered.contains(marker) {
            return Some(SinkFact {
                cwe,
                severity: *severity,
                model: (*marker).to_owned(),
            });
        }
    }
    None
}

/// Recognise a sanitizer on one operation.
fn classify_sanitizer(op: &SemanticOp) -> Option<SanitizerFact> {
    let mut best: Option<(&SanitizerRule, bool)> = None;
    for call in &op.calls {
        for rule in SANITIZER_RULES {
            if !call_matches(
                call.target.as_str(),
                call.receiver.as_deref(),
                rule.target,
                rule.receiver,
            ) {
                continue;
            }
            let specific = rule.receiver.is_some();
            if best.is_none_or(|(_, best_specific)| specific && !best_specific) {
                best = Some((rule, specific));
            }
        }
    }
    if let Some((rule, _)) = best {
        let name = op
            .calls
            .iter()
            .find(|call| {
                call_matches(
                    call.target.as_str(),
                    call.receiver.as_deref(),
                    rule.target,
                    rule.receiver,
                )
            })
            .map_or_else(
                || rule.target.to_owned(),
                |call| call_model(call.receiver.as_deref(), &call.target),
            );
        return Some(SanitizerFact {
            name,
            protects: rule.protects,
        });
    }
    let lowered = op.text_hint.to_ascii_lowercase();
    for (marker, protects) in TEXT_SANITIZER_MARKERS {
        if lowered.contains(marker) {
            return Some(SanitizerFact {
                name: (*marker).to_owned(),
                protects,
            });
        }
    }
    None
}

/// True when a call target and receiver match a rule.
///
/// The frontend keeps a fully qualified path such as `std::env::var` in the
/// call target, and splits a dotted path such as `os.system` into a receiver
/// and a method. Both spellings are reduced to a method name plus the
/// qualifier segments that precede it.
fn call_matches(
    target: &str,
    receiver: Option<&str>,
    rule_target: &str,
    rule_receiver: Option<&str>,
) -> bool {
    let (method, qualifiers) = call_parts(target, receiver);
    if !method.eq_ignore_ascii_case(rule_target) {
        return false;
    }
    match rule_receiver {
        None => true,
        Some(expected) => qualifiers
            .iter()
            .any(|segment| segment.eq_ignore_ascii_case(expected)),
    }
}

/// Reduces a call target to its method name and qualifier segments.
fn call_parts(target: &str, receiver: Option<&str>) -> (String, Vec<String>) {
    let mut qualifiers = Vec::new();
    if let Some(receiver) = receiver {
        qualifiers.extend(qualifier_segments(receiver));
    }
    let mut parts = target.split(['.', ':']);
    let method = parts.next_back().unwrap_or_default().to_owned();
    for part in parts {
        qualifiers.extend(qualifier_segments(part));
    }
    (method, qualifiers)
}

/// Splits one qualifier into its lowercase identifier segments.
fn qualifier_segments(value: &str) -> Vec<String> {
    value
        .split(['.', ':'])
        .map(|segment| {
            segment
                .trim_matches(|character: char| !character.is_alphanumeric() && character != '_')
                .to_ascii_lowercase()
        })
        .filter(|segment| !segment.is_empty())
        .collect()
}

/// Human readable name of a call.
fn call_model(receiver: Option<&str>, target: &str) -> String {
    match receiver {
        Some(receiver) => format!("{receiver}.{target}"),
        None => target.to_owned(),
    }
}

/// True when the token appears in the text on identifier boundaries.
fn contains_token(text: &str, token: &str) -> bool {
    let mut start = 0usize;
    while let Some(offset) = text[start..].find(token) {
        let index = start + offset;
        let before_ok = text[..index]
            .chars()
            .next_back()
            .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_');
        let after = index + token.len();
        let after_ok = text[after..]
            .chars()
            .next()
            .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_');
        if before_ok && after_ok {
            return true;
        }
        start = index + 1;
        if start >= text.len() {
            break;
        }
    }
    false
}

/// Reachable sink nodes from one source, in breadth-first order.
fn propagate(dataflow: &DataflowGraph, source: FlowNodeId, max_nodes: usize) -> Vec<FlowNodeId> {
    let mut seen = BTreeSet::from([source]);
    let mut queue = VecDeque::from([source]);
    let mut sinks = Vec::new();
    while let Some(node) = queue.pop_front() {
        if seen.len() > max_nodes {
            break;
        }
        for next in dataflow.outgoing.get(&node).into_iter().flatten() {
            if !seen.insert(*next) {
                continue;
            }
            sinks.push(*next);
            queue.push_back(*next);
        }
    }
    sinks
}

/// Sanitizers observed on one flow.
fn collect_sanitizers(
    facts: &FactIndex,
    flow: &[FlowNodeId],
    limit: usize,
) -> Vec<(FlowNodeId, String)> {
    let mut out = Vec::new();
    for node in flow {
        let Some(entry) = facts.get(*node) else {
            continue;
        };
        let Some(sanitizer) = entry.sanitizer.as_ref() else {
            continue;
        };
        if out.len() >= limit {
            break;
        }
        out.push((*node, sanitizer.name.clone()));
    }
    out
}

/// True when a sanitizer on the flow protects the sink class.
fn protects_class(facts: &FactIndex, flow: &[FlowNodeId], cwe: &str) -> bool {
    flow.iter().any(|node| {
        facts
            .get(*node)
            .and_then(|entry| entry.sanitizer.as_ref())
            .is_some_and(|sanitizer| sanitizer.protects.contains(&cwe))
    })
}

/// Source position of a node.
fn span_of(dataflow: &DataflowGraph, node: FlowNodeId) -> SourceSpan {
    dataflow.node(node).map_or_else(
        || SourceSpan {
            file_id: FileId::new(),
            start_byte: 0,
            end_byte: 0,
            line: 0,
        },
        |node| node.span.clone(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use zx_compiler_frontends::{FrontendMode, analyze_source};
    use zx_types::{ContentHash, LanguageKind};

    fn program(source: &str, language: LanguageKind) -> SemanticProgram {
        SemanticProgram {
            files: vec![
                analyze_source(
                    FileId::new(),
                    std::path::Path::new("taint.rs"),
                    language,
                    ContentHash::digest(source.as_bytes()),
                    source,
                    FrontendMode::StaticSafe,
                )
                .semantic,
            ],
        }
    }

    fn analyze(source: &str, language: LanguageKind) -> TaintReport {
        let program = program(source, language);
        let dataflow = zx_dataflow::build(&program);
        let alias = zx_alias::analyze(&program);
        analyze_with_alias(&program, &dataflow, &alias, TaintOptions::default())
    }

    fn analyze_bounded(source: &str, language: LanguageKind, options: TaintOptions) -> TaintReport {
        let program = program(source, language);
        let dataflow = zx_dataflow::build(&program);
        let alias = zx_alias::analyze(&program);
        analyze_with_alias(&program, &dataflow, &alias, options)
    }

    #[test]
    fn detects_command_injection_from_user_input() {
        let report = analyze(
            "import os\ncmd = input()\nos.system(cmd)\n",
            LanguageKind::Python,
        );
        assert_eq!(report.metrics.sources, 1);
        assert!(report.metrics.sinks >= 1, "the sink must be recognised");
        let path = report
            .paths
            .iter()
            .find(|path| path.cwe == CWE_COMMAND_INJECTION)
            .expect("a command-injection flow must be reported");
        assert_eq!(path.severity, TaintSeverity::Critical);
        assert_eq!(path.label, TaintLabel::User);
        assert!(path.sanitizer_free);
        assert!(
            path.flow.len() >= 2,
            "the flow must span the source and the sink: {path:?}"
        );
        assert!(path.source.line > 0);
        assert!(path.sink.line > path.source.line);
    }

    #[test]
    fn detects_interprocedural_flow_across_a_call_boundary() {
        let report = analyze(
            "import os\ndef helper(value):\n    os.system(value)\ndef main():\n    name = input()\n    helper(name)\n",
            LanguageKind::Python,
        );
        let path = report
            .paths
            .iter()
            .find(|path| path.cwe == CWE_COMMAND_INJECTION)
            .expect("an interprocedural command-injection flow must be reported");
        assert_eq!(path.alias_hops, 1, "one call boundary must be crossed");
        assert!(
            path.flow.len() >= 3,
            "the flow must leave the caller and enter the callee: {path:?}"
        );
    }

    #[test]
    fn a_protecting_sanitizer_suppresses_the_flow() {
        let report = analyze(
            "import os, shlex\nname = input()\ncmd = shlex.quote(name)\nos.system(cmd)\n",
            LanguageKind::Python,
        );
        assert!(
            report.paths.is_empty(),
            "a sanitizer that protects the sink class must suppress the flow: {report:?}"
        );
        assert!(report.metrics.sanitizer_suppressed_paths >= 1);
    }

    #[test]
    fn a_sanitizer_that_does_not_protect_the_sink_class_keeps_the_flow() {
        let report = analyze(
            "import shlex\nname = input()\ncmd = shlex.quote(name)\nopen(cmd)\n",
            LanguageKind::Python,
        );
        let path = report
            .paths
            .iter()
            .find(|path| path.cwe == CWE_PATH_TRAVERSAL)
            .expect("a shell quoting sanitizer must not protect a path traversal");
        assert!(!path.sanitizer_free);
        assert!(
            path.sanitizers.iter().any(|name| name.contains("quote")),
            "the sanitizer must still be reported: {path:?}"
        );
    }

    #[test]
    fn code_without_an_untrusted_source_reports_no_flow() {
        let report = analyze(
            "import os\ncmd = \"ls\"\nos.system(cmd)\n",
            LanguageKind::Python,
        );
        assert_eq!(report.metrics.sources, 0);
        assert!(report.paths.is_empty(), "{report:?}");
    }

    #[test]
    fn detects_a_code_injection_flow_from_a_request_parameter() {
        let report = analyze(
            "const value = req.query.expression;\neval(value);\n",
            LanguageKind::JavaScript,
        );
        let path = report
            .paths
            .iter()
            .find(|path| path.cwe == CWE_CODE_INJECTION)
            .expect("a code-injection flow must be reported");
        assert_eq!(path.severity, TaintSeverity::Critical);
        assert_eq!(path.label, TaintLabel::User);
    }

    #[test]
    fn the_reported_path_budget_is_respected() {
        let source = "import os\na = input()\nb = input()\nos.system(a)\nos.system(b)\n";
        let unbounded = analyze(source, LanguageKind::Python);
        assert_eq!(unbounded.paths.len(), 2, "both flows must be found");

        let bounded = analyze_bounded(
            source,
            LanguageKind::Python,
            TaintOptions {
                max_paths: 1,
                ..TaintOptions::default()
            },
        );
        assert_eq!(bounded.paths.len(), 1, "the budget must bound the report");
    }
}
