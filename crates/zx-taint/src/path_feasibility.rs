use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    time::{Duration, Instant},
};
use zx_abstract::{AbstractReport, StringFact};
use zx_dataflow::{DataflowEdgeKind, DataflowGraph, FlowNodeKind};
use zx_fs::WorkspaceFs;
use zx_path::{Constraint, ScalarSort, ScalarValue, SolverConfig, SolverResult, SolverStatus};
use zx_semantic_ir::{
    CapabilityLevel, ControlEdge, ControlEdgeKind, FactConfidence, SemanticFunction, SemanticOp,
    SemanticProgram, SourceSpan,
};
use zx_taint::TaintPath;
use zx_types::{ContentHash, ContentHasher, ErrorCode, FileId, Recoverability, ZxError, ZxResult};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FeasibilityMetrics {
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
    pub solver_time_ms: u64,
    pub query_bytes: u64,
}

#[allow(clippy::struct_field_names)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathBounds {
    pub max_paths_per_finding: usize,
    pub max_path_depth: usize,
    pub max_interprocedural_depth: usize,
    pub max_query_bytes: usize,
    pub max_solver_time: Duration,
}

impl PathBounds {
    #[must_use]
    pub const fn fast() -> Self {
        Self {
            max_paths_per_finding: 4,
            max_path_depth: 64,
            max_interprocedural_depth: 2,
            max_query_bytes: 64 * 1024,
            max_solver_time: Duration::from_secs(2),
        }
    }

    #[must_use]
    pub const fn deep() -> Self {
        Self {
            max_paths_per_finding: 16,
            max_path_depth: 256,
            max_interprocedural_depth: 4,
            max_query_bytes: 256 * 1024,
            max_solver_time: Duration::from_secs(5),
        }
    }

    #[must_use]
    pub const fn exhaustive() -> Self {
        Self {
            max_paths_per_finding: 32,
            max_path_depth: 512,
            max_interprocedural_depth: 6,
            max_query_bytes: 512 * 1024,
            max_solver_time: Duration::from_secs(10),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingFeasibilityStatus {
    Feasible,
    Infeasible,
    Unknown,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FindingFeasibility {
    pub status: FindingFeasibilityStatus,
    pub solver_status: String,
    pub proof_references: Vec<String>,
    pub branch_constraints: Vec<String>,
    pub call_path: Vec<String>,
    pub dataflow_path: Vec<String>,
    pub unresolved_edges: Vec<String>,
    pub complete: bool,
    pub ambiguous: bool,
    pub unresolved: bool,
    pub truncated: bool,
    pub uncertainty: Vec<String>,
    pub metrics: FeasibilityMetrics,
}

#[derive(Clone, Debug)]
struct CandidatePath {
    control_steps: Vec<PathStep>,
    constraints: Vec<ProvenancedConstraint>,
    abstract_facts: Vec<String>,
    call_path: Vec<String>,
    dataflow_path: Vec<String>,
    unresolved_edges: Vec<String>,
    truncated: bool,
    ambiguous: bool,
    interprocedural_depth: usize,
}

impl CandidatePath {
    fn new(taint: &TaintPath) -> Self {
        Self {
            control_steps: Vec::new(),
            constraints: Vec::new(),
            abstract_facts: Vec::new(),
            call_path: Vec::new(),
            dataflow_path: Vec::new(),
            unresolved_edges: Vec::new(),
            truncated: taint.truncated,
            ambiguous: taint.alias_uncertain,
            interprocedural_depth: 0,
        }
    }
}

#[derive(Clone, Debug)]
struct CfgSlice {
    steps: Vec<PathStep>,
    constraints: Vec<ProvenancedConstraint>,
    abstract_facts: Vec<String>,
    unresolved_edges: Vec<String>,
    truncated: bool,
    ambiguous: bool,
}

#[derive(Clone, Debug, Serialize)]
struct PathStep {
    file_id: String,
    function: String,
    op_id: Option<u32>,
    line: u64,
    start_byte: u64,
    end_byte: u64,
    kind: String,
}

#[derive(Clone, Debug)]
struct ProvenancedConstraint {
    constraint: Constraint,
    provenance: ConstraintProvenance,
}

#[derive(Clone, Debug, Serialize)]
struct ConstraintProvenance {
    file_id: String,
    function: String,
    op_id: u32,
    line: u64,
    start_byte: u64,
    end_byte: u64,
    analysis_source: String,
    confidence: String,
    capability: String,
    evidence_source: String,
}

#[derive(Serialize)]
struct PersistedConstraint<'a> {
    variable: &'a str,
    sort: String,
    operator: String,
    value: String,
    provenance: &'a ConstraintProvenance,
}

#[derive(Serialize)]
struct PersistedModel {
    assignments: BTreeMap<String, String>,
    unassigned_variables: Vec<String>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Serialize)]
struct PersistedSmtEvidence<'a> {
    format_version: u32,
    finding_id: &'a str,
    path_id: String,
    semantic_generation: u64,
    semantic_fingerprint: String,
    solver: &'a str,
    solver_version: Option<&'a str>,
    query_hash: String,
    query: &'a str,
    result: &'a str,
    model: Option<PersistedModel>,
    timeout: bool,
    constraints: Vec<PersistedConstraint<'a>>,
    path_nodes: &'a [PathStep],
    source_range: &'a SourceSpan,
    sink_range: &'a SourceSpan,
    unresolved_edges: &'a [String],
    complete: bool,
    truncated: bool,
    ambiguous: bool,
    unresolved: bool,
    relevant_abstract_facts: Vec<String>,
    alias_hops: usize,
    alias_evidence: &'a [String],
    alias_uncertain: bool,
    solver_assumptions: &'a [String],
}

/// # Errors
///
/// Returns a workspace, protocol, or solver error when the semantic path cannot
/// be evaluated within the supplied bounds.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_taint_path(
    finding_id: &str,
    taint: &TaintPath,
    generation: u64,
    program: &SemanticProgram,
    graph: &DataflowGraph,
    abstract_report: &AbstractReport,
    semantic_fingerprints: &BTreeMap<FileId, ContentHash>,
    workspace: &WorkspaceFs,
    bounds: PathBounds,
) -> ZxResult<FindingFeasibility> {
    evaluate_taint_path_with_solver(
        finding_id,
        taint,
        generation,
        program,
        graph,
        abstract_report,
        semantic_fingerprints,
        workspace,
        bounds,
        zx_path::solve,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate_taint_path_with_solver<F>(
    finding_id: &str,
    taint: &TaintPath,
    generation: u64,
    program: &SemanticProgram,
    graph: &DataflowGraph,
    abstract_report: &AbstractReport,
    semantic_fingerprints: &BTreeMap<FileId, ContentHash>,
    workspace: &WorkspaceFs,
    bounds: PathBounds,
    mut solve_external: F,
) -> ZxResult<FindingFeasibility>
where
    F: FnMut(&[Constraint], &SolverConfig) -> SolverResult,
{
    let enumeration = enumerate_semantic_paths(taint, program, graph, abstract_report, bounds);
    let mut metrics = FeasibilityMetrics {
        semantic_paths_generated: enumeration.paths.len(),
        semantic_paths_truncated: enumeration
            .paths
            .iter()
            .filter(|path| path.truncated)
            .count()
            .saturating_add(usize::from(enumeration.truncated)),
        ..FeasibilityMetrics::default()
    };
    let mut proof_references = Vec::new();
    let mut representative = None::<RepresentativePath>;
    let mut unresolved_edges = enumeration.unresolved_edges;
    let mut uncertainty = enumeration.uncertainty;
    let mut any_feasible = false;
    let mut any_non_unsat = false;
    let mut any_ambiguous = taint.alias_uncertain;
    let mut any_path_truncated = taint.truncated || enumeration.truncated;
    let mut solver_statuses = BTreeSet::new();

    for mut path in enumeration.paths {
        unresolved_edges.extend(path.unresolved_edges.iter().cloned());

        if abstract_report.truncated {
            path.ambiguous = true;
            any_ambiguous = true;
            uncertainty.push(
                "abstract interpretation truncated; abstract facts were not used as hard SMT constraints"
                    .into(),
            );
        }
        any_ambiguous |= path.ambiguous;

        if path.truncated || path.interprocedural_depth > bounds.max_interprocedural_depth {
            any_path_truncated = true;
            any_non_unsat = true;
            solver_statuses.insert("Unknown".to_owned());
            consider_representative(&mut representative, &path, 2);
            continue;
        }

        let constraints = path
            .constraints
            .iter()
            .map(|constraint| constraint.constraint.clone())
            .collect::<Vec<_>>();
        let rendered = match zx_path::render_smt2(&constraints, true) {
            Ok(rendered) => rendered,
            Err(reason) => {
                any_non_unsat = true;
                solver_statuses.insert("Unsupported".to_owned());
                metrics.smt_unsupported = metrics.smt_unsupported.saturating_add(1);
                uncertainty.push(format!("SMT rendering unsupported: {reason}"));
                consider_representative(&mut representative, &path, 2);
                continue;
            }
        };
        if rendered.len() > bounds.max_query_bytes {
            path.truncated = true;
            any_path_truncated = true;
            any_non_unsat = true;
            solver_statuses.insert("Unsupported".to_owned());
            metrics.smt_unsupported = metrics.smt_unsupported.saturating_add(1);
            metrics.semantic_paths_truncated = metrics.semantic_paths_truncated.saturating_add(1);
            uncertainty.push(format!(
                "SMT query exceeded configured {} byte bound",
                bounds.max_query_bytes
            ));
            consider_representative(&mut representative, &path, 2);
            continue;
        }

        let cheap = zx_path::cheap_feasibility(&constraints);
        if cheap.status == SolverStatus::Unsat {
            metrics.smt_unsat = metrics.smt_unsat.saturating_add(1);
            metrics.paths_pruned_unsat = metrics.paths_pruned_unsat.saturating_add(1);
            solver_statuses.insert("Unsat".to_owned());
            let reference = persist_evidence(
                workspace,
                finding_id,
                generation,
                semantic_fingerprints,
                program,
                taint,
                &path,
                &rendered,
                &cheap,
            )?;
            proof_references.push(reference);
            consider_representative(&mut representative, &path, 3);
            continue;
        }
        if cheap.status == SolverStatus::Unsupported {
            any_non_unsat = true;
            metrics.smt_unsupported = metrics.smt_unsupported.saturating_add(1);
            solver_statuses.insert("Unsupported".to_owned());
            consider_representative(&mut representative, &path, 2);
            continue;
        }

        metrics.smt_queries = metrics.smt_queries.saturating_add(1);
        metrics.query_bytes = metrics
            .query_bytes
            .saturating_add(u64::try_from(rendered.len()).unwrap_or(u64::MAX));
        let started = Instant::now();
        let mut solver = solve_external(
            &constraints,
            &SolverConfig {
                timeout: bounds.max_solver_time,
                capture_model: true,
                forbidden_executable_roots: vec![workspace.root().to_path_buf()],
                ..SolverConfig::default()
            },
        );
        validate_solver_evidence(&constraints, &rendered, &mut solver);
        if solver.status != SolverStatus::Sat && !solver.assumptions.is_empty() {
            uncertainty.extend(
                solver.assumptions.iter().map(|assumption| {
                    format!("{}: {assumption}", solver_status_name(solver.status))
                }),
            );
        }
        metrics.solver_time_ms = metrics
            .solver_time_ms
            .saturating_add(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        record_solver_metric(&mut metrics, solver.status);
        solver_statuses.insert(solver_status_name(solver.status).to_owned());
        if solver.status == SolverStatus::Unsat {
            metrics.paths_pruned_unsat = metrics.paths_pruned_unsat.saturating_add(1);
        } else {
            any_non_unsat = true;
        }
        let reference = persist_evidence(
            workspace,
            finding_id,
            generation,
            semantic_fingerprints,
            program,
            taint,
            &path,
            &rendered,
            &solver,
        )?;
        proof_references.push(reference);

        if solver.status == SolverStatus::Sat
            && !path.ambiguous
            && path.unresolved_edges.is_empty()
            && !path.truncated
        {
            any_feasible = true;
            consider_representative(&mut representative, &path, 0);
        } else if solver.status == SolverStatus::Sat {
            consider_representative(&mut representative, &path, 1);
        } else if solver.status == SolverStatus::Unsat {
            consider_representative(&mut representative, &path, 3);
        } else {
            consider_representative(&mut representative, &path, 2);
        }
    }

    let RepresentativePath {
        mut call_path,
        mut dataflow_path,
        mut branch_constraints,
        ..
    } = representative.unwrap_or_default();
    dedup_preserve_order(&mut call_path);
    dedup_preserve_order(&mut dataflow_path);
    unresolved_edges.sort();
    unresolved_edges.dedup();
    branch_constraints.sort();
    branch_constraints.dedup();
    proof_references.sort();
    proof_references.dedup();
    uncertainty.sort();
    uncertainty.dedup();

    let ambiguous = any_ambiguous;
    let unresolved = !unresolved_edges.is_empty();
    let actually_truncated = any_path_truncated;
    let structurally_incomplete = actually_truncated || ambiguous || unresolved;
    let status = if any_feasible {
        FindingFeasibilityStatus::Feasible
    } else if !any_non_unsat && metrics.semantic_paths_generated > 0 && !structurally_incomplete {
        FindingFeasibilityStatus::Infeasible
    } else {
        FindingFeasibilityStatus::Unknown
    };
    if taint.alias_uncertain {
        uncertainty
            .push("may-alias evidence prevents SAT from proving the full semantic path".into());
    }
    if taint.truncated || enumeration.truncated {
        uncertainty.push("path enumeration or taint propagation was truncated".into());
    }
    let solver_status = if solver_statuses.is_empty() {
        "Unknown".to_owned()
    } else {
        solver_statuses.into_iter().collect::<Vec<_>>().join("|")
    };

    Ok(FindingFeasibility {
        status,
        solver_status,
        proof_references,
        branch_constraints,
        call_path,
        dataflow_path,
        unresolved_edges,
        complete: !structurally_incomplete,
        ambiguous,
        unresolved,
        truncated: actually_truncated,
        uncertainty,
        metrics,
    })
}

#[derive(Clone, Debug)]
struct RepresentativePath {
    rank: u8,
    call_path: Vec<String>,
    dataflow_path: Vec<String>,
    branch_constraints: Vec<String>,
}

impl Default for RepresentativePath {
    fn default() -> Self {
        Self {
            rank: u8::MAX,
            call_path: Vec::new(),
            dataflow_path: Vec::new(),
            branch_constraints: Vec::new(),
        }
    }
}

fn consider_representative(
    representative: &mut Option<RepresentativePath>,
    path: &CandidatePath,
    rank: u8,
) {
    if representative
        .as_ref()
        .is_some_and(|current| current.rank <= rank)
    {
        return;
    }
    *representative = Some(RepresentativePath {
        rank,
        call_path: path.call_path.clone(),
        dataflow_path: path.dataflow_path.clone(),
        branch_constraints: path
            .constraints
            .iter()
            .map(render_constraint_summary)
            .collect(),
    });
}

struct PathEnumeration {
    paths: Vec<CandidatePath>,
    truncated: bool,
    unresolved_edges: Vec<String>,
    uncertainty: Vec<String>,
}

#[allow(clippy::too_many_lines)]
fn enumerate_semantic_paths(
    taint: &TaintPath,
    program: &SemanticProgram,
    graph: &DataflowGraph,
    abstract_report: &AbstractReport,
    bounds: PathBounds,
) -> PathEnumeration {
    let mut candidates = vec![CandidatePath::new(taint)];
    let mut global_truncated = false;
    let mut global_unresolved = Vec::new();
    let mut uncertainty = Vec::new();

    for node_id in &taint.flow {
        if let Some(node) = graph.node(*node_id) {
            let label = format!("{}:{}:{:?}", node.function_name, node.span.line, node.kind);
            for candidate in &mut candidates {
                candidate.dataflow_path.push(label.clone());
                candidate.control_steps.push(PathStep {
                    file_id: node.file_id.to_string(),
                    function: node.function_name.clone(),
                    op_id: match node.kind {
                        FlowNodeKind::Operation { op_id } => Some(op_id),
                        FlowNodeKind::Parameter { .. } => None,
                    },
                    line: node.span.line,
                    start_byte: node.span.start_byte,
                    end_byte: node.span.end_byte,
                    kind: "dataflow".into(),
                });
            }
        }
    }

    for window in taint.flow.windows(2) {
        let Some(left) = graph.node(window[0]) else {
            global_unresolved.push(format!("missing dataflow node {}", window[0].0));
            continue;
        };
        let Some(right) = graph.node(window[1]) else {
            global_unresolved.push(format!("missing dataflow node {}", window[1].0));
            continue;
        };

        if left.file_id != right.file_id || left.function_id != right.function_id {
            let edge = graph
                .edges
                .iter()
                .find(|edge| edge.from == window[0] && edge.to == window[1]);
            if let Some(
                kind @ (DataflowEdgeKind::ArgumentToParameter | DataflowEdgeKind::ReturnToCall),
            ) = edge.map(|edge| edge.kind)
            {
                for candidate in &mut candidates {
                    candidate.interprocedural_depth =
                        candidate.interprocedural_depth.saturating_add(1);
                    if let Some(call) = matching_call_graph_edge(graph, left, right, kind) {
                        candidate.call_path.push(format!(
                            "{} -> {} [{:?}]",
                            call.caller_name, call.callee_name, call.dispatch
                        ));
                    } else {
                        candidate.ambiguous = true;
                        candidate.unresolved_edges.push(format!(
                            "interprocedural dataflow edge has no matching resolved call-graph edge: {} <-> {}",
                            left.function_name, right.function_name
                        ));
                    }
                    if candidate.interprocedural_depth > bounds.max_interprocedural_depth {
                        candidate.truncated = true;
                        candidate.unresolved_edges.push(format!(
                            "interprocedural depth bound exceeded between {} and {}",
                            left.function_name, right.function_name
                        ));
                    }
                }
            } else {
                let detail = format!(
                    "unresolved interprocedural transition {} -> {}",
                    left.function_name, right.function_name
                );
                global_unresolved.push(detail.clone());
                for candidate in &mut candidates {
                    candidate.ambiguous = true;
                    candidate.unresolved_edges.push(detail.clone());
                }
            }
            continue;
        }

        let (FlowNodeKind::Operation { op_id: from }, FlowNodeKind::Operation { op_id: to }) =
            (&left.kind, &right.kind)
        else {
            continue;
        };
        if from == to {
            continue;
        }
        let Some((file, function)) = find_function(program, left.file_id, left.function_id) else {
            let detail = format!("semantic function {} was not found", left.function_name);
            global_unresolved.push(detail.clone());
            for candidate in &mut candidates {
                candidate.ambiguous = true;
                candidate.unresolved_edges.push(detail.clone());
            }
            continue;
        };
        let slices = enumerate_cfg_slice(
            file.capabilities.control_flow,
            function,
            *from,
            *to,
            abstract_report,
            bounds,
        );
        global_truncated |= slices.truncated;
        if slices.paths.is_empty() {
            let detail = format!(
                "no bounded CFG path between {} op {} and op {}",
                function.qualified_name, from, to
            );
            global_unresolved.push(detail.clone());
            for candidate in &mut candidates {
                candidate.ambiguous = true;
                candidate.unresolved_edges.push(detail.clone());
            }
            continue;
        }

        let mut expanded = Vec::new();
        'outer: for candidate in &candidates {
            for slice in &slices.paths {
                if expanded.len() >= bounds.max_paths_per_finding {
                    global_truncated = true;
                    break 'outer;
                }
                let mut next = candidate.clone();
                next.control_steps.extend(slice.steps.iter().cloned());
                next.constraints.extend(slice.constraints.iter().cloned());
                next.abstract_facts
                    .extend(slice.abstract_facts.iter().cloned());
                next.unresolved_edges
                    .extend(slice.unresolved_edges.iter().cloned());
                next.truncated |= slice.truncated;
                next.ambiguous |= slice.ambiguous;
                expanded.push(next);
            }
        }
        if !expanded.is_empty() {
            candidates = expanded;
        }
    }

    if abstract_report.truncated {
        uncertainty
            .push("abstract interpretation did not reach its configured fixed-point bound".into());
    }
    if !global_unresolved.is_empty() {
        for candidate in &mut candidates {
            candidate.ambiguous = true;
            candidate
                .unresolved_edges
                .extend(global_unresolved.iter().cloned());
            candidate.unresolved_edges.sort();
            candidate.unresolved_edges.dedup();
        }
    }
    attach_relevant_unresolved_calls(graph, &mut candidates);
    PathEnumeration {
        paths: candidates,
        truncated: global_truncated,
        unresolved_edges: global_unresolved,
        uncertainty,
    }
}

fn matching_call_graph_edge<'a>(
    graph: &'a DataflowGraph,
    left: &zx_dataflow::FlowNode,
    right: &zx_dataflow::FlowNode,
    edge_kind: DataflowEdgeKind,
) -> Option<&'a zx_dataflow::CallGraphEdge> {
    graph.call_graph.iter().find(|call| match edge_kind {
        DataflowEdgeKind::ArgumentToParameter => {
            call.caller_file == left.file_id
                && call.caller_function == left.function_id
                && call.callee_file == right.file_id
                && call.callee_function == right.function_id
        }
        DataflowEdgeKind::ReturnToCall => {
            call.caller_file == right.file_id
                && call.caller_function == right.function_id
                && call.callee_file == left.file_id
                && call.callee_function == left.function_id
        }
        DataflowEdgeKind::LocalDefUse => false,
    })
}

fn attach_relevant_unresolved_calls(graph: &DataflowGraph, candidates: &mut [CandidatePath]) {
    for candidate in candidates {
        for unresolved in &graph.unresolved {
            let caller_file = unresolved.caller_file.to_string();
            let relevant = candidate.control_steps.iter().any(|step| {
                step.file_id == caller_file
                    && step.function == unresolved.caller_name
                    && (step.line == unresolved.call_span.line
                        || ranges_overlap(
                            step.start_byte,
                            step.end_byte,
                            unresolved.call_span.start_byte,
                            unresolved.call_span.end_byte,
                        ))
            });
            if !relevant {
                continue;
            }
            candidate.ambiguous = true;
            candidate.unresolved_edges.push(format!(
                "unresolved call {} in {}:{}: {} (candidates={})",
                unresolved.target_hint,
                unresolved.caller_name,
                unresolved.call_span.line,
                unresolved.reason,
                unresolved.candidate_count
            ));
        }
        candidate.unresolved_edges.sort();
        candidate.unresolved_edges.dedup();
    }
}

fn ranges_overlap(left_start: u64, left_end: u64, right_start: u64, right_end: u64) -> bool {
    left_start < right_end && right_start < left_end
}

struct SliceEnumeration {
    paths: Vec<CfgSlice>,
    truncated: bool,
}

fn enumerate_cfg_slice(
    capability: CapabilityLevel,
    function: &SemanticFunction,
    start: u32,
    goal: u32,
    abstract_report: &AbstractReport,
    bounds: PathBounds,
) -> SliceEnumeration {
    let mut outgoing = BTreeMap::<u32, Vec<&ControlEdge>>::new();
    for edge in &function.cfg_edges {
        outgoing.entry(edge.from).or_default().push(edge);
    }
    for edges in outgoing.values_mut() {
        edges.sort_by_key(|edge| (edge.to, control_edge_rank(edge.kind)));
        if edges.iter().any(|edge| {
            matches!(
                edge.kind,
                ControlEdgeKind::TrueBranch | ControlEdgeKind::FalseBranch
            )
        }) {
            edges.retain(|edge| edge.kind != ControlEdgeKind::Next);
        }
    }

    let mut stack = vec![(
        start,
        vec![start],
        Vec::<ControlEdge>::new(),
        BTreeMap::new(),
    )];
    let mut paths = Vec::new();
    let mut truncated = false;
    while let Some((node, nodes, edges, mut visits)) = stack.pop() {
        if paths.len() >= bounds.max_paths_per_finding {
            truncated = true;
            break;
        }
        if nodes.len() > bounds.max_path_depth {
            truncated = true;
            continue;
        }
        if node == goal {
            paths.push(build_cfg_slice(
                capability,
                function,
                &nodes,
                &edges,
                abstract_report,
                false,
            ));
            continue;
        }
        let count = visits.entry(node).or_insert(0usize);
        *count = count.saturating_add(1);
        if *count > 2 {
            truncated = true;
            continue;
        }
        let Some(successors) = outgoing.get(&node) else {
            continue;
        };
        for edge in successors.iter().rev() {
            let mut next_nodes = nodes.clone();
            next_nodes.push(edge.to);
            let mut next_edges = edges.clone();
            next_edges.push((*edge).clone());
            stack.push((edge.to, next_nodes, next_edges, visits.clone()));
        }
    }
    SliceEnumeration { paths, truncated }
}

#[allow(clippy::too_many_lines)]
fn build_cfg_slice(
    capability: CapabilityLevel,
    function: &SemanticFunction,
    nodes: &[u32],
    edges: &[ControlEdge],
    abstract_report: &AbstractReport,
    truncated: bool,
) -> CfgSlice {
    let by_id = function
        .operations
        .iter()
        .map(|op| (op.id, op))
        .collect::<BTreeMap<_, _>>();
    let mut steps = Vec::new();
    for op_id in nodes {
        if let Some(op) = by_id.get(op_id) {
            steps.push(path_step(function, op, "cfg"));
        }
    }
    let mut constraints = Vec::new();
    let mut abstract_facts = Vec::new();
    let mut unresolved_edges = Vec::new();
    let mut ambiguous = false;
    for edge in edges {
        let taken = match edge.kind {
            ControlEdgeKind::TrueBranch => Some(true),
            ControlEdgeKind::FalseBranch => Some(false),
            _ => None,
        };
        let Some(taken) = taken else {
            continue;
        };
        let Some(op) = by_id.get(&edge.from) else {
            ambiguous = true;
            unresolved_edges.push(format!("missing branch op {}", edge.from));
            continue;
        };

        abstract_facts.extend(abstract_fact_summaries_before(
            abstract_report,
            function,
            op,
        ));

        if hard_constraint_allowed(capability, op.provenance.confidence) {
            if abstract_report.truncated {
                abstract_facts.push(format!(
                    "abstract:withheld-truncated @ {}:{}",
                    function.qualified_name, op.span.line
                ));
            } else {
                for mut abstract_constraint in
                    abstract_report.constraints_before(&function.qualified_name, op.id)
                {
                    abstract_constraint.variable =
                        versioned_variable(function, op.id, &abstract_constraint.variable);
                    let abstract_provenance =
                        constraint_provenance(function, op, capability, "abstract-interpretation");
                    abstract_constraint.provenance = Some(provenance_tag(&abstract_provenance));
                    constraints.push(ProvenancedConstraint {
                        constraint: abstract_constraint,
                        provenance: abstract_provenance,
                    });
                }
            }

            if let Some(constraint) = zx_path::constraint_from_branch_hint(&op.text_hint, taken) {
                match coerce_branch_constraint_to_abstract_sort(
                    abstract_report,
                    function,
                    op.id,
                    constraint,
                ) {
                    Ok(mut constraint) => {
                        constraint.variable =
                            versioned_variable(function, op.id, &constraint.variable);
                        let provenance =
                            constraint_provenance(function, op, capability, "cfg-branch");
                        constraint.provenance = Some(provenance_tag(&provenance));
                        constraints.push(ProvenancedConstraint {
                            constraint,
                            provenance,
                        });
                    }
                    Err(reason) => {
                        ambiguous = true;
                        unresolved_edges.push(format!(
                            "branch predicate at {}:{} withheld from SMT: {reason}",
                            function.qualified_name, op.span.line
                        ));
                    }
                }
            } else {
                ambiguous = true;
                unresolved_edges.push(format!(
                    "unsupported branch predicate at {}:{}",
                    function.qualified_name, op.span.line
                ));
            }
        } else {
            ambiguous = true;
            unresolved_edges.push(format!(
                "branch facts at {}:{} withheld from SMT because capability={capability:?}, confidence={:?}",
                function.qualified_name, op.span.line, op.provenance.confidence
            ));
        }
    }
    abstract_facts.sort();
    abstract_facts.dedup();
    unresolved_edges.sort();
    unresolved_edges.dedup();
    CfgSlice {
        steps,
        constraints,
        abstract_facts,
        unresolved_edges,
        truncated,
        ambiguous,
    }
}

fn coerce_branch_constraint_to_abstract_sort(
    report: &AbstractReport,
    function: &SemanticFunction,
    op_id: u32,
    constraint: Constraint,
) -> Result<Constraint, String> {
    let variable = constraint.variable.clone();
    let fact = report
        .point_facts
        .get(&(function.qualified_name.clone(), op_id, variable.clone()));
    let Some(fact) = fact else {
        return Ok(constraint);
    };
    match (fact.scalar_type, constraint.sort, &constraint.value) {
        (zx_abstract::ScalarType::Unsigned(bits), ScalarSort::Int, ScalarValue::Int(value))
            if (1..=128).contains(&bits) =>
        {
            if *value < 0 {
                return Err(format!(
                    "negative integer bound {value} is not representable in unsigned {bits}-bit sort"
                ));
            }
            let value = (*value).cast_unsigned();
            if bits < 128 && value >= (1_u128 << bits) {
                return Err(format!(
                    "integer bound {value} exceeds unsigned {bits}-bit sort"
                ));
            }
            Ok(Constraint::bit_vector(variable, bits, constraint.op, value))
        }
        (zx_abstract::ScalarType::Unsigned(bits), ScalarSort::BitVec(actual), _)
            if bits != actual =>
        {
            Err(format!(
                "branch bit-vector width {actual} disagrees with abstract unsigned width {bits}"
            ))
        }
        _ => Ok(constraint),
    }
}

fn hard_constraint_allowed(capability: CapabilityLevel, confidence: FactConfidence) -> bool {
    matches!(
        capability,
        CapabilityLevel::Exact | CapabilityLevel::Partial
    ) && matches!(confidence, FactConfidence::Exact | FactConfidence::High)
}

fn abstract_fact_summaries_before(
    report: &AbstractReport,
    function: &SemanticFunction,
    op: &SemanticOp,
) -> Vec<String> {
    let mut facts = Vec::new();
    for ((fact_function, fact_op, variable), value) in &report.point_facts {
        if fact_function != &function.qualified_name || *fact_op != op.id {
            continue;
        }
        match &value.string {
            StringFact::Constant(value) => facts.push(format!(
                "abstract:string:{variable}=constant({value:?}) @ {}:{}",
                function.qualified_name, op.span.line
            )),
            StringFact::NonEmpty => facts.push(format!(
                "abstract:string:{variable}=non-empty @ {}:{}",
                function.qualified_name, op.span.line
            )),
            StringFact::Unknown => {}
        }
        if let Some(variant) = &value.enum_variant {
            facts.push(format!(
                "abstract:enum:{variable}={variant} @ {}:{}",
                function.qualified_name, op.span.line
            ));
        }
    }
    for warning in &report.warnings {
        if warning.function == function.qualified_name && warning.line == op.span.line {
            facts.push(format!(
                "abstract:warning:{}:{}:{}",
                warning.function, warning.line, warning.message
            ));
        }
    }
    facts.sort();
    facts.dedup();
    facts
}

fn find_function(
    program: &SemanticProgram,
    file_id: zx_types::FileId,
    function_id: u32,
) -> Option<(&zx_semantic_ir::SemanticFile, &SemanticFunction)> {
    program.files.iter().find_map(|file| {
        (file.file_id == file_id).then(|| {
            file.functions
                .iter()
                .find(|function| function.id == function_id)
                .map(|function| (file, function))
        })?
    })
}

fn path_step(function: &SemanticFunction, op: &SemanticOp, kind: &str) -> PathStep {
    PathStep {
        file_id: op.span.file_id.to_string(),
        function: function.qualified_name.clone(),
        op_id: Some(op.id),
        line: op.span.line,
        start_byte: op.span.start_byte,
        end_byte: op.span.end_byte,
        kind: kind.to_owned(),
    }
}

fn constraint_provenance(
    function: &SemanticFunction,
    op: &SemanticOp,
    capability: CapabilityLevel,
    source: &str,
) -> ConstraintProvenance {
    ConstraintProvenance {
        file_id: op.span.file_id.to_string(),
        function: function.qualified_name.clone(),
        op_id: op.id,
        line: op.span.line,
        start_byte: op.span.start_byte,
        end_byte: op.span.end_byte,
        analysis_source: source.to_owned(),
        confidence: format!("{:?}", op.provenance.confidence),
        capability: format!("{capability:?}"),
        evidence_source: op.provenance.producer.clone(),
    }
}

fn provenance_tag(provenance: &ConstraintProvenance) -> String {
    format!(
        "{}:{}:op:{}:{}:{}",
        provenance.file_id,
        provenance.function,
        provenance.op_id,
        provenance.analysis_source,
        provenance.confidence
    )
}

fn versioned_variable(function: &SemanticFunction, op_id: u32, variable: &str) -> String {
    let version = variable_version_before(function, op_id, variable);
    format!("{}::{variable}@v{version}", function.qualified_name)
}

fn variable_version_before(function: &SemanticFunction, op_id: u32, variable: &str) -> usize {
    let mut version = 0usize;
    for op in &function.operations {
        if op.id == op_id {
            break;
        }
        if op.defines.iter().any(|defined| defined == variable) {
            version = version.saturating_add(1);
        }
    }
    version
}

fn control_edge_rank(kind: ControlEdgeKind) -> u8 {
    match kind {
        ControlEdgeKind::TrueBranch => 0,
        ControlEdgeKind::FalseBranch => 1,
        ControlEdgeKind::Next => 2,
        ControlEdgeKind::LoopBack => 3,
        ControlEdgeKind::Break => 4,
        ControlEdgeKind::Continue => 5,
        ControlEdgeKind::Exceptional => 6,
        ControlEdgeKind::Return => 7,
    }
}

fn render_constraint_summary(value: &ProvenancedConstraint) -> String {
    format!(
        "{} {:?} {:?} @ {}:{} [{}; confidence={}; capability={}]",
        value.constraint.variable,
        value.constraint.op,
        value.constraint.value,
        value.provenance.function,
        value.provenance.line,
        value.provenance.analysis_source,
        value.provenance.confidence,
        value.provenance.capability,
    )
}

fn record_solver_metric(metrics: &mut FeasibilityMetrics, status: SolverStatus) {
    match status {
        SolverStatus::Sat => metrics.smt_sat = metrics.smt_sat.saturating_add(1),
        SolverStatus::Unsat => metrics.smt_unsat = metrics.smt_unsat.saturating_add(1),
        SolverStatus::Unknown => metrics.smt_unknown = metrics.smt_unknown.saturating_add(1),
        SolverStatus::Timeout => metrics.smt_timeout = metrics.smt_timeout.saturating_add(1),
        SolverStatus::Unsupported => {
            metrics.smt_unsupported = metrics.smt_unsupported.saturating_add(1);
        }
        SolverStatus::Unavailable => {
            metrics.smt_unavailable = metrics.smt_unavailable.saturating_add(1);
        }
    }
}

fn solver_status_name(status: SolverStatus) -> &'static str {
    match status {
        SolverStatus::Sat => "Sat",
        SolverStatus::Unsat => "Unsat",
        SolverStatus::Unknown => "Unknown",
        SolverStatus::Timeout => "Timeout",
        SolverStatus::Unsupported => "Unsupported",
        SolverStatus::Unavailable => "Unavailable",
    }
}

fn validate_solver_evidence(
    constraints: &[Constraint],
    expected_query: &str,
    solver: &mut SolverResult,
) {
    if solver.status != SolverStatus::Sat {
        return;
    }
    if solver.backend == "zx-cheap-constraints" {
        solver.status = SolverStatus::Unknown;
        solver.model = None;
        solver
            .assumptions
            .push("cheap constraint reasoning is not permitted to establish SAT".into());
        return;
    }
    if solver.stdout_truncated || solver.stderr_truncated {
        solver.status = SolverStatus::Unknown;
        solver.model = None;
        solver.assumptions.push(
            "solver output was truncated and cannot be used as SAT feasibility evidence".into(),
        );
        return;
    }
    if solver.query.as_deref() != Some(expected_query) {
        solver.status = SolverStatus::Unknown;
        solver.model = None;
        solver
            .assumptions
            .push("SAT result was not bound to the exact current SMT query".into());
        return;
    }
    let Some(model) = solver.model.as_deref() else {
        solver.status = SolverStatus::Unknown;
        solver
            .assumptions
            .push("SAT result did not contain the model required for feasibility evidence".into());
        return;
    };
    let validation = zx_path::parse_model(model)
        .and_then(|parsed| zx_path::validate_model(constraints, &parsed));
    if let Err(reason) = validation {
        solver.status = SolverStatus::Unknown;
        solver.model = None;
        solver.assumptions.push(format!(
            "SAT model failed analysis-layer validation: {reason}"
        ));
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn persist_evidence(
    workspace: &WorkspaceFs,
    finding_id: &str,
    generation: u64,
    semantic_fingerprints: &BTreeMap<FileId, ContentHash>,
    program: &SemanticProgram,
    taint: &TaintPath,
    path: &CandidatePath,
    query: &str,
    solver: &SolverResult,
) -> ZxResult<String> {
    let query_hash = ContentHash::digest(query.as_bytes());
    let semantic_fingerprint =
        semantic_path_fingerprint(program, semantic_fingerprints, taint, path);
    let path_id = format!("p-{}", &semantic_fingerprint.to_hex()[..16]);
    let generation_directory = PathBuf::from(format!(".zx/proofs/smt/g{generation:020}"));
    workspace.ensure_directory(".zx")?;
    workspace.ensure_directory(".zx/proofs")?;
    workspace.ensure_directory(".zx/proofs/smt")?;
    workspace.ensure_directory(&generation_directory)?;
    let file_name = format!(
        "{}-{}-{}.json",
        sanitize_component(finding_id),
        path_id,
        &query_hash.to_hex()[..16]
    );
    let relative = generation_directory.join(file_name);
    let parsed_model = solver
        .model
        .as_deref()
        .and_then(|model| zx_path::parse_model(model).ok());
    let expected = path
        .constraints
        .iter()
        .map(|constraint| constraint.constraint.variable.clone())
        .collect::<BTreeSet<_>>();
    let model = parsed_model.map(|parsed| {
        let assignments = parsed
            .assignments
            .into_iter()
            .map(|assignment| (assignment.variable, assignment.value))
            .collect::<BTreeMap<_, _>>();
        let unassigned_variables = expected
            .iter()
            .filter(|variable| !assignments.contains_key(*variable))
            .cloned()
            .collect();
        PersistedModel {
            assignments,
            unassigned_variables,
        }
    });
    let constraints = path
        .constraints
        .iter()
        .map(|constraint| PersistedConstraint {
            variable: &constraint.constraint.variable,
            sort: format!("{:?}", constraint.constraint.sort),
            operator: format!("{:?}", constraint.constraint.op),
            value: format!("{:?}", constraint.constraint.value),
            provenance: &constraint.provenance,
        })
        .collect();
    let mut relevant_abstract_facts = path
        .constraints
        .iter()
        .filter(|constraint| constraint.provenance.analysis_source == "abstract-interpretation")
        .map(render_constraint_summary)
        .collect::<Vec<_>>();
    relevant_abstract_facts.extend(path.abstract_facts.iter().cloned());
    relevant_abstract_facts.sort();
    relevant_abstract_facts.dedup();
    let unresolved = !path.unresolved_edges.is_empty();
    let complete = !path.truncated && !path.ambiguous && !unresolved;
    let evidence = PersistedSmtEvidence {
        format_version: 2,
        finding_id,
        path_id,
        semantic_generation: generation,
        semantic_fingerprint: semantic_fingerprint.to_hex(),
        solver: &solver.backend,
        solver_version: solver.version.as_deref(),
        query_hash: query_hash.to_hex(),
        query,
        result: solver_status_name(solver.status),
        model,
        timeout: solver.status == SolverStatus::Timeout,
        constraints,
        path_nodes: &path.control_steps,
        source_range: &taint.source,
        sink_range: &taint.sink,
        unresolved_edges: &path.unresolved_edges,
        complete,
        truncated: path.truncated,
        ambiguous: path.ambiguous,
        unresolved,
        relevant_abstract_facts,
        alias_hops: taint.alias_hops,
        alias_evidence: &taint.alias_evidence,
        alias_uncertain: taint.alias_uncertain,
        solver_assumptions: &solver.assumptions,
    };
    let bytes = serde_json::to_vec_pretty(&evidence).map_err(|error| {
        ZxError::new(
            ErrorCode::Internal,
            format!("failed to serialize SMT evidence: {error}"),
            Recoverability::Replan,
        )
    })?;
    match workspace.write_new_atomic(&relative, &bytes) {
        Ok(()) => {}
        Err(error) if error.code == ErrorCode::DestinationExists => {
            let existing = workspace.read_relative(&relative)?;
            if existing.bytes != bytes {
                return Err(ZxError::new(
                    ErrorCode::IndexCorrupted,
                    format!(
                        "deterministic SMT evidence collision at {}",
                        relative.display()
                    ),
                    Recoverability::Refresh,
                ));
            }
        }
        Err(error) => return Err(error),
    }
    Ok(relative.to_string_lossy().into_owned())
}

fn semantic_path_fingerprint(
    program: &SemanticProgram,
    semantic_fingerprints: &BTreeMap<FileId, ContentHash>,
    taint: &TaintPath,
    path: &CandidatePath,
) -> ContentHash {
    let mut relevant = BTreeSet::from([taint.source.file_id, taint.sink.file_id]);
    for step in &path.control_steps {
        if let Some(file) = program
            .files
            .iter()
            .find(|file| file.file_id.to_string() == step.file_id)
        {
            relevant.insert(file.file_id);
        }
    }

    let mut hasher = ContentHasher::new();
    hasher.update(b"zx-smt-semantic-path-v2\0");
    for file_id in relevant {
        hasher.update(file_id.as_bytes());
        let fingerprint = semantic_fingerprints
            .get(&file_id)
            .copied()
            .or_else(|| {
                program
                    .files
                    .iter()
                    .find(|file| file.file_id == file_id)
                    .map(|file| file.content_hash)
            })
            .unwrap_or_else(|| ContentHash::digest(file_id.as_bytes()));
        hasher.update(fingerprint.as_bytes());
    }

    hash_span(&mut hasher, &taint.source);
    hash_span(&mut hasher, &taint.sink);
    for step in &path.control_steps {
        hasher.update(step.file_id.as_bytes());
        hasher.update(step.function.as_bytes());
        hasher.update(&step.op_id.unwrap_or(u32::MAX).to_le_bytes());
        hasher.update(&step.line.to_le_bytes());
        hasher.update(&step.start_byte.to_le_bytes());
        hasher.update(&step.end_byte.to_le_bytes());
        hasher.update(step.kind.as_bytes());
    }
    for call in &path.call_path {
        hasher.update(b"call\0");
        hasher.update(call.as_bytes());
    }
    for flow in &path.dataflow_path {
        hasher.update(b"flow\0");
        hasher.update(flow.as_bytes());
    }
    for unresolved in &path.unresolved_edges {
        hasher.update(b"unresolved\0");
        hasher.update(unresolved.as_bytes());
    }
    for constraint in &path.constraints {
        hasher.update(constraint.constraint.variable.as_bytes());
        hasher.update(format!("{:?}", constraint.constraint.sort).as_bytes());
        hasher.update(format!("{:?}", constraint.constraint.op).as_bytes());
        hasher.update(format!("{:?}", constraint.constraint.value).as_bytes());
        hasher.update(provenance_tag(&constraint.provenance).as_bytes());
    }
    for evidence in &taint.alias_evidence {
        hasher.update(b"alias\0");
        hasher.update(evidence.as_bytes());
    }
    hasher.update(&[u8::from(path.truncated), u8::from(path.ambiguous)]);
    hasher.finalize()
}

fn hash_span(hasher: &mut ContentHasher, span: &SourceSpan) {
    hasher.update(span.file_id.as_bytes());
    hasher.update(&span.start_byte.to_le_bytes());
    hasher.update(&span.end_byte.to_le_bytes());
    hasher.update(&span.line.to_le_bytes());
}

fn dedup_preserve_order(values: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    values.retain(|value| seen.insert(value.clone()));
}

fn sanitize_component(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .take(96)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zx_compiler_frontends::{FrontendMode, analyze_source};
    use zx_dataflow::build;
    use zx_semantic_ir::{SemanticProgram, SourceSpan};
    use zx_types::{ContentHash, FileId, LanguageKind};

    fn parse(source: &str) -> SemanticProgram {
        SemanticProgram {
            files: vec![
                analyze_source(
                    FileId::new(),
                    std::path::Path::new("path.rs"),
                    LanguageKind::Rust,
                    ContentHash::digest(source.as_bytes()),
                    source,
                    FrontendMode::StaticSafe,
                )
                .semantic,
            ],
        }
    }

    fn synthetic_taint(program: &SemanticProgram, graph: &DataflowGraph) -> TaintPath {
        let function = &program.files[0].functions[0];
        let start_op = function.operations.first().expect("source op");
        let sink_op = function.operations.last().expect("sink op");
        let start = graph
            .op_nodes
            .get(&(program.files[0].file_id, function.id, start_op.id))
            .copied()
            .expect("source node");
        let sink = graph
            .op_nodes
            .get(&(program.files[0].file_id, function.id, sink_op.id))
            .copied()
            .expect("sink node");
        TaintPath {
            cwe: "CWE-78",
            severity: zx_taint::TaintSeverity::High,
            label: zx_taint::TaintLabel::User,
            source: start_op.span.clone(),
            sink: sink_op.span.clone(),
            flow: vec![start, sink],
            source_model: "test-source".into(),
            sink_model: "test-sink".into(),
            sanitizer_free: true,
            sanitizers: Vec::new(),
            alias_hops: 0,
            alias_evidence: Vec::new(),
            alias_uncertain: false,
            truncated: false,
        }
    }

    fn taint_between_text(
        program: &SemanticProgram,
        graph: &DataflowGraph,
        source_needle: &str,
        sink_needle: &str,
    ) -> TaintPath {
        let mut source = None;
        let mut sink = None;
        for file in &program.files {
            for function in &file.functions {
                for op in &function.operations {
                    let Some(&node) = graph.op_nodes.get(&(file.file_id, function.id, op.id))
                    else {
                        continue;
                    };
                    if op.text_hint.contains(source_needle) {
                        source = Some((node, op.span.clone()));
                    }
                    if op.text_hint.contains(sink_needle) {
                        sink = Some((node, op.span.clone()));
                    }
                }
            }
        }
        let (source_node, source_span) = source.expect("source op");
        let (sink_node, sink_span) = sink.expect("sink op");
        TaintPath {
            cwe: "CWE-78",
            severity: zx_taint::TaintSeverity::High,
            label: zx_taint::TaintLabel::User,
            source: source_span,
            sink: sink_span,
            flow: vec![source_node, sink_node],
            source_model: "test-source".into(),
            sink_model: "test-sink".into(),
            sanitizer_free: true,
            sanitizers: Vec::new(),
            alias_hops: 0,
            alias_evidence: Vec::new(),
            alias_uncertain: false,
            truncated: false,
        }
    }
    fn fingerprints(program: &SemanticProgram) -> BTreeMap<FileId, ContentHash> {
        program
            .files
            .iter()
            .map(|file| (file.file_id, file.content_hash))
            .collect()
    }

    fn fake_result(status: SolverStatus, constraints: &[Constraint]) -> SolverResult {
        SolverResult {
            status,
            backend: "test-solver".into(),
            version: Some("1.0".into()),
            assumptions: Vec::new(),
            model: (status == SolverStatus::Sat).then(|| fake_model(constraints)),
            query: zx_path::render_smt2(constraints, true).ok(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    fn fake_model(constraints: &[Constraint]) -> String {
        let mut grouped = BTreeMap::<String, (ScalarSort, Vec<&Constraint>)>::new();
        for constraint in constraints {
            grouped
                .entry(constraint.variable.clone())
                .or_insert_with(|| (constraint.sort, Vec::new()))
                .1
                .push(constraint);
        }
        let body = grouped
            .into_iter()
            .map(|(variable, (sort, constraints))| {
                format!(
                    "(define-fun |{}| () {} {})",
                    variable.replace('|', "\\|"),
                    smt_sort(sort),
                    satisfying_group_value(sort, &constraints)
                )
            })
            .collect::<Vec<_>>()
            .join("\n  ");
        if body.is_empty() {
            "(model)".into()
        } else {
            format!("(model\n  {body}\n)")
        }
    }

    fn smt_sort(sort: ScalarSort) -> String {
        match sort {
            ScalarSort::Int => "Int".into(),
            ScalarSort::Bool => "Bool".into(),
            ScalarSort::String => "String".into(),
            ScalarSort::BitVec(bits) | ScalarSort::Reference(bits) => format!("(_ BitVec {bits})"),
        }
    }

    fn satisfying_group_value(sort: ScalarSort, constraints: &[&Constraint]) -> String {
        match sort {
            ScalarSort::Int => smt_int(satisfying_int(constraints)),
            ScalarSort::Bool => satisfying_bool(constraints).to_string(),
            ScalarSort::String => smt_string(&satisfying_string(constraints)),
            ScalarSort::BitVec(bits) => smt_bv(satisfying_bv(bits, constraints), bits),
            ScalarSort::Reference(bits) => smt_bv(satisfying_reference(constraints), bits),
        }
    }

    fn satisfying_string(constraints: &[&Constraint]) -> String {
        let mut equal = None::<String>;
        let mut not_equal = BTreeSet::<String>::new();
        for constraint in constraints {
            let ScalarValue::String(value) = &constraint.value else {
                continue;
            };
            match constraint.op {
                zx_path::ConstraintOp::Eq => equal = Some(value.clone()),
                zx_path::ConstraintOp::Ne => {
                    not_equal.insert(value.clone());
                }
                zx_path::ConstraintOp::Lt
                | zx_path::ConstraintOp::Le
                | zx_path::ConstraintOp::Gt
                | zx_path::ConstraintOp::Ge => {}
            }
        }
        if let Some(value) = equal {
            return value;
        }
        for candidate in ["", "zx", "zx-model"] {
            if !not_equal.contains(candidate) {
                return candidate.to_owned();
            }
        }
        "zx-model-fallback".to_owned()
    }

    fn smt_string(value: &str) -> String {
        format!("\"{}\"", value.replace('\"', "\"\""))
    }

    fn satisfying_int(constraints: &[&Constraint]) -> i128 {
        let mut lower = i128::MIN;
        let mut upper = i128::MAX;
        let mut equal = None::<i128>;
        let mut not_equal = Vec::<i128>::new();
        for constraint in constraints {
            let ScalarValue::Int(value) = &constraint.value else {
                continue;
            };
            match constraint.op {
                zx_path::ConstraintOp::Eq => equal = Some(*value),
                zx_path::ConstraintOp::Ne => not_equal.push(*value),
                zx_path::ConstraintOp::Ge => lower = lower.max(*value),
                zx_path::ConstraintOp::Gt => lower = lower.max((*value).saturating_add(1)),
                zx_path::ConstraintOp::Le => upper = upper.min(*value),
                zx_path::ConstraintOp::Lt => upper = upper.min((*value).saturating_sub(1)),
            }
        }
        let mut candidate = equal.unwrap_or({
            if lower != i128::MIN {
                lower
            } else if upper != i128::MAX {
                upper
            } else {
                0
            }
        });
        if not_equal.contains(&candidate) {
            let up = candidate.saturating_add(1);
            let down = candidate.saturating_sub(1);
            candidate = if up <= upper && !not_equal.contains(&up) {
                up
            } else if down >= lower && !not_equal.contains(&down) {
                down
            } else {
                candidate
            };
        }
        candidate
    }

    fn satisfying_bool(constraints: &[&Constraint]) -> bool {
        for constraint in constraints {
            let ScalarValue::Bool(value) = &constraint.value else {
                continue;
            };
            return match constraint.op {
                zx_path::ConstraintOp::Ne => !*value,
                _ => *value,
            };
        }
        false
    }

    fn satisfying_bv(bits: u16, constraints: &[&Constraint]) -> u128 {
        let maximum = if bits >= 128 {
            u128::MAX
        } else {
            (1_u128 << bits) - 1
        };
        let mut lower = 0_u128;
        let mut upper = maximum;
        let mut equal = None::<u128>;
        let mut not_equal = Vec::<u128>::new();
        for constraint in constraints {
            let ScalarValue::BitVec { value, .. } = &constraint.value else {
                continue;
            };
            let value = (*value).min(maximum);
            match constraint.op {
                zx_path::ConstraintOp::Eq => equal = Some(value),
                zx_path::ConstraintOp::Ne => not_equal.push(value),
                zx_path::ConstraintOp::Ge => lower = lower.max(value),
                zx_path::ConstraintOp::Gt => {
                    lower = lower.max(value.saturating_add(1).min(maximum));
                }
                zx_path::ConstraintOp::Le => upper = upper.min(value),
                zx_path::ConstraintOp::Lt => upper = upper.min(value.saturating_sub(1)),
            }
        }
        let mut candidate = equal.unwrap_or(lower.min(upper));
        if not_equal.contains(&candidate) {
            let up = candidate.saturating_add(1).min(maximum);
            let down = candidate.saturating_sub(1);
            candidate = if up <= upper && !not_equal.contains(&up) {
                up
            } else if down >= lower && !not_equal.contains(&down) {
                down
            } else {
                candidate
            };
        }
        candidate
    }

    fn satisfying_reference(constraints: &[&Constraint]) -> u128 {
        for constraint in constraints {
            if matches!(&constraint.value, ScalarValue::Null) {
                return u128::from(constraint.op == zx_path::ConstraintOp::Ne);
            }
        }
        1
    }

    fn smt_int(value: i128) -> String {
        if value < 0 {
            format!("(- {})", value.saturating_abs())
        } else {
            value.to_string()
        }
    }

    fn smt_bv(value: u128, bits: u16) -> String {
        format!("(_ bv{value} {bits})")
    }

    #[test]
    fn cfg_enumeration_does_not_use_next_as_branch_bypass() {
        let program = parse("fn f(x: i32) { if x > 0 { sink(x); } }");
        let function = &program.files[0].functions[0];
        if let (Some(start), Some(goal)) = (
            function.operations.first().map(|op| op.id),
            function.operations.last().map(|op| op.id),
        ) {
            let report = zx_abstract::analyze(&program);
            let _ = enumerate_cfg_slice(
                program.files[0].capabilities.control_flow,
                function,
                start,
                goal,
                &report,
                PathBounds::deep(),
            );
        }
    }

    #[test]
    fn path_bounds_are_finite() {
        let bounds = PathBounds::exhaustive();
        assert!(bounds.max_paths_per_finding > 0);
        assert!(bounds.max_path_depth > 0);
        assert!(bounds.max_query_bytes > 0);
        assert!(bounds.max_solver_time > Duration::ZERO);
    }

    #[test]
    fn dataflow_graph_is_available_for_taint_path_slicing() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        assert!(!graph.nodes.is_empty());
    }
    #[test]
    fn variable_versions_stay_stable_until_redefinition() {
        let program =
            parse("fn f(mut x: i32) { if x > 0 { sink(x); } x = 0; if x < 0 { sink(x); } }");
        let function = &program.files[0].functions[0];
        let branches = function
            .operations
            .iter()
            .filter(|op| op.kind == zx_semantic_ir::SemanticOpKind::Branch)
            .collect::<Vec<_>>();
        if branches.len() >= 2 {
            let first = versioned_variable(function, branches[0].id, "x");
            let second = versioned_variable(function, branches[1].id, "x");
            assert_ne!(
                first, second,
                "redefinition must advance the SMT variable version"
            );
        }
    }

    #[test]
    fn exact_branch_plus_abstract_fact_can_prove_a_path_unsat_locally() {
        let mut program = parse("fn f(x: i32) {\n if x > 0 {\n  sink(x);\n }\n}");
        let function = &mut program.files[0].functions[0];
        let branch_id = function
            .operations
            .iter()
            .find(|op| op.kind == zx_semantic_ir::SemanticOpKind::Branch)
            .map(|op| op.id)
            .expect("branch op");
        let sink_id = function
            .operations
            .iter()
            .find(|op| {
                op.id != branch_id && op.calls.iter().any(|call| call.target.contains("sink"))
            })
            .map(|op| op.id)
            .expect("sink op");
        let branch = function
            .operations
            .iter_mut()
            .find(|op| op.id == branch_id)
            .expect("branch op");
        branch.provenance =
            zx_semantic_ir::Provenance::compiler("test-compiler", "test-toolchain".into());
        let function_name = function.qualified_name.clone();
        let mut abstract_report = AbstractReport::default();
        abstract_report.point_facts.insert(
            (function_name, branch_id, "x".into()),
            zx_abstract::AbstractValue::integer(0),
        );
        let slice = build_cfg_slice(
            CapabilityLevel::Partial,
            function,
            &[branch_id, sink_id],
            &[ControlEdge {
                from: branch_id,
                to: sink_id,
                kind: ControlEdgeKind::TrueBranch,
            }],
            &abstract_report,
            false,
        );
        let constraints = slice
            .constraints
            .iter()
            .map(|value| value.constraint.clone())
            .collect::<Vec<_>>();
        assert!(
            constraints.len() >= 2,
            "expected abstract and branch constraints"
        );
        assert_eq!(
            zx_path::cheap_feasibility(&constraints).status,
            SolverStatus::Unsat
        );
    }

    #[test]
    fn medium_confidence_branch_facts_are_not_hard_smt_constraints() {
        assert!(!hard_constraint_allowed(
            CapabilityLevel::Partial,
            FactConfidence::Medium,
        ));
        assert!(hard_constraint_allowed(
            CapabilityLevel::Partial,
            FactConfidence::High,
        ));
    }

    #[test]
    fn same_definition_reuses_the_same_smt_variable() {
        let program = parse("fn f(x: i32) { if x > 0 { sink(x); } if x < 10 { sink(x); } }");
        let function = &program.files[0].functions[0];
        let branches = function
            .operations
            .iter()
            .filter(|op| op.kind == zx_semantic_ir::SemanticOpKind::Branch)
            .collect::<Vec<_>>();
        if branches.len() >= 2 {
            let first = versioned_variable(function, branches[0].id, "x");
            let second = versioned_variable(function, branches[1].id, "x");
            assert_eq!(first, second, "unchanged values must share an SMT identity");
        }
    }

    #[test]
    fn external_sat_is_required_for_feasible() {
        let program = parse("fn f(x: i32) {\n let y = x;\n let z = y;\n}");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "sat-finding",
            &taint,
            7,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |constraints, _| fake_result(SolverStatus::Sat, constraints),
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Feasible);
        assert!(
            result
                .proof_references
                .iter()
                .all(|reference| reference.contains("g00000000000000000007"))
        );
    }

    #[test]
    fn unknown_solver_result_never_promotes_semantic_path() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "unknown-finding",
            &taint,
            8,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |constraints, _| fake_result(SolverStatus::Unknown, constraints),
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert_eq!(result.metrics.smt_unknown, 1);
    }

    #[test]
    fn sat_for_a_different_query_is_rejected() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "wrong-query",
            &taint,
            10,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |_constraints, _| SolverResult {
                status: SolverStatus::Sat,
                backend: "test-solver".into(),
                version: Some("1.0".into()),
                assumptions: Vec::new(),
                model: Some("(model)".into()),
                query: Some("(check-sat)".into()),
                stdout_truncated: false,
                stderr_truncated: false,
            },
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert_eq!(result.metrics.smt_unknown, 1);
        assert!(
            result
                .uncertainty
                .iter()
                .any(|item| item.contains("exact current SMT query"))
        );
    }

    #[test]
    fn timeout_remains_unknown_and_is_counted() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "timeout",
            &taint,
            11,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |constraints, _| {
                let mut result = fake_result(SolverStatus::Timeout, constraints);
                result
                    .assumptions
                    .push("solver exceeded configured timeout".into());
                result
            },
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert_eq!(result.metrics.smt_timeout, 1);
        assert!(
            result
                .uncertainty
                .iter()
                .any(|item| item.contains("Timeout:"))
        );
    }

    #[test]
    fn taint_truncation_blocks_sat_promotion() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let mut taint = synthetic_taint(&program, &graph);
        taint.truncated = true;
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "truncated",
            &taint,
            12,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |_constraints, _| panic!("solver must not run for a truncated path"),
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert!(result.truncated);
        assert!(!result.complete);
    }

    #[test]
    fn persisted_sat_evidence_is_generation_and_fingerprint_bound() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let abstract_report = zx_abstract::analyze(&program);
        let semantic_fingerprints = fingerprints(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "bound-evidence",
            &taint,
            13,
            &program,
            &graph,
            &abstract_report,
            &semantic_fingerprints,
            &workspace,
            PathBounds::deep(),
            |constraints, _| fake_result(SolverStatus::Sat, constraints),
        )
        .expect("feasibility");
        let reference = result.proof_references.first().expect("proof reference");
        let persisted = workspace
            .read_relative(std::path::Path::new(reference))
            .expect("persisted evidence");
        let json: serde_json::Value =
            serde_json::from_slice(&persisted.bytes).expect("evidence json");
        assert_eq!(json["semantic_generation"].as_u64(), Some(13));
        assert!(
            json["semantic_fingerprint"]
                .as_str()
                .is_some_and(|value| !value.is_empty())
        );
        assert_eq!(json["result"].as_str(), Some("Sat"));
        assert_eq!(json["solver"].as_str(), Some("test-solver"));
    }

    #[test]
    fn query_size_bound_is_reported_as_truncation() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let mut bounds = PathBounds::fast();
        bounds.max_query_bytes = 1;
        let result = evaluate_taint_path_with_solver(
            "query-bound",
            &taint,
            14,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            bounds,
            |_constraints, _| panic!("solver must not run for an over-bound query"),
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert!(result.truncated);
        assert_eq!(result.metrics.smt_unsupported, 1);
    }

    #[test]
    fn unresolved_alias_path_cannot_be_promoted_by_sat() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let mut taint = synthetic_taint(&program, &graph);
        taint.alias_uncertain = true;
        taint.alias_hops = 1;
        taint
            .alias_evidence
            .push("node:1 -> node:2 may-alias via parameter:f:x#0".into());
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "alias-unknown",
            &taint,
            9,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |constraints, _| fake_result(SolverStatus::Sat, constraints),
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert!(result.ambiguous);
        assert!(!result.complete);
    }

    #[test]
    fn sat_bound_to_a_different_query_is_downgraded_to_unknown() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "query-mismatch",
            &taint,
            10,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |constraints, _| {
                let mut result = fake_result(SolverStatus::Sat, constraints);
                result.query = Some("(check-sat)".into());
                result
            },
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert_eq!(result.metrics.smt_unknown, 1);
    }

    #[test]
    fn malformed_or_inconsistent_sat_model_is_downgraded_to_unknown() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "bad-model",
            &taint,
            11,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |constraints, _| {
                let mut result = fake_result(SolverStatus::Sat, constraints);
                result.model = Some("(model (define-fun |undeclared| () Int 1))".into());
                result
            },
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert_eq!(result.metrics.smt_unknown, 1);
    }

    #[test]
    fn persisted_smt_evidence_is_generation_and_semantic_fingerprint_bound() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "fingerprint-bound",
            &taint,
            12,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |constraints, _| fake_result(SolverStatus::Sat, constraints),
        )
        .expect("feasibility");
        let reference = result.proof_references.first().expect("proof reference");
        let evidence = workspace
            .read_relative(std::path::Path::new(reference))
            .expect("evidence");
        let text = String::from_utf8(evidence.bytes).expect("utf8 evidence");
        assert!(text.contains("\"semantic_generation\": 12"));
        assert!(text.contains("\"semantic_fingerprint\":"));
    }

    #[test]
    fn withheld_branch_constraints_block_sat_promotion() {
        let program = parse(
            "fn f(x: i32) {\n input = std::env::var(\"ZX_INPUT\");\n if x > 0 {\n sink(input);\n }\n}\n",
        );
        let graph = build(&program);
        let taint = taint_between_text(&program, &graph, "std::env::var", "sink(input)");
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "withheld-branch",
            &taint,
            17,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |constraints, _| fake_result(SolverStatus::Sat, constraints),
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert!(result.ambiguous);
        assert!(
            result
                .unresolved_edges
                .iter()
                .any(|edge| edge.contains("withheld from SMT")),
            "medium-confidence branch facts must be exposed as uncertainty, not omitted"
        );
    }

    #[test]
    #[allow(clippy::similar_names)]
    fn interprocedural_call_edge_direction_is_semantically_checked() {
        let caller_file = FileId::new();
        let callee_file = FileId::new();
        let span = SourceSpan {
            file_id: caller_file,
            start_byte: 0,
            end_byte: 1,
            line: 1,
        };
        let caller = zx_dataflow::FlowNode {
            id: zx_dataflow::FlowNodeId(0),
            file_id: caller_file,
            function_id: 1,
            function_name: "caller".into(),
            kind: FlowNodeKind::Operation { op_id: 10 },
            span: span.clone(),
        };
        let callee = zx_dataflow::FlowNode {
            id: zx_dataflow::FlowNodeId(1),
            file_id: callee_file,
            function_id: 2,
            function_name: "callee".into(),
            kind: FlowNodeKind::Parameter { name: "arg".into() },
            span: SourceSpan {
                file_id: callee_file,
                ..span.clone()
            },
        };
        let graph = DataflowGraph {
            call_graph: vec![zx_dataflow::CallGraphEdge {
                caller_file,
                caller_function: 1,
                caller_name: "caller".into(),
                callee_file,
                callee_function: 2,
                callee_name: "callee".into(),
                call_span: span,
                target_hint: "callee".into(),
                dispatch: zx_dataflow::DispatchKind::StaticUnique,
            }],
            ..DataflowGraph::default()
        };

        assert!(
            matching_call_graph_edge(
                &graph,
                &caller,
                &callee,
                DataflowEdgeKind::ArgumentToParameter,
            )
            .is_some()
        );
        assert!(
            matching_call_graph_edge(&graph, &caller, &callee, DataflowEdgeKind::ReturnToCall,)
                .is_none()
        );
        assert!(
            matching_call_graph_edge(&graph, &callee, &caller, DataflowEdgeKind::ReturnToCall,)
                .is_some()
        );
    }

    #[test]
    fn unavailable_solver_remains_unknown_but_writes_generation_bound_evidence() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "solver-unavailable",
            &taint,
            14,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |constraints, _| {
                let mut result = fake_result(SolverStatus::Unavailable, constraints);
                result.model = None;
                result
            },
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert_eq!(result.metrics.smt_unavailable, 1);
        let reference = result.proof_references.first().expect("proof reference");
        let evidence = workspace
            .read_relative(std::path::Path::new(reference))
            .expect("evidence");
        let text = String::from_utf8(evidence.bytes).expect("utf8 evidence");
        assert!(text.contains("\"result\": \"Unavailable\""));
        assert!(text.contains("\"semantic_generation\": 14"));
    }

    #[test]
    fn unsat_does_not_suppress_ambiguous_alias_alternative() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let mut taint = synthetic_taint(&program, &graph);
        taint.alias_uncertain = true;
        taint.alias_hops = 1;
        taint
            .alias_evidence
            .push("may-alias: parameter p may flow to sink argument".into());
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "unsat-with-alias-uncertainty",
            &taint,
            15,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |constraints, _| fake_result(SolverStatus::Unsat, constraints),
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert!(result.ambiguous);
        assert!(
            result
                .uncertainty
                .iter()
                .any(|item| item.contains("may-alias"))
        );
        assert!(result.metrics.paths_pruned_unsat >= 1);
    }

    #[test]
    fn query_size_bound_is_reported_as_truncated_unsupported_path() {
        let program = parse("fn f(x: i32) { if x > 0 { sink(x); } }");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let abstract_report = zx_abstract::analyze(&program);
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let mut bounds = PathBounds::deep();
        bounds.max_query_bytes = 1;
        let result = evaluate_taint_path_with_solver(
            "query-too-large",
            &taint,
            16,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            bounds,
            |constraints, _| fake_result(SolverStatus::Sat, constraints),
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert!(result.truncated);
        assert_eq!(result.metrics.smt_queries, 0);
        assert!(result.metrics.smt_unsupported >= 1);
    }

    #[test]
    fn truncated_abstract_interpretation_is_explicitly_incomplete() {
        let program = parse("fn f(x: i32) { let y = x; sink(y); }");
        let graph = build(&program);
        let taint = synthetic_taint(&program, &graph);
        let mut abstract_report = zx_abstract::analyze(&program);
        abstract_report.truncated = true;
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = WorkspaceFs::open(temp.path()).expect("workspace");
        let result = evaluate_taint_path_with_solver(
            "abstract-truncated",
            &taint,
            13,
            &program,
            &graph,
            &abstract_report,
            &fingerprints(&program),
            &workspace,
            PathBounds::deep(),
            |constraints, _| fake_result(SolverStatus::Sat, constraints),
        )
        .expect("feasibility");
        assert_eq!(result.status, FindingFeasibilityStatus::Unknown);
        assert!(result.ambiguous);
        assert!(!result.complete);
    }
}
