//! Interprocedural def-use and call graph over ZX Semantic IR.
//!
//! Call resolution is deliberately evidence ordered. Compiler-provided targets
//! outrank receiver typing, which outranks exact/qualified names, which outrank
//! a unique static simple-name match. Ambiguity is retained as ambiguity.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Component, Path};
use zx_semantic_ir::{CallSite, SemanticOpKind, SemanticProgram, SourceSpan};
use zx_types::{FileId, LanguageKind};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FlowNodeId(pub usize);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FlowNodeKind {
    Parameter { name: String },
    Operation { op_id: u32 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlowNode {
    pub id: FlowNodeId,
    pub file_id: FileId,
    pub function_id: u32,
    pub function_name: String,
    pub kind: FlowNodeKind,
    pub span: SourceSpan,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataflowEdgeKind {
    LocalDefUse,
    ArgumentToParameter,
    ReturnToCall,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataflowEdge {
    pub from: FlowNodeId,
    pub to: FlowNodeId,
    pub kind: DataflowEdgeKind,
    pub variable: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchKind {
    CompilerResolved,
    ReceiverTyped,
    ExactQualified,
    StaticUnique,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallGraphEdge {
    pub caller_file: FileId,
    pub caller_function: u32,
    pub caller_name: String,
    pub callee_file: FileId,
    pub callee_function: u32,
    pub callee_name: String,
    pub call_span: SourceSpan,
    pub target_hint: String,
    pub dispatch: DispatchKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnresolvedCall {
    pub caller_file: FileId,
    pub caller_function: u32,
    pub caller_name: String,
    pub call_span: SourceSpan,
    pub target_hint: String,
    pub receiver_type: Option<String>,
    pub reason: String,
    pub candidate_count: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DataflowMetrics {
    pub nodes: usize,
    pub edges: usize,
    pub local_edges: usize,
    pub interprocedural_edges: usize,
    pub resolved_calls: usize,
    pub ambiguous_calls: usize,
    pub unresolved_calls: usize,
}

#[derive(Clone, Debug, Default)]
pub struct DataflowGraph {
    pub nodes: Vec<FlowNode>,
    pub edges: Vec<DataflowEdge>,
    pub incoming: BTreeMap<FlowNodeId, Vec<FlowNodeId>>,
    pub outgoing: BTreeMap<FlowNodeId, Vec<FlowNodeId>>,
    pub op_nodes: BTreeMap<(FileId, u32, u32), FlowNodeId>,
    pub parameter_nodes: BTreeMap<(FileId, u32, usize), FlowNodeId>,
    pub call_graph: Vec<CallGraphEdge>,
    pub unresolved: Vec<UnresolvedCall>,
    pub metrics: DataflowMetrics,
}

impl DataflowGraph {
    #[must_use]
    pub fn shortest_path(
        &self,
        start: FlowNodeId,
        goal: FlowNodeId,
        max_nodes: usize,
    ) -> Option<Vec<FlowNodeId>> {
        if start == goal {
            return Some(vec![start]);
        }
        let mut queue = VecDeque::from([start]);
        let mut parent = HashMap::<FlowNodeId, FlowNodeId>::new();
        let mut seen = BTreeSet::from([start]);
        while let Some(node) = queue.pop_front() {
            if seen.len() > max_nodes {
                return None;
            }
            for &next in self.outgoing.get(&node).into_iter().flatten() {
                if !seen.insert(next) {
                    continue;
                }
                parent.insert(next, node);
                if next == goal {
                    let mut path = vec![goal];
                    let mut current = goal;
                    while current != start {
                        current = parent[&current];
                        path.push(current);
                    }
                    path.reverse();
                    return Some(path);
                }
                queue.push_back(next);
            }
        }
        None
    }

    #[must_use]
    pub fn node(&self, id: FlowNodeId) -> Option<&FlowNode> {
        self.nodes.get(id.0)
    }
}

#[derive(Clone)]
struct FunctionIndex {
    file_id: FileId,
    function_id: u32,
    name: String,
    params: Vec<FlowNodeId>,
    returns: Vec<FlowNodeId>,
}

struct BuildState {
    graph: DataflowGraph,
    functions: Vec<FunctionIndex>,
    by_exact_name: BTreeMap<String, Vec<usize>>,
    by_module_name: BTreeMap<String, Vec<usize>>,
    by_simple_name: BTreeMap<String, Vec<usize>>,
    reaching_before: BTreeMap<(FileId, u32, u32, String), FlowNodeId>,
}

#[derive(Clone, Debug)]
enum Resolution {
    Resolved {
        index: usize,
        dispatch: DispatchKind,
    },
    Unresolved {
        reason: String,
        candidate_count: usize,
    },
}

#[must_use]
pub fn build(program: &SemanticProgram) -> DataflowGraph {
    let mut state = build_local(program);
    connect_interprocedural(program, &mut state);
    state.graph.metrics.nodes = state.graph.nodes.len();
    state.graph.metrics.edges = state.graph.edges.len();
    state.graph.metrics.unresolved_calls = state.graph.unresolved.len();
    state.graph
}

fn build_local(program: &SemanticProgram) -> BuildState {
    let mut state = BuildState {
        graph: DataflowGraph::default(),
        functions: Vec::new(),
        by_exact_name: BTreeMap::new(),
        by_module_name: BTreeMap::new(),
        by_simple_name: BTreeMap::new(),
        reaching_before: BTreeMap::new(),
    };
    for file in &program.files {
        for function in &file.functions {
            let mut last_def = BTreeMap::<String, FlowNodeId>::new();
            let mut param_nodes = Vec::new();
            for (index, parameter) in function.parameters.iter().enumerate() {
                let id = FlowNodeId(state.graph.nodes.len());
                state.graph.nodes.push(FlowNode {
                    id,
                    file_id: file.file_id,
                    function_id: function.id,
                    function_name: function.qualified_name.clone(),
                    kind: FlowNodeKind::Parameter {
                        name: parameter.clone(),
                    },
                    span: function.span.clone(),
                });
                state
                    .graph
                    .parameter_nodes
                    .insert((file.file_id, function.id, index), id);
                last_def.insert(parameter.clone(), id);
                param_nodes.push(id);
            }
            let mut returns = Vec::new();
            for op in &function.operations {
                let id = FlowNodeId(state.graph.nodes.len());
                state.graph.nodes.push(FlowNode {
                    id,
                    file_id: file.file_id,
                    function_id: function.id,
                    function_name: function.qualified_name.clone(),
                    kind: FlowNodeKind::Operation { op_id: op.id },
                    span: op.span.clone(),
                });
                state
                    .graph
                    .op_nodes
                    .insert((file.file_id, function.id, op.id), id);
                record_local_uses(
                    &mut state,
                    file.file_id,
                    function.id,
                    op.id,
                    id,
                    op,
                    &last_def,
                );
                for defined in &op.defines {
                    last_def.insert(defined.clone(), id);
                }
                if op.kind == SemanticOpKind::Return {
                    returns.push(id);
                }
            }
            let index = state.functions.len();
            let module = module_path(&file.relative_path, file.language);
            state.functions.push(FunctionIndex {
                file_id: file.file_id,
                function_id: function.id,
                name: function.qualified_name.clone(),
                params: param_nodes,
                returns,
            });
            let normalized = normalize_name(&function.qualified_name);
            state
                .by_exact_name
                .entry(normalized.clone())
                .or_default()
                .push(index);
            if !module.is_empty() && !normalized.contains("::") {
                state
                    .by_module_name
                    .entry(format!("{module}::{normalized}"))
                    .or_default()
                    .push(index);
            }
            state
                .by_simple_name
                .entry(simple_name(&function.qualified_name))
                .or_default()
                .push(index);
        }
    }
    normalize_candidates(&mut state.by_exact_name);
    normalize_candidates(&mut state.by_module_name);
    normalize_candidates(&mut state.by_simple_name);
    state
}

fn record_local_uses(
    state: &mut BuildState,
    file_id: FileId,
    function_id: u32,
    op_id: u32,
    node: FlowNodeId,
    op: &zx_semantic_ir::SemanticOp,
    last_def: &BTreeMap<String, FlowNodeId>,
) {
    for used in &op.uses {
        if let Some(&origin) = last_def.get(used) {
            state
                .reaching_before
                .insert((file_id, function_id, op_id, used.clone()), origin);
            push_edge(
                &mut state.graph,
                origin,
                node,
                DataflowEdgeKind::LocalDefUse,
                Some(used.clone()),
            );
        }
    }
    for call in &op.calls {
        for argument in &call.arguments {
            for used in argument {
                if let Some(&origin) = last_def.get(used) {
                    state
                        .reaching_before
                        .insert((file_id, function_id, op_id, used.clone()), origin);
                }
            }
        }
    }
}

fn connect_interprocedural(program: &SemanticProgram, state: &mut BuildState) {
    for file in &program.files {
        for function in &file.functions {
            for op in &function.operations {
                let Some(&call_node) =
                    state
                        .graph
                        .op_nodes
                        .get(&(file.file_id, function.id, op.id))
                else {
                    continue;
                };
                for call in &op.calls {
                    match resolve_call(call, state) {
                        Resolution::Resolved { index, dispatch } => {
                            state.graph.metrics.resolved_calls =
                                state.graph.metrics.resolved_calls.saturating_add(1);
                            let callee = state.functions[index].clone();
                            state.graph.call_graph.push(CallGraphEdge {
                                caller_file: file.file_id,
                                caller_function: function.id,
                                caller_name: function.qualified_name.clone(),
                                callee_file: callee.file_id,
                                callee_function: callee.function_id,
                                callee_name: callee.name.clone(),
                                call_span: call.span.clone(),
                                target_hint: call.target.clone(),
                                dispatch,
                            });
                            connect_arguments(
                                state,
                                file.file_id,
                                function.id,
                                op.id,
                                call,
                                &callee,
                            );
                            // A resolved call's result is modelled by its return
                            // edges, not by the argument variables it consumed.
                            // Keeping the local argument-to-call edge would let a
                            // value jump over the callee (and over any sanitizer
                            // inside it) straight to the caller's result.
                            drop_argument_edges(
                                state,
                                file.file_id,
                                function.id,
                                op.id,
                                call_node,
                                call,
                            );
                            if !op.defines.is_empty() {
                                for &ret in &callee.returns {
                                    push_edge(
                                        &mut state.graph,
                                        ret,
                                        call_node,
                                        DataflowEdgeKind::ReturnToCall,
                                        None,
                                    );
                                }
                            }
                        }
                        Resolution::Unresolved {
                            reason,
                            candidate_count,
                        } => {
                            if reason == "ambiguous" {
                                state.graph.metrics.ambiguous_calls =
                                    state.graph.metrics.ambiguous_calls.saturating_add(1);
                            }
                            state.graph.unresolved.push(UnresolvedCall {
                                caller_file: file.file_id,
                                caller_function: function.id,
                                caller_name: function.qualified_name.clone(),
                                call_span: call.span.clone(),
                                target_hint: call.target.clone(),
                                receiver_type: call.receiver_type.clone(),
                                reason,
                                candidate_count,
                            });
                        }
                    }
                }
            }
        }
    }
    state.graph.call_graph.sort_by(|left, right| {
        left.caller_file
            .cmp(&right.caller_file)
            .then(left.caller_function.cmp(&right.caller_function))
            .then(left.call_span.start_byte.cmp(&right.call_span.start_byte))
            .then(left.callee_file.cmp(&right.callee_file))
            .then(left.callee_function.cmp(&right.callee_function))
    });
    state.graph.unresolved.sort_by(|left, right| {
        left.caller_file
            .cmp(&right.caller_file)
            .then(left.caller_function.cmp(&right.caller_function))
            .then(left.call_span.start_byte.cmp(&right.call_span.start_byte))
            .then(left.target_hint.cmp(&right.target_hint))
    });
}

fn resolve_call(call: &CallSite, state: &BuildState) -> Resolution {
    if let Some(resolution) = resolve_compiler_targets(call, state) {
        return resolution;
    }
    if let Some(resolution) = resolve_by_receiver(call, state) {
        return resolution;
    }

    let normalized = normalize_name(&call.target);
    if let Some(resolution) = resolve_qualified(&normalized, state) {
        return resolution;
    }

    // A qualified target that did not match an exact or module-qualified
    // function is external. Falling back to its last segment would bind
    // `shlex::quote` (or `std::env::var`) to an unrelated local `quote`/`var`
    // and invent an interprocedural edge that does not exist.
    if call.target.contains("::") {
        return Resolution::Unresolved {
            reason: "external".into(),
            candidate_count: 0,
        };
    }

    let simple = simple_name(&call.target);
    match state.by_simple_name.get(&simple).map(Vec::as_slice) {
        Some([only]) => Resolution::Resolved {
            index: *only,
            dispatch: DispatchKind::StaticUnique,
        },
        Some(candidates) if !candidates.is_empty() => Resolution::Unresolved {
            reason: "ambiguous".into(),
            candidate_count: candidates.len(),
        },
        _ => unresolved_fallback(call),
    }
}

fn resolve_compiler_targets(call: &CallSite, state: &BuildState) -> Option<Resolution> {
    if call.resolved_targets.is_empty() {
        return None;
    }
    let mut candidates = call
        .resolved_targets
        .iter()
        .flat_map(|target| candidates_for_name(target, state))
        .collect::<Vec<_>>();
    candidates.sort_unstable();
    candidates.dedup();
    Some(resolve_candidates(
        &candidates,
        DispatchKind::CompilerResolved,
        "compiler target external or unavailable in scope",
    ))
}

fn resolve_by_receiver(call: &CallSite, state: &BuildState) -> Option<Resolution> {
    let receiver_type = call.receiver_type.as_deref()?;
    let method = simple_name(&call.target);
    let receiver = normalize_name(receiver_type);
    let mut candidates = state
        .by_simple_name
        .get(&method)
        .into_iter()
        .flatten()
        .copied()
        .filter(|index| function_matches_receiver(&state.functions[*index].name, &receiver))
        .collect::<Vec<_>>();
    candidates.sort_unstable();
    candidates.dedup();
    if candidates.is_empty() {
        return None;
    }
    Some(resolve_candidates(
        &candidates,
        DispatchKind::ReceiverTyped,
        "external",
    ))
}

fn resolve_qualified(normalized: &str, state: &BuildState) -> Option<Resolution> {
    let candidates = state
        .by_module_name
        .get(normalized)
        .or_else(|| state.by_exact_name.get(normalized))?;
    Some(resolve_candidates(
        candidates,
        DispatchKind::ExactQualified,
        "ambiguous",
    ))
}

fn resolve_candidates(
    candidates: &[usize],
    dispatch: DispatchKind,
    empty_reason: &str,
) -> Resolution {
    match candidates {
        [only] => Resolution::Resolved {
            index: *only,
            dispatch,
        },
        [] => Resolution::Unresolved {
            reason: empty_reason.into(),
            candidate_count: 0,
        },
        _ => Resolution::Unresolved {
            reason: "ambiguous".into(),
            candidate_count: candidates.len(),
        },
    }
}

fn unresolved_fallback(call: &CallSite) -> Resolution {
    Resolution::Unresolved {
        reason: if call.receiver.is_some() && call.receiver_type.is_none() {
            "missing type info".into()
        } else if looks_indirect(&call.target) {
            "indirect call unresolved".into()
        } else {
            "external".into()
        },
        candidate_count: 0,
    }
}

fn candidates_for_name(name: &str, state: &BuildState) -> Vec<usize> {
    let normalized = normalize_name(name);
    if let Some(exact) = state.by_exact_name.get(&normalized) {
        return exact.clone();
    }
    if let Some(qualified) = state.by_module_name.get(&normalized) {
        return qualified.clone();
    }
    state
        .by_simple_name
        .get(&simple_name(name))
        .cloned()
        .unwrap_or_default()
}

/// Module path of a Rust source file, e.g. `src/source.rs` -> `source`.
fn module_path(relative_path: &Path, language: LanguageKind) -> String {
    if language != LanguageKind::Rust {
        return String::new();
    }
    let components = relative_path
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => value.to_str().map(ToOwned::to_owned),
            _ => None,
        })
        .collect::<Vec<_>>();
    let start = components
        .iter()
        .rposition(|component| component.eq_ignore_ascii_case("src"))
        .map_or(0, |index| index + 1);
    let mut parts = components[start..].to_vec();
    let Some(file_name) = parts.pop() else {
        return String::new();
    };
    let stem = file_name.strip_suffix(".rs").unwrap_or(&file_name);
    if stem != "lib" && stem != "main" && stem != "mod" {
        parts.push(stem.to_owned());
    }
    parts.join("::")
}

fn function_matches_receiver(function_name: &str, receiver: &str) -> bool {
    let normalized = normalize_name(function_name);
    normalized.starts_with(&format!("{receiver}::"))
        || normalized.contains(&format!("::{receiver}::"))
        || normalized.starts_with(&format!("{receiver}."))
        || normalized.contains(&format!(".{receiver}."))
}

fn looks_indirect(target: &str) -> bool {
    let target = target.trim();
    target.starts_with('*')
        || target.starts_with('(')
        || target.contains("fnptr")
        || target.contains("indirect")
}

fn connect_arguments(
    state: &mut BuildState,
    file_id: FileId,
    function_id: u32,
    op_id: u32,
    call: &CallSite,
    callee: &FunctionIndex,
) {
    for (arg_index, argument) in call.arguments.iter().enumerate() {
        let Some(&param) = callee.params.get(arg_index) else {
            continue;
        };
        let origins = argument
            .iter()
            .filter_map(|used| {
                state
                    .reaching_before
                    .get(&(file_id, function_id, op_id, used.clone()))
                    .copied()
            })
            .collect::<BTreeSet<_>>();
        for origin in origins {
            push_edge(
                &mut state.graph,
                origin,
                param,
                DataflowEdgeKind::ArgumentToParameter,
                None,
            );
        }
    }
}

/// Remove a resolved call's argument-to-call local edges.
///
/// `record_local_uses` records every identifier used by an operation, including
/// the variables passed to a call. For a call whose callee is in the analysed
/// program, the result value is represented by `ReturnToCall` edges. Leaving the
/// direct argument edge in place creates a second, unsound path that bypasses
/// the callee and any sanitizer inside it.
fn drop_argument_edges(
    state: &mut BuildState,
    file_id: FileId,
    function_id: u32,
    op_id: u32,
    call_node: FlowNodeId,
    call: &CallSite,
) {
    let mut origins = BTreeSet::new();
    for argument in &call.arguments {
        for used in argument {
            if let Some(&origin) =
                state
                    .reaching_before
                    .get(&(file_id, function_id, op_id, used.clone()))
            {
                origins.insert(origin);
            }
        }
    }
    for origin in origins {
        remove_local_edge(&mut state.graph, origin, call_node);
    }
}

/// Remove one `LocalDefUse` edge and keep both adjacency indexes consistent.
fn remove_local_edge(graph: &mut DataflowGraph, from: FlowNodeId, to: FlowNodeId) {
    let Some(position) = graph.edges.iter().position(|edge| {
        edge.from == from && edge.to == to && edge.kind == DataflowEdgeKind::LocalDefUse
    }) else {
        return;
    };
    graph.edges.remove(position);
    if !graph
        .edges
        .iter()
        .any(|edge| edge.from == from && edge.to == to)
    {
        if let Some(outgoing) = graph.outgoing.get_mut(&from) {
            outgoing.retain(|candidate| *candidate != to);
            if outgoing.is_empty() {
                graph.outgoing.remove(&from);
            }
        }
        if let Some(incoming) = graph.incoming.get_mut(&to) {
            incoming.retain(|candidate| *candidate != from);
            if incoming.is_empty() {
                graph.incoming.remove(&to);
            }
        }
    }
    graph.metrics.local_edges = graph.metrics.local_edges.saturating_sub(1);
}

fn push_edge(
    graph: &mut DataflowGraph,
    from: FlowNodeId,
    to: FlowNodeId,
    kind: DataflowEdgeKind,
    variable: Option<String>,
) {
    if from == to {
        return;
    }
    if graph
        .edges
        .iter()
        .any(|edge| edge.from == from && edge.to == to && edge.kind == kind)
    {
        return;
    }
    graph.edges.push(DataflowEdge {
        from,
        to,
        kind,
        variable,
    });
    graph.outgoing.entry(from).or_default().push(to);
    graph.incoming.entry(to).or_default().push(from);
    match kind {
        DataflowEdgeKind::LocalDefUse => {
            graph.metrics.local_edges = graph.metrics.local_edges.saturating_add(1);
        }
        DataflowEdgeKind::ArgumentToParameter | DataflowEdgeKind::ReturnToCall => {
            graph.metrics.interprocedural_edges =
                graph.metrics.interprocedural_edges.saturating_add(1);
        }
    }
}

fn normalize_candidates(map: &mut BTreeMap<String, Vec<usize>>) {
    for candidates in map.values_mut() {
        candidates.sort_unstable();
        candidates.dedup();
    }
}

fn normalize_name(value: &str) -> String {
    value
        .trim()
        .trim_start_matches("crate::")
        .replace("->", ".")
        .replace('/', "::")
}

fn simple_name(value: &str) -> String {
    value
        .rsplit([':', '.', '/'])
        .find(|part| !part.is_empty())
        .unwrap_or(value)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use zx_compiler_frontends::{FrontendMode, analyze_source};
    use zx_semantic_ir::SemanticProgram;
    use zx_types::{ContentHash, LanguageKind};

    fn parse(path: &str, source: &str) -> zx_semantic_ir::SemanticFile {
        analyze_source(
            FileId::new(),
            Path::new(path),
            LanguageKind::Rust,
            ContentHash::digest(source.as_bytes()),
            source,
            FrontendMode::StaticSafe,
        )
        .semantic
    }

    #[test]
    fn builds_cross_function_argument_flow() {
        let a = parse("a.rs", "fn source() {\n return input;\n}\n");
        let b = parse(
            "b.rs",
            "fn sink(x) {\n consume(x);\n}\nfn run() {\n v = source();\n sink(v);\n}\n",
        );
        let graph = build(&SemanticProgram { files: vec![a, b] });
        assert!(graph.metrics.nodes > 0);
        assert!(graph.metrics.interprocedural_edges > 0);
        assert!(graph.metrics.resolved_calls >= 2);
    }

    #[test]
    fn same_name_targets_remain_explicitly_unresolved() {
        let a = parse("a.rs", "fn execute(x) {\n return x;\n}\n");
        let b = parse(
            "b.rs",
            "fn execute(x) {\n return x;\n}\nfn run() {\n execute(v);\n}\n",
        );
        let graph = build(&SemanticProgram { files: vec![a, b] });
        assert!(graph.unresolved.iter().any(|call| {
            call.target_hint == "execute" && call.reason == "ambiguous" && call.candidate_count == 2
        }));
    }

    #[test]
    fn module_qualified_call_resolves_the_named_module() {
        let a = parse(
            "src/a.rs",
            "pub fn command() -> String {\n    String::from(\"a\")\n}\n",
        );
        let b = parse(
            "src/b.rs",
            "pub fn command() -> String {\n    String::from(\"b\")\n}\n",
        );
        let a_file = a.file_id;
        let main = parse(
            "src/main.rs",
            "fn run() {\n    let value = crate::a::command();\n}\n",
        );
        let graph = build(&SemanticProgram {
            files: vec![a, b, main],
        });
        let resolved = graph
            .call_graph
            .iter()
            .find(|edge| edge.target_hint == "crate::a::command")
            .expect("the qualified call must resolve");
        assert_eq!(resolved.callee_file, a_file);
        assert_eq!(resolved.dispatch, DispatchKind::ExactQualified);
        assert!(
            graph
                .unresolved
                .iter()
                .all(|call| call.target_hint != "crate::a::command")
        );
    }

    #[test]
    fn typed_rust_parameters_connect_arguments_to_callee_uses() {
        let source = parse(
            "src/source.rs",
            "pub fn command() -> String {\n    String::from(\"a\")\n}\n",
        );
        let sink = parse(
            "src/sink.rs",
            "fn execute(cmd: String) {\n    consume(cmd);\n}\nfn run() {\n    let value = command();\n    execute(value);\n}\n",
        );
        let sink_file = sink.file_id;
        let graph = build(&SemanticProgram {
            files: vec![source, sink],
        });
        let parameter = graph
            .parameter_nodes
            .get(&(sink_file, 0, 0))
            .copied()
            .expect("the first parameter node must exist");
        let node = graph
            .node(parameter)
            .expect("the parameter node is present");
        assert_eq!(node.kind, FlowNodeKind::Parameter { name: "cmd".into() });
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| edge.to == parameter
                    && edge.kind == DataflowEdgeKind::ArgumentToParameter),
            "the caller argument must connect to the typed parameter: {:?}",
            graph.edges
        );
        assert!(
            graph.metrics.interprocedural_edges >= 2,
            "the return and the argument must both be interprocedural: {:?}",
            graph.metrics
        );
    }

    #[test]
    fn unresolved_external_call_creates_no_call_graph_edge() {
        let file = parse("src/probe.rs", "fn run() {\n    unknown_external();\n}\n");
        let graph = build(&SemanticProgram { files: vec![file] });
        assert!(
            graph
                .call_graph
                .iter()
                .all(|edge| edge.target_hint != "unknown_external")
        );
        assert!(
            graph.unresolved.iter().any(|call| {
                call.target_hint == "unknown_external" && call.reason == "external"
            })
        );
    }

    #[test]
    fn compiler_resolved_target_outranks_same_name_ambiguity() {
        let mut a = parse("a.rs", "fn Alpha::execute(x) {\n return x;\n}\n");
        let b = parse("b.rs", "fn Beta::execute(x) {\n return x;\n}\n");
        if let Some(call) = a
            .functions
            .iter_mut()
            .flat_map(|function| &mut function.operations)
            .flat_map(|operation| &mut operation.calls)
            .next()
        {
            call.resolved_targets = vec!["Beta::execute".into()];
        }
        let graph = build(&SemanticProgram { files: vec![a, b] });
        assert!(graph.call_graph.iter().all(
            |edge| edge.dispatch != DispatchKind::StaticUnique || edge.target_hint != "execute"
        ));
    }
}
