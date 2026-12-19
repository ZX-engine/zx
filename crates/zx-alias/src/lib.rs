//! Bounded flow-sensitive points-to / heap abstraction for ZX Semantic IR.
//!
//! The analysis is intentionally conservative. Unknown/truncated states remain
//! visible and are never promoted into must-alias facts.

use std::collections::{BTreeMap, BTreeSet};
use zx_semantic_ir::{SemanticOpKind, SemanticProgram};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PlaceKey {
    pub function: String,
    pub variable: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AbstractObjectKind {
    Allocation,
    Parameter,
    Global,
    Return,
    Unknown,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AbstractObject {
    pub kind: AbstractObjectKind,
    pub owner: String,
    pub name: String,
    pub ordinal: u32,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Projection {
    Field(String),
    Index(Option<i64>),
    Deref,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AbstractLocation {
    pub object: AbstractObject,
    pub projections: Vec<Projection>,
}

impl AbstractLocation {
    fn base(object: AbstractObject) -> Self {
        Self {
            object,
            projections: Vec::new(),
        }
    }

    fn projected(&self, projection: Projection) -> Self {
        let mut next = self.clone();
        next.projections.push(projection);
        next
    }

    fn is_precise(&self) -> bool {
        self.projections
            .iter()
            .all(|projection| !matches!(projection, Projection::Index(None)))
            && self.object.kind != AbstractObjectKind::Unknown
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AliasOptions {
    pub max_iterations: usize,
    pub max_call_targets: usize,
    pub max_points_to_per_place: usize,
}

impl Default for AliasOptions {
    fn default() -> Self {
        Self {
            max_iterations: 12,
            max_call_targets: 8,
            max_points_to_per_place: 256,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FunctionAliasSummary {
    pub parameter_points_to: BTreeMap<usize, BTreeSet<AbstractLocation>>,
    pub return_points_to: BTreeSet<AbstractLocation>,
    pub writes_through_parameters: BTreeSet<usize>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AliasMetrics {
    pub allocations: usize,
    pub parameter_objects: usize,
    pub global_objects: usize,
    pub heap_locations: usize,
    pub strong_updates: usize,
    pub weak_updates: usize,
    pub interprocedural_propagations: usize,
    pub iterations: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AliasReport {
    pub points_to: BTreeMap<PlaceKey, BTreeSet<AbstractLocation>>,
    pub heap_points_to: BTreeMap<AbstractLocation, BTreeSet<AbstractLocation>>,
    pub globals: BTreeMap<String, AbstractLocation>,
    pub summaries: BTreeMap<String, FunctionAliasSummary>,
    pub may_alias_pairs: usize,
    pub must_alias_pairs: usize,
    pub strong_update_candidates: usize,
    pub metrics: AliasMetrics,
}

#[must_use]
pub fn analyze(program: &SemanticProgram) -> AliasReport {
    analyze_with_options(program, AliasOptions::default())
}

#[must_use]
pub fn analyze_with_options(program: &SemanticProgram, options: AliasOptions) -> AliasReport {
    let mut report = AliasReport::default();
    seed_objects(program, &mut report);

    let mut converged = false;
    for iteration in 0..options.max_iterations.max(1) {
        report.metrics.iterations = iteration + 1;
        let before_points = report.points_to.clone();
        let before_heap = report.heap_points_to.clone();
        let before_summaries = report.summaries.clone();

        propagate_locals(program, &mut report, options);
        refresh_summaries(program, &mut report);
        propagate_calls(program, &mut report, options);

        if report.points_to == before_points
            && report.heap_points_to == before_heap
            && report.summaries == before_summaries
        {
            converged = true;
            break;
        }
    }
    if !converged {
        report.metrics.truncated = true;
    }

    finalize_alias_metrics(&mut report);
    report
}

fn seed_objects(program: &SemanticProgram, report: &mut AliasReport) {
    let mut ordinal = 0_u32;
    for file in &program.files {
        for function in &file.functions {
            for (index, parameter) in function.parameters.iter().enumerate() {
                let object = AbstractObject {
                    kind: AbstractObjectKind::Parameter,
                    owner: function.qualified_name.clone(),
                    name: parameter.clone(),
                    ordinal: u32::try_from(index).unwrap_or(u32::MAX),
                };
                report.metrics.parameter_objects =
                    report.metrics.parameter_objects.saturating_add(1);
                report
                    .points_to
                    .entry(place(&function.qualified_name, parameter))
                    .or_default()
                    .insert(AbstractLocation::base(object));
            }

            for op in &function.operations {
                if allocation_like(&op.text_hint) || op.kind == SemanticOpKind::Allocate {
                    let object = AbstractObject {
                        kind: AbstractObjectKind::Allocation,
                        owner: file.relative_path.to_string_lossy().into_owned(),
                        name: function.qualified_name.clone(),
                        ordinal,
                    };
                    ordinal = ordinal.saturating_add(1);
                    report.metrics.allocations = report.metrics.allocations.saturating_add(1);
                    for defined in &op.defines {
                        report
                            .points_to
                            .entry(place(&function.qualified_name, defined))
                            .or_default()
                            .insert(AbstractLocation::base(object.clone()));
                    }
                }

                for defined in &op.defines {
                    if looks_global(defined, &op.text_hint) {
                        let location = report
                            .globals
                            .entry(defined.clone())
                            .or_insert_with(|| {
                                report.metrics.global_objects =
                                    report.metrics.global_objects.saturating_add(1);
                                AbstractLocation::base(AbstractObject {
                                    kind: AbstractObjectKind::Global,
                                    owner: file.relative_path.to_string_lossy().into_owned(),
                                    name: defined.clone(),
                                    ordinal: 0,
                                })
                            })
                            .clone();
                        report
                            .points_to
                            .entry(place(&function.qualified_name, defined))
                            .or_default()
                            .insert(location);
                    }
                }
            }
        }
    }
}

fn propagate_locals(program: &SemanticProgram, report: &mut AliasReport, options: AliasOptions) {
    for file in &program.files {
        for function in &file.functions {
            for op in &function.operations {
                if op.defines.len() == 1 && op.uses.len() == 1 {
                    let source = place(&function.qualified_name, &op.uses[0]);
                    let destination = place(&function.qualified_name, &op.defines[0]);
                    let points = report.points_to.get(&source).cloned().unwrap_or_default();
                    bounded_extend(
                        report.points_to.entry(destination).or_default(),
                        points,
                        options.max_points_to_per_place,
                        &mut report.metrics.truncated,
                    );
                }

                if let Some((base, projection)) = projected_operand(&op.text_hint) {
                    let base_points = report
                        .points_to
                        .get(&place(&function.qualified_name, &base))
                        .cloned()
                        .unwrap_or_default();
                    let projected = base_points
                        .iter()
                        .map(|location| location.projected(projection.clone()))
                        .collect::<BTreeSet<_>>();

                    if matches!(op.kind, SemanticOpKind::Load) && op.defines.len() == 1 {
                        let mut loaded = BTreeSet::new();
                        for location in projected {
                            if let Some(points) = report.heap_points_to.get(&location) {
                                loaded.extend(points.iter().cloned());
                            }
                        }
                        bounded_extend(
                            report
                                .points_to
                                .entry(place(&function.qualified_name, &op.defines[0]))
                                .or_default(),
                            loaded,
                            options.max_points_to_per_place,
                            &mut report.metrics.truncated,
                        );
                    } else if matches!(op.kind, SemanticOpKind::Store) && !op.uses.is_empty() {
                        let source_name = op.uses.last().cloned().unwrap_or_default();
                        let source_points = report
                            .points_to
                            .get(&place(&function.qualified_name, &source_name))
                            .cloned()
                            .unwrap_or_default();
                        for location in projected {
                            if location.is_precise() && base_points.len() == 1 {
                                report.strong_update_candidates =
                                    report.strong_update_candidates.saturating_add(1);
                                report.metrics.strong_updates =
                                    report.metrics.strong_updates.saturating_add(1);
                                report
                                    .heap_points_to
                                    .insert(location, source_points.clone());
                            } else {
                                report.metrics.weak_updates =
                                    report.metrics.weak_updates.saturating_add(1);
                                bounded_extend(
                                    report.heap_points_to.entry(location).or_default(),
                                    source_points.clone(),
                                    options.max_points_to_per_place,
                                    &mut report.metrics.truncated,
                                );
                            }
                        }
                    }
                }

                if op.text_hint.contains('&') && op.defines.len() == 1 && !op.uses.is_empty() {
                    let source = place(&function.qualified_name, &op.uses[0]);
                    let addressable = report.points_to.get(&source).cloned().unwrap_or_else(|| {
                        BTreeSet::from([AbstractLocation::base(AbstractObject {
                            kind: AbstractObjectKind::Unknown,
                            owner: function.qualified_name.clone(),
                            name: op.uses[0].clone(),
                            ordinal: 0,
                        })])
                    });
                    bounded_extend(
                        report
                            .points_to
                            .entry(place(&function.qualified_name, &op.defines[0]))
                            .or_default(),
                        addressable,
                        options.max_points_to_per_place,
                        &mut report.metrics.truncated,
                    );
                }
            }
        }
    }
    report.metrics.heap_locations = report.heap_points_to.len();
}

fn refresh_summaries(program: &SemanticProgram, report: &mut AliasReport) {
    for (_, function) in program.iter_functions() {
        let mut summary = FunctionAliasSummary::default();
        for (index, parameter) in function.parameters.iter().enumerate() {
            if let Some(points) = report
                .points_to
                .get(&place(&function.qualified_name, parameter))
            {
                summary.parameter_points_to.insert(index, points.clone());
            }
        }
        for op in &function.operations {
            if op.kind == SemanticOpKind::Return {
                for used in &op.uses {
                    if let Some(points) =
                        report.points_to.get(&place(&function.qualified_name, used))
                    {
                        summary.return_points_to.extend(points.iter().cloned());
                    }
                }
            }
            if op.kind == SemanticOpKind::Store {
                for (index, parameter) in function.parameters.iter().enumerate() {
                    if op.uses.iter().any(|used| used == parameter)
                        || op.text_hint.contains(&format!("*{parameter}"))
                        || op.text_hint.contains(&format!("{parameter}."))
                    {
                        summary.writes_through_parameters.insert(index);
                    }
                }
            }
        }
        report
            .summaries
            .insert(function.qualified_name.clone(), summary);
    }
}

fn propagate_calls(program: &SemanticProgram, report: &mut AliasReport, options: AliasOptions) {
    let mut by_simple = BTreeMap::<String, Vec<String>>::new();
    for (_, function) in program.iter_functions() {
        by_simple
            .entry(simple_name(&function.qualified_name))
            .or_default()
            .push(function.qualified_name.clone());
    }

    for (_, function) in program.iter_functions() {
        for op in &function.operations {
            for call in &op.calls {
                let targets = if call.resolved_targets.is_empty() {
                    by_simple
                        .get(&simple_name(&call.target))
                        .filter(|targets| targets.len() == 1)
                        .cloned()
                        .unwrap_or_default()
                } else {
                    call.resolved_targets.clone()
                };
                if targets.len() > options.max_call_targets {
                    report.metrics.truncated = true;
                    continue;
                }
                for target in targets {
                    let Some(summary) = report.summaries.get(&target).cloned() else {
                        continue;
                    };
                    for (index, argument) in call.arguments.iter().enumerate() {
                        let Some(parameter_points) = summary.parameter_points_to.get(&index) else {
                            continue;
                        };
                        let mut actual_points = BTreeSet::new();
                        for token in argument {
                            if let Some(points) = report
                                .points_to
                                .get(&place(&function.qualified_name, token))
                            {
                                actual_points.extend(points.iter().cloned());
                            }
                        }
                        if !actual_points.is_empty() && !parameter_points.is_empty() {
                            report.metrics.interprocedural_propagations = report
                                .metrics
                                .interprocedural_propagations
                                .saturating_add(1);
                        }
                    }
                    if op.defines.len() == 1 && !summary.return_points_to.is_empty() {
                        bounded_extend(
                            report
                                .points_to
                                .entry(place(&function.qualified_name, &op.defines[0]))
                                .or_default(),
                            summary.return_points_to,
                            options.max_points_to_per_place,
                            &mut report.metrics.truncated,
                        );
                        report.metrics.interprocedural_propagations = report
                            .metrics
                            .interprocedural_propagations
                            .saturating_add(1);
                    }
                }
            }
        }
    }
}

fn finalize_alias_metrics(report: &mut AliasReport) {
    report.may_alias_pairs = 0;
    report.must_alias_pairs = 0;
    let keys = report.points_to.keys().cloned().collect::<Vec<_>>();
    for (index, left) in keys.iter().enumerate() {
        let left_set = &report.points_to[left];
        for right in &keys[index + 1..] {
            let right_set = &report.points_to[right];
            if !left_set.is_empty() && !left_set.is_disjoint(right_set) {
                report.may_alias_pairs = report.may_alias_pairs.saturating_add(1);
                if left_set.len() == 1 && left_set == right_set {
                    report.must_alias_pairs = report.must_alias_pairs.saturating_add(1);
                }
            }
        }
    }
}

fn bounded_extend(
    destination: &mut BTreeSet<AbstractLocation>,
    values: BTreeSet<AbstractLocation>,
    max: usize,
    truncated: &mut bool,
) {
    for value in values {
        if destination.len() >= max {
            *truncated = true;
            break;
        }
        destination.insert(value);
    }
}

fn place(function: &str, variable: &str) -> PlaceKey {
    PlaceKey {
        function: function.to_owned(),
        variable: variable.trim().to_owned(),
    }
}

fn allocation_like(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("box::new")
        || lower.contains("malloc(")
        || lower.contains("calloc(")
        || lower.contains(" new ")
        || lower.starts_with("new ")
        || lower.contains("arc::new")
        || lower.contains("rc::new")
        || lower.contains("vec::with_capacity")
        || lower.contains("make(")
}

fn looks_global(name: &str, text: &str) -> bool {
    let upper = name.chars().all(|ch| !ch.is_ascii_lowercase());
    upper || text.contains("static ") || text.contains("global ")
}

fn projected_operand(text: &str) -> Option<(String, Projection)> {
    let normalized = text.replace("->", ".");
    for token in normalized.split(|ch: char| ch.is_whitespace() || ",;=()".contains(ch)) {
        let token = token.trim_matches(|ch: char| ch == '&' || ch == '*');
        if token.is_empty() {
            continue;
        }
        if let Some((base, rest)) = token.split_once('[') {
            let index = rest.trim_end_matches(']').parse::<i64>().ok();
            if !base.is_empty() {
                return Some((base.to_owned(), Projection::Index(index)));
            }
        }
        if let Some((base, field)) = token.split_once('.')
            && !base.is_empty()
            && !field.is_empty()
        {
            return Some((base.to_owned(), Projection::Field(field.to_owned())));
        }
    }
    if let Some(rest) = text.split('*').nth(1) {
        let name = rest
            .trim()
            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
            .next()
            .unwrap_or_default();
        if !name.is_empty() {
            return Some((name.to_owned(), Projection::Deref));
        }
    }
    None
}

fn simple_name(name: &str) -> String {
    name.rsplit([':', '.'])
        .find(|part| !part.is_empty())
        .unwrap_or(name)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use zx_compiler_frontends::{FrontendMode, analyze_source};
    use zx_semantic_ir::SemanticProgram;
    use zx_types::{ContentHash, FileId, LanguageKind};

    fn parse(source: &str) -> zx_semantic_ir::SemanticFile {
        analyze_source(
            FileId::new(),
            Path::new("alias.rs"),
            LanguageKind::Rust,
            ContentHash::digest(source.as_bytes()),
            source,
            FrontendMode::StaticSafe,
        )
        .semantic
    }

    #[test]
    fn tracks_allocation_copy_and_parameter_objects() {
        let program = SemanticProgram {
            files: vec![parse(
                "fn run(p: i32) {\n let a = Box::new(p);\n let b = a;\n return b;\n}",
            )],
        };
        let report = analyze(&program);
        assert!(report.metrics.allocations >= 1);
        assert!(report.metrics.parameter_objects >= 1);
        assert!(report.points_to.keys().any(|key| key.variable == "a"));
    }

    #[test]
    fn preserves_truncation_instead_of_claiming_completeness() {
        let program = SemanticProgram {
            files: vec![parse(
                "fn run(p: i32) {\n let a = Box::new(p);\n let b = a;\n let c = b;\n}",
            )],
        };
        let report = analyze_with_options(
            &program,
            AliasOptions {
                max_iterations: 1,
                ..AliasOptions::default()
            },
        );
        assert!(report.metrics.truncated);
    }

    #[test]
    fn projected_operand_is_field_and_index_sensitive() {
        assert_eq!(
            projected_operand("obj.field = value"),
            Some(("obj".into(), Projection::Field("field".into())))
        );
        assert_eq!(
            projected_operand("arr[2] = value"),
            Some(("arr".into(), Projection::Index(Some(2))))
        );
        assert_eq!(
            projected_operand("arr[i] = value"),
            Some(("arr".into(), Projection::Index(None)))
        );
    }
}
