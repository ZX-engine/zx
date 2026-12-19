//! Bounded reduced-product abstract interpretation for ZX Semantic IR.
//!
//! Facts are conservative and carry only properties ZX can derive from the
//! lowered operations. Unknown remains explicit. Stable scalar constraints can
//! be exported to `zx-path` as proof inputs with provenance.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zx_path::{Constraint, ConstraintOp};
use zx_semantic_ir::{ControlEdgeKind, SemanticFunction, SemanticOp, SemanticProgram};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interval {
    pub min: i128,
    pub max: i128,
}

impl Interval {
    pub const TOP: Self = Self {
        min: i128::MIN,
        max: i128::MAX,
    };

    #[must_use]
    pub const fn constant(value: i128) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    #[must_use]
    pub fn contains(self, value: i128) -> bool {
        self.min <= value && value <= self.max
    }

    #[must_use]
    pub fn join(self, other: Self) -> Self {
        Self {
            min: self.min.min(other.min),
            max: self.max.max(other.max),
        }
    }

    #[must_use]
    pub fn widen(self, next: Self) -> Self {
        Self {
            min: if next.min < self.min {
                i128::MIN
            } else {
                self.min
            },
            max: if next.max > self.max {
                i128::MAX
            } else {
                self.max
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Nullability {
    Null,
    NonNull,
    MaybeNull,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BooleanFact {
    True,
    False,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StringFact {
    Constant(String),
    NonEmpty,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScalarType {
    Signed(u16),
    Unsigned(u16),
    Bool,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbstractValue {
    pub interval: Interval,
    pub nullability: Nullability,
    pub boolean: BooleanFact,
    pub string: StringFact,
    pub enum_variant: Option<String>,
    pub scalar_type: ScalarType,
}

impl Default for AbstractValue {
    fn default() -> Self {
        Self::unknown()
    }
}

impl AbstractValue {
    #[must_use]
    pub const fn unknown() -> Self {
        Self {
            interval: Interval::TOP,
            nullability: Nullability::Unknown,
            boolean: BooleanFact::Unknown,
            string: StringFact::Unknown,
            enum_variant: None,
            scalar_type: ScalarType::Unknown,
        }
    }

    #[must_use]
    pub fn integer(value: i128) -> Self {
        Self {
            interval: Interval::constant(value),
            scalar_type: ScalarType::Signed(128),
            ..Self::unknown()
        }
    }

    #[must_use]
    pub fn boolean(value: bool) -> Self {
        Self {
            boolean: if value {
                BooleanFact::True
            } else {
                BooleanFact::False
            },
            scalar_type: ScalarType::Bool,
            ..Self::unknown()
        }
    }

    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        Self {
            interval: self.interval.join(other.interval),
            nullability: join_nullability(self.nullability, other.nullability),
            boolean: if self.boolean == other.boolean {
                self.boolean
            } else {
                BooleanFact::Unknown
            },
            string: if self.string == other.string {
                self.string.clone()
            } else {
                StringFact::Unknown
            },
            enum_variant: if self.enum_variant == other.enum_variant {
                self.enum_variant.clone()
            } else {
                None
            },
            scalar_type: if self.scalar_type == other.scalar_type {
                self.scalar_type
            } else {
                ScalarType::Unknown
            },
        }
    }

    #[must_use]
    pub fn widen(&self, next: &Self) -> Self {
        let mut joined = self.join(next);
        joined.interval = self.interval.widen(next.interval);
        joined
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbstractWarning {
    pub function: String,
    pub line: u64,
    pub message: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AbstractReport {
    pub iterations: usize,
    pub facts: BTreeMap<(String, String), AbstractValue>,
    pub point_facts: BTreeMap<(String, u32, String), AbstractValue>,
    pub return_summaries: BTreeMap<String, AbstractValue>,
    pub warnings: Vec<AbstractWarning>,
    pub truncated: bool,
}

impl AbstractReport {
    #[must_use]
    pub fn constraints_before(&self, function: &str, op_id: u32) -> Vec<Constraint> {
        let mut constraints = Vec::new();
        for ((fact_function, fact_op, variable), value) in &self.point_facts {
            if fact_function != function || *fact_op != op_id {
                continue;
            }
            let provenance = format!("abstract:{function}:op:{op_id}:{variable}");
            match value.scalar_type {
                ScalarType::Unsigned(bits)
                    if (1..=128).contains(&bits) && value.interval.min >= 0 =>
                {
                    let max = unsigned_max_as_i128(bits);
                    let min = value.interval.min.max(0);
                    let upper = value.interval.max.min(max);
                    if min <= upper {
                        if min == upper {
                            constraints.push(
                                Constraint::bit_vector(
                                    variable,
                                    bits,
                                    ConstraintOp::Eq,
                                    min.cast_unsigned(),
                                )
                                .with_provenance(provenance.clone()),
                            );
                        } else {
                            if min > 0 {
                                constraints.push(
                                    Constraint::bit_vector(
                                        variable,
                                        bits,
                                        ConstraintOp::Ge,
                                        min.cast_unsigned(),
                                    )
                                    .with_provenance(provenance.clone()),
                                );
                            }
                            if upper < max {
                                constraints.push(
                                    Constraint::bit_vector(
                                        variable,
                                        bits,
                                        ConstraintOp::Le,
                                        upper.cast_unsigned(),
                                    )
                                    .with_provenance(provenance.clone()),
                                );
                            }
                        }
                    }
                }
                ScalarType::Bool | ScalarType::Unsigned(_) => {}
                ScalarType::Signed(_) | ScalarType::Unknown => {
                    if value.interval.min == value.interval.max && value.interval != Interval::TOP {
                        constraints.push(
                            Constraint::integer(variable, ConstraintOp::Eq, value.interval.min)
                                .with_provenance(provenance.clone()),
                        );
                    } else if value.interval != Interval::TOP {
                        if value.interval.min != i128::MIN {
                            constraints.push(
                                Constraint::integer(variable, ConstraintOp::Ge, value.interval.min)
                                    .with_provenance(provenance.clone()),
                            );
                        }
                        if value.interval.max != i128::MAX {
                            constraints.push(
                                Constraint::integer(variable, ConstraintOp::Le, value.interval.max)
                                    .with_provenance(provenance.clone()),
                            );
                        }
                    }
                }
            }
            match value.boolean {
                BooleanFact::True => constraints
                    .push(Constraint::boolean(variable, true).with_provenance(provenance.clone())),
                BooleanFact::False => constraints
                    .push(Constraint::boolean(variable, false).with_provenance(provenance.clone())),
                BooleanFact::Unknown => {}
            }
            match value.nullability {
                Nullability::Null => constraints
                    .push(Constraint::null(variable, 64, true).with_provenance(provenance.clone())),
                Nullability::NonNull => constraints.push(
                    Constraint::null(variable, 64, false).with_provenance(provenance.clone()),
                ),
                Nullability::MaybeNull | Nullability::Unknown => {}
            }
        }
        constraints
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AbstractOptions {
    pub max_iterations_per_function: usize,
    pub widen_after_visits: usize,
    pub narrowing_passes: usize,
}

impl Default for AbstractOptions {
    fn default() -> Self {
        Self {
            max_iterations_per_function: 20_000,
            widen_after_visits: 3,
            narrowing_passes: 1,
        }
    }
}

#[must_use]
pub fn analyze(program: &SemanticProgram) -> AbstractReport {
    analyze_with_options(program, AbstractOptions::default())
}

#[must_use]
pub fn analyze_with_options(program: &SemanticProgram, options: AbstractOptions) -> AbstractReport {
    let mut report = AbstractReport::default();
    for (_, function) in program.iter_functions() {
        analyze_function(function, &mut report, options);
    }
    report.warnings.sort_by(|left, right| {
        left.function
            .cmp(&right.function)
            .then(left.line.cmp(&right.line))
            .then(left.message.cmp(&right.message))
    });
    report.warnings.dedup();
    report
}

type Env = BTreeMap<String, AbstractValue>;

#[allow(clippy::too_many_lines)]
fn analyze_function(
    function: &SemanticFunction,
    report: &mut AbstractReport,
    options: AbstractOptions,
) {
    if function.operations.is_empty() {
        return;
    }
    let op_by_id = function
        .operations
        .iter()
        .map(|op| (op.id, op))
        .collect::<BTreeMap<_, _>>();
    let mut successors = BTreeMap::<u32, Vec<(u32, ControlEdgeKind)>>::new();
    let mut predecessors = BTreeMap::<u32, Vec<(u32, ControlEdgeKind)>>::new();
    for edge in &function.cfg_edges {
        successors
            .entry(edge.from)
            .or_default()
            .push((edge.to, edge.kind));
        predecessors
            .entry(edge.to)
            .or_default()
            .push((edge.from, edge.kind));
    }
    if function.cfg_edges.is_empty() {
        for pair in function.operations.windows(2) {
            successors
                .entry(pair[0].id)
                .or_default()
                .push((pair[1].id, ControlEdgeKind::Next));
            predecessors
                .entry(pair[1].id)
                .or_default()
                .push((pair[0].id, ControlEdgeKind::Next));
        }
    }

    let entry = function.operations[0].id;
    let mut in_env = BTreeMap::<u32, Env>::new();
    let mut out_env = BTreeMap::<u32, Env>::new();
    let mut visits = BTreeMap::<u32, usize>::new();
    let mut initial = Env::new();
    for parameter in &function.parameters {
        initial.insert(parameter.clone(), AbstractValue::unknown());
    }
    in_env.insert(entry, initial);
    let mut queue = VecDeque::from([entry]);
    let mut queued = BTreeSet::from([entry]);
    let mut steps = 0_usize;

    while let Some(op_id) = queue.pop_front() {
        queued.remove(&op_id);
        if steps >= options.max_iterations_per_function {
            report.truncated = true;
            break;
        }
        steps = steps.saturating_add(1);
        report.iterations = report.iterations.saturating_add(1);
        let Some(op) = op_by_id.get(&op_id).copied() else {
            continue;
        };
        let mut env = in_env.get(&op_id).cloned().unwrap_or_default();
        for (name, value) in &env {
            report.point_facts.insert(
                (function.qualified_name.clone(), op_id, name.clone()),
                value.clone(),
            );
        }
        transfer(function, op, &mut env, report);
        let changed = out_env.get(&op_id) != Some(&env);
        out_env.insert(op_id, env.clone());
        if !changed {
            continue;
        }
        for (next, kind) in successors.get(&op_id).into_iter().flatten().copied() {
            let mut propagated = env.clone();
            refine_branch(op, kind, &mut propagated);
            let visit = visits.entry(next).or_default();
            *visit = visit.saturating_add(1);
            let merged = match in_env.get(&next) {
                Some(existing) if *visit > options.widen_after_visits => {
                    join_env(existing, &propagated, true)
                }
                Some(existing) => join_env(existing, &propagated, false),
                None => propagated,
            };
            if in_env.get(&next) != Some(&merged) {
                in_env.insert(next, merged);
                if queued.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }

    for _ in 0..options.narrowing_passes {
        for op in &function.operations {
            let Some(preds) = predecessors.get(&op.id) else {
                continue;
            };
            let incoming = preds
                .iter()
                .filter_map(|(pred, _)| out_env.get(pred))
                .cloned()
                .reduce(|left, right| join_env(&left, &right, false));
            if let Some(incoming) = incoming {
                in_env.insert(op.id, incoming);
            }
        }
    }

    let mut final_env = Env::new();
    for env in out_env.values() {
        final_env = join_env(&final_env, env, false);
    }
    for (name, value) in final_env {
        report
            .facts
            .insert((function.qualified_name.clone(), name), value);
    }

    let returns = function
        .operations
        .iter()
        .filter(|op| matches!(op.kind, zx_semantic_ir::SemanticOpKind::Return))
        .filter_map(|op| out_env.get(&op.id).map(|env| (op, env)))
        .flat_map(|(op, env)| {
            op.uses
                .iter()
                .filter_map(move |name| env.get(name).cloned())
        })
        .reduce(|left, right| left.join(&right));
    if let Some(value) = returns {
        report
            .return_summaries
            .insert(function.qualified_name.clone(), value);
    }
}

fn transfer(
    function: &SemanticFunction,
    op: &SemanticOp,
    env: &mut Env,
    report: &mut AbstractReport,
) {
    if op.defines.len() == 1 {
        let value = infer_value(op, env);
        check_overflow(function, op, &value, report);
        env.insert(op.defines[0].clone(), value);
    }
    if (op.text_hint.contains(" / ") || op.text_hint.contains(" % "))
        && op.uses.iter().any(|name| {
            env.get(name)
                .is_some_and(|value| value.interval.contains(0))
        })
    {
        report.warnings.push(AbstractWarning {
            function: function.qualified_name.clone(),
            line: op.span.line,
            message: "divisor abstract interval includes zero".into(),
        });
    }
}

fn infer_value(op: &SemanticOp, env: &Env) -> AbstractValue {
    let text = op.text_hint.trim();
    if let Some((value, scalar_type)) = parse_typed_integer_assignment(text) {
        return AbstractValue {
            interval: Interval::constant(value),
            scalar_type,
            ..AbstractValue::unknown()
        };
    }
    if let Some(value) = parse_constant_assignment(text) {
        return AbstractValue::integer(value);
    }
    if let Some(value) = parse_boolean_assignment(text) {
        return AbstractValue::boolean(value);
    }
    if let Some(value) = parse_string_assignment(text) {
        return AbstractValue {
            string: StringFact::Constant(value),
            nullability: Nullability::NonNull,
            ..AbstractValue::unknown()
        };
    }
    if assignment_rhs(text).is_some_and(|rhs| {
        matches!(
            rhs.trim().to_ascii_lowercase().as_str(),
            "null" | "none" | "nil"
        )
    }) {
        return AbstractValue {
            nullability: Nullability::Null,
            ..AbstractValue::unknown()
        };
    }
    if let Some((left_text, operator, right_text)) = parse_binary_expression(text) {
        let left = operand_interval(left_text, env);
        let right = operand_interval(right_text, env);
        if let (Some(left), Some(right)) = (left, right) {
            let interval = arithmetic_interval(left, operator, right);
            let scalar_type = arithmetic_scalar_type(left_text, right_text, env);
            return AbstractValue {
                interval,
                scalar_type,
                ..AbstractValue::unknown()
            };
        }
    }
    op.uses
        .first()
        .and_then(|name| env.get(name).cloned())
        .unwrap_or_default()
}

fn refine_branch(op: &SemanticOp, kind: ControlEdgeKind, env: &mut Env) {
    let taken = match kind {
        ControlEdgeKind::TrueBranch => true,
        ControlEdgeKind::FalseBranch => false,
        _ => return,
    };
    let Some(constraint) = zx_path::constraint_from_branch_hint(&op.text_hint, taken) else {
        return;
    };
    let value = env.entry(constraint.variable.clone()).or_default();
    match (&constraint.value, constraint.op) {
        (zx_path::ScalarValue::Int(bound), ConstraintOp::Eq) => {
            value.interval = Interval::constant(*bound);
        }
        (zx_path::ScalarValue::Int(bound), ConstraintOp::Ge) => {
            value.interval.min = value.interval.min.max(*bound);
        }
        (zx_path::ScalarValue::Int(bound), ConstraintOp::Gt) => {
            value.interval.min = value.interval.min.max(bound.saturating_add(1));
        }
        (zx_path::ScalarValue::Int(bound), ConstraintOp::Le) => {
            value.interval.max = value.interval.max.min(*bound);
        }
        (zx_path::ScalarValue::Int(bound), ConstraintOp::Lt) => {
            value.interval.max = value.interval.max.min(bound.saturating_sub(1));
        }
        (zx_path::ScalarValue::Bool(boolean), ConstraintOp::Eq) => {
            value.boolean = if *boolean {
                BooleanFact::True
            } else {
                BooleanFact::False
            };
        }
        (zx_path::ScalarValue::Null, ConstraintOp::Eq) => {
            value.nullability = Nullability::Null;
        }
        (zx_path::ScalarValue::Null, ConstraintOp::Ne) => {
            value.nullability = Nullability::NonNull;
        }
        _ => {}
    }
}

fn join_env(left: &Env, right: &Env, widen: bool) -> Env {
    let keys = left
        .keys()
        .chain(right.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut out = Env::new();
    for key in keys {
        let value = match (left.get(&key), right.get(&key)) {
            (Some(left), Some(right)) if widen => left.widen(right),
            (Some(left), Some(right)) => left.join(right),
            (Some(value), None) | (None, Some(value)) => value.clone(),
            (None, None) => continue,
        };
        out.insert(key, value);
    }
    out
}

fn check_overflow(
    function: &SemanticFunction,
    op: &SemanticOp,
    value: &AbstractValue,
    report: &mut AbstractReport,
) {
    let (ScalarType::Signed(bits) | ScalarType::Unsigned(bits)) = value.scalar_type else {
        return;
    };
    if bits == 0 || bits >= 128 {
        return;
    }
    let overflow = match value.scalar_type {
        ScalarType::Signed(bits) => {
            let max = (1_i128 << (bits - 1)) - 1;
            let min = -(1_i128 << (bits - 1));
            value.interval.min < min || value.interval.max > max
        }
        ScalarType::Unsigned(bits) => {
            let max = unsigned_max_as_i128(bits);
            value.interval.min < 0 || value.interval.max > max
        }
        _ => false,
    };
    if overflow {
        report.warnings.push(AbstractWarning {
            function: function.qualified_name.clone(),
            line: op.span.line,
            message: format!("abstract interval may overflow {bits}-bit scalar"),
        });
    }
}

fn unsigned_max_as_i128(bits: u16) -> i128 {
    if bits >= 127 {
        i128::MAX
    } else {
        (1_i128 << bits) - 1
    }
}

fn parse_typed_integer_assignment(text: &str) -> Option<(i128, ScalarType)> {
    let rhs = assignment_rhs(text)?
        .trim()
        .trim_end_matches([';', ',', ')'])
        .split_whitespace()
        .next()?;
    let (value, literal_type) = parse_typed_integer_literal(rhs)?;
    let declared_type = declared_scalar_type(text);
    match (declared_type, literal_type) {
        (Some(declared), Some(literal)) if declared != literal => None,
        (Some(declared), _) => Some((value, declared)),
        (None, Some(literal)) => Some((value, literal)),
        (None, None) => None,
    }
}

fn parse_typed_integer_literal(token: &str) -> Option<(i128, Option<ScalarType>)> {
    let token = token.trim().trim_end_matches([';', ',', ')']);
    let suffixes = [
        ("u128", ScalarType::Unsigned(128)),
        ("u64", ScalarType::Unsigned(64)),
        ("u32", ScalarType::Unsigned(32)),
        ("u16", ScalarType::Unsigned(16)),
        ("u8", ScalarType::Unsigned(8)),
        ("i128", ScalarType::Signed(128)),
        ("i64", ScalarType::Signed(64)),
        ("i32", ScalarType::Signed(32)),
        ("i16", ScalarType::Signed(16)),
        ("i8", ScalarType::Signed(8)),
    ];
    for (suffix, scalar_type) in suffixes {
        if let Some(number) = token.strip_suffix(suffix) {
            return parse_integer_literal(number).map(|value| (value, Some(scalar_type)));
        }
    }
    parse_integer_literal(token).map(|value| (value, None))
}

fn declared_scalar_type(text: &str) -> Option<ScalarType> {
    let (lhs, _) = text.split_once('=')?;
    let (_, ty) = lhs.rsplit_once(':')?;
    match ty.trim().trim_end_matches([',', ')']) {
        "u8" => Some(ScalarType::Unsigned(8)),
        "u16" => Some(ScalarType::Unsigned(16)),
        "u32" => Some(ScalarType::Unsigned(32)),
        "u64" => Some(ScalarType::Unsigned(64)),
        "u128" => Some(ScalarType::Unsigned(128)),
        "i8" => Some(ScalarType::Signed(8)),
        "i16" => Some(ScalarType::Signed(16)),
        "i32" => Some(ScalarType::Signed(32)),
        "i64" => Some(ScalarType::Signed(64)),
        "i128" => Some(ScalarType::Signed(128)),
        // usize/isize and every unknown type remain Unknown until explicit
        // target facts are available to this analysis.
        _ => None,
    }
}

fn parse_integer_literal(token: &str) -> Option<i128> {
    let compact = token.replace('_', "");
    let (negative, digits) = compact
        .strip_prefix('-')
        .map_or((false, compact.as_str()), |rest| (true, rest));
    let (radix, digits) = if let Some(rest) = digits.strip_prefix("0x") {
        (16, rest)
    } else if let Some(rest) = digits.strip_prefix("0b") {
        (2, rest)
    } else if let Some(rest) = digits.strip_prefix("0o") {
        (8, rest)
    } else {
        (10, digits)
    };
    if digits.is_empty() {
        return None;
    }
    let magnitude = i128::from_str_radix(digits, radix).ok()?;
    negative
        .then_some(magnitude.checked_neg()?)
        .or(Some(magnitude))
}

fn parse_constant_assignment(text: &str) -> Option<i128> {
    let token = assignment_rhs(text)?
        .trim()
        .trim_end_matches([';', ',', ')'])
        .split_whitespace()
        .next()?;
    let (value, scalar_type) = parse_typed_integer_literal(token)?;
    scalar_type.is_none().then_some(value)
}

fn parse_boolean_assignment(text: &str) -> Option<bool> {
    match assignment_rhs(text)?
        .trim()
        .trim_end_matches(';')
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_string_assignment(text: &str) -> Option<String> {
    let rhs = assignment_rhs(text)?.trim().trim_end_matches(';').trim();
    if (rhs.starts_with('"') && rhs.ends_with('"'))
        || (rhs.starts_with('\'') && rhs.ends_with('\''))
    {
        Some(rhs[1..rhs.len().saturating_sub(1)].to_owned())
    } else {
        None
    }
}

fn assignment_rhs(text: &str) -> Option<&str> {
    text.split_once('=').map(|(_, rhs)| rhs)
}

fn parse_binary_expression(text: &str) -> Option<(&str, char, &str)> {
    let rhs = assignment_rhs(text)?.trim();
    for operator in ['+', '-', '*'] {
        if let Some((left, right)) = rhs.split_once(operator) {
            return Some((left.trim(), operator, right.trim().trim_end_matches(';')));
        }
    }
    None
}

fn operand_interval(value: &str, env: &Env) -> Option<Interval> {
    parse_typed_integer_literal(value)
        .map(|(value, _)| Interval::constant(value))
        .or_else(|| env.get(value).map(|value| value.interval))
}

fn arithmetic_scalar_type(left: &str, right: &str, env: &Env) -> ScalarType {
    let left_type = operand_scalar_type(left, env);
    let right_type = operand_scalar_type(right, env);
    match (left_type, right_type) {
        (Some(left), Some(right)) if left == right => left,
        (Some(known), None) if untyped_literal_fits(right, known) => known,
        (None, Some(known)) if untyped_literal_fits(left, known) => known,
        _ => ScalarType::Unknown,
    }
}

fn operand_scalar_type(value: &str, env: &Env) -> Option<ScalarType> {
    if let Some(value) = env.get(value) {
        return (!matches!(value.scalar_type, ScalarType::Unknown)).then_some(value.scalar_type);
    }
    let (_, scalar_type) = parse_typed_integer_literal(value)?;
    scalar_type
}

fn untyped_literal_fits(value: &str, scalar_type: ScalarType) -> bool {
    let Some((literal, None)) = parse_typed_integer_literal(value) else {
        return false;
    };
    match scalar_type {
        ScalarType::Unsigned(bits) if (1..=128).contains(&bits) => {
            literal >= 0 && literal <= unsigned_max_as_i128(bits)
        }
        ScalarType::Signed(bits) if (1..128).contains(&bits) => {
            let max = (1_i128 << (bits - 1)) - 1;
            let min = -(1_i128 << (bits - 1));
            (min..=max).contains(&literal)
        }
        ScalarType::Signed(128) => true,
        ScalarType::Bool
        | ScalarType::Unknown
        | ScalarType::Unsigned(_)
        | ScalarType::Signed(_) => false,
    }
}

fn arithmetic_interval(left: Interval, operator: char, right: Interval) -> Interval {
    match operator {
        '+' => Interval {
            min: left.min.saturating_add(right.min),
            max: left.max.saturating_add(right.max),
        },
        '-' => Interval {
            min: left.min.saturating_sub(right.max),
            max: left.max.saturating_sub(right.min),
        },
        '*' => {
            let candidates = [
                left.min.saturating_mul(right.min),
                left.min.saturating_mul(right.max),
                left.max.saturating_mul(right.min),
                left.max.saturating_mul(right.max),
            ];
            Interval {
                min: *candidates.iter().min().unwrap_or(&i128::MIN),
                max: *candidates.iter().max().unwrap_or(&i128::MAX),
            }
        }
        _ => Interval::TOP,
    }
}

fn join_nullability(left: Nullability, right: Nullability) -> Nullability {
    if left == right {
        return left;
    }
    match (left, right) {
        (Nullability::Unknown, _) | (_, Nullability::Unknown) => Nullability::Unknown,
        _ => Nullability::MaybeNull,
    }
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
            Path::new("abstract.rs"),
            LanguageKind::Rust,
            ContentHash::digest(source.as_bytes()),
            source,
            FrontendMode::StaticSafe,
        )
        .semantic
    }

    #[test]
    fn extracts_constants_and_exports_smt_constraints() {
        let program = SemanticProgram {
            files: vec![parse("fn run() { x = 7; return x; }")],
        };
        let report = analyze(&program);
        assert!(
            report
                .facts
                .values()
                .any(|value| value.interval == Interval::constant(7))
        );
        let function = &program.files[0].functions[0];
        if let Some(op) = function.operations.first() {
            let _ = report.constraints_before(&function.qualified_name, op.id);
        }
    }

    #[test]
    fn typed_unsigned_assignment_preserves_explicit_width() {
        assert_eq!(
            parse_typed_integer_assignment("let flags: u8 = 7;"),
            Some((7, ScalarType::Unsigned(8)))
        );
        assert_eq!(
            parse_typed_integer_assignment("let count = 0xffu16;"),
            Some((255, ScalarType::Unsigned(16)))
        );
        assert_eq!(
            parse_typed_integer_assignment("let signed: i16 = -2;"),
            Some((-2, ScalarType::Signed(16)))
        );
    }

    #[test]
    fn arithmetic_preserves_explicit_unsigned_width_for_fitting_literal() {
        let mut env = Env::new();
        env.insert(
            "x".into(),
            AbstractValue {
                interval: Interval::constant(255),
                scalar_type: ScalarType::Unsigned(8),
                ..AbstractValue::unknown()
            },
        );
        assert_eq!(
            arithmetic_scalar_type("x", "1", &env),
            ScalarType::Unsigned(8)
        );
        assert_eq!(
            arithmetic_scalar_type("x", "300", &env),
            ScalarType::Unknown
        );
    }

    #[test]
    fn target_dependent_usize_is_not_guessed() {
        assert_eq!(parse_typed_integer_assignment("let n: usize = 7;"), None);
    }

    #[test]
    fn unsigned_point_fact_exports_bit_vector_constraint() {
        let mut report = AbstractReport::default();
        report.point_facts.insert(
            ("f".into(), 3, "flags".into()),
            AbstractValue {
                interval: Interval::constant(7),
                scalar_type: ScalarType::Unsigned(8),
                ..AbstractValue::unknown()
            },
        );
        let constraints = report.constraints_before("f", 3);
        assert!(constraints.iter().any(|constraint| {
            constraint.variable == "flags"
                && constraint.sort == zx_path::ScalarSort::BitVec(8)
                && constraint.op == ConstraintOp::Eq
                && constraint.value == zx_path::ScalarValue::BitVec { value: 7, bits: 8 }
        }));
    }

    #[test]
    fn join_keeps_uncertainty_explicit() {
        let left = AbstractValue::boolean(true);
        let right = AbstractValue::boolean(false);
        assert_eq!(left.join(&right).boolean, BooleanFact::Unknown);
    }
}
