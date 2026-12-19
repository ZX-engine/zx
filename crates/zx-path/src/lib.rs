//! Sound, bounded path-feasibility abstraction with optional external SMT.
//!
//! The cheap solver is deliberately one-sided: it may prove simple UNSAT
//! contradictions, but it never reports SAT. Only an external solver can
//! promote a semantic path to Feasible.

use std::{
    collections::BTreeMap,
    env,
    fmt::Write as _,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{ChildStdin, Command, ExitStatus, Stdio},
    sync::{
        Mutex, OnceLock,
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};
use zx_process::ManagedChild;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SolverStatus {
    Sat,
    Unsat,
    Unknown,
    Timeout,
    Unsupported,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScalarSort {
    Int,
    Bool,
    String,
    BitVec(u16),
    Reference(u16),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScalarValue {
    Int(i128),
    Bool(bool),
    String(String),
    BitVec { value: u128, bits: u16 },
    Null,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Constraint {
    pub variable: String,
    pub sort: ScalarSort,
    pub op: ConstraintOp,
    pub value: ScalarValue,
    pub provenance: Option<String>,
}

impl Constraint {
    #[must_use]
    pub fn integer(variable: impl Into<String>, op: ConstraintOp, value: i128) -> Self {
        Self {
            variable: variable.into(),
            sort: ScalarSort::Int,
            op,
            value: ScalarValue::Int(value),
            provenance: None,
        }
    }

    #[must_use]
    pub fn boolean(variable: impl Into<String>, value: bool) -> Self {
        Self {
            variable: variable.into(),
            sort: ScalarSort::Bool,
            op: ConstraintOp::Eq,
            value: ScalarValue::Bool(value),
            provenance: None,
        }
    }

    #[must_use]
    pub fn string(variable: impl Into<String>, op: ConstraintOp, value: impl Into<String>) -> Self {
        Self {
            variable: variable.into(),
            sort: ScalarSort::String,
            op,
            value: ScalarValue::String(value.into()),
            provenance: None,
        }
    }

    #[must_use]
    pub fn bit_vector(
        variable: impl Into<String>,
        bits: u16,
        op: ConstraintOp,
        value: u128,
    ) -> Self {
        Self {
            variable: variable.into(),
            sort: ScalarSort::BitVec(bits),
            op,
            value: ScalarValue::BitVec { value, bits },
            provenance: None,
        }
    }

    #[must_use]
    pub fn null(variable: impl Into<String>, pointer_bits: u16, equals_null: bool) -> Self {
        Self {
            variable: variable.into(),
            sort: ScalarSort::Reference(pointer_bits),
            op: if equals_null {
                ConstraintOp::Eq
            } else {
                ConstraintOp::Ne
            },
            value: ScalarValue::Null,
            provenance: None,
        }
    }

    #[must_use]
    pub fn with_provenance(mut self, provenance: impl Into<String>) -> Self {
        self.provenance = Some(provenance.into());
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConstraintOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl ConstraintOp {
    #[must_use]
    pub const fn inverted(self) -> Self {
        match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::Lt => Self::Ge,
            Self::Le => Self::Gt,
            Self::Gt => Self::Le,
            Self::Ge => Self::Lt,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SolverResult {
    pub status: SolverStatus,
    pub backend: String,
    pub version: Option<String>,
    pub assumptions: Vec<String>,
    pub model: Option<String>,
    pub query: Option<String>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelAssignment {
    pub variable: String,
    pub value: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ParsedModel {
    pub assignments: Vec<ModelAssignment>,
}

impl SolverResult {
    fn simple(status: SolverStatus, backend: impl Into<String>) -> Self {
        Self {
            status,
            backend: backend.into(),
            version: None,
            assumptions: Vec::new(),
            model: None,
            query: None,
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SolverConfig {
    pub preferred_backends: Vec<String>,
    pub timeout: Duration,
    pub capture_model: bool,
    pub output_limit: usize,
    /// Workspace/project roots from which solver executables must never be loaded.
    pub forbidden_executable_roots: Vec<PathBuf>,
}

impl Default for SolverConfig {
    fn default() -> Self {
        Self {
            preferred_backends: vec!["z3".into(), "cvc5".into()],
            timeout: Duration::from_secs(5),
            capture_model: true,
            output_limit: 256 * 1024,
            forbidden_executable_roots: Vec::new(),
        }
    }
}

#[must_use]
pub fn cheap_feasibility(constraints: &[Constraint]) -> SolverResult {
    for constraint in constraints {
        if !well_typed(constraint) {
            let mut result =
                SolverResult::simple(SolverStatus::Unsupported, "zx-cheap-constraints");
            result
                .assumptions
                .push("constraint sort/value mismatch".into());
            return result;
        }
    }
    for (index, left) in constraints.iter().enumerate() {
        for right in &constraints[index + 1..] {
            if left.variable != right.variable || left.sort != right.sort {
                continue;
            }
            if contradictions(left, right) {
                return SolverResult::simple(SolverStatus::Unsat, "zx-cheap-constraints");
            }
        }
    }
    let mut result = SolverResult::simple(SolverStatus::Unknown, "zx-cheap-constraints");
    result.assumptions.push(
        "only sound local contradictions were checked; cheap solver never reports SAT".into(),
    );
    result
}

#[must_use]
pub fn discover_external_solver() -> Option<String> {
    discover_external_solvers().into_iter().next()
}

#[must_use]
pub fn discover_external_solvers() -> Vec<String> {
    ["z3", "cvc5"]
        .into_iter()
        .filter(|tool| tool_available(tool))
        .map(str::to_owned)
        .collect()
}

#[must_use]
pub fn solve(constraints: &[Constraint], config: &SolverConfig) -> SolverResult {
    let cheap = cheap_feasibility(constraints);
    if cheap.status == SolverStatus::Unsat || cheap.status == SolverStatus::Unsupported {
        return cheap;
    }
    let query = match render_smt2(constraints, config.capture_model) {
        Ok(query) => query,
        Err(reason) => {
            let mut result = SolverResult::simple(SolverStatus::Unsupported, "zx-smt-renderer");
            result.assumptions.push(reason);
            return result;
        }
    };

    for backend in &config.preferred_backends {
        if !matches!(backend.as_str(), "z3" | "cvc5")
            || resolve_tool(backend, &config.forbidden_executable_roots).is_none()
        {
            continue;
        }
        let mut result = run_external(backend, &query, config);
        if result.status == SolverStatus::Sat && config.capture_model {
            let Some(model) = result.model.as_deref() else {
                result.status = SolverStatus::Unknown;
                result.assumptions.push(
                    "solver returned SAT without a model required for evidence validation".into(),
                );
                return result;
            };
            match parse_model(model).and_then(|parsed| validate_model(constraints, &parsed)) {
                Ok(()) => {}
                Err(reason) => {
                    result.status = SolverStatus::Unknown;
                    result.model = None;
                    result.assumptions.push(format!(
                        "solver SAT model did not validate against the current query: {reason}"
                    ));
                }
            }
        }
        return result;
    }

    let mut result = SolverResult::simple(SolverStatus::Unavailable, "external-smt");
    result.query = Some(query);
    result
        .assumptions
        .push("no configured Z3/CVC5 executable was available".into());
    result
}

/// Render typed path constraints as a bounded SMT-LIB2 query.
///
/// # Errors
///
/// Returns an error when a constraint is ill-typed, a variable is assigned
/// conflicting sorts, or a value cannot be rendered for its declared sort.
pub fn render_smt2(constraints: &[Constraint], capture_model: bool) -> Result<String, String> {
    let mut sorts = BTreeMap::<String, ScalarSort>::new();
    for constraint in constraints {
        if !well_typed(constraint) {
            return Err(format!("ill-typed constraint for {}", constraint.variable));
        }
        if let Some(previous) = sorts.insert(constraint.variable.clone(), constraint.sort)
            && previous != constraint.sort
        {
            return Err(format!("conflicting sorts for {}", constraint.variable));
        }
    }

    let mut out = String::from("(set-logic ALL)\n");
    out.push_str("(set-option :produce-models true)\n");
    for (variable, sort) in sorts {
        writeln!(
            &mut out,
            "(declare-fun {} () {})",
            smt_ident(&variable),
            smt_sort(sort)
        )
        .map_err(|_| "failed to render SMT declaration".to_owned())?;
    }
    for constraint in constraints {
        out.push_str("(assert ");
        out.push_str(&render_constraint(constraint)?);
        out.push_str(")\n");
    }
    out.push_str("(check-sat)\n");
    if capture_model {
        out.push_str("(get-model)\n");
    }
    Ok(out)
}

#[must_use]
pub fn constraint_from_branch_hint(text: &str, branch_taken: bool) -> Option<Constraint> {
    let trimmed = text.trim();
    if trimmed.contains("&&") || trimmed.contains("||") {
        return None;
    }
    let normalized = trimmed
        .trim_start_matches("if")
        .trim_start_matches("while")
        .trim()
        .trim_matches(|ch| ch == '(' || ch == ')' || ch == '{' || ch == ';')
        .trim();

    for (token, op) in [
        ("==", ConstraintOp::Eq),
        ("!=", ConstraintOp::Ne),
        ("<=", ConstraintOp::Le),
        (">=", ConstraintOp::Ge),
        ("<", ConstraintOp::Lt),
        (">", ConstraintOp::Gt),
    ] {
        if let Some((left, right)) = normalized.split_once(token) {
            let variable = sanitize_variable(left)?;
            let op = if branch_taken { op } else { op.inverted() };
            let right = right.trim();
            if right.eq_ignore_ascii_case("null") || right.eq_ignore_ascii_case("none") {
                if !matches!(op, ConstraintOp::Eq | ConstraintOp::Ne) {
                    return None;
                }
                return Some(Constraint::null(variable, 64, op == ConstraintOp::Eq));
            }
            if right.eq_ignore_ascii_case("true") || right.eq_ignore_ascii_case("false") {
                if !matches!(op, ConstraintOp::Eq | ConstraintOp::Ne) {
                    return None;
                }
                let literal = right.eq_ignore_ascii_case("true");
                return Some(Constraint::boolean(
                    variable,
                    if op == ConstraintOp::Eq {
                        literal
                    } else {
                        !literal
                    },
                ));
            }
            let literal = right.trim_end_matches([')', '{', ';']).trim();
            if let Some((value, bits)) = parse_unsigned_bit_vector_literal(literal) {
                return Some(Constraint::bit_vector(variable, bits, op, value));
            }
            if let Some(value) = parse_signed_integer_literal(literal) {
                return Some(Constraint::integer(variable, op, value));
            }
            return None;
        }
    }

    let negated = normalized.starts_with('!');
    let variable = sanitize_variable(normalized.trim_start_matches('!'))?;
    Some(Constraint::boolean(variable, branch_taken != negated))
}

fn parse_unsigned_bit_vector_literal(value: &str) -> Option<(u128, u16)> {
    for (suffix, bits) in [
        ("u128", 128),
        ("u64", 64),
        ("u32", 32),
        ("u16", 16),
        ("u8", 8),
    ] {
        if let Some(number) = value.strip_suffix(suffix) {
            let parsed = parse_unsigned_literal(number)?;
            if bits < 128 && parsed >= (1_u128 << bits) {
                return None;
            }
            return Some((parsed, bits));
        }
    }
    None
}

fn parse_unsigned_literal(value: &str) -> Option<u128> {
    let compact = value.replace('_', "");
    if compact.starts_with('-') {
        return None;
    }
    let (radix, digits) = if let Some(rest) = compact.strip_prefix("0x") {
        (16, rest)
    } else if let Some(rest) = compact.strip_prefix("0b") {
        (2, rest)
    } else if let Some(rest) = compact.strip_prefix("0o") {
        (8, rest)
    } else {
        (10, compact.as_str())
    };
    (!digits.is_empty())
        .then(|| u128::from_str_radix(digits, radix).ok())
        .flatten()
}

fn parse_signed_integer_literal(value: &str) -> Option<i128> {
    let compact = value.replace('_', "");
    for suffix in ["i128", "i64", "i32", "i16", "i8"] {
        if let Some(number) = compact.strip_suffix(suffix) {
            return parse_signed_integer_literal(number);
        }
    }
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
    if negative {
        magnitude.checked_neg()
    } else {
        Some(magnitude)
    }
}

#[must_use]
pub fn external_solver_version(backend: &str) -> Option<String> {
    let executable = resolve_tool(backend, &[])?;
    probe_version(&executable, backend)
}

fn contextual_result(
    status: SolverStatus,
    backend: &str,
    version: Option<&str>,
    query: &str,
) -> SolverResult {
    let mut result = SolverResult::simple(status, backend);
    result.version = version.map(str::to_owned);
    result.query = Some(query.to_owned());
    result
}

enum ChildWait {
    Completed(ExitStatus),
    TimedOut,
    Failed,
}

fn wait_for_child(child: &mut ManagedChild, timeout: Duration) -> ChildWait {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return ChildWait::Completed(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.stop_tree();
                let _ = child.wait();
                return ChildWait::TimedOut;
            }
            Err(_) => {
                let _ = child.stop_tree();
                let _ = child.wait();
                return ChildWait::Failed;
            }
        }
    }
}

struct CollectedSolverOutput {
    wait: ChildWait,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
}

fn collect_solver_output(
    child: &mut ManagedChild,
    stdout: Option<thread::JoinHandle<(Vec<u8>, bool)>>,
    stderr: Option<thread::JoinHandle<(Vec<u8>, bool)>>,
    timeout: Duration,
) -> CollectedSolverOutput {
    let wait = wait_for_child(child, timeout);
    // Kill descendants that inherited the solver's pipes before waiting for
    // reader threads; otherwise an exited solver can still leave them blocked.
    let _ = child.stop_tree();
    let (stdout, stdout_truncated) = stdout.map_or((Vec::new(), false), |handle| {
        handle.join().unwrap_or((Vec::new(), true))
    });
    let (stderr, stderr_truncated) = stderr.map_or((Vec::new(), false), |handle| {
        handle.join().unwrap_or((Vec::new(), true))
    });
    CollectedSolverOutput {
        wait,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    }
}

fn classify_solver_output(
    backend: &str,
    query: &str,
    capture_model: bool,
    version: Option<&str>,
    output: &CollectedSolverOutput,
) -> SolverResult {
    let stdout_text = String::from_utf8_lossy(&output.stdout);
    let stderr_text = String::from_utf8_lossy(&output.stderr);
    let mut result = match &output.wait {
        ChildWait::TimedOut => contextual_result(SolverStatus::Timeout, backend, version, query),
        ChildWait::Failed => {
            let mut result = contextual_result(SolverStatus::Unknown, backend, version, query);
            result
                .assumptions
                .push("failed to observe solver process completion".into());
            result
        }
        ChildWait::Completed(exit) if !exit.success() => {
            let mut result = contextual_result(SolverStatus::Unknown, backend, version, query);
            result
                .assumptions
                .push(format!("solver exited unsuccessfully: {exit}"));
            if !stderr_text.trim().is_empty() {
                result.assumptions.push(format!(
                    "solver stderr: {}",
                    truncate_text(&stderr_text, 1024)
                ));
            }
            result
        }
        ChildWait::Completed(_) if output.stdout_truncated || output.stderr_truncated => {
            let mut result = contextual_result(SolverStatus::Unknown, backend, version, query);
            result
                .assumptions
                .push("solver output exceeded the configured bound; result was not trusted".into());
            result
        }
        ChildWait::Completed(_) => {
            let status = parse_status(&stdout_text);
            let mut result = contextual_result(status, backend, version, query);
            if status == SolverStatus::Sat && capture_model {
                if let Some(model) = extract_model(&stdout_text)
                    .and_then(|model| parse_model(&model).ok().map(|_| model))
                {
                    result.model = Some(model);
                } else {
                    result.status = SolverStatus::Unknown;
                    result
                        .assumptions
                        .push("solver returned SAT without a valid requested model".into());
                }
            }
            if status == SolverStatus::Unknown && !stderr_text.trim().is_empty() {
                result.assumptions.push(format!(
                    "solver stderr: {}",
                    truncate_text(&stderr_text, 1024)
                ));
            }
            result
        }
    };
    result.stdout_truncated = output.stdout_truncated;
    result.stderr_truncated = output.stderr_truncated;
    result
}

#[derive(Debug)]
enum SolverInputError {
    TimedOut,
    Failed(String),
}

fn write_solver_input_bounded(
    child: &mut ManagedChild,
    stdin: ChildStdin,
    query: &[u8],
    timeout: Duration,
) -> Result<(), SolverInputError> {
    let (sender, receiver) = mpsc::sync_channel(1);
    let query = query.to_vec();
    let writer = thread::Builder::new()
        .name("zx-smt-query-writer".into())
        .spawn(move || {
            let mut stdin = stdin;
            let result = stdin
                .write_all(&query)
                .and_then(|()| stdin.flush())
                .map_err(|error| error.to_string());
            let _ = sender.send(result);
        })
        .map_err(|error| {
            SolverInputError::Failed(format!("failed to start SMT writer: {error}"))
        })?;

    match receiver.recv_timeout(timeout) {
        Ok(Ok(())) => {
            let _ = writer.join();
            Ok(())
        }
        Ok(Err(message)) => {
            let _ = child.stop_tree();
            let _ = child.wait();
            let _ = writer.join();
            Err(SolverInputError::Failed(format!(
                "failed to write complete SMT query: {message}"
            )))
        }
        Err(RecvTimeoutError::Timeout) => {
            let _ = child.stop_tree();
            let _ = child.wait();
            // Do not let a stuck pipe writer extend the solver's deadline.
            drop(writer);
            Err(SolverInputError::TimedOut)
        }
        Err(RecvTimeoutError::Disconnected) => {
            let _ = child.stop_tree();
            let _ = child.wait();
            drop(writer);
            Err(SolverInputError::Failed(
                "SMT query writer stopped before completing the write".into(),
            ))
        }
    }
}

fn run_external(backend: &str, query: &str, config: &SolverConfig) -> SolverResult {
    let Some(executable) = resolve_tool(backend, &config.forbidden_executable_roots) else {
        let mut result = SolverResult::simple(SolverStatus::Unavailable, backend);
        result.query = Some(query.to_owned());
        return result;
    };
    let version = probe_version(&executable, backend);
    let mut command = Command::new(&executable);
    match backend {
        "z3" => {
            command.args(["-in", "-smt2"]);
        }
        "cvc5" => {
            command.args(["--lang=smt2", "--produce-models"]);
        }
        _ => {
            return contextual_result(
                SolverStatus::Unsupported,
                backend,
                version.as_deref(),
                query,
            );
        }
    }
    harden_external_command(&mut command, &executable);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(mut child) = ManagedChild::spawn(&mut command) else {
        return contextual_result(
            SolverStatus::Unavailable,
            backend,
            version.as_deref(),
            query,
        );
    };
    // Drain solver output while sending input. Waiting until stdin is fully
    // written can deadlock when the solver fills stdout/stderr before it has
    // consumed the complete query.
    let stdout = child
        .stdout
        .take()
        // `read_capped` owns the reader thread already. Spawning another
        // thread here would change the handle type and leave an unnecessary
        // nested join handle for `collect_solver_output`.
        .map(|pipe| read_capped(pipe, config.output_limit));
    let stderr = child
        .stderr
        .take()
        .map(|pipe| read_capped(pipe, config.output_limit));
    let started = Instant::now();
    let input_result = child
        .stdin
        .take()
        .ok_or_else(|| SolverInputError::Failed("SMT solver stdin was not captured".into()))
        .and_then(|stdin| {
            write_solver_input_bounded(&mut child, stdin, query.as_bytes(), config.timeout)
        });
    if let Err(error) = input_result {
        let output = collect_solver_output(&mut child, stdout, stderr, Duration::ZERO);
        let status = if matches!(error, SolverInputError::TimedOut) {
            SolverStatus::Timeout
        } else {
            SolverStatus::Unknown
        };
        let mut result = contextual_result(status, backend, version.as_deref(), query);
        result.stdout_truncated = output.stdout_truncated;
        result.stderr_truncated = output.stderr_truncated;
        result.assumptions.push(match error {
            SolverInputError::TimedOut => "SMT query input exceeded its execution deadline".into(),
            SolverInputError::Failed(message) => message,
        });
        return result;
    }
    let remaining = config.timeout.saturating_sub(started.elapsed());
    let output = collect_solver_output(&mut child, stdout, stderr, remaining);
    classify_solver_output(
        backend,
        query,
        config.capture_model,
        version.as_deref(),
        &output,
    )
}

const SOLVER_VERSION_CACHE_TTL: Duration = Duration::from_mins(5);
/// Cached solver version per executable path, with the instant it was probed.
type SolverVersionCache = BTreeMap<PathBuf, (Instant, Option<String>)>;
static SOLVER_VERSION_CACHE: OnceLock<Mutex<SolverVersionCache>> = OnceLock::new();

fn probe_version(executable: &Path, backend: &str) -> Option<String> {
    let cache = SOLVER_VERSION_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Some((_, version)) = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(executable)
        .filter(|(checked_at, _)| checked_at.elapsed() < SOLVER_VERSION_CACHE_TTL)
        .cloned()
    {
        return version;
    }

    let version = probe_version_uncached(executable, backend);
    cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(executable.to_path_buf(), (Instant::now(), version.clone()));
    version
}

fn probe_version_uncached(executable: &Path, backend: &str) -> Option<String> {
    let mut command = Command::new(executable);
    match backend {
        "z3" | "cvc5" => {
            command.arg("--version");
        }
        _ => return None,
    }
    harden_external_command(&mut command, executable);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = ManagedChild::spawn(&mut command).ok()?;
    let stdout = child.stdout.take().map(|pipe| read_capped(pipe, 8 * 1024));
    let stderr = child.stderr.take().map(|pipe| read_capped(pipe, 8 * 1024));
    let deadline = Instant::now() + Duration::from_secs(2);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) | Err(_) => {
                let _ = child.stop_tree();
                let _ = child.wait();
                break None;
            }
        }
    }?;
    let _ = child.stop_tree();
    if !status.success() {
        return None;
    }
    let (stdout, _) = stdout?.join().ok()?;
    let (stderr, _) = stderr?.join().ok()?;
    let text = if stdout.is_empty() { stderr } else { stdout };
    let version = String::from_utf8_lossy(&text).trim().to_owned();
    (!version.is_empty()).then_some(truncate_text(&version, 512))
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum SExpr {
    Atom(String),
    List(Vec<SExpr>),
}

/// Parse a solver model without executing or evaluating model expressions.
///
/// # Errors
///
/// Returns an error for malformed S-expressions, excessive nesting/token
/// counts, duplicate/conflicting assignments, or unsupported model forms.
pub fn parse_model(model: &str) -> Result<ParsedModel, String> {
    const MAX_TOKENS: usize = 100_000;
    const MAX_DEPTH: usize = 128;
    let tokens = tokenize_sexpr(model, MAX_TOKENS)?;
    let mut offset = 0usize;
    let mut roots = Vec::new();
    while offset < tokens.len() {
        roots.push(parse_sexpr(&tokens, &mut offset, 0, MAX_DEPTH)?);
    }
    let mut by_variable = BTreeMap::<String, String>::new();
    for root in &roots {
        collect_model_assignments(root, &mut by_variable)?;
    }
    Ok(ParsedModel {
        assignments: by_variable
            .into_iter()
            .map(|(variable, value)| ModelAssignment { variable, value })
            .collect(),
    })
}

/// Validate the assignments a solver returned against the current constraints.
///
/// # Errors
///
/// Returns an error when the query is ill-typed, model values do not match
/// declared sorts, undeclared variables appear, or a supplied assignment
/// contradicts a constraint.
pub fn validate_model(constraints: &[Constraint], model: &ParsedModel) -> Result<(), String> {
    let mut sorts = BTreeMap::<String, ScalarSort>::new();
    for constraint in constraints {
        if !well_typed(constraint) {
            return Err(format!("ill-typed constraint for {}", constraint.variable));
        }
        if let Some(previous) = sorts.insert(constraint.variable.clone(), constraint.sort)
            && previous != constraint.sort
        {
            return Err(format!("conflicting sorts for {}", constraint.variable));
        }
    }

    let assignments = model
        .assignments
        .iter()
        .map(|assignment| (assignment.variable.as_str(), assignment.value.as_str()))
        .collect::<BTreeMap<_, _>>();
    if !constraints.is_empty() && assignments.is_empty() {
        return Err("solver model contains no assignments for a constrained query".into());
    }
    for (variable, sort) in &sorts {
        let Some(value) = assignments.get(variable.as_str()) else {
            // SMT models are permitted to omit values that are not needed to
            // witness satisfiability. Persisted evidence records these as
            // unassigned rather than inventing a value.
            continue;
        };
        validate_model_value(*sort, value)
            .map_err(|reason| format!("invalid model value for {variable}: {reason}"))?;
    }
    for assignment in &model.assignments {
        if !sorts.contains_key(&assignment.variable) {
            return Err(format!(
                "model contains an assignment for undeclared variable {}",
                assignment.variable
            ));
        }
    }
    for constraint in constraints {
        let Some(value) = assignments.get(constraint.variable.as_str()) else {
            continue;
        };
        if !model_value_satisfies(constraint, value)? {
            return Err(format!(
                "model assignment for {} does not satisfy {:?} {:?}",
                constraint.variable, constraint.op, constraint.value
            ));
        }
    }
    Ok(())
}

fn model_value_satisfies(constraint: &Constraint, value: &str) -> Result<bool, String> {
    match (&constraint.sort, &constraint.value) {
        (ScalarSort::Int, ScalarValue::Int(expected)) => {
            let actual = parse_model_integer(value)
                .ok_or_else(|| "expected Int numeral while checking constraint".to_owned())?;
            Ok(satisfies(actual, constraint.op, *expected))
        }
        (ScalarSort::Bool, ScalarValue::Bool(expected)) => {
            let actual = match value {
                "true" => true,
                "false" => false,
                _ => return Err("expected Bool literal while checking constraint".into()),
            };
            match constraint.op {
                ConstraintOp::Eq => Ok(actual == *expected),
                ConstraintOp::Ne => Ok(actual != *expected),
                _ => Err("ordered comparison is invalid for Bool model validation".into()),
            }
        }
        (ScalarSort::String, ScalarValue::String(expected)) => {
            let actual = parse_model_string(value).ok_or_else(|| {
                "expected SMT String literal while checking constraint".to_owned()
            })?;
            match constraint.op {
                ConstraintOp::Eq => Ok(actual == *expected),
                ConstraintOp::Ne => Ok(actual != *expected),
                _ => Err("ordered comparison is invalid for String model validation".into()),
            }
        }
        (
            ScalarSort::BitVec(bits),
            ScalarValue::BitVec {
                value: expected,
                bits: expected_bits,
            },
        ) => {
            if bits != expected_bits {
                return Err("bit-vector sort/value width mismatch".into());
            }
            let (actual, actual_bits) = parse_model_bit_vector(value).ok_or_else(|| {
                "expected bit-vector literal while checking constraint".to_owned()
            })?;
            if actual_bits != *bits {
                return Err(format!(
                    "model bit-vector width {actual_bits} does not match declared width {bits}"
                ));
            }
            Ok(satisfies_unsigned(actual, constraint.op, *expected))
        }
        (ScalarSort::Reference(bits), ScalarValue::Null) => {
            let (actual, actual_bits) = parse_model_bit_vector(value).ok_or_else(|| {
                "expected reference bit-vector while checking null constraint".to_owned()
            })?;
            if actual_bits != *bits {
                return Err(format!(
                    "model reference width {actual_bits} does not match declared width {bits}"
                ));
            }
            match constraint.op {
                ConstraintOp::Eq => Ok(actual == 0),
                ConstraintOp::Ne => Ok(actual != 0),
                _ => Err("ordered comparison is invalid for Reference model validation".into()),
            }
        }
        _ => Err("constraint sort/value mismatch during model validation".into()),
    }
}

fn parse_model_integer(value: &str) -> Option<i128> {
    value
        .parse::<i128>()
        .ok()
        .or_else(|| parse_negative_integer(value))
}

fn parse_model_bit_vector(value: &str) -> Option<(u128, u16)> {
    if let Some(hex) = value.strip_prefix("#x") {
        let width = u16::try_from(hex.len().checked_mul(4)?).ok()?;
        let parsed = u128::from_str_radix(hex, 16).ok()?;
        return Some((parsed, width));
    }
    if let Some(binary) = value.strip_prefix("#b") {
        let width = u16::try_from(binary.len()).ok()?;
        let parsed = u128::from_str_radix(binary, 2).ok()?;
        return Some((parsed, width));
    }
    let rest = value.strip_prefix("(_ bv")?.strip_suffix(')')?;
    let (number, width) = rest.rsplit_once(' ')?;
    Some((number.parse::<u128>().ok()?, width.parse::<u16>().ok()?))
}

fn satisfies_unsigned(value: u128, op: ConstraintOp, right: u128) -> bool {
    match op {
        ConstraintOp::Eq => value == right,
        ConstraintOp::Ne => value != right,
        ConstraintOp::Lt => value < right,
        ConstraintOp::Le => value <= right,
        ConstraintOp::Gt => value > right,
        ConstraintOp::Ge => value >= right,
    }
}

fn validate_model_value(sort: ScalarSort, value: &str) -> Result<(), String> {
    match sort {
        ScalarSort::Bool => match value {
            "true" | "false" => Ok(()),
            _ => Err("expected Bool literal".into()),
        },
        ScalarSort::Int => {
            if value.parse::<i128>().is_ok() || parse_negative_integer(value).is_some() {
                Ok(())
            } else {
                Err("expected Int numeral".into())
            }
        }
        ScalarSort::String => {
            if parse_model_string(value).is_some() {
                Ok(())
            } else {
                Err("expected SMT String literal".into())
            }
        }
        ScalarSort::BitVec(bits) | ScalarSort::Reference(bits) => {
            if bit_vector_literal_width(value).is_some_and(|width| width == bits) {
                Ok(())
            } else {
                Err(format!("expected {bits}-bit bit-vector literal"))
            }
        }
    }
}

fn parse_model_string(value: &str) -> Option<String> {
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    let chars = inner.chars().collect::<Vec<_>>();
    let mut decoded = String::new();
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index] == '"' {
            if chars.get(index + 1) != Some(&'"') {
                return None;
            }
            decoded.push('"');
            index = index.saturating_add(2);
        } else {
            decoded.push(chars[index]);
            index = index.saturating_add(1);
        }
    }
    Some(decoded)
}

fn parse_negative_integer(value: &str) -> Option<i128> {
    let inner = value.strip_prefix("(- ")?.strip_suffix(')')?;
    inner.parse::<i128>().ok()?.checked_neg()
}

fn bit_vector_literal_width(value: &str) -> Option<u16> {
    if let Some(hex) = value.strip_prefix("#x") {
        return u16::try_from(hex.len().checked_mul(4)?).ok();
    }
    if let Some(binary) = value.strip_prefix("#b") {
        return u16::try_from(binary.len()).ok();
    }
    let rest = value.strip_prefix("(_ bv")?.strip_suffix(')')?;
    let (_, width) = rest.rsplit_once(' ')?;
    width.parse::<u16>().ok()
}

fn tokenize_sexpr(text: &str, maximum: usize) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted_symbol = false;
    let mut escaped = false;
    let flush = |tokens: &mut Vec<String>, current: &mut String| {
        if !current.is_empty() {
            tokens.push(std::mem::take(current));
        }
    };
    for ch in text.chars() {
        if quoted_symbol {
            current.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '|' {
                quoted_symbol = false;
                flush(&mut tokens, &mut current);
            }
        } else {
            match ch {
                '|' => {
                    flush(&mut tokens, &mut current);
                    current.push(ch);
                    quoted_symbol = true;
                }
                '(' | ')' => {
                    flush(&mut tokens, &mut current);
                    tokens.push(ch.to_string());
                }
                ch if ch.is_whitespace() => flush(&mut tokens, &mut current),
                _ => current.push(ch),
            }
        }
        if tokens.len() > maximum {
            return Err("model token limit exceeded".into());
        }
    }
    if quoted_symbol {
        return Err("unterminated quoted symbol".into());
    }
    flush(&mut tokens, &mut current);
    Ok(tokens)
}

fn parse_sexpr(
    tokens: &[String],
    offset: &mut usize,
    depth: usize,
    maximum_depth: usize,
) -> Result<SExpr, String> {
    if depth > maximum_depth {
        return Err("model nesting limit exceeded".into());
    }
    let token = tokens
        .get(*offset)
        .ok_or_else(|| "unexpected end of model".to_owned())?;
    *offset = (*offset).saturating_add(1);
    if token == "(" {
        let mut values = Vec::new();
        while tokens.get(*offset).is_some_and(|token| token != ")") {
            values.push(parse_sexpr(
                tokens,
                offset,
                depth.saturating_add(1),
                maximum_depth,
            )?);
        }
        if tokens.get(*offset).is_none() {
            return Err("unbalanced model parentheses".into());
        }
        *offset = (*offset).saturating_add(1);
        Ok(SExpr::List(values))
    } else if token == ")" {
        Err("unexpected closing parenthesis".into())
    } else {
        Ok(SExpr::Atom(token.clone()))
    }
}

fn collect_model_assignments(
    expression: &SExpr,
    assignments: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let SExpr::List(values) = expression else {
        return Ok(());
    };
    if values
        .first()
        .is_some_and(|value| matches!(value, SExpr::Atom(atom) if atom == "define-fun"))
    {
        if values.len() < 5 {
            return Err("malformed define-fun in solver model".into());
        }
        let SExpr::Atom(variable) = &values[1] else {
            return Err("model variable is not an atom".into());
        };
        let SExpr::List(arguments) = &values[2] else {
            return Err("model function arguments are malformed".into());
        };
        if !arguments.is_empty() {
            return Ok(());
        }
        let value = render_sexpr(&values[4]);
        if let Some(previous) = assignments.insert(unquote_symbol(variable), value.clone())
            && previous != value
        {
            return Err(format!("conflicting assignments for {variable}"));
        }
    }
    for value in values {
        collect_model_assignments(value, assignments)?;
    }
    Ok(())
}

fn render_sexpr(expression: &SExpr) -> String {
    match expression {
        SExpr::Atom(atom) => atom.clone(),
        SExpr::List(values) => format!(
            "({})",
            values
                .iter()
                .map(render_sexpr)
                .collect::<Vec<_>>()
                .join(" ")
        ),
    }
}

fn unquote_symbol(value: &str) -> String {
    value
        .strip_prefix('|')
        .and_then(|value| value.strip_suffix('|'))
        .unwrap_or(value)
        .replace("\\|", "|")
}

fn read_capped<R: Read + Send + 'static>(
    mut reader: R,
    limit: usize,
) -> thread::JoinHandle<(Vec<u8>, bool)> {
    thread::spawn(move || {
        let mut output = Vec::new();
        let mut buffer = [0_u8; 8192];
        let mut truncated = false;
        loop {
            match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    let remaining = limit.saturating_sub(output.len());
                    if remaining == 0 {
                        truncated = true;
                        continue;
                    }
                    let take = remaining.min(read);
                    output.extend_from_slice(&buffer[..take]);
                    truncated |= take < read;
                }
            }
        }
        (output, truncated)
    })
}

fn harden_external_command(command: &mut Command, executable: &Path) {
    command.env_clear();
    if let Some(parent) = executable.parent() {
        command.current_dir(parent);
    }
    #[cfg(windows)]
    if let Some(system_root) = env::var_os("SystemRoot") {
        command.env("SystemRoot", system_root);
    }
}

fn executable_is_forbidden(candidate: &Path, forbidden_roots: &[PathBuf]) -> bool {
    forbidden_roots.iter().any(|root| {
        fs::canonicalize(root)
            .ok()
            .is_some_and(|root| candidate.starts_with(root))
    })
}

fn resolve_tool(tool: &str, forbidden_roots: &[PathBuf]) -> Option<PathBuf> {
    let requested = Path::new(tool);
    if requested.components().count() > 1 {
        if !requested.is_absolute() {
            return None;
        }
        return fs::canonicalize(requested)
            .ok()
            .filter(|path| path.is_file())
            .filter(|path| !executable_is_forbidden(path, forbidden_roots));
    }
    let cwd = env::current_dir()
        .ok()
        .and_then(|path| fs::canonicalize(path).ok())
        .filter(|path| path.parent().is_some());
    let path = env::var_os("PATH")?;
    for directory in env::split_paths(&path) {
        if !directory.is_absolute() {
            continue;
        }
        for candidate in executable_candidates(&directory, tool) {
            let Ok(candidate) = fs::canonicalize(candidate) else {
                continue;
            };
            if !candidate.is_file()
                || cwd.as_ref().is_some_and(|cwd| candidate.starts_with(cwd))
                || executable_is_forbidden(&candidate, forbidden_roots)
            {
                continue;
            }
            return Some(candidate);
        }
    }
    None
}

#[cfg(windows)]
fn executable_candidates(directory: &Path, tool: &str) -> Vec<PathBuf> {
    vec![directory.join(format!("{tool}.exe")), directory.join(tool)]
}

#[cfg(not(windows))]
fn executable_candidates(directory: &Path, tool: &str) -> Vec<PathBuf> {
    vec![directory.join(tool)]
}

fn tool_available(tool: &str) -> bool {
    let Some(executable) = resolve_tool(tool, &[]) else {
        return false;
    };
    let mut command = Command::new(&executable);
    harden_external_command(&mut command, &executable);
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = ManagedChild::spawn(&mut command) else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = child.stop_tree();
                return status.success();
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) | Err(_) => {
                let _ = child.stop_tree();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn parse_status(stdout: &str) -> SolverStatus {
    match stdout.lines().map(str::trim).find(|line| !line.is_empty()) {
        Some("sat") => SolverStatus::Sat,
        Some("unsat") => SolverStatus::Unsat,
        Some(_) | None => SolverStatus::Unknown,
    }
}

fn extract_model(stdout: &str) -> Option<String> {
    let mut lines = stdout.lines();
    let first = lines.next()?.trim();
    if first != "sat" {
        return None;
    }
    let model = lines.collect::<Vec<_>>().join("\n").trim().to_owned();
    (!model.is_empty()).then_some(model)
}

fn well_typed(constraint: &Constraint) -> bool {
    matches!(
        (&constraint.sort, &constraint.value),
        (ScalarSort::Int, ScalarValue::Int(_))
            | (ScalarSort::Bool, ScalarValue::Bool(_))
            | (ScalarSort::String, ScalarValue::String(_))
            | (ScalarSort::Reference(_), ScalarValue::Null)
    ) || matches!(
        (&constraint.sort, &constraint.value),
        (ScalarSort::BitVec(bits), ScalarValue::BitVec { bits: value_bits, .. }) if bits == value_bits
    )
}

fn contradictions(left: &Constraint, right: &Constraint) -> bool {
    match (&left.value, &right.value) {
        (ScalarValue::Int(left_value), ScalarValue::Int(right_value)) => {
            numeric_contradiction(left.op, *left_value, right.op, *right_value)
        }
        (ScalarValue::Bool(left_value), ScalarValue::Bool(right_value)) => {
            bool_constraint_value(left.op, *left_value)
                .zip(bool_constraint_value(right.op, *right_value))
                .is_some_and(|(left, right)| left != right)
        }
        (ScalarValue::String(left_value), ScalarValue::String(right_value)) => {
            match (left.op, right.op) {
                (ConstraintOp::Eq, ConstraintOp::Eq) => left_value != right_value,
                (ConstraintOp::Eq, ConstraintOp::Ne) | (ConstraintOp::Ne, ConstraintOp::Eq) => {
                    left_value == right_value
                }
                _ => false,
            }
        }
        (ScalarValue::Null, ScalarValue::Null) => matches!(
            (left.op, right.op),
            (ConstraintOp::Eq, ConstraintOp::Ne) | (ConstraintOp::Ne, ConstraintOp::Eq)
        ),
        (
            ScalarValue::BitVec {
                value: left_value, ..
            },
            ScalarValue::BitVec {
                value: right_value, ..
            },
        ) => bit_vector_contradiction(left.op, *left_value, right.op, *right_value),
        _ => false,
    }
}

fn bit_vector_contradiction(
    left_op: ConstraintOp,
    left: u128,
    right_op: ConstraintOp,
    right: u128,
) -> bool {
    match (left_op, right_op) {
        (ConstraintOp::Eq, ConstraintOp::Eq) => left != right,
        (ConstraintOp::Eq, ConstraintOp::Ne) | (ConstraintOp::Ne, ConstraintOp::Eq) => {
            left == right
        }
        // Ordering on bit-vectors is intentionally left to the external SMT
        // solver. The cheap solver has no signedness metadata and therefore
        // must not manufacture an UNSAT proof from an integer reinterpretation.
        _ => false,
    }
}

fn numeric_contradiction(
    left_op: ConstraintOp,
    left: i128,
    right_op: ConstraintOp,
    right: i128,
) -> bool {
    if left_op == ConstraintOp::Eq && right_op == ConstraintOp::Eq {
        return left != right;
    }
    if matches!(
        (left_op, right_op),
        (ConstraintOp::Eq, ConstraintOp::Ne) | (ConstraintOp::Ne, ConstraintOp::Eq)
    ) {
        return left == right;
    }
    let (lower, upper) = bounds_from_pair(left_op, left, right_op, right);
    lower.zip(upper).is_some_and(|(low, high)| low > high)
        || (left_op == ConstraintOp::Eq && !satisfies(left, right_op, right))
        || (right_op == ConstraintOp::Eq && !satisfies(right, left_op, left))
}

fn bounds_from_pair(
    left_op: ConstraintOp,
    left: i128,
    right_op: ConstraintOp,
    right: i128,
) -> (Option<i128>, Option<i128>) {
    let mut lower = None;
    let mut upper = None;
    for (op, value) in [(left_op, left), (right_op, right)] {
        match op {
            ConstraintOp::Gt => {
                lower = Some(lower.map_or(value.saturating_add(1), |old: i128| {
                    old.max(value.saturating_add(1))
                }));
            }
            ConstraintOp::Ge => {
                lower = Some(lower.map_or(value, |old: i128| old.max(value)));
            }
            ConstraintOp::Lt => {
                upper = Some(upper.map_or(value.saturating_sub(1), |old: i128| {
                    old.min(value.saturating_sub(1))
                }));
            }
            ConstraintOp::Le => {
                upper = Some(upper.map_or(value, |old: i128| old.min(value)));
            }
            ConstraintOp::Eq => {
                lower = Some(lower.map_or(value, |old: i128| old.max(value)));
                upper = Some(upper.map_or(value, |old: i128| old.min(value)));
            }
            ConstraintOp::Ne => {}
        }
    }
    (lower, upper)
}

fn satisfies(value: i128, op: ConstraintOp, right: i128) -> bool {
    match op {
        ConstraintOp::Eq => value == right,
        ConstraintOp::Ne => value != right,
        ConstraintOp::Lt => value < right,
        ConstraintOp::Le => value <= right,
        ConstraintOp::Gt => value > right,
        ConstraintOp::Ge => value >= right,
    }
}

fn bool_constraint_value(op: ConstraintOp, value: bool) -> Option<bool> {
    match op {
        ConstraintOp::Eq => Some(value),
        ConstraintOp::Ne => Some(!value),
        _ => None,
    }
}

fn render_constraint(constraint: &Constraint) -> Result<String, String> {
    let variable = smt_ident(&constraint.variable);
    let value = smt_value(&constraint.value, constraint.sort)?;
    let expression = match (constraint.sort, constraint.op) {
        (_, ConstraintOp::Eq) => format!("(= {variable} {value})"),
        (_, ConstraintOp::Ne) => format!("(not (= {variable} {value}))"),
        (ScalarSort::Int, ConstraintOp::Lt) => format!("(< {variable} {value})"),
        (ScalarSort::Int, ConstraintOp::Le) => format!("(<= {variable} {value})"),
        (ScalarSort::Int, ConstraintOp::Gt) => format!("(> {variable} {value})"),
        (ScalarSort::Int, ConstraintOp::Ge) => format!("(>= {variable} {value})"),
        (ScalarSort::BitVec(_), ConstraintOp::Lt) => format!("(bvult {variable} {value})"),
        (ScalarSort::BitVec(_), ConstraintOp::Le) => format!("(bvule {variable} {value})"),
        (ScalarSort::BitVec(_), ConstraintOp::Gt) => format!("(bvugt {variable} {value})"),
        (ScalarSort::BitVec(_), ConstraintOp::Ge) => format!("(bvuge {variable} {value})"),
        (ScalarSort::Bool | ScalarSort::String | ScalarSort::Reference(_), _) => {
            return Err(format!(
                "ordered comparison is unsupported for {:?}",
                constraint.sort
            ));
        }
    };
    Ok(expression)
}

fn smt_sort(sort: ScalarSort) -> String {
    match sort {
        ScalarSort::Int => "Int".into(),
        ScalarSort::Bool => "Bool".into(),
        ScalarSort::String => "String".into(),
        ScalarSort::BitVec(bits) | ScalarSort::Reference(bits) => format!("(_ BitVec {bits})"),
    }
}

fn smt_value(value: &ScalarValue, sort: ScalarSort) -> Result<String, String> {
    match (value, sort) {
        (ScalarValue::Int(value), ScalarSort::Int) => Ok(value.to_string()),
        (ScalarValue::Bool(value), ScalarSort::Bool) => Ok(value.to_string()),
        (ScalarValue::String(value), ScalarSort::String) => Ok(smt_string(value)),
        (ScalarValue::Null, ScalarSort::Reference(bits)) => Ok(format!("(_ bv0 {bits})")),
        (ScalarValue::BitVec { value, bits }, ScalarSort::BitVec(sort_bits))
            if *bits == sort_bits =>
        {
            Ok(format!("(_ bv{value} {bits})"))
        }
        _ => Err("sort/value mismatch".into()),
    }
}

fn smt_string(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn smt_ident(value: &str) -> String {
    let escaped = value.replace(['\\', '|'], "_");
    format!("|{escaped}|")
}

fn sanitize_variable(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty()
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || "(){};,".contains(ch))
    {
        return None;
    }
    Some(value.to_owned())
}

fn truncate_text(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contradictory_equalities_are_unsat() {
        let result = cheap_feasibility(&[
            Constraint::integer("x", ConstraintOp::Eq, 1),
            Constraint::integer("x", ConstraintOp::Eq, 2),
        ]);
        assert_eq!(result.status, SolverStatus::Unsat);
    }

    #[test]
    fn cheap_solver_never_reports_sat() {
        let result = cheap_feasibility(&[Constraint::integer("x", ConstraintOp::Gt, 1)]);
        assert_eq!(result.status, SolverStatus::Unknown);
    }

    #[test]
    fn renders_int_bool_bitvec_and_null() {
        let query = render_smt2(
            &[
                Constraint::integer("x", ConstraintOp::Ge, 0),
                Constraint::boolean("ok", true),
                Constraint::bit_vector("flags", 8, ConstraintOp::Eq, 3),
                Constraint::null("ptr", 64, false),
            ],
            true,
        )
        .expect("query");
        assert!(query.contains("(_ BitVec 8)"));
        assert!(query.contains("(_ BitVec 64)"));
        assert!(query.contains("(get-model)"));
    }

    #[test]
    fn branch_false_path_inverts_operator() {
        let constraint = constraint_from_branch_hint("if x < 10", false).expect("constraint");
        assert_eq!(constraint.op, ConstraintOp::Ge);
    }

    #[test]
    fn explicit_unsigned_branch_literal_uses_bit_vector_sort() {
        let constraint = constraint_from_branch_hint("if flags < 4u8", true).expect("constraint");
        assert_eq!(constraint.sort, ScalarSort::BitVec(8));
        assert_eq!(constraint.op, ConstraintOp::Lt);
        assert_eq!(constraint.value, ScalarValue::BitVec { value: 4, bits: 8 });
    }

    #[test]
    fn out_of_range_unsigned_branch_literal_is_rejected() {
        assert!(constraint_from_branch_hint("if flags < 300u8", true).is_none());
    }

    #[test]
    fn explicit_signed_branch_literal_remains_integer() {
        let constraint = constraint_from_branch_hint("if x >= -2i16", true).expect("constraint");
        assert_eq!(constraint.sort, ScalarSort::Int);
        assert_eq!(constraint.value, ScalarValue::Int(-2));
    }

    #[test]
    fn compound_branch_is_not_guessed() {
        assert!(constraint_from_branch_hint("if x > 0 && y < 2", true).is_none());
    }
    #[test]
    fn parses_model_assignments_without_inventing_missing_values() {
        let model = "(model (define-fun |x| () Int 7) (define-fun |ok| () Bool true))";
        let parsed = parse_model(model).expect("model");
        assert_eq!(parsed.assignments.len(), 2);
        assert!(
            parsed
                .assignments
                .iter()
                .any(|value| value.variable == "x" && value.value == "7")
        );
        assert!(
            parsed
                .assignments
                .iter()
                .any(|value| value.variable == "ok" && value.value == "true")
        );
        assert!(
            !parsed
                .assignments
                .iter()
                .any(|value| value.variable == "missing")
        );
    }

    #[test]
    fn rejects_unbalanced_solver_model() {
        assert!(parse_model("(model (define-fun x () Int 1)").is_err());
    }

    #[test]
    fn bit_vector_ordering_uses_bit_vector_operators() {
        let query = render_smt2(
            &[Constraint::bit_vector("flags", 8, ConstraintOp::Lt, 4)],
            false,
        )
        .expect("query");
        assert!(query.contains("(bvult |flags| (_ bv4 8))"));
    }

    #[test]
    fn cheap_bit_vector_ordering_never_uses_integer_reinterpretation() {
        let result = cheap_feasibility(&[
            Constraint::bit_vector("x", 128, ConstraintOp::Gt, u128::MAX - 1),
            Constraint::bit_vector("x", 128, ConstraintOp::Lt, 1),
        ]);
        assert_eq!(result.status, SolverStatus::Unknown);
    }

    #[test]
    fn validates_only_declared_typed_model_assignments() {
        let constraints = [
            Constraint::integer("x", ConstraintOp::Eq, 7),
            Constraint::boolean("ok", true),
            Constraint::bit_vector("flags", 8, ConstraintOp::Eq, 3),
            Constraint::null("ptr", 64, false),
        ];
        let parsed = parse_model(
            "(model (define-fun |x| () Int 7) (define-fun |ok| () Bool true) (define-fun |flags| () (_ BitVec 8) (_ bv3 8)) (define-fun |ptr| () (_ BitVec 64) (_ bv1 64)))",
        )
        .expect("model");
        validate_model(&constraints, &parsed).expect("validated model");
    }

    #[test]
    fn rejects_model_assignment_for_undeclared_variable() {
        let constraints = [Constraint::integer("x", ConstraintOp::Eq, 7)];
        let parsed = parse_model("(model (define-fun |x| () Int 7) (define-fun |extra| () Int 1))")
            .expect("model");
        assert!(validate_model(&constraints, &parsed).is_err());
    }

    #[test]
    fn rejects_well_typed_model_that_violates_integer_constraint() {
        let constraints = [Constraint::integer("x", ConstraintOp::Gt, 10)];
        let parsed = parse_model("(model (define-fun |x| () Int 7))").expect("model");
        assert!(validate_model(&constraints, &parsed).is_err());
    }

    #[test]
    fn rejects_well_typed_model_that_violates_bit_vector_constraint() {
        let constraints = [Constraint::bit_vector("flags", 8, ConstraintOp::Eq, 3)];
        let parsed =
            parse_model("(model (define-fun |flags| () (_ BitVec 8) (_ bv4 8)))").expect("model");
        assert!(validate_model(&constraints, &parsed).is_err());
    }

    #[test]
    fn rejects_reference_model_that_violates_non_null_constraint() {
        let constraints = [Constraint::null("ptr", 64, false)];
        let parsed =
            parse_model("(model (define-fun |ptr| () (_ BitVec 64) (_ bv0 64)))").expect("model");
        assert!(validate_model(&constraints, &parsed).is_err());
    }

    #[test]
    fn rejects_empty_model_for_constrained_query() {
        let constraints = [Constraint::integer("x", ConstraintOp::Eq, 7)];
        let parsed = parse_model("(model)").expect("model");
        assert!(validate_model(&constraints, &parsed).is_err());
    }
}
