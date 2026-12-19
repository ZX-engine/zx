//! Proof/fuzz backend orchestration.
//!
//! Backend discovery is safe. Execution is never implicit: callers must opt in
//! explicitly, provide a concrete executable/argument vector, and accept a
//! bounded timeout/output budget. ZX never promotes a result to `Proven` or
//! `Counterexample` without both backend evidence and a persisted artifact.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::{Mutex, OnceLock, PoisonError},
    thread,
    time::{Duration, Instant},
};

use zx_process::ManagedChild;

const MAX_EVIDENCE_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
/// Hard retention ceiling for each proof subprocess output stream.
pub const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum caller-selected execution timeout (one hour).
pub const MAX_EXECUTION_TIMEOUT: Duration = Duration::from_hours(1);
const MAX_REQUEST_ENTRIES: usize = 256;
const MAX_REQUEST_TEXT_BYTES: usize = 64 * 1024;
const BACKEND_DISCOVERY_CACHE_TTL: Duration = Duration::from_mins(5);
/// Cached backend discovery result: when it was discovered, and the statuses.
type BackendDiscoveryCache = Option<(Instant, Vec<BackendStatus>)>;
static BACKEND_DISCOVERY_CACHE: OnceLock<Mutex<BackendDiscoveryCache>> = OnceLock::new();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProofBackend {
    Kani,
    Miri,
    AddressSanitizer,
    UndefinedBehaviorSanitizer,
    ThreadSanitizer,
    CargoFuzz,
    AflPlusPlus,
    Loom,
    Cbmc,
    Klee,
    Z3,
    Cvc5,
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackendStatus {
    pub backend: ProofBackend,
    pub available: bool,
    pub executable: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProofPlan {
    pub backend: ProofBackend,
    pub scope: String,
    pub explicit_opt_in_required: bool,
    pub assumptions: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestedEvidence {
    Reproduced,
    Counterexample,
    Proven,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionStatus {
    Denied,
    Unavailable,
    Completed,
    TimedOut,
    ToolFailed,
    MalformedEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactKind {
    Reproduction,
    Counterexample,
    Proof,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProofArtifact {
    pub kind: ArtifactKind,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub content_hash: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProofExecutionRequest {
    pub backend: ProofBackend,
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub current_dir: PathBuf,
    pub explicit_opt_in: bool,
    pub requested_evidence: RequestedEvidence,
    pub artifact_path: Option<PathBuf>,
    pub input_artifact: Option<PathBuf>,
    pub assumptions: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

impl ProofExecutionRequest {
    #[must_use]
    pub fn bounded(
        backend: ProofBackend,
        executable: impl Into<PathBuf>,
        current_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            backend,
            executable: executable.into(),
            args: Vec::new(),
            current_dir: current_dir.into(),
            explicit_opt_in: false,
            requested_evidence: RequestedEvidence::Reproduced,
            artifact_path: None,
            input_artifact: None,
            assumptions: Vec::new(),
            environment: BTreeMap::new(),
            timeout: Duration::from_secs(30),
            max_stdout_bytes: 256 * 1024,
            max_stderr_bytes: 256 * 1024,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProofExecutionResult {
    pub backend: ProofBackend,
    /// Canonical absolute executable selected for this execution, if launched.
    pub executed_executable: Option<PathBuf>,
    pub tool_version: Option<String>,
    pub status: ExecutionStatus,
    pub exit_code: Option<i32>,
    pub elapsed: Duration,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub artifact: Option<ProofArtifact>,
    pub achieved_tier: Option<ProofTier>,
    pub assumptions: Vec<String>,
    pub limitation: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ArtifactSnapshot {
    Missing,
    Present {
        size_bytes: u64,
        content_hash: String,
    },
    Unusable,
}

#[derive(Debug)]
struct CapturedOutput {
    bytes: Vec<u8>,
    truncated: bool,
}

#[must_use]
pub fn discover() -> Vec<BackendStatus> {
    let cache = BACKEND_DISCOVERY_CACHE.get_or_init(|| Mutex::new(None));
    let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((created_at, statuses)) = cache.as_ref()
        && created_at.elapsed() < BACKEND_DISCOVERY_CACHE_TTL
    {
        return statuses.clone();
    }

    // Clang is one installed compiler, not three separate executables. Probe
    // it once and expose the same availability observation for its sanitizer
    // integrations; actual sanitizer support is verified at execution time.
    let clang = probe(ProofBackend::AddressSanitizer, "clang", &["--version"]);
    let clang_available = clang.available;
    let clang_executable = clang.executable.clone();
    let statuses = vec![
        probe(ProofBackend::Kani, "cargo", &["kani", "--version"]),
        probe(ProofBackend::Miri, "cargo", &["miri", "--version"]),
        clang,
        BackendStatus {
            backend: ProofBackend::UndefinedBehaviorSanitizer,
            available: clang_available,
            executable: clang_executable.clone(),
        },
        BackendStatus {
            backend: ProofBackend::ThreadSanitizer,
            available: clang_available,
            executable: clang_executable,
        },
        probe(ProofBackend::CargoFuzz, "cargo", &["fuzz", "--version"]),
        probe(ProofBackend::AflPlusPlus, "afl-fuzz", &["-h"]),
        probe(ProofBackend::Cbmc, "cbmc", &["--version"]),
        probe(ProofBackend::Klee, "klee", &["--version"]),
        probe(ProofBackend::Z3, "z3", &["--version"]),
        probe(ProofBackend::Cvc5, "cvc5", &["--version"]),
        BackendStatus {
            backend: ProofBackend::Loom,
            available: false,
            executable: None,
        },
    ];
    *cache = Some((Instant::now(), statuses.clone()));
    statuses
}

#[must_use]
pub fn plan_for_rust(scope: impl Into<String>) -> Vec<ProofPlan> {
    let scope = scope.into();
    vec![
        ProofPlan {
            backend: ProofBackend::Kani,
            scope: scope.clone(),
            explicit_opt_in_required: true,
            assumptions: vec!["bounded model-checking scope must be recorded".into()],
        },
        ProofPlan {
            backend: ProofBackend::Miri,
            scope: scope.clone(),
            explicit_opt_in_required: true,
            assumptions: vec!["dynamic execution covers only explored executions".into()],
        },
        ProofPlan {
            backend: ProofBackend::CargoFuzz,
            scope,
            explicit_opt_in_required: true,
            assumptions: vec!["fuzzing is evidence, not a proof of absence".into()],
        },
    ]
}

#[must_use]
pub const fn backend_supports_evidence(
    backend: ProofBackend,
    requested: RequestedEvidence,
) -> bool {
    match requested {
        RequestedEvidence::Reproduced => matches!(
            backend,
            ProofBackend::Miri
                | ProofBackend::AddressSanitizer
                | ProofBackend::UndefinedBehaviorSanitizer
                | ProofBackend::ThreadSanitizer
                | ProofBackend::CargoFuzz
                | ProofBackend::AflPlusPlus
                | ProofBackend::Loom
        ),
        RequestedEvidence::Counterexample => matches!(
            backend,
            ProofBackend::Kani
                | ProofBackend::Miri
                | ProofBackend::AddressSanitizer
                | ProofBackend::UndefinedBehaviorSanitizer
                | ProofBackend::ThreadSanitizer
                | ProofBackend::CargoFuzz
                | ProofBackend::AflPlusPlus
                | ProofBackend::Loom
                | ProofBackend::Cbmc
                | ProofBackend::Klee
        ),
        RequestedEvidence::Proven => matches!(backend, ProofBackend::Kani | ProofBackend::Cbmc),
    }
}

/// Executes one explicitly opted-in proof/reproduction command.
///
/// The runner never invokes a shell. It clears the inherited environment and
/// restores only the caller-provided allowlist. Output is drained concurrently
/// and retained only up to the configured byte caps. Timeout terminates the
/// child process group/tree where the host API permits it.
///
/// # Errors
///
/// Returns an I/O error when process creation, process observation, output
/// capture, or evidence artifact inspection fails for reasons other than a
/// missing backend executable. A missing executable is reported as
/// [`ExecutionStatus::Unavailable`].
pub fn execute(request: &ProofExecutionRequest) -> io::Result<ProofExecutionResult> {
    let started = Instant::now();
    if !request.explicit_opt_in {
        return Ok(base_result(
            request,
            ExecutionStatus::Denied,
            started.elapsed(),
            "proof execution requires explicit opt-in",
        ));
    }

    if !backend_supports_evidence(request.backend, request.requested_evidence) {
        return Ok(base_result(
            request,
            ExecutionStatus::MalformedEvidence,
            started.elapsed(),
            "requested evidence tier is unsupported by this backend",
        ));
    }

    if let Err(reason) = validate_execution_request(request) {
        return Ok(base_result(
            request,
            ExecutionStatus::Denied,
            started.elapsed(),
            reason,
        ));
    }

    let executable = match request.executable.canonicalize() {
        Ok(path) if path.is_file() => path,
        Ok(_) => {
            return Ok(base_result(
                request,
                ExecutionStatus::Denied,
                started.elapsed(),
                "proof executable must be a regular file",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(base_result(
                request,
                ExecutionStatus::Unavailable,
                started.elapsed(),
                "proof backend executable is unavailable",
            ));
        }
        Err(error) => return Err(error),
    };
    let mut normalized = request.clone();
    normalized.executable = executable;
    if let Err(reason) = validate_execution_request(&normalized) {
        return Ok(base_result(
            request,
            ExecutionStatus::Denied,
            started.elapsed(),
            reason,
        ));
    }
    execute_prepared(&normalized, started)
}

fn execute_prepared(
    request: &ProofExecutionRequest,
    started: Instant,
) -> io::Result<ProofExecutionResult> {
    if started.elapsed() >= request.timeout {
        return Ok(base_result(
            request,
            ExecutionStatus::TimedOut,
            started.elapsed(),
            "execution budget expired before backend launch",
        ));
    }
    let tool_version =
        probe_tool_version(request, request.timeout.saturating_sub(started.elapsed()));
    let artifact_before = snapshot_artifact(request)?;
    if started.elapsed() >= request.timeout {
        return Ok(base_result(
            request,
            ExecutionStatus::TimedOut,
            started.elapsed(),
            "execution budget expired during preparation/version probing",
        ));
    }
    let mut command = Command::new(&request.executable);
    command
        .args(&request.args)
        .current_dir(&request.current_dir)
        .env_clear()
        .envs(&request.environment)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match ManagedChild::spawn(&mut command) {
        Ok(child) => child,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(base_result(
                request,
                ExecutionStatus::Unavailable,
                started.elapsed(),
                "proof backend executable is unavailable",
            ));
        }
        Err(error) => return Err(error),
    };

    let stdout_reader = child
        .stdout
        .take()
        .map(|stream| spawn_capture(stream, request.max_stdout_bytes));
    let stderr_reader = child
        .stderr
        .take()
        .map(|stream| spawn_capture(stream, request.max_stderr_bytes));

    let outcome = wait_bounded(
        &mut child,
        request.timeout.saturating_sub(started.elapsed()),
    );
    if outcome.is_err() {
        child.stop_tree();
    }
    // Join both readers on every observation/output error path, after stopping
    // the tree, so an inherited pipe cannot leave a detached blocking reader.
    let stdout = join_capture(stdout_reader);
    let stderr = join_capture(stderr_reader);
    let (status, exit_status, limitation) = outcome?;
    let stdout = stdout?;
    let stderr = stderr?;
    let artifact = inspect_fresh_artifact(request, &artifact_before)?;
    let achieved_tier = classify_evidence(
        request,
        status,
        exit_status.as_ref(),
        &stdout.bytes,
        &stderr.bytes,
        artifact.as_ref(),
    );

    let normalized_status = match (status, achieved_tier) {
        (ExecutionStatus::Completed, Some(_)) => ExecutionStatus::Completed,
        (ExecutionStatus::Completed, None)
            if request.requested_evidence != RequestedEvidence::Reproduced =>
        {
            ExecutionStatus::MalformedEvidence
        }
        _ => status,
    };

    Ok(ProofExecutionResult {
        backend: request.backend,
        executed_executable: Some(request.executable.clone()),
        tool_version,
        status: normalized_status,
        exit_code: exit_status.and_then(|value| value.code()),
        elapsed: started.elapsed(),
        stdout: stdout.bytes,
        stderr: stderr.bytes,
        stdout_truncated: stdout.truncated,
        stderr_truncated: stderr.truncated,
        artifact,
        achieved_tier,
        assumptions: request.assumptions.clone(),
        limitation,
    })
}

fn validate_execution_request(request: &ProofExecutionRequest) -> Result<(), &'static str> {
    if !request.executable.is_absolute() {
        return Err(
            "proof executable must be an explicit absolute path; PATH/cwd lookup is disabled",
        );
    }
    #[cfg(windows)]
    if !request
        .executable
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
    {
        return Err(
            "Windows proof execution requires an .exe; implicit batch-shell execution is disabled",
        );
    }
    if request.timeout.is_zero() || request.timeout > MAX_EXECUTION_TIMEOUT {
        return Err("proof timeout must be greater than zero and no more than one hour");
    }
    if request.max_stdout_bytes > MAX_CAPTURE_BYTES || request.max_stderr_bytes > MAX_CAPTURE_BYTES
    {
        return Err("proof output retention exceeds the 4 MiB per-stream ceiling");
    }
    if request.args.len() > MAX_REQUEST_ENTRIES
        || request.environment.len() > MAX_REQUEST_ENTRIES
        || request.assumptions.len() > MAX_REQUEST_ENTRIES
    {
        return Err("proof request has too many arguments, environment entries or assumptions");
    }
    let mut total = 0_usize;
    for value in request.args.iter().chain(request.assumptions.iter()).chain(
        request
            .environment
            .iter()
            .flat_map(|(key, value)| [key, value]),
    ) {
        if value.contains('\0') {
            return Err("proof request text must not contain NUL bytes");
        }
        total = total
            .checked_add(value.len())
            .ok_or("proof request text length overflow")?;
        if total > MAX_REQUEST_TEXT_BYTES {
            return Err("proof request text exceeds the 64 KiB ceiling");
        }
    }
    Ok(())
}

fn probe_tool_version(request: &ProofExecutionRequest, remaining: Duration) -> Option<String> {
    if remaining.is_zero() {
        return None;
    }
    let started = Instant::now();
    let args: &[&str] = match request.backend {
        ProofBackend::Kani => &["kani", "--version"],
        ProofBackend::Miri => &["miri", "--version"],
        ProofBackend::CargoFuzz => &["fuzz", "--version"],
        ProofBackend::AflPlusPlus => &["-h"],
        ProofBackend::Cbmc | ProofBackend::Klee | ProofBackend::Z3 | ProofBackend::Cvc5 => {
            &["--version"]
        }
        ProofBackend::AddressSanitizer
        | ProofBackend::UndefinedBehaviorSanitizer
        | ProofBackend::ThreadSanitizer
        | ProofBackend::Loom => return None,
    };

    let mut command = Command::new(&request.executable);
    command
        .args(args)
        .current_dir(&request.current_dir)
        .env_clear()
        .envs(&request.environment)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = ManagedChild::spawn(&mut command).ok()?;
    let stdout_reader = child
        .stdout
        .take()
        .map(|stream| spawn_capture(stream, 16 * 1024));
    let stderr_reader = child
        .stderr
        .take()
        .map(|stream| spawn_capture(stream, 16 * 1024));
    let outcome = wait_bounded(
        &mut child,
        remaining
            .min(Duration::from_secs(3))
            .saturating_sub(started.elapsed()),
    );
    if outcome.is_err() {
        child.stop_tree();
    }
    let stdout = join_capture(stdout_reader);
    let stderr = join_capture(stderr_reader);
    let (status, _, _) = outcome.ok()?;
    let stdout = stdout.ok()?;
    let stderr = stderr.ok()?;
    if status != ExecutionStatus::Completed {
        return None;
    }
    let text = if stdout.bytes.is_empty() {
        String::from_utf8_lossy(&stderr.bytes)
    } else {
        String::from_utf8_lossy(&stdout.bytes)
    };
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
}

fn wait_bounded(
    child: &mut ManagedChild,
    timeout: Duration,
) -> io::Result<(ExecutionStatus, Option<ExitStatus>, Option<String>)> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok((
                if status.success() {
                    ExecutionStatus::Completed
                } else {
                    ExecutionStatus::ToolFailed
                },
                Some(status),
                child.stop_tree(),
            ));
        }
        if started.elapsed() >= timeout {
            let limitation = child.stop_tree();
            let status = child.wait().ok();
            return Ok((ExecutionStatus::TimedOut, status, limitation));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn spawn_capture<R>(mut reader: R, cap: usize) -> thread::JoinHandle<io::Result<CapturedOutput>>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut bytes = Vec::with_capacity(cap.min(16 * 1024));
        let mut truncated = false;
        let mut buffer = [0_u8; 8192];
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            let remaining = cap.saturating_sub(bytes.len());
            let keep = remaining.min(read);
            bytes.extend_from_slice(&buffer[..keep]);
            truncated |= keep < read;
        }
        Ok(CapturedOutput { bytes, truncated })
    })
}

fn join_capture(
    handle: Option<thread::JoinHandle<io::Result<CapturedOutput>>>,
) -> io::Result<CapturedOutput> {
    match handle {
        Some(handle) => handle
            .join()
            .map_err(|_| io::Error::other("proof output reader thread panicked"))?,
        None => Ok(CapturedOutput {
            bytes: Vec::new(),
            truncated: false,
        }),
    }
}

/// Persists a bounded, reproducible proof execution record under
/// `<workspace>/.zx/proofs/<run-id>/`.
///
/// `run_id` is reduced to a single safe path component. The record captures
/// the normalized executable/arguments, assumptions, input reference, bounded
/// stdout/stderr, outcome, and a copy of any validated evidence artifact.
///
/// # Errors
///
/// Returns an I/O error when the proof directory, bounded output record,
/// request/result metadata, or evidence artifact copy cannot be persisted.
pub fn persist_execution_record(
    workspace_root: &Path,
    run_id: &str,
    request: &ProofExecutionRequest,
    result: &ProofExecutionResult,
) -> io::Result<PathBuf> {
    let run_id = safe_component(run_id);
    let proofs_root = workspace_root.join(".zx").join("proofs");
    fs::create_dir_all(&proofs_root)?;
    let proof_dir = proofs_root.join(run_id);
    fs::create_dir(&proof_dir).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "proof run id already exists; persisted proof records are immutable",
            )
        } else {
            error
        }
    })?;

    let stdout_path = proof_dir.join("stdout.bin");
    let stderr_path = proof_dir.join("stderr.bin");
    fs::write(&stdout_path, &result.stdout)?;
    fs::write(&stderr_path, &result.stderr)?;

    let copied_artifact = if let Some(artifact) = result.artifact.as_ref() {
        let extension = artifact
            .path
            .extension()
            .and_then(|value| value.to_str())
            .filter(|value| !value.is_empty());
        let filename = extension.map_or_else(
            || "evidence.artifact".to_owned(),
            |value| format!("evidence.{value}"),
        );
        let destination = proof_dir.join(filename);
        copy_verified_artifact(artifact, &destination)?;
        Some(destination)
    } else {
        None
    };

    let request_text = render_request_record(request);
    let result_text = render_result_record(result, copied_artifact.as_deref());
    fs::write(proof_dir.join("request.txt"), request_text)?;
    fs::write(proof_dir.join("result.txt"), result_text)?;

    Ok(proof_dir)
}

fn copy_verified_artifact(artifact: &ProofArtifact, destination: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(&artifact.path)?;
    if !metadata.file_type().is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_EVIDENCE_ARTIFACT_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proof artifact is no longer a bounded regular file",
        ));
    }

    let mut source = fs::File::open(&artifact.path)?;
    let mut target = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    let mut total = 0_u64;
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > MAX_EVIDENCE_ARTIFACT_BYTES {
            drop(target);
            let _ = fs::remove_file(destination);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proof artifact exceeds bounded evidence size while being persisted",
            ));
        }
        hasher.update(&buffer[..read]);
        target.write_all(&buffer[..read])?;
    }
    target.sync_all()?;
    let copied_hash = hasher.finalize().to_hex().to_string();
    if total != artifact.size_bytes || copied_hash != artifact.content_hash {
        drop(target);
        let _ = fs::remove_file(destination);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proof artifact changed after evidence classification",
        ));
    }
    Ok(())
}

fn safe_component(value: &str) -> String {
    let mut output = String::with_capacity(value.len().min(96));
    for character in value.chars().take(96) {
        if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.') {
            output.push(character);
        } else {
            output.push('_');
        }
    }
    if output.is_empty() || output == "." || output == ".." {
        "run".into()
    } else {
        output
    }
}

fn render_request_record(request: &ProofExecutionRequest) -> String {
    let mut output = String::new();
    writeln!(output, "backend={:?}", request.backend).expect("writing to String cannot fail");
    writeln!(output, "executable={}", request.executable.display())
        .expect("writing to String cannot fail");
    writeln!(output, "current_dir={}", request.current_dir.display())
        .expect("writing to String cannot fail");
    writeln!(
        output,
        "requested_evidence={:?}",
        request.requested_evidence
    )
    .expect("writing to String cannot fail");
    writeln!(output, "timeout_ms={}", request.timeout.as_millis())
        .expect("writing to String cannot fail");
    writeln!(output, "max_stdout_bytes={}", request.max_stdout_bytes)
        .expect("writing to String cannot fail");
    writeln!(output, "max_stderr_bytes={}", request.max_stderr_bytes)
        .expect("writing to String cannot fail");
    writeln!(output, "explicit_opt_in={}", request.explicit_opt_in)
        .expect("writing to String cannot fail");
    if let Some(input) = request.input_artifact.as_ref() {
        writeln!(output, "input_artifact={}", input.display())
            .expect("writing to String cannot fail");
    }
    if let Some(artifact) = request.artifact_path.as_ref() {
        writeln!(output, "expected_artifact={}", artifact.display())
            .expect("writing to String cannot fail");
    }
    for (index, argument) in request.args.iter().enumerate() {
        writeln!(output, "arg[{index}]={}", escape_record_value(argument))
            .expect("writing to String cannot fail");
    }
    for assumption in &request.assumptions {
        writeln!(output, "assumption={}", escape_record_value(assumption))
            .expect("writing to String cannot fail");
    }
    for (key, value) in &request.environment {
        writeln!(
            output,
            "env.{}={}",
            escape_record_value(key),
            escape_record_value(value)
        )
        .expect("writing to String cannot fail");
    }
    output
}

fn render_result_record(result: &ProofExecutionResult, copied_artifact: Option<&Path>) -> String {
    let mut output = String::new();
    writeln!(output, "backend={:?}", result.backend).expect("writing to String cannot fail");
    if let Some(executable) = result.executed_executable.as_ref() {
        writeln!(
            output,
            "executed_executable={}",
            escape_record_value(&executable.to_string_lossy())
        )
        .expect("writing to String cannot fail");
    }
    if let Some(version) = result.tool_version.as_ref() {
        writeln!(output, "tool_version={}", escape_record_value(version))
            .expect("writing to String cannot fail");
    }
    writeln!(output, "status={:?}", result.status).expect("writing to String cannot fail");
    writeln!(output, "elapsed_ms={}", result.elapsed.as_millis())
        .expect("writing to String cannot fail");
    writeln!(output, "stdout_truncated={}", result.stdout_truncated)
        .expect("writing to String cannot fail");
    writeln!(output, "stderr_truncated={}", result.stderr_truncated)
        .expect("writing to String cannot fail");
    if let Some(code) = result.exit_code {
        writeln!(output, "exit_code={code}").expect("writing to String cannot fail");
    }
    if let Some(tier) = result.achieved_tier {
        writeln!(output, "achieved_tier={tier:?}").expect("writing to String cannot fail");
    }
    if let Some(artifact) = result.artifact.as_ref() {
        writeln!(output, "artifact_kind={:?}", artifact.kind)
            .expect("writing to String cannot fail");
        writeln!(output, "artifact_size_bytes={}", artifact.size_bytes)
            .expect("writing to String cannot fail");
        writeln!(output, "artifact_content_hash={}", artifact.content_hash)
            .expect("writing to String cannot fail");
    }
    if let Some(path) = copied_artifact {
        writeln!(output, "artifact_copy={}", path.display())
            .expect("writing to String cannot fail");
    }
    if let Some(limitation) = result.limitation.as_ref() {
        writeln!(output, "limitation={}", escape_record_value(limitation))
            .expect("writing to String cannot fail");
    }
    output.push_str(
        "reproduce=execute request.txt executable and args in recorded current_dir with explicit opt-in\n",
    );
    output
}

fn escape_record_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn snapshot_artifact(request: &ProofExecutionRequest) -> io::Result<ArtifactSnapshot> {
    let Some(path) = request.artifact_path.as_ref() else {
        return Ok(ArtifactSnapshot::Missing);
    };
    artifact_snapshot(path)
}

fn artifact_snapshot(path: &Path) -> io::Result<ArtifactSnapshot> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ArtifactSnapshot::Missing);
        }
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_EVIDENCE_ARTIFACT_BYTES
    {
        return Ok(ArtifactSnapshot::Unusable);
    }
    let mut file = fs::File::open(path)?;
    let content_hash = hash_reader_bounded(&mut file, metadata.len())?;
    Ok(ArtifactSnapshot::Present {
        size_bytes: metadata.len(),
        content_hash,
    })
}

fn inspect_fresh_artifact(
    request: &ProofExecutionRequest,
    before: &ArtifactSnapshot,
) -> io::Result<Option<ProofArtifact>> {
    let Some(path) = request.artifact_path.as_ref() else {
        return Ok(None);
    };
    let after = artifact_snapshot(path)?;
    let ArtifactSnapshot::Present {
        size_bytes,
        content_hash,
    } = after
    else {
        return Ok(None);
    };
    let changed_in_this_run = match before {
        ArtifactSnapshot::Missing | ArtifactSnapshot::Unusable => true,
        ArtifactSnapshot::Present {
            size_bytes: previous_size,
            content_hash: previous_hash,
        } => *previous_size != size_bytes || previous_hash != &content_hash,
    };
    if !changed_in_this_run {
        return Ok(None);
    }
    Ok(Some(ProofArtifact {
        kind: match request.requested_evidence {
            RequestedEvidence::Reproduced => ArtifactKind::Reproduction,
            RequestedEvidence::Counterexample => ArtifactKind::Counterexample,
            RequestedEvidence::Proven => ArtifactKind::Proof,
        },
        path: path.clone(),
        size_bytes,
        content_hash,
    }))
}

fn hash_reader_bounded(reader: &mut impl Read, expected_size: u64) -> io::Result<String> {
    if expected_size > MAX_EVIDENCE_ARTIFACT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proof artifact exceeds bounded evidence size",
        ));
    }
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    let mut total = 0_u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > MAX_EVIDENCE_ARTIFACT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proof artifact exceeds bounded evidence size",
            ));
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn classify_evidence(
    request: &ProofExecutionRequest,
    execution_status: ExecutionStatus,
    exit_status: Option<&ExitStatus>,
    stdout: &[u8],
    stderr: &[u8],
    artifact: Option<&ProofArtifact>,
) -> Option<ProofTier> {
    if matches!(
        execution_status,
        ExecutionStatus::Denied | ExecutionStatus::Unavailable | ExecutionStatus::TimedOut
    ) {
        return None;
    }

    let text = combined_text(stdout, stderr);
    match request.requested_evidence {
        RequestedEvidence::Reproduced => reproduced_by_backend(request.backend, exit_status, &text)
            .then_some(ProofTier::Reproduced),
        RequestedEvidence::Counterexample => {
            let has_artifact =
                artifact.is_some_and(|value| value.kind == ArtifactKind::Counterexample);
            (has_artifact && counterexample_by_backend(request.backend, exit_status, &text))
                .then_some(ProofTier::Counterexample)
        }
        RequestedEvidence::Proven => {
            let has_artifact = artifact.is_some_and(|value| value.kind == ArtifactKind::Proof);
            (has_artifact && proven_by_backend(request.backend, exit_status, &text))
                .then_some(ProofTier::Proven)
        }
    }
}

fn reproduced_by_backend(backend: ProofBackend, status: Option<&ExitStatus>, text: &str) -> bool {
    match backend {
        ProofBackend::Miri => {
            status.is_some_and(|value| !value.success())
                && contains_any(
                    text,
                    &["undefined behavior", "error: unsupported operation"],
                )
        }
        ProofBackend::AddressSanitizer => {
            status.is_some_and(|value| !value.success()) && text.contains("AddressSanitizer")
        }
        ProofBackend::UndefinedBehaviorSanitizer => {
            status.is_some_and(|value| !value.success())
                && contains_any(text, &["runtime error:", "UndefinedBehaviorSanitizer"])
        }
        ProofBackend::ThreadSanitizer => {
            status.is_some_and(|value| !value.success()) && text.contains("ThreadSanitizer")
        }
        ProofBackend::CargoFuzz | ProofBackend::AflPlusPlus => {
            status.is_some_and(|value| !value.success())
                && contains_any(text, &["crash", "deadly signal", "test unit written to"])
        }
        _ => false,
    }
}

fn counterexample_by_backend(
    backend: ProofBackend,
    status: Option<&ExitStatus>,
    text: &str,
) -> bool {
    let failed = status.is_some_and(|value| !value.success());
    match backend {
        ProofBackend::Kani => {
            failed && contains_any(text, &["VERIFICATION:- FAILED", "counterexample"])
        }
        ProofBackend::Cbmc => {
            failed && contains_any(text, &["VERIFICATION FAILED", "Counterexample"])
        }
        ProofBackend::Klee => contains_any(text, &["KLEE: ERROR", "ASSERTION FAIL"]),
        ProofBackend::Miri
        | ProofBackend::AddressSanitizer
        | ProofBackend::UndefinedBehaviorSanitizer
        | ProofBackend::ThreadSanitizer
        | ProofBackend::CargoFuzz
        | ProofBackend::AflPlusPlus => reproduced_by_backend(backend, status, text),
        _ => false,
    }
}

fn proven_by_backend(backend: ProofBackend, status: Option<&ExitStatus>, text: &str) -> bool {
    let succeeded = status.is_some_and(ExitStatus::success);
    succeeded
        && match backend {
            ProofBackend::Kani => text.contains("VERIFICATION:- SUCCESSFUL"),
            ProofBackend::Cbmc => text.contains("VERIFICATION SUCCESSFUL"),
            _ => false,
        }
}

fn combined_text(stdout: &[u8], stderr: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(stderr));
    text
}

fn contains_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| text.contains(needle))
}

fn base_result(
    request: &ProofExecutionRequest,
    status: ExecutionStatus,
    elapsed: Duration,
    limitation: &str,
) -> ProofExecutionResult {
    ProofExecutionResult {
        backend: request.backend,
        executed_executable: None,
        tool_version: None,
        status,
        exit_code: None,
        elapsed,
        stdout: Vec::new(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        artifact: None,
        achieved_tier: None,
        assumptions: bounded_assumptions(&request.assumptions),
        limitation: Some(limitation.into()),
    }
}

fn bounded_assumptions(assumptions: &[String]) -> Vec<String> {
    let mut remaining = MAX_REQUEST_TEXT_BYTES;
    assumptions
        .iter()
        .take(MAX_REQUEST_ENTRIES)
        .take_while(|value| {
            if value.len() > remaining {
                return false;
            }
            remaining -= value.len();
            true
        })
        .cloned()
        .collect()
}

fn probe(backend: ProofBackend, tool: &str, args: &[&str]) -> BackendStatus {
    let Some(executable) = resolve_probe_tool(tool) else {
        return BackendStatus {
            backend,
            available: false,
            executable: None,
        };
    };
    let mut command = Command::new(&executable);
    command
        .args(args)
        .current_dir(
            executable
                .parent()
                .expect("resolved absolute executable has a parent"),
        )
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let available = ManagedChild::spawn(&mut command)
        .ok()
        .and_then(|mut child| wait_bounded(&mut child, Duration::from_secs(2)).ok())
        .is_some_and(|(status, _, _)| status == ExecutionStatus::Completed);
    BackendStatus {
        backend,
        available,
        executable: available.then(|| executable.display().to_string()),
    }
}

fn resolve_probe_tool(tool: &str) -> Option<PathBuf> {
    if tool.is_empty() || tool.contains('/') || tool.contains('\\') {
        return None;
    }
    let path = std::env::var_os("PATH")?;
    let current_dir = std::env::current_dir()
        .ok()
        .and_then(|path| path.canonicalize().ok());
    for directory in std::env::split_paths(&path).filter(|directory| directory.is_absolute()) {
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut candidates = vec![directory.join(tool)];
        #[cfg(windows)]
        if Path::new(tool).extension().is_none() {
            candidates.push(directory.join(format!("{tool}.exe")));
        }
        for candidate in candidates {
            let Ok(metadata) = fs::metadata(&candidate) else {
                continue;
            };
            if !metadata.is_file() {
                continue;
            }
            let Ok(candidate) = candidate.canonicalize() else {
                continue;
            };
            if current_dir
                .as_ref()
                .is_some_and(|directory| candidate.starts_with(directory))
                || is_inside_zx_workspace(&candidate)
            {
                continue;
            }
            return Some(candidate);
        }
    }
    None
}

fn is_inside_zx_workspace(candidate: &Path) -> bool {
    candidate
        .ancestors()
        .filter(|ancestor| ancestor.parent().is_some())
        .any(|ancestor| ancestor.join(".zx").is_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(evidence: RequestedEvidence) -> ProofExecutionRequest {
        let mut request = ProofExecutionRequest::bounded(ProofBackend::Kani, "kani", ".");
        request.requested_evidence = evidence;
        request
    }

    #[test]
    fn plans_never_execute_implicitly() {
        assert!(
            plan_for_rust("crate::f")
                .iter()
                .all(|plan| plan.explicit_opt_in_required)
        );
    }

    #[test]
    fn execution_is_denied_without_explicit_opt_in() {
        let result = execute(&request(RequestedEvidence::Proven)).expect("denial is local");
        assert_eq!(result.status, ExecutionStatus::Denied);
        assert_eq!(result.achieved_tier, None);
    }

    #[test]
    fn successful_kani_text_without_artifact_is_not_proven() {
        let request = request(RequestedEvidence::Proven);
        let tier = classify_evidence(
            &request,
            ExecutionStatus::Completed,
            None,
            b"VERIFICATION:- SUCCESSFUL",
            b"",
            None,
        );
        assert_eq!(tier, None);
    }

    #[test]
    fn unchanged_preexisting_artifact_is_not_fresh_evidence() {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("zx-proof-artifact-{pid}-{nanos}"));
        fs::create_dir_all(&root).expect("create artifact test root");
        let artifact_path = root.join("proof.out");
        fs::write(&artifact_path, b"old-proof").expect("write old artifact");

        let mut request = request(RequestedEvidence::Proven);
        request.artifact_path = Some(artifact_path.clone());
        let before = snapshot_artifact(&request).expect("snapshot old artifact");
        assert_eq!(
            inspect_fresh_artifact(&request, &before).expect("inspect unchanged artifact"),
            None
        );

        fs::write(&artifact_path, b"new-proof").expect("replace artifact contents");
        let fresh = inspect_fresh_artifact(&request, &before)
            .expect("inspect fresh artifact")
            .expect("changed artifact must be accepted");
        assert_eq!(fresh.kind, ArtifactKind::Proof);
        assert_eq!(fresh.size_bytes, 9);
        assert!(!fresh.content_hash.is_empty());

        fs::remove_dir_all(root).expect("remove artifact test root");
    }

    #[test]
    fn counterexample_requires_artifact() {
        let request = request(RequestedEvidence::Counterexample);
        let tier = classify_evidence(
            &request,
            ExecutionStatus::ToolFailed,
            None,
            b"VERIFICATION:- FAILED counterexample",
            b"",
            None,
        );
        assert_eq!(tier, None);
    }

    #[test]
    fn runtime_backends_cannot_claim_proven() {
        assert!(!backend_supports_evidence(
            ProofBackend::AddressSanitizer,
            RequestedEvidence::Proven
        ));
        assert!(!backend_supports_evidence(
            ProofBackend::CargoFuzz,
            RequestedEvidence::Proven
        ));
        assert!(backend_supports_evidence(
            ProofBackend::Kani,
            RequestedEvidence::Proven
        ));
    }

    #[test]
    fn smt_backends_do_not_escalate_proof_tier_here() {
        for backend in [ProofBackend::Z3, ProofBackend::Cvc5] {
            assert!(!backend_supports_evidence(
                backend,
                RequestedEvidence::Reproduced
            ));
            assert!(!backend_supports_evidence(
                backend,
                RequestedEvidence::Counterexample
            ));
            assert!(!backend_supports_evidence(
                backend,
                RequestedEvidence::Proven
            ));
        }
    }

    #[test]
    fn persisted_record_stays_under_proof_root() {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let unique = format!("zx-proof-test-{pid}-{nanos}");
        let root = std::env::temp_dir().join(unique);
        fs::create_dir_all(&root).expect("create test workspace");

        let request = request(RequestedEvidence::Proven);
        let result = ProofExecutionResult {
            backend: ProofBackend::Kani,
            executed_executable: None,
            tool_version: Some("kani-test".into()),
            status: ExecutionStatus::MalformedEvidence,
            exit_code: Some(0),
            elapsed: Duration::from_millis(1),
            stdout: b"bounded".to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            artifact: None,
            achieved_tier: None,
            assumptions: vec!["bounded scope".into()],
            limitation: Some("missing proof artifact".into()),
        };
        let record = persist_execution_record(&root, "../../escape", &request, &result)
            .expect("persist record");
        assert!(record.starts_with(root.join(".zx").join("proofs")));
        assert!(record.join("request.txt").is_file());
        assert!(record.join("result.txt").is_file());
        assert!(record.join("stdout.bin").is_file());

        fs::remove_dir_all(&root).expect("remove test workspace");
    }

    #[test]
    fn safe_component_never_returns_parent_segments() {
        assert_eq!(safe_component(".."), "run");
        assert_eq!(safe_component("../proof"), ".._proof");
        assert!(!safe_component("../../x").contains('/'));
        assert!(!safe_component("..\\x").contains('\\'));
    }

    fn child_request(mode: &str) -> ProofExecutionRequest {
        let mut request = ProofExecutionRequest::bounded(
            ProofBackend::Loom,
            std::env::current_exe().unwrap(),
            std::env::current_dir().unwrap(),
        );
        request.explicit_opt_in = true;
        request.args = vec![
            "--exact".into(),
            "tests::proof_child_entry".into(),
            "--nocapture".into(),
        ];
        request
            .environment
            .insert("ZX_PROOF_CHILD_MODE".into(), mode.into());
        request
    }

    #[test]
    fn proof_child_entry() {
        let Ok(mode) = std::env::var("ZX_PROOF_CHILD_MODE") else {
            return;
        };
        assert!(
            std::env::var_os("PATH").is_none(),
            "ambient PATH leaked to child"
        );
        match mode.as_str() {
            "flood" => {
                std::io::stdout()
                    .write_all(&vec![b'o'; 128 * 1024])
                    .unwrap();
                std::io::stderr()
                    .write_all(&vec![b'e'; 128 * 1024])
                    .unwrap();
            }
            "sleep" => thread::sleep(Duration::from_secs(10)),
            "spawn_then_exit" | "spawn_then_sleep" => {
                let descendant = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "tests::proof_child_entry", "--nocapture"])
                    .env("ZX_PROOF_CHILD_MODE", "sleep")
                    .spawn()
                    .unwrap();
                println!("grandchild-pid={}", descendant.id());
                std::io::stdout().flush().unwrap();
                // This subprocess fixture deliberately omits wait/kill. The
                // outer runner must own cleanup, including inherited pipes.
                std::mem::forget(descendant);
                if mode == "spawn_then_sleep" {
                    thread::sleep(Duration::from_secs(10));
                }
            }
            _ => panic!("unknown child fixture mode"),
        }
    }

    #[test]
    fn real_child_output_is_drained_and_retained_within_each_stream_budget() {
        let mut request = child_request("flood");
        request.max_stdout_bytes = 128;
        request.max_stderr_bytes = 64;
        let result = execute(&request).unwrap();
        assert_eq!(result.status, ExecutionStatus::Completed);
        assert_eq!(result.stdout.len(), 128);
        assert_eq!(result.stderr.len(), 64);
        assert!(result.stdout_truncated && result.stderr_truncated);
        assert_eq!(result.achieved_tier, None);
        assert_eq!(
            result.executed_executable,
            Some(request.executable.canonicalize().unwrap())
        );
    }

    #[test]
    fn real_child_timeout_terminates_execution() {
        let mut request = child_request("sleep");
        request.timeout = Duration::from_millis(100);
        let started = Instant::now();
        let result = execute(&request).unwrap();
        assert_eq!(result.status, ExecutionStatus::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(8));
        assert_eq!(result.achieved_tier, None);
    }

    #[test]
    fn descendants_cannot_hold_capture_open_after_parent_exit_or_timeout() {
        for (mode, expected) in [
            ("spawn_then_exit", ExecutionStatus::Completed),
            ("spawn_then_sleep", ExecutionStatus::TimedOut),
        ] {
            let mut request = child_request(mode);
            request.timeout = Duration::from_secs(2);
            let started = Instant::now();
            let result = execute(&request).unwrap();
            assert_eq!(result.status, expected);
            assert!(String::from_utf8_lossy(&result.stdout).contains("grandchild-pid="));
            assert!(
                started.elapsed() < Duration::from_secs(8),
                "inherited pipe outlived the process tree"
            );
        }
    }

    #[test]
    fn zero_retention_drains_output_without_claiming_evidence() {
        let mut request = child_request("flood");
        request.max_stdout_bytes = 0;
        request.max_stderr_bytes = 0;
        let result = execute(&request).unwrap();
        assert_eq!(result.status, ExecutionStatus::Completed);
        assert!(result.stdout.is_empty() && result.stderr.is_empty());
        assert!(result.stdout_truncated && result.stderr_truncated);
        assert_eq!(result.achieved_tier, None);
    }

    #[test]
    fn elapsed_preparation_budget_does_not_launch_another_process() {
        let mut request = child_request("flood");
        request.timeout = Duration::from_millis(100);
        let started = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let result = execute_prepared(&request, started).unwrap();
        assert_eq!(result.status, ExecutionStatus::TimedOut);
        assert!(result.executed_executable.is_none());
        assert!(result.stdout.is_empty());
    }

    #[test]
    fn relative_executables_and_oversized_budgets_are_denied_before_launch() {
        let base = child_request("flood");
        let mut cases = Vec::new();
        let mut relative = base.clone();
        relative.executable = "workspace-shadow.exe".into();
        cases.push(relative);
        for cap in [MAX_CAPTURE_BYTES + 1, usize::MAX] {
            let mut request = base.clone();
            request.max_stdout_bytes = cap;
            cases.push(request);
            let mut request = base.clone();
            request.max_stderr_bytes = cap;
            cases.push(request);
        }
        for timeout in [
            Duration::ZERO,
            MAX_EXECUTION_TIMEOUT + Duration::from_secs(1),
            Duration::MAX,
        ] {
            let mut request = base.clone();
            request.timeout = timeout;
            cases.push(request);
        }
        let mut too_many = base.clone();
        too_many.args = vec![String::new(); MAX_REQUEST_ENTRIES + 1];
        cases.push(too_many);
        let mut too_large = base;
        too_large.args.push("x".repeat(MAX_REQUEST_TEXT_BYTES + 1));
        cases.push(too_large);
        for request in cases {
            let result = execute(&request).unwrap();
            assert_eq!(result.status, ExecutionStatus::Denied);
            assert!(result.executed_executable.is_none());
            assert!(result.stdout.is_empty() && result.stderr.is_empty());
        }
    }

    #[cfg(windows)]
    #[test]
    fn batch_shell_execution_is_denied() {
        let mut request = child_request("flood");
        request.executable.set_extension("cmd");
        assert_eq!(execute(&request).unwrap().status, ExecutionStatus::Denied);
    }

    #[test]
    fn sanitizer_success_never_counts_as_reproduction() {
        let mut request = request(RequestedEvidence::Reproduced);
        request.backend = ProofBackend::AddressSanitizer;
        let tier = classify_evidence(
            &request,
            ExecutionStatus::Completed,
            None,
            b"AddressSanitizer",
            b"",
            None,
        );
        assert_eq!(tier, None);
    }
}
