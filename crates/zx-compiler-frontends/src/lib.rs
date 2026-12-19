//! Safe semantic frontend router.
//!
//! `StaticSafe` never executes project code. `CompilerAssisted` may invoke a
//! language compiler/parser executable against an isolated temporary copy.
//! Project build scripts/plugins are not invoked by this crate.

use std::{
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use zx_process::ManagedChild;
use zx_semantic_ir::{
    CallSite, CapabilityLevel, CompilerDiagnostic, CompilerValidationStatus, ControlEdge,
    ControlEdgeKind, FfiBoundary, FrontendDiagnostic, Provenance, SemanticCapabilities,
    SemanticFile, SemanticFunction, SemanticOp, SemanticOpKind, SourceSpan,
};
use zx_types::{ContentHash, FileId, LanguageKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrontendMode {
    StaticSafe,
    CompilerAssisted,
}

/// Workspace-derived compiler context that may affect semantic resolution.
///
/// Arguments are data, never shell text. Only the allow-listed analysis flags
/// returned by [`context_from_compile_commands_json`] should be supplied for
/// untrusted repositories.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FrontendContext {
    pub compiler_arguments: Vec<String>,
    pub working_directory: Option<PathBuf>,
    pub source: Option<PathBuf>,
}

/// Extracts a conservative compiler context for one C-family source file from
/// a `compile_commands.json` payload. The command is parsed as data only; ZX
/// never invokes a shell. Flags capable of loading plugins, response files, or
/// controlling output execution are discarded.
#[must_use]
pub fn context_from_compile_commands_json(
    bytes: &[u8],
    workspace_root: &Path,
    relative_path: &Path,
) -> Option<FrontendContext> {
    let entries = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    let entries = entries.as_array()?;
    let target = workspace_root.join(relative_path);
    let mut candidates = Vec::new();
    for entry in entries {
        let directory = entry
            .get("directory")
            .and_then(serde_json::Value::as_str)
            .map(PathBuf::from)
            .map_or_else(
                || workspace_root.to_path_buf(),
                |path| {
                    if path.is_absolute() {
                        path
                    } else {
                        workspace_root.join(path)
                    }
                },
            );
        let Some(file) = entry.get("file").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let file = PathBuf::from(file);
        let source = if file.is_absolute() {
            file
        } else {
            directory.join(file)
        };
        if !same_compile_source(&target, &source) {
            continue;
        }
        let raw_arguments =
            if let Some(arguments) = entry.get("arguments").and_then(serde_json::Value::as_array) {
                arguments
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>()
            } else {
                let command = entry.get("command").and_then(serde_json::Value::as_str)?;
                split_command_line_conservative(command)?
            };
        candidates.push(FrontendContext {
            compiler_arguments: safe_clang_analysis_arguments(&raw_arguments, &directory),
            working_directory: Some(directory),
            source: Some(source),
        });
    }

    let first = candidates.first()?.clone();
    if candidates
        .iter()
        .skip(1)
        .all(|candidate| candidate == &first)
    {
        Some(first)
    } else {
        None
    }
}

fn same_compile_source(left: &Path, right: &Path) -> bool {
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => lexical_normalize(left) == lexical_normalize(right),
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut output = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = output.pop();
            }
            other => output.push(other.as_os_str()),
        }
    }
    output
}

fn split_command_line_conservative(command: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote = None::<char>;
    let mut escaped = false;
    for character in command.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        if character == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if matches!(character, '\'' | '"') {
            if quote == Some(character) {
                quote = None;
            } else if quote.is_none() {
                quote = Some(character);
            } else {
                current.push(character);
            }
            continue;
        }
        if character.is_whitespace() && quote.is_none() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(character);
    }
    if escaped || quote.is_some() {
        return None;
    }
    if !current.is_empty() {
        out.push(current);
    }
    Some(out)
}

#[allow(clippy::collapsible_if)]
fn safe_clang_analysis_arguments(arguments: &[String], directory: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        let argument = arguments[index].as_str();
        if matches!(
            argument,
            "-I" | "-isystem"
                | "-iquote"
                | "-idirafter"
                | "-F"
                | "-isysroot"
                | "-include"
                | "-imacros"
                | "/I"
        ) {
            if let Some(value) = arguments.get(index + 1) {
                out.push(argument.to_owned());
                out.push(absolutize_flag_path(value, directory));
                index += 2;
                continue;
            }
        }
        if matches!(argument, "-D" | "-U" | "-target" | "--target") {
            if let Some(value) = arguments.get(index + 1) {
                out.push(argument.to_owned());
                out.push(value.clone());
                index += 2;
                continue;
            }
        }
        let dangerous = argument.starts_with('@')
            || matches!(
                argument,
                "-Xclang" | "-load" | "-plugin" | "-mllvm" | "-cc1"
            )
            || argument.starts_with("-fplugin")
            || argument.starts_with("-fpass-plugin")
            || argument.starts_with("-MJ")
            || argument.starts_with("-o")
            || argument.starts_with("/Fo")
            || argument.starts_with("/Fe")
            || argument.starts_with("/Fd");
        if dangerous {
            index += 1;
            continue;
        }
        if let Some(value) = argument
            .strip_prefix("-I")
            .filter(|value| !value.is_empty())
        {
            out.push(format!("-I{}", absolutize_flag_path(value, directory)));
        } else if let Some(value) = argument
            .strip_prefix("/I")
            .filter(|value| !value.is_empty())
        {
            out.push(format!("/I{}", absolutize_flag_path(value, directory)));
        } else if argument.starts_with("-D")
            || argument.starts_with("-U")
            || argument.starts_with("-std=")
            || argument.starts_with("--target=")
            || argument.starts_with("--sysroot=")
            || argument.starts_with("-stdlib=")
            || argument.starts_with("-march=")
            || argument.starts_with("-mcpu=")
            || argument.starts_with("-mfpu=")
            || argument.starts_with("-mfloat-abi=")
            || matches!(
                argument,
                "-m32"
                    | "-m64"
                    | "-nostdinc"
                    | "-nostdinc++"
                    | "-fms-extensions"
                    | "-fms-compatibility"
                    | "-fshort-wchar"
                    | "-fexceptions"
                    | "-fno-exceptions"
                    | "-frtti"
                    | "-fno-rtti"
                    | "-fchar8_t"
                    | "-fno-char8_t"
            )
        {
            out.push(argument.to_owned());
        }
        index += 1;
    }
    out
}

fn absolutize_flag_path(value: &str, directory: &Path) -> String {
    let path = Path::new(value);
    if path.is_absolute() {
        path.to_string_lossy().into_owned()
    } else {
        directory.join(path).to_string_lossy().into_owned()
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrontendSandboxCapabilities {
    pub isolated_temp_directory: bool,
    pub environment_cleared: bool,
    pub bounded_path: bool,
    pub time_limit: bool,
    pub output_limit: bool,
    pub process_tree_termination: bool,
    pub filesystem_boundary: bool,
    pub memory_limit: bool,
    pub process_count_limit: bool,
}

#[must_use]
pub fn sandbox_capabilities() -> FrontendSandboxCapabilities {
    let resource_limits = linux_resource_limiter().is_some();
    FrontendSandboxCapabilities {
        isolated_temp_directory: true,
        environment_cleared: true,
        bounded_path: true,
        time_limit: true,
        output_limit: true,
        process_tree_termination: cfg!(any(unix, windows)),
        filesystem_boundary: false,
        memory_limit: resource_limits,
        process_count_limit: resource_limits,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrontendResult {
    pub semantic: SemanticFile,
    pub compiler_attempted: bool,
    pub compiler_available: bool,
}

#[must_use]
pub fn analyze_source(
    file_id: FileId,
    relative_path: &Path,
    language: LanguageKind,
    content_hash: ContentHash,
    text: &str,
    mode: FrontendMode,
) -> FrontendResult {
    analyze_source_with_context(
        file_id,
        relative_path,
        language,
        content_hash,
        text,
        mode,
        &FrontendContext::default(),
    )
}

#[must_use]
pub fn analyze_source_with_context(
    file_id: FileId,
    relative_path: &Path,
    language: LanguageKind,
    content_hash: ContentHash,
    text: &str,
    mode: FrontendMode,
    context: &FrontendContext,
) -> FrontendResult {
    let mut semantic = lower_static(file_id, relative_path, language, content_hash, text);
    let mut compiler_attempted = false;
    let mut compiler_available = false;
    if mode == FrontendMode::CompilerAssisted && compiler_frontend_supported(language) {
        compiler_attempted = true;
        match validate_with_compiler(language, relative_path, text, context) {
            CompilerValidation::Validated { toolchain, facts } => {
                compiler_available = true;
                semantic.compiler_validated = true;
                semantic.compiler_status = CompilerValidationStatus::Validated;
                semantic.provenance =
                    Provenance::compiler(compiler_name(language), toolchain.clone());
                apply_compiler_facts(&mut semantic, language, toolchain, facts);
            }
            CompilerValidation::Rejected {
                toolchain,
                message,
                diagnostics,
            } => {
                compiler_available = true;
                semantic.compiler_status = CompilerValidationStatus::Rejected;
                semantic.diagnostics.push(FrontendDiagnostic {
                    message: format!("compiler frontend rejected source ({toolchain}): {message}"),
                    fatal: false,
                });
                semantic.compiler_diagnostics = diagnostics;
            }
            CompilerValidation::ContextIncomplete { toolchain, message } => {
                // The toolchain ran, but the isolated probe did not receive
                // Cargo dependency paths or sibling module sources. Do not turn
                // unresolved-name errors into source defect findings.
                compiler_available = true;
                semantic.compiler_status = CompilerValidationStatus::ContextIncomplete;
                semantic.diagnostics.push(FrontendDiagnostic {
                    message: format!(
                        "compiler frontend ran without project/dependency context ({toolchain}): {message}"
                    ),
                    fatal: false,
                });
            }
            CompilerValidation::Unavailable => {
                compiler_available = false;
                semantic.compiler_status = CompilerValidationStatus::Unavailable;
                semantic.diagnostics.push(FrontendDiagnostic {
                    message: format!("{} frontend unavailable", compiler_name(language)),
                    fatal: false,
                });
            }
        }
    }
    FrontendResult {
        semantic,
        compiler_attempted,
        compiler_available,
    }
}

#[must_use]
pub fn compiler_frontend_supported(language: LanguageKind) -> bool {
    matches!(
        language,
        LanguageKind::Rust
            | LanguageKind::C
            | LanguageKind::Cpp
            | LanguageKind::ObjectiveC
            | LanguageKind::Go
            | LanguageKind::Java
            | LanguageKind::Kotlin
            | LanguageKind::CSharp
            | LanguageKind::Python
            | LanguageKind::TypeScript
            | LanguageKind::JavaScript
            | LanguageKind::Swift
    )
}

fn compiler_name(language: LanguageKind) -> &'static str {
    match language {
        LanguageKind::Rust => "rustc",
        LanguageKind::C | LanguageKind::Cpp | LanguageKind::ObjectiveC => "clang",
        LanguageKind::Go => "go",
        LanguageKind::Java => "javac",
        LanguageKind::Kotlin => "kotlinc",
        LanguageKind::CSharp => "csc",
        LanguageKind::Python => "cpython",
        LanguageKind::TypeScript | LanguageKind::JavaScript => "typescript",
        LanguageKind::Swift => "swiftc",
        _ => "none",
    }
}

fn validation_only_capabilities(language: LanguageKind) -> SemanticCapabilities {
    SemanticCapabilities {
        parsing: CapabilityLevel::ValidationOnly,
        types: CapabilityLevel::ValidationOnly,
        calls: CapabilityLevel::ValidationOnly,
        control_flow: CapabilityLevel::ValidationOnly,
        dataflow: CapabilityLevel::ValidationOnly,
        generics: CapabilityLevel::ValidationOnly,
        macro_provenance: if language == LanguageKind::Rust {
            CapabilityLevel::ValidationOnly
        } else {
            CapabilityLevel::Unsupported
        },
        debug_source_correlation: CapabilityLevel::Unsupported,
        interprocedural: CapabilityLevel::ValidationOnly,
        concurrency: CapabilityLevel::Unknown,
        binary_correlation: CapabilityLevel::Unsupported,
        evidence_source: format!("{} validation only", compiler_name(language)),
        known_limits: vec![
            "compiler accepted the isolated source, but no compiler-derived semantic fact was consumed"
                .into(),
        ],
    }
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::collapsible_if)]
fn apply_compiler_facts(
    semantic: &mut SemanticFile,
    language: LanguageKind,
    toolchain: String,
    facts: CompilerSemanticFacts,
) {
    let provenance = Provenance::compiler(compiler_name(language), toolchain);
    let CompilerSemanticFacts {
        calls,
        symbol_types,
        functions,
        control_edges,
        capabilities,
        diagnostics,
    } = facts;
    semantic.capabilities = capabilities.unwrap_or_else(|| validation_only_capabilities(language));
    // Validated sources keep their producer warnings: a clean exit code does
    // not mean zero evidence.
    semantic.compiler_diagnostics = diagnostics;

    for function_fact in functions {
        if let Some(function) = semantic.functions.iter_mut().find(|function| {
            function.qualified_name == function_fact.qualified_name
                || function_fact
                    .line
                    .is_some_and(|line| function.span.line == line)
        }) {
            function.provenance = provenance.clone();
        }
    }

    for edge in control_edges {
        let Some(function) = semantic.functions.iter_mut().find(|function| {
            function.qualified_name == edge.function
                || edge
                    .function
                    .ends_with(&format!(".{}", function.qualified_name))
                || function.span.line == edge.function_line
        }) else {
            continue;
        };
        let from = function
            .operations
            .iter()
            .find(|operation| operation.span.line == edge.from_line)
            .map(|operation| operation.id);
        let to = function
            .operations
            .iter()
            .find(|operation| operation.span.line == edge.to_line)
            .map(|operation| operation.id);
        let (Some(from), Some(to)) = (from, to) else {
            continue;
        };
        let candidate = ControlEdge {
            from,
            to,
            kind: edge.kind,
        };
        if !function.cfg_edges.contains(&candidate) {
            function.cfg_edges.push(candidate);
            function.provenance = provenance.clone();
        }
    }

    for operation in semantic
        .functions
        .iter_mut()
        .flat_map(|function| function.operations.iter_mut())
    {
        for call in &mut operation.calls {
            let matching = calls.iter().filter(|fact| {
                fact.line.is_none_or(|line| call.span.line == line)
                    && (fact.callee == call.target
                        || fact.callee.ends_with(&format!("::{}", call.target))
                        || fact.callee.ends_with(&format!(".{}", call.target)))
            });
            let mut targets = Vec::new();
            let mut receiver_types = Vec::new();
            for fact in matching {
                targets.extend(fact.resolved_targets.iter().cloned());
                if let Some(receiver_type) = fact.receiver_type.as_ref() {
                    receiver_types.push(receiver_type.clone());
                }
            }
            targets.sort();
            targets.dedup();
            receiver_types.sort();
            receiver_types.dedup();
            if !targets.is_empty() {
                call.resolved_targets = targets;
                call.provenance = provenance.clone();
            }
            if receiver_types.len() == 1 {
                call.receiver_type = receiver_types.into_iter().next();
                call.provenance = provenance.clone();
            }
            if call.receiver_type.is_none() {
                if let Some(receiver) = call.receiver.as_ref() {
                    let mut types = symbol_types
                        .iter()
                        .filter(|fact| {
                            fact.symbol == *receiver
                                && fact.line.is_none_or(|line| line <= call.span.line)
                        })
                        .map(|fact| fact.type_name.clone())
                        .collect::<Vec<_>>();
                    types.sort();
                    types.dedup();
                    if types.len() == 1 {
                        call.receiver_type = types.into_iter().next();
                        call.provenance = provenance.clone();
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct CompilerSemanticFacts {
    calls: Vec<CompilerCallFact>,
    symbol_types: Vec<CompilerTypeFact>,
    functions: Vec<CompilerFunctionFact>,
    control_edges: Vec<CompilerControlEdgeFact>,
    capabilities: Option<SemanticCapabilities>,
    /// Structured diagnostics captured from the producer's diagnosable output
    /// on the validated path (for example `rustc` warnings and unused lints).
    diagnostics: Vec<CompilerDiagnostic>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CompilerCallFact {
    line: Option<u64>,
    callee: String,
    receiver_type: Option<String>,
    resolved_targets: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CompilerTypeFact {
    symbol: String,
    type_name: String,
    line: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CompilerFunctionFact {
    qualified_name: String,
    line: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CompilerControlEdgeFact {
    function: String,
    function_line: u64,
    from_line: u64,
    to_line: u64,
    kind: ControlEdgeKind,
}

enum CompilerValidation {
    Validated {
        toolchain: String,
        facts: CompilerSemanticFacts,
    },
    Rejected {
        toolchain: String,
        message: String,
        /// Structured producer diagnostics captured for the rejected source.
        /// Empty when the producer reached a non-zero verdict without any
        /// positioned span evidence in this source; infrastructure outcomes
        /// never produce a `Rejected` at all (they are `Unavailable`).
        diagnostics: Vec<CompilerDiagnostic>,
    },
    /// The compiler ran, but the isolated probe lacked project dependency or
    /// module context. Diagnostics are deliberately not promoted to findings.
    ContextIncomplete {
        toolchain: String,
        message: String,
    },
    Unavailable,
}

fn validate_with_compiler(
    language: LanguageKind,
    relative_path: &Path,
    text: &str,
    context: &FrontendContext,
) -> CompilerValidation {
    let temp = std::env::temp_dir().join(format!(
        "zx-frontend-{}-{}",
        std::process::id(),
        FileId::new()
    ));
    if fs::create_dir_all(&temp).is_err() {
        return CompilerValidation::Unavailable;
    }
    let source_name = relative_path
        .file_name()
        .filter(|name| Path::new(name).components().count() == 1)
        .map_or_else(
            || std::ffi::OsString::from("input.txt"),
            std::ffi::OsStr::to_os_string,
        );
    let source = temp.join(source_name);
    if fs::write(&source, text.as_bytes()).is_err() {
        let _ = fs::remove_dir_all(&temp);
        return CompilerValidation::Unavailable;
    }
    let validation = match language {
        LanguageKind::Rust => run_rust(&source),
        LanguageKind::C => run_clang_ast("clang", "c", &source, context),
        LanguageKind::Cpp => run_clang_ast("clang++", "c++", &source, context),
        LanguageKind::ObjectiveC => run_clang_ast("clang", "objective-c", &source, context),
        LanguageKind::Java => run_java_semantic(&source),
        LanguageKind::Kotlin => run_kotlin_semantic(&source),
        LanguageKind::CSharp => run_csharp(&source),
        LanguageKind::Python => run_python(&source),
        LanguageKind::Swift => run_swift_semantic(&source),
        LanguageKind::Go => run_go(&source),
        LanguageKind::TypeScript | LanguageKind::JavaScript => run_typescript(&source, language),
        _ => CompilerValidation::Unavailable,
    };
    let _ = fs::remove_dir_all(&temp);
    validation
}

const FRONTEND_TIMEOUT: Duration = Duration::from_secs(10);
const VERSION_TIMEOUT: Duration = Duration::from_secs(3);
const FRONTEND_OUTPUT_LIMIT: usize = 256 * 1024;

#[derive(Debug)]
struct SandboxedOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    timed_out: bool,
}

/// Sandboxed execution stops before a verdict when the tool is unavailable
/// (`Unavailable`) or when the infrastructure fails (pipes, spawn, wait) —
/// neither case carries a message because neither produced tool output.
#[derive(Debug)]
enum SandboxedRunError {
    Unavailable,
    Io,
}

#[derive(Debug)]
struct CapturedOutput {
    bytes: Vec<u8>,
    truncated: bool,
}

fn version_of(tool: &str, current_dir: &Path) -> Option<String> {
    let version_arg = match tool {
        "go" => "version",
        "kotlinc" => "-version",
        "csc" => "/version",
        _ => "--version",
    };
    let output = run_bounded(tool, current_dir, VERSION_TIMEOUT, |command| {
        command.arg(version_arg);
    })
    .ok()?;
    if output.timed_out || !output.status.success() {
        return None;
    }
    let text = if output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stderr)
    } else {
        String::from_utf8_lossy(&output.stdout)
    };
    Some(text.lines().next().unwrap_or(tool).trim().to_owned())
}

/// Resolves the executable for single-file `rustc` compilation probes.
///
/// The `PATH` entry is the `rustup` proxy; dispatching through it depends on
/// proxy re-exec behavior inside the sandboxed environment. Compiles prefer
/// the real toolchain binary under `%RUSTUP_HOME%\toolchains\<default>\bin`
/// (`RUSTUP_TOOLCHAIN` first, otherwise the configured default), and keep the
/// proxy as the fallback when no toolchain is discoverable.
fn resolve_real_rustc() -> Option<PathBuf> {
    let proxy = resolve_tool("rustc")?;
    let Some(home) = trusted_toolchain_home("RUSTUP_HOME", ".rustup") else {
        return Some(proxy);
    };
    let settings = fs::read_to_string(home.join("settings.toml")).ok();
    let toolchain = env::var_os("RUSTUP_TOOLCHAIN")
        .map(|value| value.to_string_lossy().into_owned())
        .or_else(|| {
            settings.as_ref().and_then(|settings| {
                settings
                    .lines()
                    .find_map(|line| line.strip_prefix("default = "))
                    .map(|value| value.trim().trim_matches('"').to_owned())
            })
        });
    let Some(toolchain) = toolchain else {
        return Some(proxy);
    };
    let binary = if cfg!(windows) { "rustc.exe" } else { "rustc" };
    let candidate = home
        .join("toolchains")
        .join(&toolchain)
        .join("bin")
        .join(binary);
    if candidate.is_file() {
        Some(candidate)
    } else {
        Some(proxy)
    }
}

fn run_rust(source: &Path) -> CompilerValidation {
    let Some(parent) = source.parent() else {
        return CompilerValidation::Unavailable;
    };
    let Some(toolchain) = version_of("rustc", parent) else {
        return CompilerValidation::Unavailable;
    };
    let Some(executable) = resolve_real_rustc() else {
        return CompilerValidation::Unavailable;
    };
    let mir = source.with_extension("mir");
    let emit = format!("--emit=mir={}", mir.display());
    // --error-format=json keeps every diagnostic as positioned structured
    // evidence instead of a single lossy human-readable blob.
    let output = run_bounded_executable(&executable, parent, FRONTEND_TIMEOUT, |command| {
        command
            .arg("--edition=2024")
            .arg("--crate-type=lib")
            .arg("--error-format=json")
            .arg(emit)
            .arg(source);
    });
    let source_name = source
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    match output {
        // An infrastructure outcome (sandbox timeout) yields no compiler
        // verdict: presenting a rejection here would fabricate producer
        // evidence the toolchain never produced.
        Ok(output) if output.timed_out => CompilerValidation::Unavailable,
        Ok(output) if output.status.success() => {
            let mut facts = fs::read_to_string(&mir)
                .ok()
                .map_or_else(CompilerSemanticFacts::default, |text| parse_rust_mir(&text));
            // A validated compilation still carries producer warnings; keep
            // them as the compiler's own evidence list on the facts.
            facts.diagnostics = collect_rustc_diagnostics(&output, &source_name);
            CompilerValidation::Validated { toolchain, facts }
        }
        Ok(output) => {
            if let Some(message) = rustc_context_incomplete(&output) {
                return CompilerValidation::ContextIncomplete { toolchain, message };
            }
            let diagnostics = collect_rustc_diagnostics(&output, &source_name);
            let message = rustc_failure_message(&output, &diagnostics);
            CompilerValidation::Rejected {
                toolchain,
                message,
                diagnostics,
            }
        }
        Err(SandboxedRunError::Unavailable | SandboxedRunError::Io) => {
            // Sandbox unavailability and spawn/pipe infrastructure failures
            // are not source verdicts either.
            CompilerValidation::Unavailable
        }
    }
}

/// Merges the structured diagnostic streams of one bounded `rustc` run.
///
/// The toolchain writes `--error-format=json` diagnostics to its error stream
/// on some platforms (Windows) and to stdout on others, so both are parsed and
/// the normalized union is returned.
fn collect_rustc_diagnostics(
    output: &SandboxedOutput,
    source_name: &str,
) -> Vec<CompilerDiagnostic> {
    let mut diagnostics = parse_rustc_json_diagnostics(&output.stdout, source_name);
    diagnostics.extend(parse_rustc_json_diagnostics(&output.stderr, source_name));
    stabilize_compiler_diagnostics(&mut diagnostics);
    diagnostics
}

/// Diagnostics that mean the isolated probe could not resolve a name because
/// it lacks Cargo dependency paths or sibling module files. They are
/// limitations of the probe, not evidence that the workspace source is wrong.
const RUST_CONTEXT_DIAGNOSTIC_CODES: [&str; 5] = ["E0432", "E0433", "E0463", "E0464", "E0583"];

fn rustc_context_incomplete(output: &SandboxedOutput) -> Option<String> {
    let mut codes = std::collections::BTreeSet::<String>::new();
    for stream in [&output.stdout, &output.stderr] {
        for line in String::from_utf8_lossy(stream).lines() {
            let Ok(entry) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            if entry.get("level").and_then(serde_json::Value::as_str) != Some("error") {
                continue;
            }
            let code = entry
                .get("code")
                .and_then(|code| code.get("code"))
                .and_then(serde_json::Value::as_str);
            let message = entry
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let unresolved = code.is_some_and(|code| RUST_CONTEXT_DIAGNOSTIC_CODES.contains(&code))
                || message.contains("can't find crate")
                || message.contains("unresolved import")
                || message.contains("failed to resolve")
                || message.contains("file not found for module");
            if unresolved {
                codes.insert(code.unwrap_or("unresolved-name").to_owned());
            }
        }
    }
    if codes.is_empty() {
        return None;
    }
    let codes = codes.into_iter().collect::<Vec<_>>().join(", ");
    Some(format!(
        "the isolated single-file rustc probe has no Cargo dependency or sibling-module context; unresolved-name diagnostics ({codes}) are context limitations, not source defects"
    ))
}

/// Binds and normalizes captured `rustc` diagnostics: spans outside the
/// analyzed source file are dropped, duplicates collapse, and the list is
/// bounded so oversized projects cannot flood the semantic payload.
fn stabilize_compiler_diagnostics(diagnostics: &mut Vec<CompilerDiagnostic>) {
    diagnostics.retain(|diagnostic| diagnostic.line.is_some());
    diagnostics.sort_by(|left, right| {
        left.line
            .cmp(&right.line)
            .then_with(|| left.column.cmp(&right.column))
            .then_with(|| left.code.cmp(&right.code))
            .then_with(|| left.message.cmp(&right.message))
    });
    diagnostics.dedup();
    diagnostics.truncate(MAX_COMPILER_DIAGNOSTICS);
}

const MAX_COMPILER_DIAGNOSTICS: usize = 128;

/// Parses the `rustc` `--error-format=json` stdout stream into structured
/// diagnostics for one isolated single-file compile.
///
/// Every line of the stream is an independent JSON object:
/// * diagnostics carry `message`, `level`, optional `code.code`, and `spans`
///   entries with 1-based `line_start`/`column_start` bounds;
/// * artifact notifications (`{"notification":"artifact", ...}`) and source
///   notifications are filtered out because they carry no positioned defect;
/// * spans belonging to other files are dropped: the isolated invocation
///   compiles exactly one source, and only in-source evidence maps to the
///   workspace record.
///
/// # Panics
///
/// Never panics: malformed or partial lines are skipped.
fn parse_rustc_json_diagnostics(stdout_bytes: &[u8], source_name: &str) -> Vec<CompilerDiagnostic> {
    let stdout = String::from_utf8_lossy(stdout_bytes);
    let mut diagnostics = Vec::new();
    for line in stdout.lines() {
        let Ok(entry) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if entry.get("notification").is_some() {
            continue;
        }
        let Some(level) = entry.get("level").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if entry
            .get("message")
            .and_then(serde_json::Value::as_str)
            .is_none()
        {
            continue;
        }
        let acceptable = matches!(level, "error" | "warning" | "failure-note" | "note");
        if !acceptable {
            continue;
        }
        let Some(span) = primary_span_for_source(&entry, source_name) else {
            continue;
        };
        diagnostics.push(CompilerDiagnostic {
            severity: level.to_owned(),
            message: entry["message"].as_str().unwrap_or_default().to_owned(),
            code: entry
                .get("code")
                .filter(|code| !code.is_null())
                .and_then(|code| code.get("code"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            line: span.0,
            column: span.1,
            end_line: span.2,
            end_column: span.3,
        });
    }
    diagnostics
}

/// The strongest producer span bounds of one diagnostic:
/// `(start_line, start_column, end_line, end_column)`, all 1-based and
/// optional before producer confirmation.
type SpanBounds = (Option<u64>, Option<u64>, Option<u64>, Option<u64>);

/// Returns the bounds of the strongest span that belongs to the analyzed
/// source file. Primary spans win; otherwise the first same-file span is used.
fn primary_span_for_source(entry: &serde_json::Value, source_name: &str) -> Option<SpanBounds> {
    let spans = entry.get("spans")?.as_array()?;
    let mut same_file: Option<serde_json::Value> = None;
    for span in spans {
        let file = span.get("file_name").and_then(serde_json::Value::as_str)?;
        if !is_same_source_file(file, source_name) {
            continue;
        }
        if span.get("is_primary").and_then(serde_json::Value::as_bool) == Some(true) {
            return Some(span_bounds(span));
        }
        if same_file.is_none() {
            same_file = Some(span.clone());
        }
    }
    same_file.map(|span| span_bounds(&span))
}

fn is_same_source_file(span_file: &str, source_name: &str) -> bool {
    if source_name.is_empty() {
        return false;
    }
    let span_file = span_file.replace('\\', "/");
    let candidate = span_file.rsplit('/').next().unwrap_or(&span_file);
    candidate.eq_ignore_ascii_case(source_name)
}

fn span_bounds(span: &serde_json::Value) -> SpanBounds {
    let bound = |name: &str| {
        span.get(name)
            .and_then(serde_json::Value::as_u64)
            .filter(|value| *value > 0)
    };
    (
        bound("line_start"),
        bound("column_start"),
        bound("line_end"),
        bound("column_end"),
    )
}

/// Captures the first primary producer message for a rejection narration.
fn rustc_failure_message(output: &SandboxedOutput, diagnostics: &[CompilerDiagnostic]) -> String {
    let Some(first) = diagnostics.first() else {
        let mut message = rejected_message(output);
        append_output_limit_notes(&mut message, output);
        return message;
    };
    let code = first
        .code
        .as_deref()
        .map_or_else(String::new, |code| format!(" [{code}]"));
    let position = first
        .line
        .map_or_else(String::new, |line| match first.column {
            Some(column) => format!(" at {line}:{column}"),
            None => format!(" at line {line}"),
        });
    let mut message = format!(
        "{}{}{}: {}",
        first.severity,
        position,
        code,
        truncate_utf8_message(&first.message)
    );
    append_output_limit_notes(&mut message, output);
    message
}

fn truncate_utf8_message(message: &str) -> String {
    const MAX: usize = 320;
    if message.chars().count() <= MAX {
        return message.to_owned();
    }
    message.chars().take(MAX).collect()
}

#[allow(clippy::collapsible_if)]
fn parse_rust_mir(text: &str) -> CompilerSemanticFacts {
    let mut facts = CompilerSemanticFacts::default();
    let mut local_types = std::collections::BTreeMap::<String, String>::new();
    let mut current_function = None::<String>;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("fn ") {
            let name = rest.split('(').next().unwrap_or(rest).trim();
            if !name.is_empty() {
                current_function = Some(name.to_owned());
                facts.functions.push(CompilerFunctionFact {
                    qualified_name: name.to_owned(),
                    line: None,
                });
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("let ") {
            let rest = rest.trim_start_matches("mut ");
            if let Some((local, type_name)) = rest.split_once(':') {
                let local = local.trim().trim_end_matches(';');
                let type_name = type_name.trim().trim_end_matches(';');
                if local.starts_with('_') && !type_name.is_empty() {
                    local_types.insert(local.to_owned(), type_name.to_owned());
                }
            }
        }
        if let Some(debug) = trimmed.strip_prefix("debug ") {
            if let Some((symbol, local)) = debug.split_once(" => ") {
                let local = local.trim().trim_end_matches(';');
                if let Some(type_name) = local_types.get(local) {
                    facts.symbol_types.push(CompilerTypeFact {
                        symbol: symbol.trim().to_owned(),
                        type_name: type_name.clone(),
                        line: None,
                    });
                }
            }
        }
        let Some((_, rhs)) = trimmed.split_once(" = ") else {
            continue;
        };
        let Some(open) = rhs.find('(') else {
            continue;
        };
        let callee = rhs[..open].trim();
        if callee.is_empty()
            || callee.starts_with("move ")
            || callee.starts_with("copy ")
            || matches!(callee, "StorageLive" | "StorageDead")
        {
            continue;
        }
        if callee.contains("::") || callee.chars().next().is_some_and(char::is_alphabetic) {
            facts.calls.push(CompilerCallFact {
                line: None,
                callee: callee.to_owned(),
                receiver_type: None,
                resolved_targets: vec![callee.to_owned()],
            });
        }
    }
    facts.capabilities = Some(SemanticCapabilities {
        parsing: CapabilityLevel::Exact,
        types: CapabilityLevel::Partial,
        calls: CapabilityLevel::Partial,
        control_flow: CapabilityLevel::Partial,
        dataflow: CapabilityLevel::Partial,
        generics: CapabilityLevel::Partial,
        macro_provenance: CapabilityLevel::Partial,
        debug_source_correlation: CapabilityLevel::Unsupported,
        interprocedural: CapabilityLevel::Partial,
        concurrency: CapabilityLevel::Partial,
        binary_correlation: CapabilityLevel::Unsupported,
        evidence_source: "rustc MIR".into(),
        known_limits: vec![
            "isolated rustc invocation does not execute Cargo build.rs/procedural macro build pipelines"
                .into(),
            "MIR source-line recovery is incomplete; unresolved call facts remain unresolved".into(),
        ],
    });
    let _ = current_function;
    facts
}

fn run_clang_ast(
    tool: &str,
    language_flag: &str,
    source: &Path,
    context: &FrontendContext,
) -> CompilerValidation {
    let Some(parent) = source.parent() else {
        return CompilerValidation::Unavailable;
    };
    let Some(toolchain) = version_of(tool, parent) else {
        return CompilerValidation::Unavailable;
    };
    let output = run_bounded(tool, parent, FRONTEND_TIMEOUT, |command| {
        command
            .arg("-fsyntax-only")
            .args(&context.compiler_arguments)
            .arg("-Xclang")
            .arg("-ast-dump=json")
            .arg("-x")
            .arg(language_flag)
            .arg(source);
    });
    command_result_with_facts(output, toolchain, |output| {
        serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .ok()
            .map_or_else(CompilerSemanticFacts::default, |value| {
                parse_clang_ast(&value)
            })
    })
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::collapsible_if)]
fn parse_clang_ast(root: &serde_json::Value) -> CompilerSemanticFacts {
    fn line_of(node: &serde_json::Value) -> Option<u64> {
        node.pointer("/loc/line")
            .and_then(serde_json::Value::as_u64)
            .or_else(|| {
                node.pointer("/range/begin/line")
                    .and_then(serde_json::Value::as_u64)
            })
    }
    fn type_of(node: &serde_json::Value) -> Option<String> {
        node.pointer("/type/qualType")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    }
    fn referenced_name(node: &serde_json::Value) -> Option<String> {
        node.pointer("/referencedDecl/name")
            .and_then(serde_json::Value::as_str)
            .or_else(|| node.get("name").and_then(serde_json::Value::as_str))
            .map(str::to_owned)
    }
    fn first_reference(node: &serde_json::Value) -> Option<(String, Option<String>)> {
        let kind = node
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if matches!(kind, "DeclRefExpr" | "MemberExpr") {
            if let Some(name) = referenced_name(node) {
                return Some((name, type_of(node)));
            }
        }
        node.get("inner")
            .and_then(serde_json::Value::as_array)
            .and_then(|children| children.iter().find_map(first_reference))
    }
    fn walk(node: &serde_json::Value, facts: &mut CompilerSemanticFacts) {
        let kind = node
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if matches!(
            kind,
            "FunctionDecl" | "CXXMethodDecl" | "CXXConstructorDecl" | "CXXDestructorDecl"
        ) {
            if let Some(name) = node.get("name").and_then(serde_json::Value::as_str) {
                facts.functions.push(CompilerFunctionFact {
                    qualified_name: name.to_owned(),
                    line: line_of(node),
                });
            }
        }
        if matches!(kind, "VarDecl" | "ParmVarDecl" | "FieldDecl") {
            if let (Some(symbol), Some(type_name)) = (
                node.get("name").and_then(serde_json::Value::as_str),
                type_of(node),
            ) {
                facts.symbol_types.push(CompilerTypeFact {
                    symbol: symbol.to_owned(),
                    type_name,
                    line: line_of(node),
                });
            }
        }
        if matches!(
            kind,
            "CallExpr" | "CXXMemberCallExpr" | "CXXOperatorCallExpr"
        ) {
            if let Some((callee, receiver_type)) = first_reference(node) {
                facts.calls.push(CompilerCallFact {
                    line: line_of(node),
                    callee: callee.clone(),
                    receiver_type,
                    resolved_targets: vec![callee],
                });
            }
        }
        if let Some(children) = node.get("inner").and_then(serde_json::Value::as_array) {
            for child in children {
                walk(child, facts);
            }
        }
    }
    let mut facts = CompilerSemanticFacts::default();
    walk(root, &mut facts);
    facts.capabilities = Some(SemanticCapabilities {
        parsing: CapabilityLevel::Exact,
        types: CapabilityLevel::Partial,
        calls: CapabilityLevel::Partial,
        control_flow: CapabilityLevel::Partial,
        dataflow: CapabilityLevel::Partial,
        generics: CapabilityLevel::Partial,
        macro_provenance: CapabilityLevel::Partial,
        debug_source_correlation: CapabilityLevel::Unsupported,
        interprocedural: CapabilityLevel::Partial,
        concurrency: CapabilityLevel::Unknown,
        binary_correlation: CapabilityLevel::Unsupported,
        evidence_source: "Clang AST JSON".into(),
        known_limits: vec![
            "isolated translation unit may lack project compile_commands flags/includes/defines"
                .into(),
            "dynamic dispatch remains unresolved unless the AST supplies a unique declaration"
                .into(),
        ],
    });
    facts
}

fn run_java_semantic(source: &Path) -> CompilerValidation {
    let Some(parent) = source.parent() else {
        return CompilerValidation::Unavailable;
    };
    let Some(toolchain) = version_of("javac", parent) else {
        return CompilerValidation::Unavailable;
    };
    let classes = parent.join("zx-java-classes");
    if fs::create_dir_all(&classes).is_err() {
        return CompilerValidation::Unavailable;
    }
    let validation = run_bounded("javac", parent, FRONTEND_TIMEOUT, |command| {
        command
            .arg("-proc:none")
            .arg("-d")
            .arg(&classes)
            .arg(source);
    });
    let validation = match validation {
        Ok(output) if !output.timed_out && output.status.success() => output,
        other => return command_result(other, toolchain),
    };
    let helper = parent.join("ZXSemanticProbe.java");
    let helper_source = r#"import java.io.*; import java.nio.file.*; import java.util.*; import javax.lang.model.element.*; import javax.lang.model.type.*; import javax.tools.*; import com.sun.source.tree.*; import com.sun.source.util.*;
public final class ZXSemanticProbe {
 static String clean(Object v){return String.valueOf(v).replace('\t',' ').replace('\n',' ').replace('\r',' ');}
 static long line(Trees t, CompilationUnitTree cu, Tree n){long p=t.getSourcePositions().getStartPosition(cu,n); return p<0?0:cu.getLineMap().getLineNumber(p);}
 static String qualified(Element e){if(e==null)return ""; Element owner=e.getEnclosingElement(); String o=owner==null?"":owner.toString(); return o.isEmpty()?e.getSimpleName().toString():o+"."+e.getSimpleName();}
 public static void main(String[] a) throws Exception { if(a.length!=1)System.exit(2); JavaCompiler c=ToolProvider.getSystemJavaCompiler(); if(c==null)System.exit(3); DiagnosticCollector<JavaFileObject>d=new DiagnosticCollector<>(); try(StandardJavaFileManager fm=c.getStandardFileManager(d,null,null)){Iterable<? extends JavaFileObject> fs=fm.getJavaFileObjects(Path.of(a[0]).toFile()); JavacTask task=(JavacTask)c.getTask(null,fm,d,List.of("-proc:none"),null,fs); Iterable<? extends CompilationUnitTree> units=task.parse(); task.analyze(); boolean bad=d.getDiagnostics().stream().anyMatch(x->x.getKind()==Diagnostic.Kind.ERROR); if(bad){for(Diagnostic<?>x:d.getDiagnostics())if(x.getKind()==Diagnostic.Kind.ERROR)System.err.println(x); System.exit(4);} Trees trees=Trees.instance(task); for(CompilationUnitTree cu:units){new TreePathScanner<Void,Void>(){
  @Override public Void visitMethod(MethodTree n,Void p){Element e=trees.getElement(getCurrentPath()); System.out.println("F\t"+line(trees,cu,n)+"\t"+clean(qualified(e))); return super.visitMethod(n,p);}
  @Override public Void visitVariable(VariableTree n,Void p){Element e=trees.getElement(getCurrentPath()); if(e!=null&&e.asType()!=null)System.out.println("T\t"+line(trees,cu,n)+"\t"+clean(e.getSimpleName())+"\t"+clean(e.asType())); return super.visitVariable(n,p);}
  @Override public Void visitMethodInvocation(MethodInvocationTree n,Void p){TreePath select=new TreePath(getCurrentPath(),n.getMethodSelect()); Element e=trees.getElement(select); String callee=e==null?n.getMethodSelect().toString():e.getSimpleName().toString(); String target=qualified(e); String recv=""; if(n.getMethodSelect() instanceof MemberSelectTree m){TypeMirror t=trees.getTypeMirror(new TreePath(select,m.getExpression())); if(t!=null)recv=t.toString();} System.out.println("C\t"+line(trees,cu,n)+"\t"+clean(callee)+"\t"+clean(target)+"\t"+clean(recv)); return super.visitMethodInvocation(n,p);}
 }.scan(cu,null);}}
 }
}
"#;
    if fs::write(&helper, helper_source).is_err() {
        let _ = validation;
        return CompilerValidation::Validated {
            toolchain,
            facts: CompilerSemanticFacts::default(),
        };
    }
    let helper_compile = run_bounded("javac", parent, FRONTEND_TIMEOUT, |command| {
        command
            .arg("-proc:none")
            .arg("-d")
            .arg(&classes)
            .arg(&helper);
    });
    if !matches!(&helper_compile, Ok(output) if !output.timed_out && output.status.success()) {
        return CompilerValidation::Validated {
            toolchain,
            facts: CompilerSemanticFacts::default(),
        };
    }
    if version_of("java", parent).is_none() {
        return CompilerValidation::Validated {
            toolchain,
            facts: CompilerSemanticFacts::default(),
        };
    }
    let output = run_bounded("java", parent, FRONTEND_TIMEOUT, |command| {
        command
            .arg("-cp")
            .arg(&classes)
            .arg("ZXSemanticProbe")
            .arg(source);
    });
    command_result_with_facts(output, toolchain, |output| parse_java_probe(&output.stdout))
}

fn parse_java_probe(bytes: &[u8]) -> CompilerSemanticFacts {
    let mut facts = CompilerSemanticFacts::default();
    for line in String::from_utf8_lossy(bytes).lines() {
        let fields = line.split('\t').collect::<Vec<_>>();
        match fields.as_slice() {
            ["F", line, name] if !name.is_empty() => facts.functions.push(CompilerFunctionFact {
                qualified_name: (*name).to_owned(),
                line: line.parse().ok(),
            }),
            ["T", line, symbol, type_name] if !symbol.is_empty() && !type_name.is_empty() => {
                facts.symbol_types.push(CompilerTypeFact {
                    symbol: (*symbol).to_owned(),
                    type_name: (*type_name).to_owned(),
                    line: line.parse().ok(),
                });
            }
            ["C", line, callee, target, receiver_type] if !callee.is_empty() => {
                facts.calls.push(CompilerCallFact {
                    line: line.parse().ok(),
                    callee: (*callee).to_owned(),
                    receiver_type: (!receiver_type.is_empty()).then(|| (*receiver_type).to_owned()),
                    resolved_targets: (!target.is_empty())
                        .then(|| (*target).to_owned())
                        .into_iter()
                        .collect(),
                });
            }
            _ => {}
        }
    }
    facts.capabilities = Some(SemanticCapabilities {
        parsing: CapabilityLevel::Exact,
        types: CapabilityLevel::Partial,
        calls: CapabilityLevel::Partial,
        control_flow: CapabilityLevel::Partial,
        dataflow: CapabilityLevel::Partial,
        generics: CapabilityLevel::Partial,
        macro_provenance: CapabilityLevel::Unsupported,
        debug_source_correlation: CapabilityLevel::Unsupported,
        interprocedural: CapabilityLevel::Partial,
        concurrency: CapabilityLevel::Partial,
        binary_correlation: CapabilityLevel::Unsupported,
        evidence_source: "javac Tree API + Trees/Semantic elements".into(),
        known_limits: vec![
            "isolated source analysis omits project classpath/module-path unless later supplied by workspace configuration".into(),
            "reflection and runtime-generated targets remain unresolved".into(),
        ],
    });
    facts
}

fn run_kotlin_semantic(source: &Path) -> CompilerValidation {
    let Some(parent) = source.parent() else {
        return CompilerValidation::Unavailable;
    };
    let Some(toolchain) = version_of("kotlinc", parent) else {
        return CompilerValidation::Unavailable;
    };
    let classes = parent.join("zx-kotlin-classes");
    if fs::create_dir_all(&classes).is_err() {
        return CompilerValidation::Unavailable;
    }
    let output = run_bounded("kotlinc", parent, FRONTEND_TIMEOUT, |command| {
        command.arg(source).arg("-d").arg(&classes);
    });
    let validated = match output {
        Ok(output) if !output.timed_out && output.status.success() => output,
        other => return command_result(other, toolchain),
    };
    let Some(_javap_version) = version_of("javap", parent) else {
        let _ = validated;
        return CompilerValidation::Validated {
            toolchain,
            facts: CompilerSemanticFacts::default(),
        };
    };
    let mut class_names = Vec::new();
    collect_class_names(&classes, &classes, &mut class_names);
    let mut facts = CompilerSemanticFacts::default();
    for class_name in class_names.into_iter().take(128) {
        let output = run_bounded("javap", parent, FRONTEND_TIMEOUT, |command| {
            command
                .arg("-classpath")
                .arg(&classes)
                .arg("-c")
                .arg("-p")
                .arg("-s")
                .arg("-l")
                .arg(&class_name);
        });
        let Ok(output) = output else {
            continue;
        };
        if output.timed_out || !output.status.success() {
            continue;
        }
        merge_compiler_facts(&mut facts, parse_javap_facts(&output.stdout));
    }
    facts.capabilities = Some(SemanticCapabilities {
        parsing: CapabilityLevel::Exact,
        types: CapabilityLevel::Partial,
        calls: CapabilityLevel::Partial,
        control_flow: CapabilityLevel::ValidationOnly,
        dataflow: CapabilityLevel::Partial,
        generics: CapabilityLevel::Partial,
        macro_provenance: CapabilityLevel::Unsupported,
        debug_source_correlation: CapabilityLevel::Partial,
        interprocedural: CapabilityLevel::Partial,
        concurrency: CapabilityLevel::Partial,
        binary_correlation: CapabilityLevel::Unsupported,
        evidence_source: "Kotlin compiler JVM bytecode + javap".into(),
        known_limits: vec![
            "post-resolution JVM bytecode is consumed; FIR-specific source facts not present in bytecode remain Partial"
                .into(),
            "reflection, invokedynamic bootstrap behavior and compiler plugins are not executed or guessed".into(),
        ],
    });
    CompilerValidation::Validated { toolchain, facts }
}

fn collect_class_names(root: &Path, directory: &Path, output: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_class_names(root, &path, output);
        } else if path.extension().and_then(|value| value.to_str()) == Some("class") {
            let Ok(relative) = path.strip_prefix(root) else {
                continue;
            };
            let mut name = relative
                .with_extension("")
                .to_string_lossy()
                .replace(['/', '\\'], ".");
            while name.starts_with('.') {
                name.remove(0);
            }
            if !name.is_empty() {
                output.push(name);
            }
        }
    }
}

#[allow(clippy::collapsible_if)]
fn parse_javap_facts(bytes: &[u8]) -> CompilerSemanticFacts {
    let mut facts = CompilerSemanticFacts::default();
    let mut current_function = None::<String>;
    let mut offset_to_line = std::collections::BTreeMap::<u64, u64>::new();
    for line in String::from_utf8_lossy(bytes).lines() {
        let trimmed = line.trim();
        if trimmed.ends_with(';') && trimmed.contains('(') && !trimmed.starts_with("descriptor:") {
            let before = trimmed.split('(').next().unwrap_or_default();
            let name = before
                .split_whitespace()
                .next_back()
                .unwrap_or_default()
                .trim_end_matches(';');
            if !name.is_empty() {
                current_function = Some(name.to_owned());
                facts.functions.push(CompilerFunctionFact {
                    qualified_name: name.to_owned(),
                    line: None,
                });
            }
        }
        if let Some(rest) = trimmed.strip_prefix("line ") {
            if let Some((line_number, offset)) = rest.split_once(':') {
                if let (Ok(line_number), Ok(offset)) =
                    (line_number.trim().parse(), offset.trim().parse())
                {
                    offset_to_line.insert(offset, line_number);
                }
            }
        }
        let Some((offset_text, instruction)) = trimmed.split_once(':') else {
            continue;
        };
        let Ok(offset) = offset_text.trim().parse::<u64>() else {
            continue;
        };
        if !(instruction.contains("invokevirtual")
            || instruction.contains("invokestatic")
            || instruction.contains("invokeinterface")
            || instruction.contains("invokespecial")
            || instruction.contains("invokedynamic"))
        {
            continue;
        }
        let Some(comment) = instruction.split("//").nth(1).map(str::trim) else {
            continue;
        };
        let target = comment
            .strip_prefix("Method ")
            .or_else(|| comment.strip_prefix("InterfaceMethod "))
            .unwrap_or(comment)
            .split(':')
            .next()
            .unwrap_or_default()
            .replace('/', ".");
        let callee = target
            .rsplit(['.', '"'])
            .next()
            .unwrap_or(&target)
            .trim_matches('"')
            .to_owned();
        let line = offset_to_line
            .range(..=offset)
            .next_back()
            .map(|(_, line)| *line);
        if !callee.is_empty() && !target.is_empty() {
            facts.calls.push(CompilerCallFact {
                line,
                callee,
                receiver_type: None,
                resolved_targets: vec![target],
            });
        }
    }
    let _ = current_function;
    facts
}

fn merge_compiler_facts(target: &mut CompilerSemanticFacts, mut source: CompilerSemanticFacts) {
    target.calls.append(&mut source.calls);
    target.symbol_types.append(&mut source.symbol_types);
    target.functions.append(&mut source.functions);
}

fn run_swift_semantic(source: &Path) -> CompilerValidation {
    let Some(parent) = source.parent() else {
        return CompilerValidation::Unavailable;
    };
    let Some(toolchain) = version_of("swiftc", parent) else {
        return CompilerValidation::Unavailable;
    };
    let output = run_bounded("swiftc", parent, FRONTEND_TIMEOUT, |command| {
        command.arg("-typecheck").arg("-dump-ast").arg(source);
    });
    command_result_with_facts(output, toolchain, |output| {
        let bytes = if output.stdout.is_empty() {
            &output.stderr
        } else {
            &output.stdout
        };
        parse_swift_ast(bytes)
    })
}

#[allow(clippy::collapsible_if)]
fn parse_swift_ast(bytes: &[u8]) -> CompilerSemanticFacts {
    let mut facts = CompilerSemanticFacts::default();
    for line in String::from_utf8_lossy(bytes).lines() {
        let trimmed = line.trim();
        let source_line = extract_swift_line(trimmed);
        if trimmed.contains("(func_decl") {
            if let Some(name) = quoted_after(trimmed, "name=").or_else(|| first_quoted(trimmed)) {
                let name = name.split('(').next().unwrap_or(&name).to_owned();
                if !name.is_empty() {
                    facts.functions.push(CompilerFunctionFact {
                        qualified_name: name,
                        line: source_line,
                    });
                }
            }
        }
        if trimmed.contains("declref_expr") || trimmed.contains("member_ref_expr") {
            if let Some(decl) = quoted_after(trimmed, "decl=") {
                let target = decl.split('@').next().unwrap_or(&decl).trim().to_owned();
                let callee = target
                    .rsplit('.')
                    .next()
                    .unwrap_or(&target)
                    .split('(')
                    .next()
                    .unwrap_or(&target)
                    .to_owned();
                if !callee.is_empty() {
                    facts.calls.push(CompilerCallFact {
                        line: source_line,
                        callee,
                        receiver_type: quoted_after(trimmed, "type="),
                        resolved_targets: vec![target],
                    });
                }
            }
        }
    }
    facts.capabilities = Some(SemanticCapabilities {
        parsing: CapabilityLevel::Exact,
        types: CapabilityLevel::Partial,
        calls: CapabilityLevel::Partial,
        control_flow: CapabilityLevel::ValidationOnly,
        dataflow: CapabilityLevel::Partial,
        generics: CapabilityLevel::Partial,
        macro_provenance: CapabilityLevel::Unsupported,
        debug_source_correlation: CapabilityLevel::Partial,
        interprocedural: CapabilityLevel::Partial,
        concurrency: CapabilityLevel::Partial,
        binary_correlation: CapabilityLevel::Unsupported,
        evidence_source: "swiftc typecheck AST".into(),
        known_limits: vec![
            "compiler AST text is version-sensitive; facts not matching the recognized stable fields remain Unknown".into(),
            "ownership/concurrency facts are consumed only when explicitly exposed by the compiler AST".into(),
        ],
    });
    facts
}

fn first_quoted(text: &str) -> Option<String> {
    let start = text.find('"')? + 1;
    let end = text[start..].find('"')? + start;
    Some(text[start..end].to_owned())
}

fn quoted_after(text: &str, marker: &str) -> Option<String> {
    let start = text.find(marker)? + marker.len();
    first_quoted(&text[start..])
}

fn extract_swift_line(text: &str) -> Option<u64> {
    let marker = text.find("line:")? + 5;
    let digits = text[marker..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>();
    digits.parse().ok()
}

fn run_csharp(source: &Path) -> CompilerValidation {
    let Some(parent) = source.parent() else {
        return CompilerValidation::Unavailable;
    };
    let Some(toolchain) = version_of("csc", parent) else {
        return CompilerValidation::Unavailable;
    };
    let output_path = source.with_extension("dll");
    let target = format!("/out:{}", output_path.display());
    let validation = run_bounded("csc", parent, FRONTEND_TIMEOUT, |command| {
        command
            .arg("/nologo")
            .arg("/target:library")
            .arg(target)
            .arg(source);
    });
    match validation {
        Ok(output) if !output.timed_out && output.status.success() => {}
        other => return command_result(other, toolchain),
    }

    let Some((code_analysis, csharp)) = roslyn_assemblies() else {
        return CompilerValidation::Validated {
            toolchain,
            facts: CompilerSemanticFacts::default(),
        };
    };
    if resolve_tool("csi").is_none() {
        return CompilerValidation::Validated {
            toolchain,
            facts: CompilerSemanticFacts::default(),
        };
    }
    let script = parent.join("zx_roslyn_semantic_probe.csx");
    let script_source = roslyn_probe_script(&code_analysis, &csharp);
    if fs::write(&script, script_source).is_err() {
        return CompilerValidation::Validated {
            toolchain,
            facts: CompilerSemanticFacts::default(),
        };
    }
    let output = run_bounded("csi", parent, FRONTEND_TIMEOUT, |command| {
        command.arg("/nologo").arg(&script).arg(source);
    });
    let result = command_result_with_facts(output, toolchain, |output| {
        parse_roslyn_probe(&output.stdout)
    });
    let _ = fs::remove_file(script);
    result
}

#[allow(clippy::collapsible_if)]
fn roslyn_assemblies() -> Option<(PathBuf, PathBuf)> {
    let mut roots = Vec::<PathBuf>::new();
    for tool in ["csi", "csc"] {
        if let Some(executable) = resolve_tool(tool) {
            if let Some(parent) = executable.parent() {
                roots.push(parent.to_path_buf());
                roots.push(parent.join("Roslyn").join("bincore"));
            }
        }
    }
    if let Some(dotnet) = resolve_tool("dotnet") {
        if let Some(root) = dotnet.parent() {
            let sdk = root.join("sdk");
            if let Ok(entries) = fs::read_dir(sdk) {
                let mut versions = entries
                    .flatten()
                    .map(|entry| entry.path())
                    .filter(|path| path.is_dir())
                    .collect::<Vec<_>>();
                versions.sort();
                versions.reverse();
                roots.extend(
                    versions
                        .into_iter()
                        .take(8)
                        .map(|version| version.join("Roslyn").join("bincore")),
                );
            }
        }
    }
    roots.sort();
    roots.dedup();
    for root in roots {
        let code_analysis = root.join("Microsoft.CodeAnalysis.dll");
        let csharp = root.join("Microsoft.CodeAnalysis.CSharp.dll");
        if code_analysis.is_file() && csharp.is_file() {
            return Some((code_analysis, csharp));
        }
    }
    None
}

#[allow(clippy::too_many_lines)]
fn roslyn_probe_script(code_analysis: &Path, csharp: &Path) -> String {
    fn verbatim(path: &Path) -> String {
        path.to_string_lossy().replace('"', "\"\"")
    }
    let template = r#"#r @"__CODE_ANALYSIS__"
#r @"__CSHARP__"
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.FlowAnalysis;
using Microsoft.CodeAnalysis.Operations;
string H(string s) { if (s == null) s = ""; return BitConverter.ToString(Encoding.UTF8.GetBytes(s)).Replace("-", ""); }
var sourcePath = Args[0];
var source = File.ReadAllText(sourcePath);
var tree = CSharpSyntaxTree.ParseText(source, path: sourcePath);
var refs = AppDomain.CurrentDomain.GetAssemblies()
    .Where(a => !a.IsDynamic && !string.IsNullOrEmpty(a.Location) && File.Exists(a.Location))
    .Select(a => MetadataReference.CreateFromFile(a.Location))
    .Cast<MetadataReference>()
    .ToList();
var compilation = CSharpCompilation.Create("zx_probe", new[] { tree }, refs, new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
var model = compilation.GetSemanticModel(tree, true);
var root = tree.GetRoot();
int LineOf(SyntaxNode node) { return tree.GetLineSpan(node.Span).StartLinePosition.Line + 1; }
int BlockLine(BasicBlock block, int fallback) {
    var first = block.Operations.FirstOrDefault();
    if (first != null && first.Syntax != null) return LineOf(first.Syntax);
    if (block.BranchValue != null && block.BranchValue.Syntax != null) return LineOf(block.BranchValue.Syntax);
    return fallback;
}
void EmitOperation(IOperation operation, int fallbackLine) {
    if (operation == null) return;
    var line = operation.Syntax == null ? fallbackLine : LineOf(operation.Syntax);
    if (operation is IInvocationOperation invocation) {
        var method = invocation.TargetMethod;
        var target = method == null ? "" : method.ToDisplayString();
        var callee = method == null ? invocation.Syntax.ToString() : method.Name;
        var receiver = invocation.Instance == null || invocation.Instance.Type == null ? "" : invocation.Instance.Type.ToDisplayString();
        Console.WriteLine("C\t" + line + "\t" + H(callee) + "\t" + H(target) + "\t" + H(receiver));
    } else if (operation is IPropertyReferenceOperation property) {
        Console.WriteLine("T\t" + line + "\t" + H(property.Property.Name) + "\t" + H(property.Property.Type.ToDisplayString()));
    } else if (operation is IFieldReferenceOperation field) {
        Console.WriteLine("T\t" + line + "\t" + H(field.Field.Name) + "\t" + H(field.Field.Type.ToDisplayString()));
    }
    foreach (var child in operation.ChildOperations) EmitOperation(child, line);
}
foreach (var node in root.DescendantNodesAndSelf()) {
    var line = tree.GetLineSpan(node.Span).StartLinePosition.Line + 1;
    if (node is BaseMethodDeclarationSyntax method) {
        var symbol = model.GetDeclaredSymbol(method);
        var functionName = symbol == null ? method.ToString() : symbol.ToDisplayString();
        if (symbol != null) Console.WriteLine("F\t" + line + "\t" + H(functionName));
        if (method.Body != null) {
            var bodyOperation = model.GetOperation(method.Body) as IBlockOperation;
            if (bodyOperation != null) {
                EmitOperation(bodyOperation, line);
                try {
                    var cfg = ControlFlowGraph.Create(bodyOperation);
                    foreach (var block in cfg.Blocks) {
                        var fromLine = BlockLine(block, line);
                        var fall = block.FallThroughSuccessor;
                        if (fall != null && fall.Destination != null) {
                            var kind = block.ConditionKind == ControlFlowConditionKind.WhenFalse ? "T" : block.ConditionKind == ControlFlowConditionKind.WhenTrue ? "F" : "N";
                            Console.WriteLine("E\t" + H(functionName) + "\t" + line + "\t" + fromLine + "\t" + BlockLine(fall.Destination, line) + "\t" + kind);
                        }
                        var conditional = block.ConditionalSuccessor;
                        if (conditional != null && conditional.Destination != null) {
                            var kind = block.ConditionKind == ControlFlowConditionKind.WhenFalse ? "F" : "T";
                            Console.WriteLine("E\t" + H(functionName) + "\t" + line + "\t" + fromLine + "\t" + BlockLine(conditional.Destination, line) + "\t" + kind);
                        }
                    }
                } catch { }
            }
        }
    }
    if (node is VariableDeclaratorSyntax variable) {
        var symbol = model.GetDeclaredSymbol(variable);
        string type = null;
        if (symbol is ILocalSymbol local) type = local.Type.ToDisplayString();
        else if (symbol is IFieldSymbol field) type = field.Type.ToDisplayString();
        if (!string.IsNullOrEmpty(type)) Console.WriteLine("T\t" + line + "\t" + H(variable.Identifier.Text) + "\t" + H(type));
    }
    if (node is ParameterSyntax parameter) {
        var symbol = model.GetDeclaredSymbol(parameter) as IParameterSymbol;
        if (symbol != null) Console.WriteLine("T\t" + line + "\t" + H(parameter.Identifier.Text) + "\t" + H(symbol.Type.ToDisplayString()));
    }
    if (node is InvocationExpressionSyntax call) {
        var info = model.GetSymbolInfo(call);
        var method = info.Symbol as IMethodSymbol;
        var target = method == null ? "" : method.ToDisplayString();
        var callee = call.Expression is MemberAccessExpressionSyntax member ? member.Name.Identifier.Text : call.Expression.ToString();
        string receiver = "";
        if (call.Expression is MemberAccessExpressionSyntax access) receiver = model.GetTypeInfo(access.Expression).Type?.ToDisplayString() ?? "";
        Console.WriteLine("C\t" + line + "\t" + H(callee) + "\t" + H(target) + "\t" + H(receiver));
    }
}
"#;
    template
        .replace("__CODE_ANALYSIS__", &verbatim(code_analysis))
        .replace("__CSHARP__", &verbatim(csharp))
}

#[allow(clippy::collapsible_if)]
fn parse_roslyn_probe(bytes: &[u8]) -> CompilerSemanticFacts {
    let mut facts = CompilerSemanticFacts::default();
    for line in String::from_utf8_lossy(bytes).lines() {
        let fields = line.split('\t').collect::<Vec<_>>();
        match fields.as_slice() {
            ["F", line, name] => {
                if let Some(name) = decode_hex_utf8(name) {
                    if !name.is_empty() {
                        facts.functions.push(CompilerFunctionFact {
                            qualified_name: name,
                            line: line.parse().ok(),
                        });
                    }
                }
            }
            ["T", line, symbol, type_name] => {
                if let (Some(symbol), Some(type_name)) =
                    (decode_hex_utf8(symbol), decode_hex_utf8(type_name))
                {
                    if !symbol.is_empty() && !type_name.is_empty() {
                        facts.symbol_types.push(CompilerTypeFact {
                            symbol,
                            type_name,
                            line: line.parse().ok(),
                        });
                    }
                }
            }
            ["C", line, callee, target, receiver] => {
                let Some(callee) = decode_hex_utf8(callee) else {
                    continue;
                };
                if callee.is_empty() {
                    continue;
                }
                let target = decode_hex_utf8(target).filter(|value| !value.is_empty());
                let receiver_type = decode_hex_utf8(receiver).filter(|value| !value.is_empty());
                facts.calls.push(CompilerCallFact {
                    line: line.parse().ok(),
                    callee,
                    receiver_type,
                    resolved_targets: target.into_iter().collect(),
                });
            }
            ["E", function, function_line, from_line, to_line, kind] => {
                let Some(function) = decode_hex_utf8(function).filter(|value| !value.is_empty())
                else {
                    continue;
                };
                let (Ok(function_line), Ok(from_line), Ok(to_line)) = (
                    function_line.parse::<u64>(),
                    from_line.parse::<u64>(),
                    to_line.parse::<u64>(),
                ) else {
                    continue;
                };
                let kind = match *kind {
                    "T" => ControlEdgeKind::TrueBranch,
                    "F" => ControlEdgeKind::FalseBranch,
                    "N" => ControlEdgeKind::Next,
                    _ => continue,
                };
                facts.control_edges.push(CompilerControlEdgeFact {
                    function,
                    function_line,
                    from_line,
                    to_line,
                    kind,
                });
            }
            _ => {}
        }
    }
    facts.capabilities = Some(SemanticCapabilities {
        parsing: CapabilityLevel::Exact,
        types: CapabilityLevel::Partial,
        calls: CapabilityLevel::Partial,
        control_flow: CapabilityLevel::Partial,
        dataflow: CapabilityLevel::Partial,
        generics: CapabilityLevel::Partial,
        macro_provenance: CapabilityLevel::Unsupported,
        debug_source_correlation: CapabilityLevel::Unsupported,
        interprocedural: CapabilityLevel::Partial,
        concurrency: CapabilityLevel::Partial,
        binary_correlation: CapabilityLevel::Unsupported,
        evidence_source: "Roslyn SemanticModel + IOperation + ControlFlowGraph".into(),
        known_limits: vec![
            "Roslyn IOperation and CFG facts are mapped back to source-line semantic operations conservatively; optimized/generated mappings may remain Partial"
                .into(),
            "project references unavailable to the isolated probe remain unresolved rather than guessed".into(),
        ],
    });
    facts
}

fn decode_hex_utf8(value: &str) -> Option<String> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for index in (0..value.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&value[index..index + 2], 16).ok()?);
    }
    String::from_utf8(bytes).ok()
}

fn run_python(source: &Path) -> CompilerValidation {
    let Some(parent) = source.parent() else {
        return CompilerValidation::Unavailable;
    };
    let Some(toolchain) = version_of("python3", parent) else {
        return CompilerValidation::Unavailable;
    };
    let script = r#"import ast, json, pathlib, symtable, sys
p=pathlib.Path(sys.argv[1]); s=p.read_text(); tree=ast.parse(s, filename=str(p)); symtable.symtable(s, str(p), "exec")
def dotted(n):
    if isinstance(n, ast.Name): return n.id
    if isinstance(n, ast.Attribute):
        b=dotted(n.value); return (b+"." if b else "")+n.attr
    return ""
def ann(n):
    try: return ast.unparse(n) if n is not None else None
    except Exception: return None
facts={"calls":[],"functions":[],"types":[]}
class V(ast.NodeVisitor):
    def visit_FunctionDef(self,n):
        facts["functions"].append({"name":n.name,"line":getattr(n,"lineno",None)})
        for a in list(n.args.posonlyargs)+list(n.args.args)+list(n.args.kwonlyargs):
            t=ann(a.annotation)
            if t: facts["types"].append({"symbol":a.arg,"type":t,"line":getattr(a,"lineno",None)})
        self.generic_visit(n)
    visit_AsyncFunctionDef=visit_FunctionDef
    def visit_AnnAssign(self,n):
        if isinstance(n.target,ast.Name):
            t=ann(n.annotation)
            if t: facts["types"].append({"symbol":n.target.id,"type":t,"line":getattr(n,"lineno",None)})
        self.generic_visit(n)
    def visit_Call(self,n):
        target=dotted(n.func)
        if target:
            facts["calls"].append({"callee":target,"line":getattr(n,"lineno",None)})
        self.generic_visit(n)
V().visit(tree); print(json.dumps(facts, separators=(",",":")))
"#;
    let output = run_bounded("python3", parent, FRONTEND_TIMEOUT, |command| {
        command.arg("-I").arg("-c").arg(script).arg(source);
    });
    command_result_with_facts(output, toolchain, |output| {
        serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .ok()
            .map_or_else(CompilerSemanticFacts::default, |value| {
                parse_python_facts(&value)
            })
    })
}

fn parse_python_facts(root: &serde_json::Value) -> CompilerSemanticFacts {
    let mut facts = CompilerSemanticFacts::default();
    for function in root
        .get("functions")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(name) = function.get("name").and_then(serde_json::Value::as_str) {
            facts.functions.push(CompilerFunctionFact {
                qualified_name: name.to_owned(),
                line: function.get("line").and_then(serde_json::Value::as_u64),
            });
        }
    }
    for call in root
        .get("calls")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(callee) = call.get("callee").and_then(serde_json::Value::as_str) {
            facts.calls.push(CompilerCallFact {
                line: call.get("line").and_then(serde_json::Value::as_u64),
                callee: callee.to_owned(),
                receiver_type: None,
                resolved_targets: Vec::new(),
            });
        }
    }
    for type_fact in root
        .get("types")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        if let (Some(symbol), Some(type_name)) = (
            type_fact.get("symbol").and_then(serde_json::Value::as_str),
            type_fact.get("type").and_then(serde_json::Value::as_str),
        ) {
            facts.symbol_types.push(CompilerTypeFact {
                symbol: symbol.to_owned(),
                type_name: type_name.to_owned(),
                line: type_fact.get("line").and_then(serde_json::Value::as_u64),
            });
        }
    }
    facts.capabilities = Some(SemanticCapabilities {
        parsing: CapabilityLevel::Exact,
        types: CapabilityLevel::Partial,
        calls: CapabilityLevel::Partial,
        control_flow: CapabilityLevel::Partial,
        dataflow: CapabilityLevel::Partial,
        generics: CapabilityLevel::Unknown,
        macro_provenance: CapabilityLevel::Unsupported,
        debug_source_correlation: CapabilityLevel::Unsupported,
        interprocedural: CapabilityLevel::Partial,
        concurrency: CapabilityLevel::Unknown,
        binary_correlation: CapabilityLevel::Unsupported,
        evidence_source: "CPython AST + symtable".into(),
        known_limits: vec![
            "dynamic imports, monkey-patching and runtime dispatch remain unresolved".into(),
            "annotations are type evidence, not a complete runtime type proof".into(),
        ],
    });
    facts
}

fn run_go(source: &Path) -> CompilerValidation {
    let Some(parent) = source.parent() else {
        return CompilerValidation::Unavailable;
    };
    let Some(toolchain) = version_of("go", parent) else {
        return CompilerValidation::Unavailable;
    };
    let helper = parent.join("zx_go_semantic_probe.go");
    let helper_source = r#"package main
import (
  "encoding/json"
  "go/ast"
  "go/importer"
  "go/parser"
  "go/token"
  "go/types"
  "os"
)
type Call struct { Line int `json:"line"`; Callee string `json:"callee"`; ReceiverType string `json:"receiver_type,omitempty"`; Targets []string `json:"targets"` }
type Fn struct { Name string `json:"name"`; Line int `json:"line"` }
type Ty struct { Symbol string `json:"symbol"`; Type string `json:"type"`; Line int `json:"line"` }
type Facts struct { Calls []Call `json:"calls"`; Functions []Fn `json:"functions"`; Types []Ty `json:"types"` }
func objName(obj types.Object) string { if obj==nil { return "" }; if obj.Pkg()!=nil { return obj.Pkg().Path()+"."+obj.Name() }; return obj.Name() }
func main(){
  if len(os.Args)<2 { os.Exit(2) }
  fset:=token.NewFileSet(); file,err:=parser.ParseFile(fset,os.Args[len(os.Args)-1],nil,parser.AllErrors); if err!=nil && file==nil { os.Exit(3) }
  info:=&types.Info{Types:map[ast.Expr]types.TypeAndValue{},Defs:map[*ast.Ident]types.Object{},Uses:map[*ast.Ident]types.Object{},Selections:map[*ast.SelectorExpr]*types.Selection{}}
  conf:=types.Config{Importer:importer.Default(),Error:func(error){}}
  _,_=conf.Check("zxprobe",fset,[]*ast.File{file},info)
  out:=Facts{Calls:[]Call{},Functions:[]Fn{},Types:[]Ty{}}
  ast.Inspect(file,func(n ast.Node) bool {
    switch x:=n.(type) {
    case *ast.FuncDecl:
      out.Functions=append(out.Functions,Fn{Name:x.Name.Name,Line:fset.Position(x.Pos()).Line})
    case *ast.CallExpr:
      c:=Call{Line:fset.Position(x.Pos()).Line,Targets:[]string{}}
      switch f:=x.Fun.(type) {
      case *ast.Ident:
        c.Callee=f.Name; if o:=info.Uses[f]; o!=nil { t:=objName(o); if t!="" { c.Targets=[]string{t} } }
      case *ast.SelectorExpr:
        c.Callee=f.Sel.Name
        if sel:=info.Selections[f]; sel!=nil { c.ReceiverType=sel.Recv().String(); if o:=sel.Obj(); o!=nil { t:=objName(o); if t!="" { c.Targets=[]string{t} } } } else if o:=info.Uses[f.Sel]; o!=nil { t:=objName(o); if t!="" { c.Targets=[]string{t} } }
      }
      if c.Callee!="" { out.Calls=append(out.Calls,c) }
    case *ast.Ident:
      if o:=info.Defs[x]; o!=nil && o.Type()!=nil { out.Types=append(out.Types,Ty{Symbol:x.Name,Type:o.Type().String(),Line:fset.Position(x.Pos()).Line}) }
    }
    return true
  })
  _=json.NewEncoder(os.Stdout).Encode(out)
}
"#;
    if fs::write(&helper, helper_source).is_err() {
        return CompilerValidation::Unavailable;
    }
    let output = run_bounded("go", parent, FRONTEND_TIMEOUT, |command| {
        command.arg("run").arg(&helper).arg("--").arg(source);
    });
    let result = command_result_with_facts(output, toolchain, |output| {
        serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .ok()
            .map_or_else(CompilerSemanticFacts::default, |value| {
                parse_go_facts(&value)
            })
    });
    let _ = fs::remove_file(helper);
    result
}

fn parse_go_facts(root: &serde_json::Value) -> CompilerSemanticFacts {
    let mut facts = CompilerSemanticFacts::default();
    for function in root
        .get("functions")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(name) = function.get("name").and_then(serde_json::Value::as_str) {
            facts.functions.push(CompilerFunctionFact {
                qualified_name: name.to_owned(),
                line: function.get("line").and_then(serde_json::Value::as_u64),
            });
        }
    }
    for call in root
        .get("calls")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(callee) = call.get("callee").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let targets = call
            .get("targets")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        facts.calls.push(CompilerCallFact {
            line: call.get("line").and_then(serde_json::Value::as_u64),
            callee: callee.to_owned(),
            receiver_type: call
                .get("receiver_type")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            resolved_targets: targets,
        });
    }
    for type_fact in root
        .get("types")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        if let (Some(symbol), Some(type_name)) = (
            type_fact.get("symbol").and_then(serde_json::Value::as_str),
            type_fact.get("type").and_then(serde_json::Value::as_str),
        ) {
            facts.symbol_types.push(CompilerTypeFact {
                symbol: symbol.to_owned(),
                type_name: type_name.to_owned(),
                line: type_fact.get("line").and_then(serde_json::Value::as_u64),
            });
        }
    }
    facts.capabilities = Some(SemanticCapabilities {
        parsing: CapabilityLevel::Exact,
        types: CapabilityLevel::Partial,
        calls: CapabilityLevel::Partial,
        control_flow: CapabilityLevel::Partial,
        dataflow: CapabilityLevel::Partial,
        generics: CapabilityLevel::Partial,
        macro_provenance: CapabilityLevel::Unsupported,
        debug_source_correlation: CapabilityLevel::Unsupported,
        interprocedural: CapabilityLevel::Partial,
        concurrency: CapabilityLevel::Partial,
        binary_correlation: CapabilityLevel::Unsupported,
        evidence_source: "go/parser + go/types".into(),
        known_limits: vec![
            "imports unavailable to the local Go importer remain unresolved rather than guessed"
                .into(),
            "generated code and build-tag context require the matching semantic fingerprint".into(),
        ],
    });
    facts
}

fn run_typescript(source: &Path, language: LanguageKind) -> CompilerValidation {
    let Some(parent) = source.parent() else {
        return CompilerValidation::Unavailable;
    };
    let Some(toolchain) = version_of("tsc", parent) else {
        return CompilerValidation::Unavailable;
    };
    let validation = run_bounded("tsc", parent, FRONTEND_TIMEOUT, |command| {
        command
            .arg("--pretty")
            .arg("false")
            .arg("--noEmit")
            .arg("--skipLibCheck")
            .arg("--target")
            .arg("ES2022");
        // The probe compiles one isolated file from a sandbox directory. Without
        // an explicit (empty) type-root, the compiler walks the sandbox
        // directory's ancestors and silently includes ambient `@types`
        // packages that belong to the host, turning unrelated host state into
        // false source diagnostics.
        let empty_types = parent.join("zx-empty-types");
        if fs::create_dir_all(&empty_types).is_ok() {
            command.arg("--typeRoots").arg(&empty_types);
        }
        if language == LanguageKind::JavaScript {
            command.arg("--allowJs").arg("--checkJs").arg("false");
        }
        // JSX syntax is rejected outright unless a `--jsx` mode is supplied;
        // `preserve` parses JSX without requiring the host's React type
        // packages, which the isolated probe deliberately does not load.
        if source
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                extension.eq_ignore_ascii_case("tsx") || extension.eq_ignore_ascii_case("jsx")
            })
        {
            command.arg("--jsx").arg("preserve");
        }
        command.arg(source);
    });
    let output = match validation {
        // A timeout is an infrastructure outcome, not a source verdict.
        Ok(output) if output.timed_out => return CompilerValidation::Unavailable,
        Ok(output) => output,
        Err(SandboxedRunError::Unavailable | SandboxedRunError::Io) => {
            return CompilerValidation::Unavailable;
        }
    };
    // The producer's positioned diagnostics are the actual evidence. A
    // non-zero status alone (or the human-readable message it carries) must
    // never be the only trace of a rejected TypeScript source.
    let diagnostics = parse_tsc_diagnostics(&output, source);
    if !output.status.success() {
        return CompilerValidation::Rejected {
            toolchain,
            message: rejected_message(&output),
            diagnostics,
        };
    }
    let mut facts = CompilerSemanticFacts {
        diagnostics,
        ..CompilerSemanticFacts::default()
    };
    let Some(tsc) = resolve_tool("tsc") else {
        return CompilerValidation::Validated { toolchain, facts };
    };
    let Some(library) = typescript_library(&tsc) else {
        return CompilerValidation::Validated { toolchain, facts };
    };
    let helper = parent.join("zx_ts_semantic_probe.js");
    let helper_source = r#"const ts=require(process.argv[2]); const sourcePath=process.argv[3]; const allowJs=process.argv[4]==='1';
const options={target:ts.ScriptTarget.ES2022,noEmit:true,allowJs,checkJs:false}; const program=ts.createProgram([sourcePath],options); const checker=program.getTypeChecker(); const sf=program.getSourceFile(sourcePath); const facts={calls:[],functions:[],types:[]};
function line(n){return sf.getLineAndCharacterOfPosition(n.getStart(sf)).line+1;} function q(sym){if(!sym)return ''; try{return checker.getFullyQualifiedName(sym).replace(/^\".*\"\./,'');}catch{return sym.getName? sym.getName():'';}}
function visit(n){
 if(ts.isFunctionDeclaration(n)||ts.isMethodDeclaration(n)||ts.isFunctionExpression(n)||ts.isArrowFunction(n)){const sym=n.name?checker.getSymbolAtLocation(n.name):undefined; const name=sym?q(sym):(n.name&&n.name.getText(sf))||'<anonymous>'; facts.functions.push({name,line:line(n)});}
 if(ts.isVariableDeclaration(n)||ts.isParameter(n)||ts.isPropertyDeclaration(n)){if(n.name&&ts.isIdentifier(n.name)){const t=checker.getTypeAtLocation(n); facts.types.push({symbol:n.name.text,type:checker.typeToString(t),line:line(n)});}}
 if(ts.isCallExpression(n)||ts.isNewExpression(n)){const sig=checker.getResolvedSignature(n); let target=''; if(sig&&sig.declaration){const sym=sig.declaration.symbol||checker.getSymbolAtLocation(sig.declaration.name||n.expression); target=q(sym);} const text=n.expression?n.expression.getText(sf):''; const callee=text.split('.').pop()||text; let receiver_type=''; if(n.expression&&ts.isPropertyAccessExpression(n.expression)){receiver_type=checker.typeToString(checker.getTypeAtLocation(n.expression.expression));} facts.calls.push({callee,line:line(n),receiver_type,targets:target?[target]:[]});}
 ts.forEachChild(n,visit);
} if(sf)visit(sf); process.stdout.write(JSON.stringify(facts));
"#;
    if fs::write(&helper, helper_source).is_err() {
        return CompilerValidation::Validated { toolchain, facts };
    }
    let output = run_bounded("node", parent, FRONTEND_TIMEOUT, |command| {
        command.arg(&helper).arg(&library).arg(source).arg(
            if language == LanguageKind::JavaScript {
                "1"
            } else {
                "0"
            },
        );
    });
    // The semantic probe is an optional enrichment of an already accepted
    // source: if it cannot run, the compiler's own diagnostics remain the
    // authoritative evidence rather than being discarded.
    if let Ok(output) = &output
        && !output.timed_out
        && output.status.success()
        && let Ok(value) = serde_json::from_slice::<serde_json::Value>(&output.stdout)
    {
        let probed = parse_typescript_facts(&value);
        facts.functions = probed.functions;
        facts.calls = probed.calls;
        facts.symbol_types = probed.symbol_types;
        facts.capabilities = probed.capabilities;
    }
    let _ = fs::remove_file(helper);
    CompilerValidation::Validated { toolchain, facts }
}

/// Locates the TypeScript compiler library for the shim that `resolve_tool`
/// found. npm installs expose `tsc` as a `.bin` shim (Windows: `.cmd`) whose
/// sibling layout differs from a plain `typescript/bin/tsc` script, so every
/// installed layout is probed explicitly instead of assuming one.
fn typescript_library(tsc: &Path) -> Option<PathBuf> {
    let directory = tsc.parent()?;
    [
        // npm `<prefix>/node_modules/.bin/tsc.cmd`
        directory
            .join("..")
            .join("typescript")
            .join("lib")
            .join("typescript.js"),
        // global npm `<prefix>/tsc.cmd`
        directory
            .join("..")
            .join("node_modules")
            .join("typescript")
            .join("lib")
            .join("typescript.js"),
        // `<project>/node_modules/.bin/tsc`
        directory
            .join("node_modules")
            .join("typescript")
            .join("lib")
            .join("typescript.js"),
        // `typescript/bin/tsc`
        directory.join("..").join("lib").join("typescript.js"),
        // plain `typescript/lib` directory
        directory.join("lib").join("typescript.js"),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

/// Parses the positioned `tsc --pretty false` diagnostic lines into structured
/// compiler evidence for the analyzed source.
///
/// The producer prints one diagnostic per line as
/// `path(line,col): severity TS####: message`. Continuation lines are not
/// separate diagnostics and are ignored; diagnostics for other files (for
/// example a shared declaration file) are dropped because the isolated probe
/// only maps this source's evidence onto the workspace record.
fn parse_tsc_diagnostics(output: &SandboxedOutput, source: &Path) -> Vec<CompilerDiagnostic> {
    let source_name = source.file_name();
    let mut diagnostics = Vec::new();
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        for line in text.lines() {
            if let Some(diagnostic) = parse_tsc_diagnostic_line(line, source_name) {
                diagnostics.push(diagnostic);
            }
        }
    }
    stabilize_compiler_diagnostics(&mut diagnostics);
    diagnostics
}

fn parse_tsc_diagnostic_line(
    line: &str,
    source_name: Option<&std::ffi::OsStr>,
) -> Option<CompilerDiagnostic> {
    let mut search_from = 0;
    while let Some(relative_open) = line.get(search_from..)?.find('(') {
        let open = search_from + relative_open;
        search_from = open + 1;
        let after_open = line.get(open + 1..)?;
        let Some(close) = after_open.find("): ") else {
            continue;
        };
        let position = &after_open[..close];
        let Some((line_text, column_text)) = position.split_once(',') else {
            continue;
        };
        let (Ok(line_number), Ok(column)) = (
            line_text.trim().parse::<u64>(),
            column_text.trim().parse::<u64>(),
        ) else {
            continue;
        };
        let file = &line[..open];
        // tsc emits host-native separators, but a diagnostic emitted on
        // Windows may still be parsed on Unix (and vice versa), so accept
        // both separators instead of delegating to the host Path parser.
        let file_name = file.rsplit(['/', '\\']).next().unwrap_or_default();
        let file_matches =
            !file_name.is_empty() && source_name == Some(std::ffi::OsStr::new(file_name));
        if !file_matches {
            continue;
        }
        let rest = &after_open[close + 3..];
        let (severity, rest) = rest.split_once(' ')?;
        let severity = match severity {
            "error" => "error",
            "warning" => "warning",
            _ => "note",
        };
        let (code, message) = match rest.split_once(':') {
            Some((code, message)) if code.starts_with("TS") => {
                (Some(code.to_owned()), message.trim())
            }
            _ => (None, rest),
        };
        return Some(CompilerDiagnostic {
            severity: severity.to_owned(),
            message: message.chars().take(512).collect(),
            code,
            line: Some(line_number),
            column: Some(column),
            end_line: None,
            end_column: None,
        });
    }
    None
}

fn parse_typescript_facts(root: &serde_json::Value) -> CompilerSemanticFacts {
    let mut facts = CompilerSemanticFacts::default();
    for function in root
        .get("functions")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(name) = function.get("name").and_then(serde_json::Value::as_str) {
            facts.functions.push(CompilerFunctionFact {
                qualified_name: name.to_owned(),
                line: function.get("line").and_then(serde_json::Value::as_u64),
            });
        }
    }
    for call in root
        .get("calls")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(callee) = call.get("callee").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let targets = call
            .get("targets")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        facts.calls.push(CompilerCallFact {
            line: call.get("line").and_then(serde_json::Value::as_u64),
            callee: callee.to_owned(),
            receiver_type: call
                .get("receiver_type")
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_owned),
            resolved_targets: targets,
        });
    }
    for type_fact in root
        .get("types")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        if let (Some(symbol), Some(type_name)) = (
            type_fact.get("symbol").and_then(serde_json::Value::as_str),
            type_fact.get("type").and_then(serde_json::Value::as_str),
        ) {
            facts.symbol_types.push(CompilerTypeFact {
                symbol: symbol.to_owned(),
                type_name: type_name.to_owned(),
                line: type_fact.get("line").and_then(serde_json::Value::as_u64),
            });
        }
    }
    facts.capabilities = Some(SemanticCapabilities {
        parsing: CapabilityLevel::Exact,
        types: CapabilityLevel::Partial,
        calls: CapabilityLevel::Partial,
        control_flow: CapabilityLevel::Partial,
        dataflow: CapabilityLevel::Partial,
        generics: CapabilityLevel::Partial,
        macro_provenance: CapabilityLevel::Unsupported,
        debug_source_correlation: CapabilityLevel::Unsupported,
        interprocedural: CapabilityLevel::Partial,
        concurrency: CapabilityLevel::Partial,
        binary_correlation: CapabilityLevel::Unsupported,
        evidence_source: "TypeScript TypeChecker".into(),
        known_limits: vec![
            "isolated single-file program omits project tsconfig path mappings and ambient project context unless supplied by future workspace configuration"
                .into(),
            "dynamic property access remains unresolved unless TypeChecker returns a unique signature".into(),
        ],
    });
    facts
}

fn command_result_with_facts(
    output: Result<SandboxedOutput, SandboxedRunError>,
    toolchain: String,
    facts: impl FnOnce(&SandboxedOutput) -> CompilerSemanticFacts,
) -> CompilerValidation {
    match output {
        // Infrastructure outcomes never produce a source verdict: timeouts and
        // spawn/pipe failures must not be reported as compiler rejections.
        Ok(output) if output.timed_out => CompilerValidation::Unavailable,
        Ok(output) if output.status.success() => CompilerValidation::Validated {
            toolchain,
            facts: facts(&output),
        },
        Ok(output) => CompilerValidation::Rejected {
            toolchain,
            message: rejected_message(&output),
            diagnostics: Vec::new(),
        },
        Err(SandboxedRunError::Unavailable | SandboxedRunError::Io) => {
            // Sandbox unavailability and spawn/pipe infrastructure failures
            // are not source verdicts either.
            CompilerValidation::Unavailable
        }
    }
}

fn command_result(
    output: Result<SandboxedOutput, SandboxedRunError>,
    toolchain: String,
) -> CompilerValidation {
    match output {
        Ok(output) if output.timed_out => CompilerValidation::Unavailable,
        Ok(output) if output.status.success() => CompilerValidation::Validated {
            toolchain,
            facts: CompilerSemanticFacts::default(),
        },
        Ok(output) => CompilerValidation::Rejected {
            toolchain,
            message: rejected_message(&output),
            diagnostics: Vec::new(),
        },
        Err(SandboxedRunError::Unavailable | SandboxedRunError::Io) => {
            // Sandbox unavailability and spawn/pipe infrastructure failures
            // are not source verdicts either.
            CompilerValidation::Unavailable
        }
    }
}

fn rejected_message(output: &SandboxedOutput) -> String {
    let mut message = if output.stderr.is_empty() {
        String::from_utf8_lossy(&output.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    message.truncate(800);
    append_output_limit_notes(&mut message, output);
    message
}

fn append_output_limit_notes(message: &mut String, output: &SandboxedOutput) {
    if output.stdout_truncated || output.stderr_truncated {
        message.push_str("; compiler output truncated by sandbox limit");
    }
}

fn run_bounded(
    tool: &str,
    current_dir: &Path,
    timeout: Duration,
    configure: impl FnOnce(&mut Command),
) -> Result<SandboxedOutput, SandboxedRunError> {
    let executable = resolve_tool(tool).ok_or(SandboxedRunError::Unavailable)?;
    run_bounded_executable(&executable, current_dir, timeout, configure)
}

/// Runs a resolved executable inside the bounded sandbox. Callers that must
/// select the executable themselves (single-file `rustc` probes target the
/// real toolchain binary instead of the `rustup` proxy) use this variant.
fn run_bounded_executable(
    executable: &Path,
    current_dir: &Path,
    timeout: Duration,
    configure: impl FnOnce(&mut Command),
) -> Result<SandboxedOutput, SandboxedRunError> {
    let executable = executable.to_path_buf();
    let shim = is_script_shim(&executable);
    // A `.cmd`/`.bat` shim cannot be spawned directly on Windows; it must run
    // through the trusted command interpreter. The interpreter is resolved
    // from the real system root, never from PATH or an untrusted workspace.
    let program = if shim {
        command_interpreter().ok_or(SandboxedRunError::Unavailable)?
    } else {
        executable.clone()
    };
    let mut payload = Command::new(&program);
    if shim {
        // `resolve_tool` canonicalizes with the `\\?\` verbatim prefix, which
        // `cmd.exe` cannot open; the shim must be addressed by its normal
        // native path.
        payload
            .arg("/D")
            .arg("/C")
            .arg("call")
            .arg(native_path(&executable));
    }
    configure(&mut payload);
    let payload_args = payload
        .get_args()
        .map(std::ffi::OsStr::to_os_string)
        .collect::<Vec<_>>();

    let limiter = linux_resource_limiter();
    let mut command = if let Some(limiter) = limiter.as_ref() {
        let mut command = Command::new(limiter);
        command
            .arg("--as=4294967296")
            .arg("--nproc=256")
            .arg("--nofile=512")
            .arg("--fsize=134217728")
            .arg("--cpu=30")
            .arg("--")
            .arg(&executable)
            .args(&payload_args);
        command
    } else {
        let mut command = Command::new(&program);
        command.args(&payload_args);
        command
    };
    command
        .current_dir(current_dir)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_sandbox_environment(&mut command, &executable, current_dir);
    let mut child = ManagedChild::spawn(&mut command).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            SandboxedRunError::Unavailable
        } else {
            SandboxedRunError::Io
        }
    })?;
    let stdout_reader = child
        .stdout
        .take()
        .map(|stream| spawn_capture(stream, FRONTEND_OUTPUT_LIMIT));
    let stderr_reader = child
        .stderr
        .take()
        .map(|stream| spawn_capture(stream, FRONTEND_OUTPUT_LIMIT));

    let started = Instant::now();
    let mut timed_out = false;
    let outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(Some(status)),
            Ok(None) if started.elapsed() < timeout => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                timed_out = true;
                break Ok(None);
            }
            Err(_) => break Err(SandboxedRunError::Io),
        }
    };
    // Stop descendants on normal parent exit too: inherited pipes must close
    // before joining the bounded capture readers; the platform note is not a
    // tool verdict and is intentionally not carried further.
    let _ = child.stop_tree();
    let status = match outcome {
        Ok(Some(status)) => Ok(status),
        Ok(None) => child.wait().map_err(|_| SandboxedRunError::Io),
        Err(error) => Err(error),
    };
    let stdout = join_capture(stdout_reader);
    let stderr = join_capture(stderr_reader);
    let status = status?;
    let stdout = stdout?;
    let stderr = stderr?;
    Ok(SandboxedOutput {
        status,
        stdout: stdout.bytes,
        stderr: stderr.bytes,
        stdout_truncated: stdout.truncated,
        stderr_truncated: stderr.truncated,
        timed_out,
    })
}

#[cfg(target_os = "linux")]
fn linux_resource_limiter() -> Option<PathBuf> {
    resolve_tool("prlimit")
}

#[cfg(not(target_os = "linux"))]
fn linux_resource_limiter() -> Option<PathBuf> {
    None
}

fn resolve_tool(tool: &str) -> Option<PathBuf> {
    let requested = Path::new(tool);
    let cwd = env::current_dir()
        .ok()
        .and_then(|path| fs::canonicalize(path).ok());
    if requested.components().count() > 1 {
        if !requested.is_absolute() {
            return None;
        }
        let candidate = canonical_tool_identity(requested)?;
        if !candidate.is_file() {
            return None;
        }
        if cwd.as_ref().is_some_and(|cwd| candidate.starts_with(cwd)) {
            return None;
        }
        return Some(candidate);
    }
    let path = env::var_os("PATH")?;
    for directory in env::split_paths(&path) {
        if !directory.is_absolute() {
            continue;
        }
        for candidate in executable_candidates(&directory, tool) {
            let Some(candidate) = canonical_tool_identity(&candidate) else {
                continue;
            };
            if !candidate.is_file()
                || cwd.as_ref().is_some_and(|cwd| candidate.starts_with(cwd))
                || is_inside_zx_workspace(&candidate)
            {
                continue;
            }
            return Some(candidate);
        }
    }
    None
}

fn canonical_tool_identity(candidate: &Path) -> Option<PathBuf> {
    // Canonicalizing the file itself would resolve a shim like
    // `rustc.exe -> rustup.exe` to its target, and the spawned child would
    // then be named `rustup`: `rustup --version` still answers, but tool
    // arguments such as `--edition` get rejected as unknown CLI arguments.
    // Canonicalizing only the parent directory keeps the requested file name
    // (and therefore the argv0 tool identity) intact.
    let file_name = candidate.file_name()?;
    let directory = candidate.parent()?;
    let directory = fs::canonicalize(directory).ok()?;
    let linked = directory.join(file_name);
    linked.is_file().then_some(linked)
}

fn is_inside_zx_workspace(candidate: &Path) -> bool {
    candidate
        .ancestors()
        .filter(|ancestor| ancestor.parent().is_some())
        .any(|ancestor| ancestor.join(".zx").is_dir())
}

#[cfg(windows)]
fn executable_candidates(directory: &Path, tool: &str) -> Vec<PathBuf> {
    // npm and other Windows tool ecosystem installers expose command-line
    // tools as `.cmd`/`.bat` shims, not native `.exe` files. Omitting them made
    // declared LanguageKind::TypeScript support permanently unavailable on a
    // standard Windows Node.js installation even when `tsc` was on PATH.
    vec![
        directory.join(format!("{tool}.exe")),
        directory.join(format!("{tool}.cmd")),
        directory.join(format!("{tool}.bat")),
        directory.join(tool),
    ]
}

#[cfg(not(windows))]
fn executable_candidates(directory: &Path, tool: &str) -> Vec<PathBuf> {
    vec![directory.join(tool)]
}

/// True for Windows command shims, which cannot be spawned as executables.
fn is_script_shim(path: &Path) -> bool {
    #[cfg(windows)]
    {
        path.extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                extension.eq_ignore_ascii_case("cmd") || extension.eq_ignore_ascii_case("bat")
            })
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Removes the Windows `\\?\` verbatim prefix. Verbatim paths are valid for
/// Win32 file APIs but `cmd.exe` and npm shims resolve `%dp0%`/`node` with
/// lexical paths, so shims must see the ordinary drive or UNC form.
fn native_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.as_os_str().to_string_lossy();
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            if rest.len() >= 2 && rest.as_bytes().get(1) == Some(&b':') {
                return PathBuf::from(rest);
            }
            if let Some(unc) = rest.strip_prefix("UNC\\") {
                return PathBuf::from(format!(r"\\{unc}"));
            }
        }
    }
    path.to_path_buf()
}

/// Resolves the trusted Windows command interpreter from the real system root.
#[cfg(windows)]
fn command_interpreter() -> Option<PathBuf> {
    let root = env::var_os("SystemRoot")?;
    let candidate = PathBuf::from(root).join("System32").join("cmd.exe");
    candidate.is_file().then_some(candidate)
}

#[cfg(not(windows))]
fn command_interpreter() -> Option<PathBuf> {
    None
}

fn apply_sandbox_environment(command: &mut Command, executable: &Path, temp_dir: &Path) {
    let mut paths = Vec::new();
    if let Some(parent) = executable.parent() {
        paths.push(native_path(parent));
    }
    #[cfg(windows)]
    {
        // A resolved npm shim re-executes `node`; the interpreter's directory
        // must therefore be present even though the shim path itself is not
        // Node's installation directory.
        if let Some(node) = resolve_tool("node")
            && let Some(parent) = node.parent()
        {
            paths.push(native_path(parent));
        }
    }
    #[cfg(unix)]
    {
        paths.push(PathBuf::from("/usr/bin"));
        paths.push(PathBuf::from("/bin"));
    }
    #[cfg(windows)]
    if let Some(system_root) = env::var_os("SystemRoot") {
        let root = PathBuf::from(system_root);
        paths.push(root.join("System32"));
        command.env("SystemRoot", &root);
        // `.cmd` shims consult COMSPEC/PATHEXT; both are removed by
        // `env_clear`, so restore the trusted system values explicitly.
        command.env("COMSPEC", root.join("System32").join("cmd.exe"));
        command.env("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    }
    if let Ok(path) = env::join_paths(paths) {
        command.env("PATH", path);
    }
    command.env("TMPDIR", temp_dir);
    command.env("TMP", temp_dir);
    command.env("TEMP", temp_dir);
    command.env("HOME", temp_dir);
    command.env("USERPROFILE", temp_dir);
    apply_host_toolchain_environment(command, executable);
}

fn apply_host_toolchain_environment(command: &mut Command, executable: &Path) {
    let rust_tool = executable
        .file_stem()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "rustc" | "rustup" | "cargo"
            )
        });
    if !rust_tool {
        return;
    }
    if let Some(home) = trusted_toolchain_home("RUSTUP_HOME", ".rustup") {
        command.env("RUSTUP_HOME", home);
    }
    if let Some(home) = trusted_toolchain_home("CARGO_HOME", ".cargo") {
        command.env("CARGO_HOME", home);
    }
    if let Some(toolchain) = env::var_os("RUSTUP_TOOLCHAIN") {
        command.env("RUSTUP_TOOLCHAIN", toolchain);
    }
}

fn trusted_toolchain_home(variable: &str, default_child: &str) -> Option<PathBuf> {
    let candidate = env::var_os(variable).map(PathBuf::from).or_else(|| {
        env::var_os("USERPROFILE")
            .or_else(|| env::var_os("HOME"))
            .map(PathBuf::from)
            .map(|home| home.join(default_child))
    })?;
    if !candidate.is_absolute() || !candidate.is_dir() {
        return None;
    }
    let candidate = fs::canonicalize(candidate).ok()?;
    let cwd = env::current_dir()
        .ok()
        .and_then(|path| fs::canonicalize(path).ok());
    (!cwd.as_ref().is_some_and(|cwd| candidate.starts_with(cwd))).then_some(candidate)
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
) -> Result<CapturedOutput, SandboxedRunError> {
    match handle {
        Some(handle) => handle
            .join()
            .map_err(|_| SandboxedRunError::Io)?
            .map_err(|_| SandboxedRunError::Io),
        None => Ok(CapturedOutput {
            bytes: Vec::new(),
            truncated: false,
        }),
    }
}

struct FunctionDraft {
    id: u32,
    file_id: FileId,
    qualified_name: String,
    parameters: Vec<String>,
    start: u64,
    end: u64,
    line: u64,
    operations: Vec<SemanticOp>,
    provenance: Provenance,
}

struct LineContext<'a> {
    file_id: FileId,
    line_no: u64,
    start: u64,
    end: u64,
    language: LanguageKind,
    provenance: &'a Provenance,
}

fn lower_static(
    file_id: FileId,
    relative_path: &Path,
    language: LanguageKind,
    content_hash: ContentHash,
    text: &str,
) -> SemanticFile {
    let provenance = Provenance::static_lowering("zx-compiler-frontends");
    let mut functions = Vec::new();
    let mut ffi_boundaries = Vec::new();
    let lines = line_ranges(text);

    let mut current_name = "<module>".to_owned();
    let mut current_start = 0_u64;
    let mut current_line = 1_u64;
    let mut parameters = Vec::new();
    let mut operations = Vec::new();
    let mut next_op = 0_u32;

    for (line_no, start, end, line) in lines {
        if let Some((name, params)) = function_declaration(language, line) {
            if !operations.is_empty() {
                let mut finished = std::mem::take(&mut operations);
                mark_rust_tail_return(language, &mut finished);
                functions.push(build_function(FunctionDraft {
                    id: u32::try_from(functions.len()).unwrap_or(u32::MAX),
                    file_id,
                    qualified_name: current_name,
                    parameters,
                    start: current_start,
                    end: start,
                    line: current_line,
                    operations: finished,
                    provenance: provenance.clone(),
                }));
            }
            current_name = name;
            parameters = params;
            current_start = start;
            current_line = line_no;
            next_op = 0;
        }

        if let Some(symbol) = ffi_declaration(language, line) {
            ffi_boundaries.push(FfiBoundary {
                symbol,
                abi: ffi_abi(language, line),
                imported: true,
                span: SourceSpan {
                    file_id,
                    start_byte: start,
                    end_byte: end,
                    line: line_no,
                },
                provenance: provenance.clone(),
            });
        }

        let context = LineContext {
            file_id,
            line_no,
            start,
            end,
            language,
            provenance: &provenance,
        };
        let mut op = lower_line(&context, line, next_op);
        if op.is_some() {
            next_op += 1;
        }
        operations.extend(op.take());
    }

    if !operations.is_empty() || functions.is_empty() {
        mark_rust_tail_return(language, &mut operations);
        functions.push(build_function(FunctionDraft {
            id: u32::try_from(functions.len()).unwrap_or(u32::MAX),
            file_id,
            qualified_name: current_name,
            parameters,
            start: current_start,
            end: u64::try_from(text.len()).unwrap_or(u64::MAX),
            line: current_line,
            operations,
            provenance: provenance.clone(),
        }));
    }

    SemanticFile {
        file_id,
        relative_path: relative_path.to_path_buf(),
        language,
        content_hash,
        compiler_validated: false,
        functions,
        ffi_boundaries,
        diagnostics: Vec::new(),
        capabilities: SemanticCapabilities::default(),
        provenance,
        compiler_diagnostics: Vec::new(),
        compiler_status: CompilerValidationStatus::NotAttempted,
    }
}

fn build_function(draft: FunctionDraft) -> SemanticFunction {
    let mut cfg_edges = Vec::new();
    for pair in draft.operations.windows(2) {
        cfg_edges.push(ControlEdge {
            from: pair[0].id,
            to: pair[1].id,
            kind: ControlEdgeKind::Next,
        });
    }
    for (index, operation) in draft.operations.iter().enumerate() {
        if operation.kind == SemanticOpKind::Branch {
            if let Some(next) = draft.operations.get(index + 1) {
                cfg_edges.push(ControlEdge {
                    from: operation.id,
                    to: next.id,
                    kind: ControlEdgeKind::TrueBranch,
                });
            }
            if let Some(skip) = draft.operations.get(index + 2) {
                cfg_edges.push(ControlEdge {
                    from: operation.id,
                    to: skip.id,
                    kind: ControlEdgeKind::FalseBranch,
                });
            }
        }
    }
    SemanticFunction {
        id: draft.id,
        qualified_name: draft.qualified_name,
        parameters: draft.parameters,
        operations: draft.operations,
        cfg_edges,
        span: SourceSpan {
            file_id: draft.file_id,
            start_byte: draft.start,
            end_byte: draft.end,
            line: draft.line,
        },
        provenance: draft.provenance,
    }
}

/// Marks a Rust function's final top-level expression as a return operation.
///
/// The static frontend is line oriented and does not run a Rust parser. Rust
/// functions return their final expression without a `return` keyword. Without
/// this marker the data-flow graph contains no `Return` operation for such a
/// function, so a value produced by a callee never flows back to its caller.
///
/// Only a final expression at function-body brace depth is marked. Statements
/// ending in `;`, declarations, closing delimiters, and expressions nested in a
/// deeper block are left untouched, so an `if`/`match` arm is not mistaken for
/// the function result.
fn mark_rust_tail_return(language: LanguageKind, operations: &mut [SemanticOp]) {
    if language != LanguageKind::Rust {
        return;
    }
    let mut depth = 0_i32;
    let mut last_expression: Option<(usize, i32)> = None;
    for (index, operation) in operations.iter().enumerate() {
        let text = operation.text_hint.trim();
        if !text.is_empty()
            && function_declaration(LanguageKind::Rust, text).is_none()
            && !is_closing_delimiter_line(text)
        {
            last_expression = Some((index, depth));
        }
        depth = (depth + rust_brace_delta(text)).max(0);
    }
    let Some((index, depth)) = last_expression else {
        return;
    };
    let text = operations[index].text_hint.trim();
    if depth != 1
        || text.ends_with(';')
        || text.ends_with('{')
        || text.ends_with('}')
        || is_rust_control_line(text)
    {
        return;
    }
    operations[index].kind = SemanticOpKind::Return;
}

/// True when a line contains only closing delimiters and separators.
fn is_closing_delimiter_line(text: &str) -> bool {
    !text.is_empty()
        && text.chars().all(|character| {
            character.is_whitespace() || matches!(character, '}' | ')' | ']' | ';' | ',')
        })
}

/// Braces opened minus braces closed on one line, ignoring literals.
fn rust_brace_delta(text: &str) -> i32 {
    let characters = text.chars().collect::<Vec<_>>();
    let mut delta = 0_i32;
    let mut index = 0_usize;
    while index < characters.len() {
        match characters[index] {
            '"' => {
                index += 1;
                while index < characters.len() {
                    if characters[index] == '\\' {
                        index += 2;
                        continue;
                    }
                    if characters[index] == '"' {
                        index += 1;
                        break;
                    }
                    index += 1;
                }
            }
            '\'' => {
                // A character literal has a closing quote; a lifetime does not.
                let closing = if index + 2 < characters.len() && characters[index + 1] == '\\' {
                    (index + 3 < characters.len() && characters[index + 3] == '\'')
                        .then_some(index + 3)
                } else {
                    (index + 2 < characters.len() && characters[index + 2] == '\'')
                        .then_some(index + 2)
                };
                index = closing.map_or(index + 1, |end| end + 1);
            }
            '{' => {
                delta += 1;
                index += 1;
            }
            '}' => {
                delta -= 1;
                index += 1;
            }
            _ => index += 1,
        }
    }
    delta
}

/// True when a line opens a control-flow block rather than naming a value.
fn is_rust_control_line(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "if ", "if(", "else", "for ", "for(", "while ", "while(", "loop", "match ", "match(",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

fn line_ranges(text: &str) -> Vec<(u64, u64, u64, &str)> {
    let mut out = Vec::new();
    let mut start = 0_usize;
    for (index, raw) in text.split_inclusive('\n').enumerate() {
        let end = start + raw.len();
        out.push((
            index as u64 + 1,
            start as u64,
            end as u64,
            raw.trim_end_matches('\n'),
        ));
        start = end;
    }
    if text.is_empty() {
        out.push((1, 0, 0, ""));
    }
    out
}

fn function_declaration(language: LanguageKind, line: &str) -> Option<(String, Vec<String>)> {
    let trimmed = line.trim();
    let mut normalized = trimmed;
    loop {
        let before = normalized;
        for modifier in [
            "pub(crate) ",
            "pub(super) ",
            "pub(self) ",
            "pub ",
            "private ",
            "protected ",
            "public ",
            "internal ",
            "open ",
            "final ",
            "static ",
            "inline ",
            "virtual ",
            "override ",
            "async ",
            "unsafe ",
            "const ",
        ] {
            if let Some(rest) = normalized.strip_prefix(modifier) {
                normalized = rest.trim_start();
                break;
            }
        }
        if normalized == before {
            break;
        }
    }
    let candidates: &[&str] = match language {
        LanguageKind::Rust => &["fn "],
        LanguageKind::Python => &["def ", "async def "],
        LanguageKind::Go | LanguageKind::Swift => &["func "],
        LanguageKind::JavaScript | LanguageKind::TypeScript => &["function ", "async function "],
        LanguageKind::Kotlin => &["fun "],
        _ => &[],
    };
    for prefix in candidates {
        if let Some(rest) = normalized.strip_prefix(prefix) {
            let name_end = rest.find(['(', '<', ':']).unwrap_or(rest.len());
            let name = rest[..name_end]
                .trim()
                .trim_start_matches('*')
                .trim_start_matches('&');
            if !name.is_empty() {
                return Some((name.to_owned(), parse_params(language, rest)));
            }
        }
    }

    // Conservative brace-language declaration recovery: require a parenthesized
    // signature followed by `{` and reject control keywords/calls.
    if matches!(
        language,
        LanguageKind::C
            | LanguageKind::Cpp
            | LanguageKind::ObjectiveC
            | LanguageKind::CSharp
            | LanguageKind::Java
            | LanguageKind::Php
            | LanguageKind::Dart
            | LanguageKind::Scala
    ) && normalized.contains('(')
        && (normalized.ends_with('{') || normalized.contains(") {"))
        && !["if", "for", "while", "switch", "catch", "match"]
            .iter()
            .any(|kw| normalized.starts_with(kw))
    {
        let before = normalized.split('(').next()?.trim();
        let name = before
            .split_whitespace()
            .next_back()?
            .trim_matches(&['*', '&', ':'][..]);
        if !name.is_empty() && !name.contains('.') {
            return Some((name.to_owned(), parse_params(language, normalized)));
        }
    }
    None
}

fn parse_params(language: LanguageKind, signature: &str) -> Vec<String> {
    let Some(open) = signature.find('(') else {
        return Vec::new();
    };
    let Some(close) = signature[open + 1..].find(')') else {
        return Vec::new();
    };
    signature[open + 1..open + 1 + close]
        .split(',')
        .filter_map(|part| parameter_name(language, part))
        .collect()
}

/// Extract the declared name from one parameter, not its type.
///
/// The lowered frontends still need a usable parameter name to connect an
/// argument at a call site with the callee's use of that value. Rust and the
/// colon-style languages spell `name: Type`; C-style languages spell
/// `Type name`; Go spells `name Type`.
fn parameter_name(language: LanguageKind, part: &str) -> Option<String> {
    let part = strip_parameter_default(part).trim();
    if part.is_empty() {
        return None;
    }
    let declaration_style = matches!(
        language,
        LanguageKind::C
            | LanguageKind::Cpp
            | LanguageKind::ObjectiveC
            | LanguageKind::CSharp
            | LanguageKind::Java
            | LanguageKind::Dart
    );
    let candidate = if declaration_style {
        // `const char *value` and `std::string name` put the type first.
        part.split_whitespace().next_back()
    } else if let Some((before, _after)) = part.split_once(':') {
        // Rust, Python, Kotlin, Swift, TypeScript and Scala spell `name: Type`.
        before.split_whitespace().next_back()
    } else {
        // Go spells `name Type`; Python also uses bare names.
        part.split_whitespace().next()
    }?;
    let token = candidate.trim_matches(&['&', '*', ')', '(', ':', '=', '?'][..]);
    (!token.is_empty()).then(|| token.to_owned())
}

/// Drop a parameter default value while preserving comparison operators.
fn strip_parameter_default(part: &str) -> &str {
    for (index, character) in part.char_indices() {
        if character != '=' {
            continue;
        }
        let before = part[..index].trim_end();
        let after = part[index + 1..].trim_start();
        let previous = before.chars().next_back();
        if previous.is_some_and(|value| matches!(value, '=' | '!' | '<' | '>' | ':'))
            || after.starts_with(['=', '>'])
        {
            continue;
        }
        return before;
    }
    part
}

fn ffi_declaration(language: LanguageKind, line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let is_ffi = match language {
        LanguageKind::Rust => lower.contains("extern \"") || lower.contains("extern fn"),
        LanguageKind::CSharp => lower.contains("dllimport("),
        LanguageKind::Java => lower.contains(" native "),
        LanguageKind::Go => lower.contains("import \"c\""),
        LanguageKind::Swift => lower.contains("@_cdecl") || lower.contains("@_silgen_name"),
        LanguageKind::C | LanguageKind::Cpp | LanguageKind::ObjectiveC => lower.contains("extern "),
        _ => false,
    };
    is_ffi.then(|| line.trim().chars().take(160).collect())
}

fn ffi_abi(language: LanguageKind, line: &str) -> Option<String> {
    if language == LanguageKind::Rust {
        let start = line.find("extern \"")? + 8;
        let end = line[start..].find('"')? + start;
        return Some(line[start..end].to_owned());
    }
    matches!(
        language,
        LanguageKind::C | LanguageKind::Cpp | LanguageKind::ObjectiveC
    )
    .then(|| "C".to_owned())
}

// Rust thread handles join with no argument; PathBuf::join takes an argument.
// Restrict the ambiguous spelling in Rust until a typed call target is known.
fn is_thread_join(language: LanguageKind, lower: &str) -> bool {
    if language == LanguageKind::Rust {
        return lower.match_indices(".join(").any(|(offset, _)| {
            lower[offset + ".join(".len()..]
                .trim_start()
                .starts_with(')')
        });
    }
    if !language_has_thread_join(language) {
        return false;
    }
    if lower.contains("pthread_join(") {
        return true;
    }
    // Outside Rust the bare `join` spelling is shared with the collection and
    // path APIs (`Array.prototype.join`, `path.join`, `str.join`, `String.join`).
    // Only a no-argument call on a plain receiver can be a thread join.
    lower.match_indices(".join(").any(|(offset, _)| {
        let arguments = lower[offset + ".join(".len()..].trim_start();
        arguments.starts_with(')') && receiver_is_plain_identifier(&lower[..offset])
    })
}

/// Languages that expose a thread-join API. JavaScript and TypeScript are
/// deliberately absent: `join` there belongs to the collection and path
/// libraries (`Array.prototype.join`, `path.join`), never to a thread, so
/// classifying it as a thread join produced findings on ordinary code.
fn language_has_thread_join(language: LanguageKind) -> bool {
    matches!(
        language,
        LanguageKind::Python
            | LanguageKind::Java
            | LanguageKind::Kotlin
            | LanguageKind::Scala
            | LanguageKind::CSharp
            | LanguageKind::C
            | LanguageKind::Cpp
            | LanguageKind::ObjectiveC
            | LanguageKind::Go
            | LanguageKind::Swift
    )
}

/// True when the text before a `.join(` call names a plain identifier, so a
/// string literal receiver such as `','.join(items)` is rejected.
fn receiver_is_plain_identifier(receiver: &str) -> bool {
    let receiver = receiver.trim_end();
    let name = receiver
        .rsplit(['.', ':'])
        .next()
        .unwrap_or_default()
        .trim();
    !name.is_empty()
        && name
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
}

// Keep byte positions stable while removing single-line Rust string contents
// from the static call/taint heuristic. Quoted examples are data, not calls.
fn mask_rust_line_literals(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut masked = bytes.to_vec();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'r' && (index == 0 || !bytes[index - 1].is_ascii_alphanumeric()) {
            let mut quote = index + 1;
            while quote < bytes.len() && bytes[quote] == b'#' {
                quote += 1;
            }
            if quote < bytes.len() && bytes[quote] == b'"' {
                let hashes = quote - index - 1;
                let mut close = quote + 1;
                while close + hashes < bytes.len() {
                    if bytes[close] == b'"'
                        && bytes[close + 1..close + 1 + hashes]
                            .iter()
                            .all(|byte| *byte == b'#')
                    {
                        let end = close + 1 + hashes;
                        masked[index..end].fill(b' ');
                        masked[index] = b'0';
                        index = end;
                        break;
                    }
                    close += 1;
                }
                if index <= quote {
                    // A multiline literal needs a stateful parser. Preserve the
                    // source here rather than infer a misleading partial mask.
                    return line.to_owned();
                }
                continue;
            }
        }
        if bytes[index] == b'"' {
            let mut close = index + 1;
            while close < bytes.len() {
                if bytes[close] == b'\\' {
                    close += 2;
                    continue;
                }
                if bytes[close] == b'"' {
                    masked[index..=close].fill(b' ');
                    masked[index] = b'0';
                    index = close + 1;
                    break;
                }
                close += 1;
            }
            if index < close {
                return line.to_owned();
            }
            continue;
        }
        index += 1;
    }
    String::from_utf8(masked).expect("ASCII spaces preserve source UTF-8")
}

fn lower_line(context: &LineContext<'_>, line: &str, id: u32) -> Option<SemanticOp> {
    let masked = (context.language == LanguageKind::Rust).then(|| mask_rust_line_literals(line));
    let code = strip_comment(context.language, masked.as_deref().unwrap_or(line)).trim();
    if code.is_empty() {
        return None;
    }
    let lower = code.to_ascii_lowercase();
    let kind = if lower.contains("unsafe {") || lower.starts_with("unsafe fn ") {
        SemanticOpKind::UnsafeBoundary
    } else if contains_word(&lower, "await") {
        SemanticOpKind::Await
    } else if lower.contains(".lock(")
        || lower.contains(".read(")
        || lower.contains(".write(")
        || lower.contains("lock(") && lower.contains("mutex")
    {
        SemanticOpKind::Lock
    } else if lower.contains(".unlock(") || lower.contains("unlock(") {
        SemanticOpKind::Unlock
    } else if lower.contains("spawn(") || lower.contains("go ") || lower.contains("thread::spawn") {
        SemanticOpKind::Spawn
    } else if is_thread_join(context.language, &lower) {
        SemanticOpKind::Join
    } else if lower.contains("atomic")
        || lower.contains("ordering::")
        || lower.contains(".fetch_add(")
        || lower.contains(".compare_exchange(")
        || lower.contains(".load(") && lower.contains("ordering")
        || lower.contains(".store(") && lower.contains("ordering")
    {
        SemanticOpKind::Atomic
    } else if lower.starts_with("return ") || lower == "return;" || lower == "return" {
        SemanticOpKind::Return
    } else if [
        "if ", "if(", "while ", "while(", "for ", "for(", "match ", "switch ",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
    {
        SemanticOpKind::Branch
    } else if assignment_parts(code).is_some() {
        SemanticOpKind::Assign
    } else if code.contains('(') {
        SemanticOpKind::Call
    } else {
        SemanticOpKind::Statement
    };

    let (defines, mut uses) = if let Some((lhs, rhs)) = assignment_parts(code) {
        (extract_lhs(lhs), identifiers(rhs))
    } else {
        (Vec::new(), identifiers(code))
    };
    for defined in &defines {
        uses.retain(|value| value != defined);
    }
    let calls = call_sites(
        context.file_id,
        context.line_no,
        context.start,
        context.end,
        code,
        context.provenance,
    );
    Some(SemanticOp {
        id,
        kind,
        defines,
        uses,
        calls,
        text_hint: code.chars().take(240).collect(),
        span: SourceSpan {
            file_id: context.file_id,
            start_byte: context.start,
            end_byte: context.end,
            line: context.line_no,
        },
        provenance: context.provenance.clone(),
    })
}

fn strip_comment(language: LanguageKind, line: &str) -> &str {
    match language {
        LanguageKind::Python
        | LanguageKind::Ruby
        | LanguageKind::Shell
        | LanguageKind::PowerShell
        | LanguageKind::Perl
        | LanguageKind::R
        | LanguageKind::Julia
        | LanguageKind::Yaml => line.split('#').next().unwrap_or(line),
        _ => line.split("//").next().unwrap_or(line),
    }
}

fn contains_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|part| part == word)
}

fn assignment_parts(code: &str) -> Option<(&str, &str)> {
    for needle in [" := ", " = "] {
        if let Some(index) = code.find(needle) {
            let before = code[..index].trim();
            let after = code[index + needle.len()..].trim();
            if !before.ends_with(['!', '<', '>', '=']) && !after.starts_with('=') {
                return Some((before, after));
            }
        }
    }
    None
}

fn extract_lhs(lhs: &str) -> Vec<String> {
    identifiers(lhs).into_iter().rev().take(1).collect()
}

fn identifiers(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for character in text.chars() {
        if character.is_ascii_alphanumeric() || character == '_' {
            current.push(character);
        } else if !current.is_empty() {
            if !current.chars().all(|c| c.is_ascii_digit()) && !is_keyword(&current) {
                out.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if !current.is_empty() && !current.chars().all(|c| c.is_ascii_digit()) && !is_keyword(&current)
    {
        out.push(current);
    }
    out.sort();
    out.dedup();
    out
}

fn is_keyword(value: &str) -> bool {
    matches!(
        value,
        "let"
            | "mut"
            | "var"
            | "const"
            | "return"
            | "if"
            | "else"
            | "for"
            | "while"
            | "fn"
            | "func"
            | "def"
            | "function"
            | "async"
            | "await"
            | "pub"
            | "static"
            | "new"
            | "class"
            | "struct"
            | "impl"
            | "true"
            | "false"
            | "None"
            | "null"
    )
}

fn call_sites(
    file_id: FileId,
    line_no: u64,
    start: u64,
    end: u64,
    code: &str,
    provenance: &Provenance,
) -> Vec<CallSite> {
    let mut out = Vec::new();
    let bytes = code.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'(' {
            index += 1;
            continue;
        }
        let before = &code[..index];
        let target = before
            .trim_end()
            .split(|c: char| c.is_whitespace() || matches!(c, '=' | ';' | '{' | '}' | ',' | '!'))
            .next_back()
            .unwrap_or("")
            .trim();
        if !target.is_empty()
            && !matches!(
                target,
                "if" | "for" | "while" | "switch" | "match" | "catch"
            )
        {
            let close = find_matching_paren(code, index).unwrap_or(code.len().saturating_sub(1));
            let body = if close > index {
                &code[index + 1..close]
            } else {
                ""
            };
            let arguments = split_arguments(body)
                .into_iter()
                .map(identifiers)
                .collect::<Vec<_>>();
            let (receiver, normalized_target) = target
                .rsplit_once('.')
                .map_or((None, target.to_owned()), |(recv, method)| {
                    (Some(recv.to_owned()), method.to_owned())
                });
            out.push(CallSite {
                target: normalized_target,
                receiver,
                receiver_type: None,
                arguments,
                resolved_targets: Vec::new(),
                span: SourceSpan {
                    file_id,
                    start_byte: start,
                    end_byte: end,
                    line: line_no,
                },
                provenance: provenance.clone(),
            });
        }
        index += 1;
    }
    out
}

fn find_matching_paren(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0_i32;
    for (offset, ch) in text[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn split_arguments(body: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut depth = 0_i32;
    for (index, ch) in body.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(body[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    if start <= body.len() {
        out.push(body[start..].trim());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use zx_types::ContentHash;

    #[test]
    fn canonical_tool_identity_keeps_the_requested_file_name() {
        // The package root is the test working directory; `Cargo.toml` is a
        // real file there. The identity must keep the requested name so
        // argv0-based tool dispatch (rustup proxies, wrapper scripts) still
        // recognizes the tool, while the parent directory is canonicalized.
        let path = env::current_dir()
            .expect("test running directory")
            .join("Cargo.toml");
        let identity = canonical_tool_identity(&path).expect("existing tool identity");
        assert!(identity.is_absolute());
        assert_eq!(
            identity.file_name(),
            path.file_name(),
            "the requested file name must survive canonicalization"
        );
    }

    #[test]
    fn canonical_tool_identity_rejects_missing_tools() {
        let path = env::current_dir()
            .expect("test running directory")
            .join("definitely_missing_tool_binary.exe");
        assert!(canonical_tool_identity(&path).is_none());
    }

    #[test]
    fn resolve_real_rustc_prefers_an_existing_toolchain_binary() {
        // On a host with a real toolchain the resolution must return an
        // existing `rustc` binary; on hosts without one the proxy is the
        // fallback. Both outcomes keep compilation possible, and neither may
        // return a nonexistent path.
        let Some(resolved) = resolve_real_rustc() else {
            return;
        };
        assert!(
            resolved.is_file(),
            "resolved rustc must exist on disk: {}",
            resolved.display()
        );
        assert!(
            resolved.file_name().is_some_and(|name| {
                let name = name.to_string_lossy().to_ascii_lowercase();
                name == "rustc" || name == "rustc.exe"
            }),
            "the resolved binary must be a rustc executable: {}",
            resolved.display()
        );
    }

    #[test]
    fn static_lowering_extracts_cross_language_operations() {
        let id = FileId::new();
        let src =
            "def run(cmd):\n    value = input()\n    subprocess.run(value)\n    return value\n";
        let result = analyze_source(
            id,
            Path::new("app.py"),
            LanguageKind::Python,
            ContentHash::digest(src.as_bytes()),
            src,
            FrontendMode::StaticSafe,
        );
        assert_eq!(result.semantic.functions[0].qualified_name, "run");
        assert!(
            result.semantic.functions[0]
                .operations
                .iter()
                .any(|op| !op.calls.is_empty())
        );
        assert!(!result.semantic.compiler_validated);
    }

    #[test]
    fn rust_path_join_is_not_reported_as_thread_join() {
        let source = "fn run() {\n let path = base.join(\"child\");\n worker.join();\n}\n";
        let result = analyze_source(
            FileId::new(),
            Path::new("main.rs"),
            LanguageKind::Rust,
            ContentHash::digest(source.as_bytes()),
            source,
            FrontendMode::StaticSafe,
        );
        let joins = result
            .semantic
            .functions
            .iter()
            .flat_map(|f| &f.operations)
            .filter(|op| op.kind == SemanticOpKind::Join)
            .collect::<Vec<_>>();
        assert_eq!(joins.len(), 1);
        assert_eq!(joins[0].span.line, 3);
    }

    #[test]
    fn javascript_collection_and_path_join_are_not_thread_joins() {
        let source = "const path = require('path');\nfunction build(root, name) {\n  const target = path.join(root, name);\n  return [1, 2].join(',');\n}\n";
        let result = analyze_source(
            FileId::new(),
            Path::new("app.js"),
            LanguageKind::JavaScript,
            ContentHash::digest(source.as_bytes()),
            source,
            FrontendMode::StaticSafe,
        );
        let joins = result
            .semantic
            .functions
            .iter()
            .flat_map(|f| &f.operations)
            .filter(|op| op.kind == SemanticOpKind::Join)
            .collect::<Vec<_>>();
        assert!(
            joins.is_empty(),
            "JavaScript `join` belongs to the collection and path libraries, not to a thread: {joins:?}"
        );
    }

    #[test]
    fn typescript_array_join_is_not_a_thread_join() {
        let source =
            "export function render(values: number[]): string {\n  return values.join(',');\n}\n";
        let result = analyze_source(
            FileId::new(),
            Path::new("app.ts"),
            LanguageKind::TypeScript,
            ContentHash::digest(source.as_bytes()),
            source,
            FrontendMode::StaticSafe,
        );
        let joins = result
            .semantic
            .functions
            .iter()
            .flat_map(|f| &f.operations)
            .filter(|op| op.kind == SemanticOpKind::Join)
            .collect::<Vec<_>>();
        assert!(
            joins.is_empty(),
            "TypeScript `Array.join` is not a thread join"
        );
    }

    #[test]
    fn python_thread_join_is_still_reported() {
        let source = "def run():\n    worker.join()\n";
        let result = analyze_source(
            FileId::new(),
            Path::new("worker.py"),
            LanguageKind::Python,
            ContentHash::digest(source.as_bytes()),
            source,
            FrontendMode::StaticSafe,
        );
        let joins = result
            .semantic
            .functions
            .iter()
            .flat_map(|f| &f.operations)
            .filter(|op| op.kind == SemanticOpKind::Join)
            .collect::<Vec<_>>();
        assert_eq!(joins.len(), 1, "a Python thread join must stay detected");
    }

    #[test]
    fn python_string_join_is_not_a_thread_join() {
        let source = "def run(items):\n    return ','.join(items)\n";
        let result = analyze_source(
            FileId::new(),
            Path::new("text.py"),
            LanguageKind::Python,
            ContentHash::digest(source.as_bytes()),
            source,
            FrontendMode::StaticSafe,
        );
        let joins = result
            .semantic
            .functions
            .iter()
            .flat_map(|f| &f.operations)
            .filter(|op| op.kind == SemanticOpKind::Join)
            .collect::<Vec<_>>();
        assert!(joins.is_empty(), "`str.join` is not a thread join");
    }

    #[test]
    fn rust_quoted_examples_do_not_create_calls() {
        let source = r##"fn run() {
 let example = "subprocess.run(value) // quoted";
 let raw = r#"Command::new(user)"#;
 let actual = std::env::var("KEY");
}
"##;
        let result = analyze_source(
            FileId::new(),
            Path::new("main.rs"),
            LanguageKind::Rust,
            ContentHash::digest(source.as_bytes()),
            source,
            FrontendMode::StaticSafe,
        );
        let calls = result
            .semantic
            .functions
            .iter()
            .flat_map(|function| &function.operations)
            .flat_map(|operation| &operation.calls)
            .map(|call| call.target.as_str())
            .collect::<Vec<_>>();
        assert!(
            calls.iter().any(|target| target.contains("var")),
            "{calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|target| target.contains("subprocess") || target.contains("Command")),
            "{calls:?}"
        );
    }

    #[cfg(unix)]
    fn hostile_script(body: &str) -> (tempfile::TempDir, PathBuf) {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().expect("hostile fixture tempdir");
        let script = temp.path().join("hostile.sh");
        fs::write(&script, format!("#!/bin/sh\n{body}\n")).expect("write hostile fixture");
        let mut permissions = fs::metadata(&script)
            .expect("hostile fixture metadata")
            .permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(&script, permissions).expect("make hostile fixture executable");
        (temp, script)
    }

    #[cfg(unix)]
    #[test]
    fn sandbox_times_out_and_terminates_hostile_process() {
        let (temp, script) = hostile_script("sleep 60");
        let output = run_bounded(
            script.to_str().expect("UTF-8 fixture path"),
            temp.path(),
            Duration::from_millis(50),
            |_| {},
        )
        .expect("bounded hostile execution");
        assert!(output.timed_out);
    }

    #[cfg(unix)]
    #[test]
    fn sandbox_caps_huge_compiler_output() {
        let (temp, script) = hostile_script(
            "i=0; while [ $i -lt 40000 ]; do echo 12345678901234567890; i=$((i+1)); done",
        );
        let output = run_bounded(
            script.to_str().expect("UTF-8 fixture path"),
            temp.path(),
            Duration::from_secs(5),
            |_| {},
        )
        .expect("bounded hostile execution");
        assert!(output.status.success());
        assert!(output.stdout_truncated);
        assert_eq!(output.stdout.len(), FRONTEND_OUTPUT_LIMIT);
    }

    #[test]
    fn sandbox_capabilities_do_not_claim_unimplemented_os_isolation() {
        let capabilities = sandbox_capabilities();
        assert!(capabilities.isolated_temp_directory);
        assert!(capabilities.environment_cleared);
        assert!(capabilities.time_limit);
        assert!(capabilities.output_limit);
        assert!(!capabilities.filesystem_boundary);
        #[cfg(target_os = "linux")]
        if linux_resource_limiter().is_some() {
            assert!(capabilities.memory_limit);
            assert!(capabilities.process_count_limit);
        }
    }

    #[test]
    fn tool_resolver_rejects_relative_path_executables() {
        assert_eq!(resolve_tool("./workspace-tool"), None);
        assert_eq!(resolve_tool("tools/compiler"), None);
    }

    #[test]
    fn roslyn_probe_parser_preserves_resolved_target_and_receiver_type() {
        fn hex(value: &str) -> String {
            use std::fmt::Write as _;
            value
                .as_bytes()
                .iter()
                .fold(String::new(), |mut output, byte| {
                    write!(output, "{byte:02X}").unwrap();
                    output
                })
        }
        let payload = format!(
            "F\t2\t{}\nT\t3\t{}\t{}\nC\t4\t{}\t{}\t{}\nE\t{}\t2\t4\t6\tT\n",
            hex("Demo.Run()"),
            hex("service"),
            hex("Demo.Service"),
            hex("Execute"),
            hex("Demo.Service.Execute()"),
            hex("Demo.Service"),
            hex("Demo.Run()")
        );
        let facts = parse_roslyn_probe(payload.as_bytes());
        assert_eq!(facts.functions[0].qualified_name, "Demo.Run()");
        assert_eq!(facts.symbol_types[0].type_name, "Demo.Service");
        assert_eq!(facts.calls[0].callee, "Execute");
        assert_eq!(
            facts.calls[0].resolved_targets,
            vec!["Demo.Service.Execute()"]
        );
        assert_eq!(
            facts.calls[0].receiver_type.as_deref(),
            Some("Demo.Service")
        );
        assert_eq!(facts.control_edges.len(), 1);
        assert_eq!(facts.control_edges[0].from_line, 4);
        assert_eq!(facts.control_edges[0].to_line, 6);
        assert_eq!(facts.control_edges[0].kind, ControlEdgeKind::TrueBranch);
        assert!(facts.capabilities.is_some());
    }

    #[test]
    fn compile_commands_arguments_preserve_only_safe_semantic_flags() {
        let temp = tempfile::tempdir().expect("compile command root");
        let root = temp.path();
        let build = root.join("build");
        let payload = serde_json::to_vec(&serde_json::json!([{
            "directory": build,
            "file": "../src/main.cpp",
            "arguments": [
                "clang++", "-I", "../include", "-D", "FEATURE=1", "-std=c++20",
                "-Xclang", "-load", "plugin.so", "-o", "main.o", "../src/main.cpp"
            ]
        }]))
        .expect("serialize compile commands");
        let context = context_from_compile_commands_json(&payload, root, Path::new("src/main.cpp"))
            .expect("matching compile command");
        assert!(context.compiler_arguments.contains(&"-I".to_owned()));
        assert!(
            context.compiler_arguments.contains(
                &root
                    .join("build")
                    .join("../include")
                    .to_string_lossy()
                    .into_owned()
            )
        );
        assert!(context.compiler_arguments.contains(&"-D".to_owned()));
        assert!(context.compiler_arguments.contains(&"FEATURE=1".to_owned()));
        assert!(
            context
                .compiler_arguments
                .contains(&"-std=c++20".to_owned())
        );
        assert!(
            !context
                .compiler_arguments
                .iter()
                .any(|arg| arg == "-Xclang")
        );
        assert!(!context.compiler_arguments.iter().any(|arg| arg == "-load"));
        assert!(
            !context
                .compiler_arguments
                .iter()
                .any(|arg| arg.contains("plugin.so"))
        );
        assert!(!context.compiler_arguments.iter().any(|arg| arg == "-o"));
        assert!(!context.compiler_arguments.iter().any(|arg| arg == "main.o"));
    }

    #[test]
    fn compile_commands_command_string_handles_quoted_include_paths() {
        let temp = tempfile::tempdir().expect("compile command root");
        let root = temp.path();
        let build = root.join("build");
        let payload = serde_json::to_vec(&serde_json::json!([{
            "directory": build,
            "file": "../src/app.c",
            "command": "clang -I '../include dir' -DNAME=ZX -std=c17 ../src/app.c"
        }]))
        .expect("serialize compile commands");
        let context = context_from_compile_commands_json(&payload, root, Path::new("src/app.c"))
            .expect("matching command string");
        assert!(
            context.compiler_arguments.contains(
                &root
                    .join("build")
                    .join("../include dir")
                    .to_string_lossy()
                    .into_owned()
            )
        );
        assert!(context.compiler_arguments.contains(&"-DNAME=ZX".to_owned()));
        assert!(context.compiler_arguments.contains(&"-std=c17".to_owned()));
    }

    #[test]
    fn compile_commands_rejects_response_and_plugin_flags() {
        let arguments = vec![
            "clang".to_owned(),
            "@unsafe.rsp".to_owned(),
            "-fplugin=/tmp/evil.so".to_owned(),
            "-fpass-plugin=/tmp/pass.so".to_owned(),
            "-MJout.json".to_owned(),
            "-DOK=1".to_owned(),
        ];
        let safe = safe_clang_analysis_arguments(&arguments, Path::new("/workspace"));
        assert_eq!(safe, vec!["-DOK=1"]);
    }

    #[test]
    fn compile_commands_matches_full_source_path_not_basename() {
        let temp = tempfile::tempdir().expect("compile command root");
        let root = temp.path();
        let payload = serde_json::to_vec(&serde_json::json!([
          {"directory":root,"file":"a/main.c","arguments":["clang","-DA=1","a/main.c"]},
          {"directory":root,"file":"b/main.c","arguments":["clang","-DB=1","b/main.c"]}
        ]))
        .expect("serialize compile commands");
        let context = context_from_compile_commands_json(&payload, root, Path::new("b/main.c"))
            .expect("second source command");
        assert_eq!(context.compiler_arguments, vec!["-DB=1"]);
    }

    #[test]
    fn compile_commands_duplicate_distinct_contexts_are_not_guessed() {
        let temp = tempfile::tempdir().expect("compile command root");
        let root = temp.path();
        let payload = serde_json::to_vec(&serde_json::json!([
          {"directory":root,"file":"src/main.c","arguments":["clang","-DA=1","src/main.c"]},
          {"directory":root,"file":"src/main.c","arguments":["clang","-DB=1","src/main.c"]}
        ]))
        .expect("serialize compile commands");
        assert!(
            context_from_compile_commands_json(&payload, root, Path::new("src/main.c"),).is_none()
        );
    }

    #[test]
    fn compile_commands_duplicate_identical_contexts_are_allowed() {
        let temp = tempfile::tempdir().expect("compile command root");
        let root = temp.path();
        let payload = serde_json::to_vec(&serde_json::json!([
          {"directory":root,"file":"src/main.c","arguments":["clang","-DA=1","src/main.c"]},
          {"directory":root,"file":"src/main.c","arguments":["clang","-DA=1","src/main.c"]}
        ]))
        .expect("serialize compile commands");
        let context = context_from_compile_commands_json(&payload, root, Path::new("src/main.c"))
            .expect("identical duplicate context is deterministic");
        assert_eq!(context.compiler_arguments, vec!["-DA=1"]);
    }

    #[test]
    fn rust_ffi_is_first_class() {
        let src = "unsafe extern \"C\" { fn puts(p: *const i8); }\n";
        let result = analyze_source(
            FileId::new(),
            Path::new("ffi.rs"),
            LanguageKind::Rust,
            ContentHash::digest(src.as_bytes()),
            src,
            FrontendMode::StaticSafe,
        );
        assert_eq!(result.semantic.ffi_boundaries.len(), 1);
        assert_eq!(result.semantic.ffi_boundaries[0].abi.as_deref(), Some("C"));
    }

    #[test]
    fn tsc_diagnostic_lines_bind_position_code_and_severity() {
        let diagnostic = parse_tsc_diagnostic_line(
            r"src/math.ts(2,12): error TS2322: Type 'string' is not assignable to type 'number'.",
            Some(std::ffi::OsStr::new("math.ts")),
        )
        .expect("a positioned tsc diagnostic must parse");
        assert_eq!(diagnostic.severity, "error");
        assert_eq!(diagnostic.code.as_deref(), Some("TS2322"));
        assert_eq!(diagnostic.line, Some(2));
        assert_eq!(diagnostic.column, Some(12));
        assert!(diagnostic.message.starts_with("Type 'string'"));
    }

    #[test]
    fn tsc_diagnostic_parser_handles_parenthesized_paths_and_skips_foreign_files() {
        let line = r"C:\Program Files (x86)\proj\src\math.ts(5,3): warning TS6133: 'x' is declared but its value is never read.";
        let diagnostic = parse_tsc_diagnostic_line(line, Some(std::ffi::OsStr::new("math.ts")))
            .expect("a Windows path containing parentheses must still parse");
        assert_eq!(diagnostic.severity, "warning");
        assert_eq!(diagnostic.code.as_deref(), Some("TS6133"));
        assert_eq!(diagnostic.line, Some(5));
        assert_eq!(diagnostic.column, Some(3));
        assert!(
            parse_tsc_diagnostic_line(line, Some(std::ffi::OsStr::new("other.ts"))).is_none(),
            "diagnostics for another file must not be rebound to this source"
        );
    }
}
