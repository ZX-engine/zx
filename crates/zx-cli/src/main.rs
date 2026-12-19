use clap::{CommandFactory, Parser, Subcommand};
use std::{
    ffi::{OsStr, OsString},
    io::{self, BufReader, Read},
    path::PathBuf,
    process::{Command as ProcessCommand, ExitCode, Output, Stdio},
    sync::{Arc, atomic::AtomicBool},
    thread,
    time::{Duration, Instant},
};
use zx_core::{
    ChangeKind, IndexHealth, IndexInventory, InventoryBucket, MetadataState, ScanReport,
    SearchMode, SearchRequest, SearchScope, ZXEngine,
};
use zx_process::ManagedChild;
use zx_protocol::{ProtocolLimits, RequestOperation, ResponseOutcome};
use zx_runtime::{
    AuthorizationToken, IpcClient, IpcEndpoint, Runtime, RuntimeConfig, TransportSelection,
    serve_ipc, serve_stdio,
};
use zx_types::{ErrorCode, ZxError};
mod skills_path;

#[derive(Debug, Parser)]
#[command(
    name = "zx",
    version,
    about = "ZX Engine developer CLI",
    disable_help_subcommand = true,
    after_help = "AI/transport commands: schema, mcp, mailbox, bridge, stdio, ipc\nNative engine MCP: mcp-engine\nUse zx help <command> for command-specific help."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Discover and report the current project without modifying it.
    Info {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Initialize the minimal reconstructible `.zx` metadata foundation.
    Init {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Report foundational workspace and metadata state.
    Status {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Read one contained file and report compact metadata.
    Read {
        file: PathBuf,
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Check installation, workspace, configuration, and core security checks.
    Doctor {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Run optional Cargo/Rust/MSVC development environment checks.
        #[arg(long)]
        dev_tools: bool,
    },
    /// Build or inspect the Phase 2 project file index.
    ///
    /// A bare `zx index` scans/revalidates the workspace selected by `--path`.
    /// The `rebuild`, `status`, and `inventory` subcommands accept their PATH
    /// positionally, e.g. `zx index status .`.
    #[command(
        after_help = "Examples:\n  zx index --path .           scan/revalidate the current workspace index\n  zx index rebuild .          rebuild the index at PATH\n  zx index status .           report the persisted generation\n  zx index inventory .        summarize indexable and excluded bytes"
    )]
    Index {
        #[command(subcommand)]
        command: Option<IndexCommand>,
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
    /// Search indexed text and print tab-separated exact locations.
    Search {
        query: String,
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long)]
        directory: Option<PathBuf>,
        #[arg(long)]
        ignore_case: bool,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Serve the integrated ZX MCP tool over standard I/O.
    /// Initialize the exact workspace with `zx init <path>` before project operations.
    #[command(name = "mcp-engine", alias = "engine-mcp")]
    McpEngine {
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Run or control the long-lived local ZXWP runtime.
    ///
    /// Internal MCP transport only; not a supported terminal command.
    #[command(hide = true)]
    Runtime {
        #[command(subcommand)]
        command: Option<RuntimeCommand>,
    },
    /// Forward adapter transport modes implemented in the internal zx-ai library.
    #[command(external_subcommand)]
    Adapter(Vec<OsString>),
    /// Print the absolute path of the ZX skills directory.
    Skills,
}

#[derive(Debug, Subcommand)]
enum RuntimeCommand {
    /// Serve ZXWP on stdin/stdout until EOF or a shutdown operation.
    Stdio {
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Serve authenticated ZXWP over a native local IPC endpoint.
    Ipc {
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        #[arg(long)]
        endpoint: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
    },
    /// Probe an authenticated runtime with a ZXWP hello request.
    Status {
        #[arg(long)]
        endpoint: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
    },
    /// Request graceful shutdown of an authenticated IPC runtime.
    Stop {
        #[arg(long)]
        endpoint: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum IndexCommand {
    /// Discard prior records and reconstruct a fresh generation.
    Rebuild {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Report the persisted generation without scanning source files.
    Status {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Summarize indexable and excluded bytes without reading file contents.
    ///
    /// Metadata-only inventory (`IGNORE-INVENTORY`): classifies every entry
    /// through the active ignore rules so retention decisions about excluded
    /// subtrees can be made explicitly and safely.
    Inventory {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// How many of the largest indexable files to list.
        #[arg(long, default_value_t = 20)]
        largest: usize,
        /// Emit machine-readable JSON instead of text.
        #[arg(long)]
        json: bool,
    },
}

const RUNTIME_INTERNAL_MESSAGE: &str =
    "the ZX runtime is an internal MCP transport and is not a supported terminal command";

/// Internal runtime provisioning: the MCP adapter's spawn contract requires
/// both the environment sentinel and an OS-verified parent identity. A
/// generic environment variable set by a terminal user alone can no longer
/// unlock the internal transport, because the parent image check is an
/// operating-system fact that only a ZX process spawning a ZX child provides.
fn internal_runtime_provision() -> bool {
    if std::env::var_os("ZX_INTERNAL_RUNTIME").as_deref() != Some(OsStr::new("1")) {
        return false;
    }
    zx_process::parent_image_matches_current()
}

fn direct_runtime_invocation() -> bool {
    if internal_runtime_provision() {
        return false;
    }
    let mut arguments = std::env::args_os().skip(1);
    match arguments
        .next()
        .and_then(|value| value.to_str().map(str::to_owned))
    {
        Some(first) if first == "runtime" => true,
        Some(first) if first == "help" => arguments
            .next()
            .and_then(|value| value.to_str().map(str::to_owned))
            .is_some_and(|second| second == "runtime"),
        _ => false,
    }
}

fn main() -> ExitCode {
    let started = std::time::Instant::now();
    zx_runtime::record_event("cli", "process_start", "started", None, None);

    // Reject direct runtime invocations before clap can render the internal
    // transport help (endpoint/token details) or start any work. MCP's own
    // child process sets ZX_INTERNAL_RUNTIME=1 and bypasses this guard.
    if direct_runtime_invocation() {
        eprintln!("error[NotImplemented/NotImplemented]: {RUNTIME_INTERNAL_MESSAGE}");
        return ExitCode::FAILURE;
    }

    match run(Cli::parse()) {
        Ok(code) => {
            zx_runtime::record_event(
                "cli",
                "process_end",
                "success",
                Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
                None,
            );
            code
        }
        Err(error) => {
            let error_code = format!("{:?}", error.code);

            eprintln!(
                "error[{:?}/{:?}]: {}",
                error.code.category(),
                error.code,
                error.message
            );

            zx_runtime::record_event(
                "cli",
                "process_end",
                "error",
                Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
                Some(&error_code),
            );

            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, ZxError> {
    match cli.command {
        Command::McpEngine { workspace } => run_mcp(workspace).map(|()| ExitCode::SUCCESS),
        Command::Runtime { command } => {
            // Runtime is an internal MCP transport. A direct terminal
            // invocation must fail closed instead of starting a service, even
            // when the adapter's environment sentinel is set manually: the
            // spawn must come from a trusted ZX parent process.
            if !internal_runtime_provision() {
                return Err(ZxError::new(
                    ErrorCode::NotImplemented,
                    RUNTIME_INTERNAL_MESSAGE,
                    zx_types::Recoverability::Replan,
                ));
            }
            let Some(command) = command else {
                return Err(ZxError::new(
                    ErrorCode::InvalidInput,
                    "runtime requires an internal transport subcommand",
                    zx_types::Recoverability::Replan,
                ));
            };
            run_runtime(command)
                .map(|()| ExitCode::SUCCESS)
                .map_err(|error| runtime_error(&error))
        }
        Command::Adapter(arguments) => run_adapter_command(arguments),
        Command::Skills => skills_path::print_skills_path().map(|()| ExitCode::SUCCESS),
        command => run_engine_command(command).map(|()| ExitCode::SUCCESS),
    }
}

fn run_adapter_command(arguments: Vec<OsString>) -> Result<ExitCode, ZxError> {
    if arguments
        .first()
        .is_some_and(|argument| argument == OsStr::new("help"))
    {
        let Some(raw_name) = arguments.get(1) else {
            print!("{}", Cli::command().render_help());
            println!();

            let code = zx_ai::cli::run_subcommand(vec![OsString::from("--help")]).clamp(0, 255);

            return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
        };

        let name = raw_name.to_string_lossy().into_owned();

        // `runtime` is an internal MCP transport: its help must not be
        // reachable through any terminal surface, including this re-exec
        // vector, so it is deliberately absent from this list.
        let engine_commands = [
            "info",
            "init",
            "status",
            "read",
            "doctor",
            "index",
            "search",
            "mcp-engine",
            "engine-mcp",
        ];

        if engine_commands.contains(&name.as_str()) {
            let executable = std::env::current_exe().map_err(|error| {
                ZxError::new(
                    ErrorCode::InvalidOperation,
                    format!("cannot locate zx executable for help: {error}"),
                    zx_types::Recoverability::Replan,
                )
            })?;

            let output = command_output_bounded(
                ProcessCommand::new(executable).arg(&name).arg("--help"),
                Duration::from_secs(5),
            )
            .map_err(|error| {
                ZxError::new(
                    ErrorCode::InvalidOperation,
                    format!("could not obtain help for '{name}': {error}"),
                    zx_types::Recoverability::Replan,
                )
            })?;

            let mut stdout = std::io::stdout().lock();
            let mut stderr = std::io::stderr().lock();

            let _ = std::io::Write::write_all(&mut stdout, &output.stdout);
            let _ = std::io::Write::write_all(&mut stderr, &output.stderr);

            let code = u8::try_from(output.status.code().unwrap_or(1).clamp(0, 255)).unwrap_or(1);

            return Ok(ExitCode::from(code));
        }

        let code = zx_ai::cli::run_subcommand(vec![OsString::from(name), OsString::from("--help")])
            .clamp(0, 255);

        return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
    }

    let code = zx_ai::cli::run_subcommand(arguments).clamp(0, 255);
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}
fn run_engine_command(command: Command) -> Result<(), ZxError> {
    let engine = ZXEngine::default();
    match command {
        // `zx skills` is dispatched in `run()` before this match.
        Command::Skills => {
            return Err(ZxError::new(
                ErrorCode::InvalidOperation,
                "zx skills is not an engine command",
                zx_types::Recoverability::Replan,
            ));
        }
        Command::Info { path } => print_info(&engine.open_workspace(path)?),
        Command::Init { path } => {
            // Initialization must target the requested directory just as the
            // runtime does, rather than silently initializing an ancestor.
            let mut session = engine.open_workspace_exact(path)?;
            let already_initialized = matches!(session.metadata_state(), MetadataState::Valid(_));
            session.initialize_metadata()?;
            println!(
                "{}: {}",
                if already_initialized {
                    "metadata valid"
                } else {
                    "initialized"
                },
                session.metadata_root().display()
            );
            if let MetadataState::Valid(manifest) = session.metadata_state() {
                println!("project id: {}", manifest.project_id);
                println!("workspace id: {}", manifest.workspace_id);
            }
        }
        Command::Status { path } => print_status(&engine, path)?,
        Command::Read { file, workspace } => {
            let session = engine.open_workspace(workspace)?;
            let content = session.read(file)?;
            println!("bytes: {}", content.bytes.len());
            println!("hash: {}", content.hash);
            println!("kind: {:?}", content.text_kind);
            println!("encoding: {:?}", content.encoding);
            println!("line endings: {:?}", content.line_ending);
            println!("final newline: {}", content.has_final_newline);
        }
        Command::Doctor { path, dev_tools } => print_doctor(&engine, path, dev_tools)?,
        Command::Index { command, path } => match command {
            None => print_index_report(&engine.open_workspace(path)?.scan_index()?),
            Some(IndexCommand::Rebuild { path }) => {
                print_index_report(&engine.open_workspace(path)?.rebuild_index()?);
            }
            Some(IndexCommand::Status { path }) => {
                let health = engine.open_workspace(path)?.index_health()?;
                print_index_health(&health);
                if matches!(health, IndexHealth::Corrupted { .. }) {
                    return Err(ZxError::new(
                        ErrorCode::IndexCorrupted,
                        "index status reported a corrupt index; run `zx index rebuild`",
                        zx_types::Recoverability::Repair,
                    ));
                }
            }
            Some(IndexCommand::Inventory {
                path,
                largest,
                json,
            }) => {
                let report = engine.open_workspace(path)?.inventory_index(largest)?;
                if json {
                    print_index_inventory_json(&report);
                } else {
                    print_index_inventory(&report);
                }
            }
        },
        Command::Search {
            query,
            workspace,
            directory,
            ignore_case,
            limit,
            offset,
        } => {
            let session = engine.open_workspace(workspace)?;
            let search = session.open_search()?;
            let mut request = SearchRequest::exact(query);
            request.mode = if ignore_case {
                SearchMode::ExactCaseInsensitive
            } else {
                SearchMode::Exact
            };
            request.scope = directory.map_or(SearchScope::Project, SearchScope::Directory);
            request.limit = limit;
            request.offset = offset;
            print_search_response(&search.search(&request)?);
        }
        Command::McpEngine { .. } => unreachable!("MCP command handled before engine creation"),
        Command::Runtime { .. } => unreachable!("runtime command handled before engine creation"),
        Command::Adapter(_) => unreachable!("adapter command handled before engine creation"),
    }
    engine.shutdown();
    Ok(())
}

#[derive(Debug)]
struct LazyMcpTransport {
    workspace: PathBuf,
    inner: Option<zx_ai::RuntimeTransport>,
    cancellation_flag: Arc<AtomicBool>,
}

impl LazyMcpTransport {
    fn new(workspace: PathBuf, cancellation_flag: Arc<AtomicBool>) -> Self {
        Self {
            workspace,
            inner: None,
            cancellation_flag,
        }
    }
}

impl zx_ai::ZxTransport for LazyMcpTransport {
    fn request(
        &mut self,
        operation: RequestOperation,
    ) -> Result<zx_ai::TransportResponse, zx_ai::AdapterError> {
        if self.inner.is_none() {
            self.inner = Some(zx_ai::RuntimeTransport::start_with_cancellation(
                &self.workspace,
                Arc::clone(&self.cancellation_flag),
            )?);
        }
        let result = {
            let runtime = self.inner.as_mut().ok_or_else(|| {
                zx_ai::AdapterError::new("runtime_unavailable", "ZX runtime failed to start")
            })?;
            zx_ai::ZxTransport::request(runtime, operation)
        };
        // A failed/expired runtime is never reused. Do not replay the request:
        // the caller receives the original failure and only a later request
        // may start a fresh runtime.
        if result.is_err() {
            self.inner.take();
        }
        result
    }

    fn indexed_files(&self) -> Option<Vec<zx_ai::IndexedFile>> {
        self.inner
            .as_ref()
            .and_then(zx_ai::ZxTransport::indexed_files)
    }
}

fn run_mcp(workspace: PathBuf) -> Result<(), ZxError> {
    let binding = format!("mcp:{}", workspace.display());
    let cancellation_flag = Arc::new(AtomicBool::new(false));
    let mut transport = LazyMcpTransport::new(workspace, Arc::clone(&cancellation_flag));
    let mut state = zx_ai::SessionState::for_binding(binding);
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    zx_ai::serve_mcp_cancellable(
        BufReader::new(stdin),
        &mut stdout.lock(),
        &mut transport,
        &mut state,
        cancellation_flag,
    )
    .map_err(|error| {
        ZxError::new(
            ErrorCode::InvalidOperation,
            format!("MCP adapter {}: {}", error.code, error.message),
            zx_types::Recoverability::Replan,
        )
    })
}

fn run_runtime(command: RuntimeCommand) -> Result<(), zx_runtime::RuntimeError> {
    match command {
        RuntimeCommand::Stdio { workspace } => {
            let mut config = RuntimeConfig::new(workspace);
            config.transports = TransportSelection::Stdio;
            let runtime = Runtime::start(config)?;
            serve_stdio(&runtime)
        }
        RuntimeCommand::Ipc {
            workspace,
            endpoint,
            token_file,
        } => {
            let mut config = RuntimeConfig::new(workspace);
            config.transports = TransportSelection::Ipc;
            config.ipc_token = load_token(&token_file)?;
            let runtime = Runtime::start(config)?;
            let endpoint = IpcEndpoint::new(endpoint)?;
            let result = serve_ipc(&runtime, &endpoint);
            if runtime.is_accepting() {
                runtime.shutdown()?;
            }
            result
        }
        RuntimeCommand::Status {
            endpoint,
            token_file,
        } => {
            let endpoint = IpcEndpoint::new(endpoint)?;
            let mut client = IpcClient::connect(
                &endpoint,
                load_token(&token_file)?,
                ProtocolLimits::default(),
            )?;
            let response = client.request(RequestOperation::Hello)?;
            match response.outcome {
                ResponseOutcome::Success(_) => {
                    println!("runtime: ready");
                    Ok(())
                }
                ResponseOutcome::Failure(error) => Err(zx_runtime::RuntimeError::from(error)),
            }
        }
        RuntimeCommand::Stop {
            endpoint,
            token_file,
        } => {
            let endpoint = IpcEndpoint::new(endpoint)?;
            let mut client = IpcClient::connect(
                &endpoint,
                load_token(&token_file)?,
                ProtocolLimits::default(),
            )?;
            let response = client.shutdown()?;
            match response.outcome {
                ResponseOutcome::Success(_) => {
                    println!("runtime: stopping");
                    Ok(())
                }
                ResponseOutcome::Failure(error) => Err(zx_runtime::RuntimeError::from(error)),
            }
        }
    }
}

fn runtime_error(error: &zx_runtime::RuntimeError) -> ZxError {
    ZxError::new(
        ErrorCode::InvalidOperation,
        format!("runtime {:?}: {}", error.code, error.message),
        zx_types::Recoverability::Replan,
    )
}

fn load_token(path: &std::path::Path) -> Result<AuthorizationToken, zx_runtime::RuntimeError> {
    let metadata = std::fs::metadata(path).map_err(zx_runtime::RuntimeError::from)?;
    if !metadata.is_file() || metadata.len() > 256 {
        return Err(zx_runtime::RuntimeError::new(
            zx_runtime::RuntimeErrorCode::InvalidConfiguration,
            "runtime token file must be a small regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(zx_runtime::RuntimeError::new(
                zx_runtime::RuntimeErrorCode::InvalidConfiguration,
                "runtime token file must not be accessible by group or other users",
            ));
        }
    }
    let token = std::fs::read_to_string(path).map_err(zx_runtime::RuntimeError::from)?;
    AuthorizationToken::from_hex(token.trim())
}

fn print_info(session: &zx_core::WorkspaceSession) {
    let project = session.project();
    println!("workspace: {}", session.workspace_root().display());
    println!("project: {}", project.root.display());
    println!("metadata: {}", metadata_label(session.metadata_state()));
    println!(
        "manifests: {}",
        if project.manifests.is_empty() {
            "none".to_owned()
        } else {
            project.manifests.join(", ")
        }
    );
    println!("languages: {:?}", project.languages);
    if project.manifests.is_empty() && project.languages.is_empty() {
        // Discovery did not find a project marker at or above the requested
        // path. Report that explicitly instead of presenting the starting
        // directory as a confidently discovered project root.
        println!(
            "discovery: unresolved (no project markers); using the requested/current path as the workspace"
        );
    }
}

fn print_status(engine: &ZXEngine, path: PathBuf) -> Result<(), ZxError> {
    let session = engine.open_workspace(path)?;
    println!("ZX Engine {}", env!("CARGO_PKG_VERSION"));
    println!("workspace: {}", session.workspace_root().display());
    println!("project: {}", session.project_root().display());
    println!("metadata: {}", metadata_label(session.metadata_state()));
    println!(
        "configuration: {}",
        if session.configuration().validate().is_ok() {
            "valid"
        } else {
            "invalid"
        }
    );
    println!("runtime: Phase 7 stdio and authenticated local IPC available");
    if matches!(session.metadata_state(), MetadataState::Valid(_)) {
        print!("index: ");
        print_index_health(&session.index_health()?);
    } else {
        println!("index: unavailable until metadata initialization");
    }
    println!("runtime service: not probed by offline status");
    Ok(())
}

fn print_doctor(engine: &ZXEngine, path: PathBuf, dev_tools: bool) -> Result<(), ZxError> {
    let session = engine.open_workspace(path)?;
    println!("ZX installation: ok ({})", env!("CARGO_PKG_VERSION"));
    println!(
        "workspace access: ok ({})",
        session.workspace_root().display()
    );
    println!(
        "workspace read-only flag: {}",
        std::fs::metadata(session.workspace_root())
            .map_or(true, |item| item.permissions().readonly())
    );
    println!("metadata: {}", metadata_label(session.metadata_state()));
    session.configuration().validate()?;
    println!("configuration: valid");
    let traversal_rejected = session
        .read("../zx-doctor-outside")
        .is_err_and(|error| error.code == ErrorCode::PathOutsideWorkspace);
    println!(
        "path containment self-check: {}",
        if traversal_rejected {
            "passed"
        } else {
            "FAILED"
        }
    );
    ensure_path_containment(traversal_rejected)?;
    println!(
        "filesystem security: {}",
        session.filesystem_security_model()
    );
    if dev_tools {
        println!("cargo: {}", command_version("cargo"));
        println!("rustc: {}", command_version("rustc"));

        #[cfg(windows)]
        {
            println!(
                "Windows MSVC build environment: {}",
                detect_msvc_environment()
            );
        }
    } else {
        println!("development toolchain: not checked (run `zx doctor --dev-tools`)");
    }
    println!("index: Phase 2 file index available");
    println!("search: Phase 3 exact text search available");
    println!("runtime: Phase 7 stdio and authenticated local IPC available");
    Ok(())
}

/// Security self-check verdict: a failed containment probe must fail the whole
/// `zx doctor` command, never merely print FAILED and exit successfully.
fn ensure_path_containment(traversal_rejected: bool) -> Result<(), ZxError> {
    if traversal_rejected {
        return Ok(());
    }
    Err(ZxError::new(
        ErrorCode::PathOutsideWorkspace,
        "zx doctor path containment self-check failed",
        zx_types::Recoverability::Repair,
    ))
}

fn print_search_response(response: &zx_core::SearchResponse) {
    println!("generation\t{}", response.index_generation);
    println!("has_more\t{}", response.has_more);
    println!("files_opened\t{}", response.statistics.files_opened);
    println!("bytes_read\t{}", response.statistics.source_bytes_read);
    for matched in &response.matches {
        println!(
            "match\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            matched.file_id,
            matched.relative_path.display(),
            matched.start_byte,
            matched.end_byte,
            matched.start_line,
            matched.start_column,
            matched.end_line,
            matched.end_column,
            matched.content_hash,
        );
    }
}

fn print_index_report(report: &ScanReport) {
    println!("index generation: {}", report.generation);
    println!("files: {}", report.indexed_files);
    println!("content files read: {}", report.content_files_read);
    println!("added: {}", report.count(ChangeKind::Added));
    println!("modified: {}", report.count(ChangeKind::Modified));
    println!("deleted: {}", report.count(ChangeKind::Deleted));
    println!("renamed: {}", report.count(ChangeKind::Renamed));
    println!("unchanged: {}", report.count(ChangeKind::Unchanged));
}

fn print_index_health(health: &IndexHealth) {
    match health {
        IndexHealth::Missing => println!("missing (run `zx index`)"),
        IndexHealth::Ready { generation, files } => {
            println!("ready (generation {generation}, {files} files)");
        }
        IndexHealth::Recovered {
            generation,
            files,
            skipped_generations,
        } => {
            println!(
                "recovered (generation {generation}, {files} files, skipped {skipped_generations} corrupt generation(s))"
            );
        }
        IndexHealth::Corrupted { generation, reason } => {
            println!("corrupt (generation {generation}: {reason}; run `zx index rebuild`)");
        }
    }
}

fn inventory_published(report: &IndexInventory) -> String {
    match (report.published_generation, report.published_files) {
        (Some(generation), Some(files)) => format!("generation {generation}, {files} files"),
        (Some(generation), None) => format!("generation {generation}, unparsable"),
        (None, _) => "no published generation".into(),
    }
}

fn print_index_inventory(report: &IndexInventory) {
    println!("published: {}", inventory_published(report));
    println!("directories: {}", report.directories);
    for (label, bucket) in [
        ("included", &report.included),
        ("ignored", &report.ignored),
        ("generated", &report.generated),
        ("binary", &report.binary),
        ("hidden", &report.hidden),
        ("system", &report.system),
    ] {
        println!("{label}: {} files, {} bytes", bucket.files, bucket.bytes);
    }
    println!("top-level groups (by included bytes):");
    for group in &report.top_level {
        println!(
            "  {:<24} files {} ({:+} included), bytes {} ({:+} included)",
            group.name, group.files, group.included_files, group.bytes, group.included_bytes
        );
    }
    println!("largest indexable files:");
    for largest in &report.largest_included {
        println!("  {} {}", largest.relative_path.display(), largest.bytes);
    }
}

fn print_index_inventory_json(report: &IndexInventory) {
    let bucket = |bucket: &InventoryBucket| {
        serde_json::json!({
            "files": bucket.files,
            "bytes": bucket.bytes,
        })
    };
    let output = serde_json::json!({
        "published": {
            "generation": report.published_generation,
            "files": report.published_files,
        },
        "directories": report.directories,
        "included": bucket(&report.included),
        "ignored": bucket(&report.ignored),
        "generated": bucket(&report.generated),
        "binary": bucket(&report.binary),
        "hidden": bucket(&report.hidden),
        "system": bucket(&report.system),
        "top_level": report.top_level.iter().map(|group| serde_json::json!({
            "name": group.name,
            "files": group.files,
            "bytes": group.bytes,
            "included_files": group.included_files,
            "included_bytes": group.included_bytes,
        })).collect::<Vec<_>>(),
        "largest_included": report.largest_included.iter().map(|largest| serde_json::json!({
            "path": largest.relative_path,
            "bytes": largest.bytes,
        })).collect::<Vec<_>>(),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&output).unwrap_or_else(|_| "{}".into())
    );
}

fn metadata_label(state: &MetadataState) -> String {
    match state {
        MetadataState::Missing => "missing (run `zx init`)".into(),
        MetadataState::Valid(manifest) => format!(
            "valid (schema {}.{})",
            manifest.schema_major, manifest.schema_minor
        ),
        MetadataState::Invalid(reason) => format!("invalid ({reason})"),
    }
}

fn command_version(name: &str) -> String {
    command_output_bounded(
        ProcessCommand::new(name).arg("--version"),
        Duration::from_secs(2),
    )
    .ok()
    .filter(|output| output.status.success())
    .map_or_else(
        || "not found".into(),
        |output| String::from_utf8_lossy(&output.stdout).trim().to_owned(),
    )
}

#[cfg(windows)]
fn command_available(program: &str, argument: &str) -> bool {
    command_output_bounded(
        ProcessCommand::new(program).arg(argument),
        Duration::from_secs(2),
    )
    .is_ok_and(|output| output.status.success())
}

/// Runs an auxiliary doctor/help probe with a bounded deadline, process-tree
/// containment, and capped output capture. These probes must never hold `zx`
/// open indefinitely or leave a spawned helper alive.
fn command_output_bounded(command: &mut ProcessCommand, timeout: Duration) -> io::Result<Output> {
    const MAX_CAPTURE_BYTES: usize = 64 * 1024;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = ManagedChild::spawn(command)?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("failed to capture command stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("failed to capture command stderr"))?;

    let stdout_reader = thread::Builder::new()
        .name("zx-cli-probe-stdout".into())
        .spawn(move || read_bounded_output(stdout, MAX_CAPTURE_BYTES));
    let stdout_reader = match stdout_reader {
        Ok(reader) => reader,
        Err(error) => {
            let _ = child.stop_tree();
            let _ = child.wait();
            return Err(error);
        }
    };
    let stderr_reader = thread::Builder::new()
        .name("zx-cli-probe-stderr".into())
        .spawn(move || read_bounded_output(stderr, MAX_CAPTURE_BYTES));
    let stderr_reader = match stderr_reader {
        Ok(reader) => reader,
        Err(error) => {
            let _ = child.stop_tree();
            let _ = child.wait();
            let _ = stdout_reader.join();
            return Err(error);
        }
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.stop_tree();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "command probe timed out",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    };
    // Kill descendants that might still own inherited stdout/stderr handles
    // before joining the pipe-draining threads.
    let _ = child.stop_tree();
    let _ = child.wait();
    let stdout = stdout_reader
        .join()
        .map_err(|_| io::Error::other("stdout capture thread panicked"))??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| io::Error::other("stderr capture thread panicked"))??;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn read_bounded_output<R: Read>(mut reader: R, limit: usize) -> io::Result<Vec<u8>> {
    let mut retained = Vec::with_capacity(limit.min(4096));
    let mut buffer = [0_u8; 4096];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let remaining = limit.saturating_sub(retained.len());
        retained.extend_from_slice(&buffer[..count.min(remaining)]);
    }
    Ok(retained)
}

#[cfg(windows)]
fn detect_msvc_environment() -> &'static str {
    let available_on_path =
        command_available("where.exe", "link.exe") && command_available("where.exe", "cl.exe");

    let installed = !available_on_path && installed_msvc_toolchain_found();

    msvc_environment_status_message(available_on_path, installed)
}

#[cfg(windows)]
fn msvc_environment_status_message(available_on_path: bool, installed: bool) -> &'static str {
    if available_on_path {
        "available"
    } else if installed {
        "installed, but not on PATH (initialize VsDevCmd.bat to build)"
    } else {
        "not detected (development prerequisite; ZX runtime is not failed)"
    }
}

#[cfg(windows)]
fn installed_msvc_toolchain_found() -> bool {
    use std::path::PathBuf;

    let mut installation_roots: Vec<PathBuf> = Vec::new();

    // Prefer Microsoft's Visual Studio installation discovery utility.
    if let Some(program_files_x86) = std::env::var_os("ProgramFiles(x86)") {
        let vswhere = PathBuf::from(program_files_x86)
            .join("Microsoft Visual Studio")
            .join("Installer")
            .join("vswhere.exe");

        if vswhere.is_file()
            && let Ok(output) = command_output_bounded(
                ProcessCommand::new(vswhere).args([
                    "-all",
                    "-products",
                    "*",
                    "-property",
                    "installationPath",
                ]),
                Duration::from_secs(3),
            )
            && output.status.success()
        {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let path = line.trim();
                if !path.is_empty() {
                    installation_roots.push(PathBuf::from(path));
                }
            }
        }
    }

    // Fallback for standard Visual Studio installation directories.
    for variable in ["ProgramFiles", "ProgramFiles(x86)"] {
        let Some(program_files) = std::env::var_os(variable) else {
            continue;
        };

        let visual_studio_root = PathBuf::from(program_files).join("Microsoft Visual Studio");

        let Ok(versions) = std::fs::read_dir(visual_studio_root) else {
            continue;
        };

        for version in versions.filter_map(std::result::Result::ok) {
            let Ok(editions) = std::fs::read_dir(version.path()) else {
                continue;
            };

            for edition in editions.filter_map(std::result::Result::ok) {
                installation_roots.push(edition.path());
            }
        }
    }

    installation_roots.sort();
    installation_roots.dedup();

    installation_roots
        .iter()
        .any(|root| msvc_toolchain_exists(root))
}

#[cfg(windows)]
fn msvc_toolchain_exists(installation_root: &std::path::Path) -> bool {
    let toolsets_path = installation_root.join("VC").join("Tools").join("MSVC");

    let Ok(toolsets) = std::fs::read_dir(toolsets_path) else {
        return false;
    };

    toolsets.filter_map(std::result::Result::ok).any(|toolset| {
        let bin = toolset.path().join("bin");

        [
            ("Hostx64", "x64"),
            ("Hostx86", "x64"),
            ("Hostx64", "x86"),
            ("Hostx86", "x86"),
        ]
        .into_iter()
        .any(|(host, target)| {
            let directory = bin.join(host).join(target);
            directory.join("cl.exe").is_file() && directory.join("link.exe").is_file()
        })
    })
}

#[cfg(all(test, windows))]
mod msvc_environment_status_tests {
    use super::msvc_environment_status_message;

    #[test]
    fn reports_tools_available_on_path() {
        assert_eq!(msvc_environment_status_message(true, true), "available");
    }

    #[test]
    fn distinguishes_installed_tools_outside_path() {
        assert_eq!(
            msvc_environment_status_message(false, true),
            "installed, but not on PATH (initialize VsDevCmd.bat to build)"
        );
    }

    #[test]
    fn reports_tools_not_detected_only_when_not_found() {
        assert_eq!(
            msvc_environment_status_message(false, false),
            "not detected (development prerequisite; ZX runtime is not failed)"
        );
    }
}

#[cfg(test)]
mod security_self_check_tests {
    use super::ensure_path_containment;
    use zx_types::ErrorCode;

    #[test]
    fn passed_containment_probe_is_ok() {
        assert!(ensure_path_containment(true).is_ok());
    }

    #[test]
    fn failed_containment_probe_is_a_command_error() {
        let error = ensure_path_containment(false).unwrap_err();
        assert_eq!(error.code, ErrorCode::PathOutsideWorkspace);
        assert!(error.message.contains("containment self-check"));
    }
}
