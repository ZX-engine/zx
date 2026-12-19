# ZX Engine

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust: 1.95](https://img.shields.io/badge/rust-1.95-orange.svg)](rust-toolchain.toml)
[![Status: active development](https://img.shields.io/badge/status-active%20development-yellow.svg)](#project-status)

**ZX Engine is a local-first Rust execution engine for AI coding agents.** It gives an agent one workspace-confined interface for indexed search, bounded file reads, freshness-checked edits, multi-file transactions, recovery, verification, and static defect search. It is **not** an LLM, an editor, or a shell wrapper: the AI decides what to do, and ZX executes explicit operations inside an authorized workspace.

> **Project status:** ZX is under active development and is **not production-ready**. Version `1.2.3` is the first public source release. Prebuilt binaries are currently verified only for Windows x64 (MSVC), and several important defects remain open (see [Known limitations](#known-limitations)). There is no independent security audit, code signing, or notarization.

## Why ZX exists

Coding agents usually inspect and change projects through generic shell commands, grep, and patch tools. Those tools are powerful, but they leave workspace boundaries, exact file-state checks, multi-file consistency, and recovery to the agent or caller. A model can easily act on a stale file, misread binary content, partially apply a change, or report success after a failed cleanup.

ZX explores a narrower design:

- **Authorized workspace boundary.** Operations resolve through a capability-holding workspace filesystem and workspace-relative paths. The engine rejects traversal, absolute/drive/UNC paths, reserved `.zx` targets, and reparse-point/symlink escapes in its tested paths.
- **Reconstructible metadata and index.** `.zx` state and index generations are derived from project files and can be rebuilt. ZX does not store an LLM or execute remote indexing.
- **Freshness-checked operations.** Content identity uses BLAKE3-256 over exact bytes. Edits validate the referenced path, file identity, and content hash before replacing bytes. Session references (`P#`, `M#`, `R#`, `E#`) expire after mutations.
- **Bounded reads and exact search.** Search is literal text search (case-sensitive by default, optional case-insensitive) with explicit limits and pagination. Reads, context, and batches have explicit byte/line/range limits.
- **Journaled multi-file transactions.** Related edits, creates, renames, and deletes can be submitted as one transaction with an on-disk journal intended for rollback and restart recovery. See the open recovery defects below before relying on this for critical data.
- **One local MCP executable.** `zx.exe` embeds the native MCP server over stdio, a one-request `stdio` mode, a schema command, and internal authenticated local transport modes. Normal operations do not require a network connection.

### How it differs from traditional tools

| Concern | Typical shell / editor / grep tooling | ZX Engine |
|---|---|---|
| Workspace boundary | OS permissions and whatever paths the command receives | Workspace-relative operations rooted in a retained directory capability |
| Search | Regex, fuzzy, or editor-specific search | Exact literal text search; no regex, symbol, fuzzy, or semantic search |
| Stale state | Caller must check timestamps/content itself | Indexed identity and content hash validated before edits; refs expire after mutations |
| Multi-file changes | Manual sequencing, backups, or version control | Journaled transaction engine with rollback/recovery (currently has known defects) |
| AI interface | Ad-hoc CLI parsing | Native MCP stdio tool with compact references and bounded operations |
| Network | Depends on the tool | Local-only transports; no network dependency for normal operations |
| Defect discovery | Separate linters/analyzers | Bounded `bugs` operation over a semantic analysis stack, with explicit unexplored coverage |

ZX intentionally does **not** include an embedded LLM, autonomous planning, regex/semantic search, a file watcher, plugins, long-term undo history, recursive directory deletion, a public network API, or signed installers.

## Project status

- **Version:** `1.2.3` (workspace version; `zx --version` reports `zx 1.2.3`).
- **Verified build environment:** Windows 10 x64, MSVC Rust toolchain `1.95.0`.
- **Local gates passed on the source snapshot before release:** `cargo fmt --all -- --check`, `cargo check --locked --workspace --all-features`, `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`, `cargo test --locked --workspace --all-features` (539 passed, 0 failed), doc tests (0), and a release build.
- **Dependency security remediation:** `cap-std`/`cap-fs-ext`/`cap-tempfile` were upgraded to `4.0.3` and `serde_json` to `1.0.157` before publication to address RUSTSEC-2026-0482 and serde_json advisories; `cargo audit` then reported 0 vulnerabilities and the gate set was rerun.
- **Evaluation results:** MCP protocol/startup tests passed 100/100; a 51-case functional suite found 6 defects; reliability testing found protocol/runtime defects under concurrent writers and process kills. Details are recorded in [Known limitations](#known-limitations) and [`docs/development/status.md`](docs/development/status.md).
- **Hosted CI:** workflows are included for Windows, Linux, and macOS targets, but hosted runs were not verified at publication time. Only Windows x64 MSVC is currently a verified artifact.
- **Not yet provided:** signed/notarized binaries, WinGet/Homebrew/crates.io packages, Linux/macOS prebuilt releases, a 60-minute soak test, and large-scale (50k/100k-file or 100 MB-edit) benchmarks.

Detailed status and test evidence summaries are in [`docs/development/status.md`](docs/development/status.md).

## Installation

### Prebuilt release (Windows x64)

The current release is available at [github.com/ZX-engine/zx/releases](https://github.com/ZX-engine/zx/releases). Download the archive and its `.sha256` file, verify the checksum, and extract:

```powershell
# Example for release v1.2.3
Get-FileHash .\zx-v1.2.3-x86_64-pc-windows-msvc.zip -Algorithm SHA256
# Compare the output with the .sha256 asset / Release notes.
Expand-Archive .\zx-v1.2.3-x86_64-pc-windows-msvc.zip -DestinationPath .\zx-1.2.3
.\zx-1.2.3\zx.exe --version
```

The archive contains `zx.exe`, `README.md`, and `release.json` in the format expected by ZX's installer tooling. The Release page also provides the raw executable, its SHA-256, and the project license texts. Binaries are unsigned; verify the checksum before running.

Packaging and installer scripts live in [`distribution/`](distribution/), but no package-manager identity or signed installer is published.

### Build from source

Prerequisites: Rust `1.95.0` (pinned by [`rust-toolchain.toml`](rust-toolchain.toml)) with `rustfmt` and `clippy`. On Windows, the MSVC target also needs Visual C++ Build Tools.

```sh
git clone https://github.com/ZX-engine/zx.git
cd zx
rustup show
cargo build --locked --release -p zx-cli
./target/release/zx --version
```

On Windows the executable is `target\release\zx.exe`. Linux and macOS targets are configured in CI but have not been verified natively for this release.

### Development gates

```sh
cargo fmt --all -- --check
cargo check --locked --workspace --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
```

## Quick start

The following commands were exercised against the `1.2.3` Windows x64 release binary in an isolated workspace:

```powershell
$zx = ".\zx-1.2.3\zx.exe"
$project = ".\my-project"

& $zx init $project
& $zx index --path $project
& $zx status $project
& $zx search "old value" --workspace $project --limit 20
& $zx read notes.txt --workspace $project
```

`zx init` creates reconstructible `.zx` state; do not commit `.zx` to version control. `zx search` is indexed after `zx index` and prints tab-separated exact locations with hashes. A bare `zx search` defaults to the current directory and can be narrowed with `--directory`, `--ignore-case`, `--limit`, and `--offset`.

### MCP integration

`zx mcp --workspace <absolute-path>` starts the native MCP server over stdio. A generic MCP client configuration looks like:

```json
{
  "mcpServers": {
    "zx": {
      "command": "zx",
      "args": ["mcp", "--workspace", "C:\\absolute\\path\\to\\project"]
    }
  }
}
```

The default MCP tool profile exposes **one tool named `zx`**. Each call has the shape `{"op":"...","args":{...}}`; operations without arguments omit `args`. For example, after a valid MCP session is initialized:

```json
{"op":"project"}
```

```json
{"op":"search","args":{"q":"old value","limit":5}}
```

The server replies with MCP protocol version `2025-06-18`, server name `zx`, and version `1.2.3`. The compact schema (17 operation variants) is returned by MCP `tools/list` and by:

```sh
zx schema
```

A one-request, no-session integration is also available:

```sh
zx stdio --workspace ./my-project --json '{"op":"project"}'
```

MCP integration was verified at the protocol level with a stdio client harness (100/100 startup/initialize/tools-list and 100/100 sequential operation runs). It has not been verified with every third-party MCP client. `zx stdio --help` and `zx mcp --help` describe the supported options.

## Features and components

### Workspace and file engine

- Contained filesystem access rooted at an authorized workspace directory (`zx-fs`, `zx-project`).
- Deterministic project scanning and immutable index generations with checksums and atomic publication (`zx-index`).
- Exact literal search, bounded context, and stale-checked range reads (`zx-search`).
- Freshness-checked single- and multi-span exact edits, create/rename/move/delete primitives (`zx-edit`).
- Durable multi-file transaction staging, journal, commit, rollback, and restart recovery (`zx-transaction`).
- Post-commit filesystem and index verification (`zx-verify`, `zx-core`).

### Agent and protocol layer

- Compact, bounded ZXWP 2.13 wire protocol (`zx-protocol`).
- Long-lived runtime with stdio and authenticated native local IPC transports (`zx-runtime`, `zx-process`).
- Vendor-neutral JSON tool adapter and native MCP stdio server embedded in the `zx` executable (`zx-ai`, `zx-cli`).
- Agent skills for workspace readiness, MCP operations, file engineering, batch transactions, error recovery, verification, security scope, performance, and defect search (`skills/`, `zx-skills`).

### Analysis stack (`bugs`)

`zx-analysis` combines compiler frontends and conservative static analyses to produce bounded, source-state-bound defect candidates with evidence and explicit coverage/frontiers:

- semantic IR, compiler-assisted frontends, dataflow, alias/points-to, abstract interpretation, path feasibility, taint analysis, concurrency/lock reasoning, binary inspection, firmware profile recovery, SCA advisory matching, proof/fuzz backend orchestration, and a release-gate evaluator (`zx-semantic-ir`, `zx-compiler-frontends`, `zx-dataflow`, `zx-alias`, `zx-abstract`, `zx-path`, `zx-taint`, `zx-concurrency`, `zx-binary`, `zx-firmware`, `zx-sca`, `zx-proof`, `zx-bench`).

The `bugs` operation is bounded and explicit about unexplored coverage. Zero findings is never proof that a codebase has zero defects, and advanced symbolic execution, dynamic proofs, schedule exploration, and web/GitHub advisory research are not implemented.

See [`docs/architecture/overview.md`](docs/architecture/overview.md), [`docs/architecture/crates.md`](docs/architecture/crates.md), [`docs/architecture/deep-bug-search.md`](docs/architecture/deep-bug-search.md), and [`docs/security/model.md`](docs/security/model.md).

### Repository layout

```text
crates/        Rust workspace (30 crates)
docs/          Architecture, protocol, format, security, performance, development, and agent docs
distribution/  Packaging and offline installer scripts (no built binaries committed)
dogfood_cases/ Small intentional-defect corpus for the dogfood workflow
scripts/       Selected development utilities and dogfood launcher
skills/        Agent skill definitions (SKILL.md files)
.github/       CI and manual release workflows
```

## Known limitations

These are observed limitations and open defects in `1.2.3`. They are documented so users do not rely on unverified behavior.

### High-impact defects

1. **Crash recovery can leave the MCP runtime unavailable (P1).** Killing the runtime during a transaction while a `stage/.zx-tmp-<pid>-<n>` file exists without a journal leaves recovery failing closed. Subsequent MCP/runtime startup can fail with `ZX_RUNTIME_UNAVAILABLE` even though `zx status`/`zx index` still succeed. In reproduction, quarantining the unexpected `.zx-tmp-*` file allowed recovery to proceed. Root cause is in the transaction recovery whitelist for unjournaled staging directories.
2. **Protocol error decoding mismatch (P1).** `ProtocolErrorCode` defines `Canceled = 14` and `InternalEngineFailure = 15`, while the codec maps `14 => InternalEngineFailure` and rejects values `>= 15` as malformed. Runtime errors encoded as `15` can surface as `PROTOCOL ... invalid protocol error code`, and `Canceled` is misdecoded.
3. **Concurrent writers from separate MCP processes can fail or misreport (P1).** In reliability probing, concurrent same-workspace create operations from 2–16 MCP processes produced runtime/protocol failures; many failed responses still had the exact requested file bytes on disk. Single-process sequential operations (10,000/10,000) and concurrent read-only workers succeeded. Re-check actual workspace state after an error before retrying.

### Functional defects (reproduced in the 51-case functional suite)

- `context` on the last line with `after > 0` fails with `INVALID_ARGUMENT`; `after: 0` works.
- `read` of binary bytes returns lossy UTF-8 with a raw content hash instead of a structured binary rejection; binary files are excluded from search but still listed by `project`. Do not edit binary files through ZX until this is fixed.
- `edit` matching at byte 0 of a non-whole-file change can be rejected as replacing the entire file unless a later match is used or whole-file replacement is explicitly requested.
- On a read-only file, `edit` can report failure (`TRANSACTION/RecoveryRequired/repair`) after the replacement was already written, leaving a `.zx-recovery-*` artifact; `recover` reports `recovered: 0` and does not remove that artifact. Do not treat an `ok:false` edit as proof the file is unchanged.
- `read_many` with an invalid reference (for example `M999999`) aborts the whole call with `BAD_REF`, while an out-of-range line range fails only that item. The schema promises per-item outcomes that do not erase sibling successes.
- `transaction` create into a missing parent directory fails with `CommitFailed/FileDisappeared (os error 2)` and `recover: repair`; `mkdir_parents: true` is rejected inside a transaction as `InvalidOperation/INVALID_ARGUMENT` despite being advertised. Top-level `create` with `mkdir_parents: true` works.

### MCP profile caveats

- The default profile (`ZX_MCP_TOOL_PROFILE` unset or `legacy`) exposes the single `zx` tool and is the verified path in this release.
- `ZX_MCP_TOOL_PROFILE=focused` exposes 16 focused tools, but `zx_rename` is not currently mapped (calling it returns `-32602 unknown focused ZX tool`); `both` / `legacy-and-focused` exposes 17 tools. Unknown profile values fall back to focused mode.
- The server currently replies with protocol version `2025-06-18` regardless of the client's requested version.

### Platforms, scale, and scope

- Native runtime verification was performed only on Windows 10 x64. Linux, macOS, Windows ARM64, and Linux MUSL artifacts/tests are configured but not verified natively here.
- Windows token-file ACL validation is not implemented; Windows synchronous named-pipe timeouts and some cross-platform rollback paths are unverified.
- 60-minute soak tests, 50k/100k-file datasets, 100 MB edits, cold-cache measurements, and paid-provider token/cost comparisons were not completed. No performance or cost-saving claims are made.
- `cargo-deny` was unavailable during pre-release checks; dependency license review used `cargo metadata` plus `cargo audit` for advisories. After updating the affected dependencies, `cargo audit` reported 0 vulnerabilities.
- Binary/signed distribution, package-manager manifests, and third-party security review are not available yet.

## Security

The security model and reporting process are documented in [`SECURITY.md`](SECURITY.md) and [`docs/security/model.md`](docs/security/model.md). Key properties: ZX is local-only, confines file operations to an explicitly opened workspace, treats `.zx` metadata and recovery state as reserved, and does not require network access for normal operations. It is not a sandbox for arbitrary code: build/test commands run outside ZX, and an agent connected to a cloud model can send whatever data the host client provides to that model.

## Contributing

Contributions are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for development setup, testing expectations, and security-reporting guidance. Do not commit `.zx` state, build artifacts, secrets, personal paths, or unverified benchmark claims.

## Changelog

Release history and publication notes are in [`CHANGELOG.md`](CHANGELOG.md).

## License

ZX Engine is dual-licensed under either of:

- MIT License ([`LICENSE-MIT`](LICENSE-MIT))
- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))

at your option. By contributing, you agree that your contributions are licensed under these terms. Third-party dependencies remain under their own licenses; see [`docs/development/dependencies.md`](docs/development/dependencies.md) and `Cargo.lock` for the current dependency set.
