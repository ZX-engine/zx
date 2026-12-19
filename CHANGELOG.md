# Changelog

All notable changes to ZX Engine are documented here. The project is under active development; see [README.md](README.md#known-limitations) for open defects and limitations.

## [1.2.3] — 2026-12-18

First public source release on GitHub. Code behavior is unchanged from the `1.2.3` source snapshot except for license metadata, test-fixture sanitization, documentation, and packaging/release configuration.

### Added

- Project licensing: dual `MIT OR Apache-2.0` with `LICENSE-MIT`, `LICENSE-APACHE`, and SPDX license metadata on all 30 workspace crates.
- Public project documentation: `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, and updated development/integration docs.
- Release packaging instructions and a Windows x64 MSVC release archive (`zx-v1.2.3-x86_64-pc-windows-msvc.zip`) with `.sha256` and `.json` metadata, plus raw executable and checksums on the GitHub Release page.
- Manual-dispatch release workflow trigger to avoid unexpected automatic publication from tag pushes.

### Verified before publication

- Local Windows 10 x64 MSVC gates on the source snapshot: formatting, locked all-feature check, strict all-target/all-feature Clippy, workspace tests (539 passed, 0 failed), doc tests (0), and release build.
- Dependency security remediation: upgraded `cap-std`/`cap-fs-ext`/`cap-tempfile` to `4.0.3` and `serde_json` to `1.0.157` to address RUSTSEC-2026-0482 (trailing-slash sandbox escape) and the serde_json advisories; `cargo audit` reported 0 vulnerabilities after the update. The full workspace gate set was rerun after the dependency update.
- MCP protocol-level harness: 100/100 startup/initialize/tools-list and 100/100 sequential operation runs.
- 51-case functional suite: 45 passed, 6 failed (see known defects below).
- Reliability probes: 1,000 mixed operations and 10,000 lightweight sequential operations succeeded in one MCP session; concurrent read-only workers succeeded; concurrent writer and kill-recovery probes exposed defects listed below.

### Known defects in this release

- Crash recovery can leave MCP runtime startup unavailable when an unexpected `stage/.zx-tmp-<pid>-<n>` file remains without a journal (`zx status`/`zx index` still work).
- Protocol error codec maps `Canceled`/`InternalEngineFailure` incorrectly and rejects code `15` as malformed.
- Concurrent writer MCP processes can fail or report an error after creating the requested file.
- Functional defects: `context` with `after > 0` on the last line; lossy binary `read`; byte-0 edit rejection; read-only edit reporting failure after writing; `read_many` aborting on one invalid ref; transaction `mkdir_parents` rejection/missing-parent failure.
- `ZX_MCP_TOOL_PROFILE=focused` omits a working `zx_rename` mapping.
- Linux, macOS, ARM64, signatures/notarization, package-manager distribution, 60-minute soak, large-scale benchmarks, and paid-provider comparisons were not completed.

See [README.md](README.md#known-limitations) and [docs/development/status.md](docs/development/status.md) for reproduction context and scope.

## [1.2.2] — 2026-11-03

- Restored the interprocedural taint engine with Rust implicit tail returns, typed parameters, module-qualified calls, and sanitizer-safe cross-function propagation.
- Patch release with historical build artifacts recorded in `release-history.json`.

## [1.2.1] — 2026-10-27

- Bug fixes for unreachable statement detection, compiler context handling, and keyword boundary handling.

## [1.2.0] — 2026-10-20

- Introduced the Skills system (`zx-expert` and focused skills), native Skills management, persistent skill storage, and agent skill registration documentation.
- Updated release packaging and self-check tooling.
