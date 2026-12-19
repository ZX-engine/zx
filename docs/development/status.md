# ZX development status

Last updated: 2026-12-18 (version `1.2.3`, first public source release).

ZX is an active-development project. This page separates what was actually
verified from what remains open. See [README.md](../../README.md#known-limitations)
for user-facing limitations and reproduction context.

## Implemented in the workspace

- Contained workspace filesystem access and project discovery (`zx-fs`, `zx-project`).
- Deterministic, checksummed immutable index generations and rebuild/status/inventory (`zx-index`).
- Exact literal text search, bounded context, and stale-checked range reads (`zx-search`).
- Freshness-checked exact edits plus create/rename/move/delete primitives (`zx-edit`).
- Journaled multi-file transaction staging, commit, rollback, and recovery (`zx-transaction`).
- Filesystem-backed verification (`zx-verify`) and high-level engine orchestration (`zx-core`).
- ZXWP 2.13 wire codec, bounded protocol dispatch, local runtime transports, and token-authenticated IPC (`zx-protocol`, `zx-runtime`, `zx-process`).
- Compact JSON adapter and native MCP stdio server embedded in the single `zx` executable (`zx-ai`, `zx-cli`).
- Bounded static defect search (`bugs`) over semantic IR, compiler frontends, dataflow, alias, abstract interpretation, path feasibility, taint, concurrency, binary/firmware inspection, SCA, and proof/fuzz orchestration (`zx-analysis` and supporting crates).
- Agent skills directory resolution and ten `SKILL.md` skills (`zx-skills`, `skills/`).

ZX is not an LLM and does not implement automatic planning, regex/semantic/fuzzy
search, a file watcher, recursive directory deletion, or remote network services.

## Verified locally on Windows 10 x64 MSVC (Rust 1.95.0)

The following gates passed on the source snapshot used for this release:

```text
cargo fmt --all -- --check
cargo check --locked --workspace --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features        # 539 passed, 0 failed, 0 ignored
cargo test --locked --workspace --all-features --doc  # 0 doc tests, 0 warnings
cargo build --locked --release -p zx-cli
```

Before publication, dependency advisories were remediated by upgrading
`cap-std`/`cap-fs-ext`/`cap-tempfile` to `4.0.3` and `serde_json` to `1.0.157`;
`cargo audit` then reported 0 vulnerabilities. The formatting, check, Clippy,
workspace-test, and release-build gates were rerun on the updated lockfile. The
MCP harness (100/100 startup and 100/100 sequential operations) and the 51-case
functional suite (45 passed / 6 failed) were also rerun against the final binary.

Evaluation performed before publication:

- **MCP harness:** 100/100 startup/initialize/tools-list runs and 100/100 sequential
  operations passed with no orphaned processes; malformed JSON, unknown methods/tools,
  request cancellation, oversized request-line rejection, concurrent readers, and
  clean EOF shutdown were exercised.
- **Functional suite:** 51 cases across 20 categories; 45 passed and 6 failed. The
  six reproduced defects are listed in README's Known limitations.
- **Single-session reliability:** 1,000 mixed operations and 10,000 lightweight
  operations succeeded in one MCP session; concurrent read-only workers succeeded.
- **Concurrent writers and kill recovery:** separate MCP writer processes failed or
  misreported after creating files, and kill-during-transaction trials exposed the
  `.zx-tmp-*` recovery-startup lockout and protocol error-codec mismatch. These are
  open P1/P2 defects documented in README and reproduced in source-level probes.
- **Transaction rollback:** stale/duplicate conflicts rolled back correctly in tested
  cases; transaction create with missing parents and `mkdir_parents` has the defect
  described in README.

## Not verified / open

- Hosted CI has not been observed green for this release. Only Windows x64 MSVC was
  built and executed natively.
- Linux, macOS, Windows ARM64, and Linux GNU/MUSL targets are configured in workflows
  but are not verified release artifacts here.
- The P1/P2 defects in README (crash-recovery startup lockout, protocol decoder
  mismatch, concurrent writer reporting, six functional defects, focused-profile
  rename mapping) are open in `1.2.3`.
- No binary signing, notarization, WinGet/Homebrew/crates.io publication, or
  independent security audit exists.
- A 60-minute soak, 50k/100k-file datasets, 100 MB edits, cold-cache performance
  measurement, and paid-provider token/cost comparisons were not completed. No
  performance or cost-savings claims are made.
- `cargo-deny` was not installed; dependency review used `cargo metadata`, manual
  license-expression review, and `cargo audit` for advisory checks.

## Source hygiene

Generated `.zx` state, build outputs, release archives/binaries, website/lab
directories, and internal validation reports are ignored and are not part of the
public source tree. Do not treat historical logs or reports as current test evidence.
