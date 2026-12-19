# ZX 1.2.3 — verified capabilities and known limitations

Use this file to avoid over-claiming when working with agents. It describes the
public `1.2.3` source release. See the repository `README.md` and
`docs/development/status.md` for full context.

## Verified in 1.2.3 (local Windows x64 MSVC source snapshot)

- Version identity: `zx --version` reports `zx 1.2.3`; the workspace version is
  `1.2.3`.
- Local Rust gates passed on the release snapshot: formatting, locked workspace
  check, strict all-target/all-feature Clippy, workspace tests (539 passed,
  0 failed), doc tests (0), and release build.
- Native MCP over stdio: `initialize` returns server name `zx`, version `1.2.3`,
  protocol version `2025-06-18`; the default profile (`ZX_MCP_TOOL_PROFILE`
  unset/`legacy`) exposes one tool named `zx` with 17 operation variants.
- MCP harness: 100/100 startup/initialize/tools-list and 100/100 sequential
  operations; malformed JSON, unknown methods/tools, cancellation, oversized
  requests, concurrent read-only clients, and EOF shutdown exercised.
- Contained workspace operations, deterministic index generations, exact literal
  search, bounded context/reads, initial safe edit/create/rename/delete paths,
  transaction journal/rollback/recovery in tested cases, and workspace metadata
  validation.
- Skills directory resolution and ten agent skills under `skills/`.

## Open defects in 1.2.3 — act defensively

- **Recovery startup lockout:** if the runtime is killed mid-transaction and an
  unexpected `stage/.zx-tmp-<pid>-<n>` file remains without a journal, later MCP
  runtime startup can fail with `ZX_RUNTIME_UNAVAILABLE`. `zx status` and
  `zx index` may still work. Do not assume `recover` can start.
- **Protocol error mismatch:** `Canceled` and `InternalEngineFailure` are
  mis-decoded by the protocol codec; code `15` can appear as a malformed protocol
  error. A `PROTOCOL` error may therefore hide the engine's real error.
- **Concurrent writers:** separate MCP processes writing the same workspace can
  fail or return an error even though the requested file was created. After an
  error, re-check actual filesystem state before retrying.
- **`context`:** on the final line of a file with `after > 0`, the operation can
  fail `INVALID_ARGUMENT`; use `after: 0`.
- **Binary reads:** `read` of binary content returns lossy UTF-8 with a raw hash
  instead of a structured rejection. Never edit binary files through ZX.
- **Byte-0 edits:** an `edit` matching at byte 0 of a non-whole-file change can
  be rejected as whole-file replacement. Prefer a later unique anchor, or request
  whole-file replacement explicitly when intended.
- **Read-only edits:** an `edit` on a read-only file can report
  `TRANSACTION/RecoveryRequired/repair` after changing the file and leave a
  `.zx-recovery-*` artifact that `recover` does not remove. Do not assume
  `ok:false` means the file is unchanged.
- **`read_many`:** one invalid ref aborts the whole call with `BAD_REF`; do not
  assume sibling items still return per-item outcomes.
- **Transaction parents:** transaction create into a missing parent directory can
  fail with `CommitFailed/FileDisappeared`; `mkdir_parents:true` is rejected in a
  transaction. Top-level `create` with `mkdir_parents:true` works.
- **Focused MCP profile:** `ZX_MCP_TOOL_PROFILE=focused` exposes 16 focused
  tools, but `zx_rename` is not mapped (use default `zx` or `both` for rename/move).
- **MCP version negotiation:** the server always answers `2025-06-18` regardless
  of the client's requested version.

## Operational facts that are easy to get wrong

- `search` is exact literal text (case-sensitive by default); use `ci:true` for
  case-insensitive. There is no regex, fuzzy, symbol, or semantic search.
- Any successful mutation expires earlier `P#`, `M#`, `R#`, and `E#` references.
  `BAD_REF` means re-acquire evidence; never guess or reuse old numbers.
- `bugs` in its default `fast` mode is a bounded survey; zero findings is never proof of zero
  defects, and deep/exhaustive modes still report explicit unexplored coverage.
- Read before editing. Prefer `verify` plus real project tests/builds; never
  report success without observed evidence.
- The engine is local-first: no cloud execution, remote indexing, or network
  dependency for normal operations. A cloud-hosted agent client can still send
  excerpts it receives to its model provider.

## Not verified in this release

- Native Linux, macOS, Windows ARM64, or Linux MUSL builds; hosted CI is
  configured but not verified here.
- Binary signing/notarization, package-manager distribution, independent security
  audit, 60-minute soak, 50k/100k-file datasets, 100 MB edits, or paid-provider
  cost comparisons. Do not make performance or cost-savings claims.
