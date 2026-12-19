---
name: zx-expert
description: Core ZX Engine skill for AI coding agents. Use at the start of any session where ZX is available (MCP tool `zx` or CLI `zx.exe`) and before project work, to verify the engine, establish workspace readiness, choose the right focused ZX skill, and follow safe ref-based, verified engineering workflows.
license: MIT OR Apache-2.0
compatibility: zx
metadata:
  zx/version: "1.2.3"
  opencode/autoinvoke: "true"
---

# ZX Expert — core contract and activation map

## Purpose

ZX is a local-first Rust software-engineering engine for AI coding agents. It provides one
compact MCP tool named `zx` and a CLI (`zx.exe`) for: indexed exact-text search, bounded
file reads, code inspection, defect search, verified edits, file creation, rename/delete,
transactions with rollback and restart recovery, verification, and interruption recovery.
It is **not** an editor framework, not a shell wrapper, and not a substitute for the
project's own tests and build system.

This skill is the entry point. Load exactly one focused skill for the task at hand:

| Task | Load |
|---|---|
| First contact, unknown project, decide whether ZX is ready | `zx-project-readiness` |
| Discover/validate MCP operations or debug malformed calls | `zx-mcp-operations` |
| Search, read, create, edit, rename, delete files | `zx-file-engineering` |
| Multi-file atomic changes, batches, rollback, recovery | `zx-batch-transactions` |
| Understand an unfamiliar codebase before changing it | `zx-codebase-understanding` |
| Interpret failures, stale refs, runtime transport errors | `zx-error-recovery` |
| Verify edits, choose tests, report evidence honestly | `zx-verification` |
| Workspace boundaries, reserved paths, approval boundaries | `zx-security-scope` |
| Token/context-efficient operation selection | `zx-performance` |

## Activation conditions

- The environment exposes an MCP tool named `zx`, or a `zx.exe` CLI.
- The user asks for project search, reading, editing, defect search, verification, or
  transaction work in a local workspace.
- A previous ZX call failed and you need the correct recovery path.

## When NOT to use

- No ZX installation exists and the user has not asked to install it.
- The task is purely conversational, or the file operation is outside the workspace.
- A generic shell/edit tool is required for something ZX explicitly does not support
  (package installation, build configuration outside the workspace, network access).
  Never bypass ZX security by rewriting paths with another tool.

## Preconditions and required information

1. Know the **workspace root** (the directory containing `.zx`). `zx` operations are
   workspace-relative; the MCP server is bound with `--workspace <root>`.
2. Know the **engine version** (`zx --version`; current release: 1.2.3).
3. Confirm metadata is valid with `zx status` / `zx info` (read-only).
4. Confirm the MCP server points at the intended workspace. An OpenCode connection does
   **not** prove the workspace is initialized or correct.
5. If not ready, follow `zx-project-readiness` before any search or modification.

## Core model (must internalize)

- One MCP tool `zx`; each call selects one `op` and a small `args` object.
  Parameters-less ops (`help`, `project`, `recover`) omit `args`: `{"op":"project"}`.
- Session references: `P#` path, `M#` search match, `R#` read span, `E#` edit result.
  They are cheap reusable handles. **Any successful mutation expires earlier refs**
  (search matches, read spans, path refs). After an edit/create/rename/delete/transaction,
  re-acquire evidence instead of reusing old numbers.
- Read before edit. Never edit a range you have not read.
- Exact-text search: `search` is literal; use `ci:true` for case-insensitive.
  `inspect` = search + bounded context in one request. `read_many` reads multiple refs in
  one request. Prefer these over repeated single calls.
- Mutations: `create` (path + content), `edit` (matches inside a referenced range),
  `delete` (ref), `rename`/`move` (ref + `to`), `transaction` (1..256 atomic operations).
- Verification: `verify` checks expected file states by refs; then run the project's real
  tests/build for the changed area.
- Defect search: `bugs` (default `fast`, no setup; `deep`/`exhaustive` are bounded and
  report coverage/residual risk). Zero findings is never proof of zero defects.
- Recovery: `recover` inspects/recovers interrupted transactions; interrupted state and
  corruption are reported, not silently deleted.
- Errors are typed: see `references/mcp-schema.md` and load `zx-error-recovery` on failure.
  `SECURITY` means the path/scope is forbidden — never retry around it.

## Workflow

1. **Verify engine**: `zx --version` equals the expected release; `zx schema` is the
   authoritative operation contract for this installation.
2. **Verify workspace readiness** (see `zx-project-readiness`). Do not scan or edit first.
3. **Orient**: `project` for indexed files/path refs; `search`/`inspect` for targets.
4. **Read**: `read`/`read_many`/`context` with bounded ranges before editing.
5. **Change**: a single `edit` for one span, `create` for new files, or `transaction` for a
   multi-file atomic change. Use `batch` only for independent read-only primitives.
6. **Verify**: `verify` the touched refs, then run the focused project tests/build.
7. **Report** exact commands, outputs, exit codes, and files changed. Never report success
   for an operation whose result you did not observe.

## Tool usage examples (valid 1.2.3 shapes)

```json
{"op":"project"}
{"op":"search","args":{"q":"old","limit":5}}
{"op":"inspect","args":{"q":"old","limit":3,"before":2,"after":2}}
{"op":"read","args":{"ref":"M1"}}
{"op":"read_many","args":{"items":[{"ref":"M1"},{"ref":"M2"}]}}
{"op":"create","args":{"path":"src/new.rs","content":"pub fn new() {}\n"}}
{"op":"edit","args":{"changes":[{"ref":"M1","old":"old","text":"new"}]}}
{"op":"rename","args":{"ref":"P1","to":"src/renamed.rs"}}
{"op":"verify","args":{"refs":["E1"]}}
{"op":"transaction","args":{"operations":[{"kind":"edit","ref":"R1","text":"..."}]}}
{"op":"bugs","args":{"depth":"fast"}}
{"op":"recover"}
```

`args` values must match the schema exactly; unknown fields are rejected. Get the full
operation/argument reference from `references/mcp-schema.md` or `zx schema`.

## Error handling

- Read the failure envelope (`ok:false`, `error`, `detail`, `engine_code`, `retryable`,
  `recover`, `fs_changed`) before acting.
- `BAD_REF` → re-run search/read and use the new ref. `STALE`/`STALE_INDEX` → re-index or
  re-read (refresh). `SECURITY` → stop; the path is outside the allowed namespace.
- `CANCELED` → the operation stopped at a safe checkpoint; re-issue deliberately.
- `ENGINE` + `engine_code` → classify as engine failure; do not loop blindly.
- Re-run `zx schema` if a shape is rejected as `MALFORMED`; never guess argument names.

## Safety constraints

- Never delete or overwrite user files without an explicit user request.
- Never bypass ZX with shell writes when ZX supports the operation.
- Do not modify `.zx` metadata directly; use `zx init` / `zx doctor` / `zx status`.
- Do not modify global OpenCode configuration or install executables as part of a task.
- Do not claim operations/tests succeeded unless the actual result was observed.

## Verification criteria

- Engine version and (when relevant) executable hash checked.
- Workspace readiness gate passed before modifications.
- Edits based on refs acquired after the last mutation.
- Real focused tests/build run; `verify` result observed.
- Final report states commands, exit codes, changed files, and remaining limitations.

## Supporting references

- `references/mcp-schema.md` — live 1.2.3 operations, arguments, envelopes, refs.
- `references/workspace-metadata.md` — what `zx init` writes and how to verify it.
- `references/known-limitations.md` — release 1.2.3 verified/open/untested facts.
- Focused skills: `zx-project-readiness`, `zx-mcp-operations`, `zx-file-engineering`,
  `zx-batch-transactions`, `zx-codebase-understanding`, `zx-error-recovery`,
  `zx-verification`, `zx-security-scope`, `zx-performance`.
