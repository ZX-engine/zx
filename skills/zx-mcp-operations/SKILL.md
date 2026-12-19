---
name: zx-mcp-operations
description: Use when an AI agent needs to discover, validate, or correctly call ZX MCP operations (the single `zx` tool with op/args), interpret compact responses and references, or diagnose malformed/unsupported ZX calls. Prevents invented operations and argument names.
license: MIT OR Apache-2.0
compatibility: zx
metadata:
  zx/version: "1.2.3"
---

# ZX MCP Operations

## Purpose

ZX exposes exactly **one** MCP tool named `zx` (version 1.2.3) over stdio JSON-RPC. The tool
is a compact router: every call selects one `op` and, when needed, an `args` object. This
skill teaches discovery, exact call shapes, response envelopes, session references, and how
to recover from malformed calls without guessing.

## Activation conditions

- You are about to call a ZX MCP tool and are unsure of its name/shape/arguments.
- A call failed with `MALFORMED`, `INVALID_ARGUMENT`, `BAD_REF`, `UNSUPPORTED_OP`, or
  `PROTOCOL_VERSION`.
- The environment or schema may have changed (new session, new release).

## When NOT to use

- ZX is not available in the environment; do not fabricate MCP calls.
- The task is about the project's own code rather than about ZX's contract.
- You need a write workflow: load `zx-file-engineering` or `zx-batch-transactions` after
  discovering the operation shapes here.

## Preconditions / required information

- The MCP server is configured with `--workspace <root>` and the workspace passed the
  readiness gate (`zx-project-readiness`).
- Ability to run the CLI for discovery (`zx schema`) or call MCP `{"op":"help"}`.
- Expected engine version: 1.2.3.

## Workflow

1. **Discover, never guess.** Run `zx schema` (offline; prints the complete static tool
   JSON) or inspect the live `tools/list` response. Read the `oneOf` variants: each has
   `op` and an optional `args` schema with required fields and limits.
2. **Pick one operation** for the task (see table below).
3. **Send the minimum request**: `{"op":"...","args":{...}}`; operations with no
   parameters MUST omit `args`.
4. **Check the envelope**: `ok:true` or `ok:false` with typed `error`, `detail`,
   `engine_code`, `retryable`, `fs_changed`, `recover`.
5. **Consume references** (`P#`,`M#`,`R#`,`E#`) as reusable handles; re-acquire after any
   mutation.
6. **On rejection**, re-read the schema; fix the caller. Do not brute-force variations.

## Tool usage (real 1.2.3 operations)

| op | use for |
|---|---|
| `help` | workflow guidance; zero engine work |
| `project` | indexed files + `P#` path refs; cheap orientation |
| `resolve_path` | resolve a stored path ref |
| `search` | exact literal text search (`q` required; `ci`, `dir`, `limit` 1..20) |
| `inspect` | search + bounded context in one request |
| `bugs` | bounded defect survey (default `fast`, no setup) |
| `read` | read by ref or inline identity; `full`/`lines`/`fresh` |
| `read_many` | several known reads in one request (bounded) |
| `context` | bounded context around a search ref |
| `edit` | exact replacement inside a referenced range |
| `create` | new file (path + content; `mkdir_parents`) |
| `delete` | delete by current file ref |
| `rename` / `move` | rename/move by ref + `to` |
| `verify` | verify expected file states by refs |
| `transaction` | atomic multi-file operations (1..256) |
| `recover` | inspect/recover interrupted transactions |
| `batch` | 1..16 independent read-only primitives with per-item outcomes |

Call examples:

```json
{"op":"help"}
{"op":"project"}
{"op":"search","args":{"q":"TODO","limit":10}}
{"op":"inspect","args":{"q":"panic!","limit":5,"before":2,"after":2}}
{"op":"read","args":{"ref":"M1"}}
{"op":"read_many","args":{"items":[{"ref":"M1"},{"ref":"M2"}]}}
```

## Responses and references

- Success includes operation-specific fields plus `ok:true`; session references are strings
  such as `M1`, `P2`, `R3`, `E4`.
- Failure envelope fields: `error` (stable class label), `detail` (bounded human message),
  optional `engine_code` (Rust engine code), `retryable`, `fs_changed`, `recover`.
- The engine may add `hint` strings (for example `ZX_INVALID_REFERENCE: ...`); they are
  guidance, not new operations.
- An operation returning `ok:true` is the only evidence of success; warnings/coverage fields
  must be reported, not ignored.

## Error handling

- `MALFORMED` → wrong JSON shape or unexpected field. Re-read `zx schema`; for unit ops
  remove `args`.
- `INVALID_ARGUMENT` → argument value out of bounds (e.g. `limit` > 20); fix caller.
- `BAD_REF` → reference expired/missing after a mutation; re-acquire evidence.
- `STALE`/`STALE_INDEX` → file/index changed; refresh (`zx index` for index) and re-read.
- `SECURITY` → path/scope forbidden; stop, do not bypass.
- `CANCELED` → safe checkpoint; re-issue deliberately.
- `ENGINE`/`UNSUPPORTED_OP` → record `engine_code`/`detail` and classify before retrying.
- Never loop a failing identical call; never invent an op to "fill the gap".

## Verification criteria

- The operation shape was taken from `zx schema` or live `tools/list`, not memory.
- The response envelope was inspected before dependent actions.
- Refs used for the next step were acquired after the last mutation.
- Reported outcome matches the observed envelope.

## Safety constraints

- No fake MCP calls in plans, tests, or reports.
- Do not call `delete`/edits without explicit user intent.
- Do not attempt to reach outside the workspace; the engine will deny it and bypass is
  forbidden.
- Do not assume `tools/list` tool count or names from another release; discover again.

## Supporting references

- `zx-expert/references/mcp-schema.md` — full argument table and real payloads.
- `zx-error-recovery` — classification and recovery workflow.
- `zx-file-engineering` — write workflows built on these shapes.
