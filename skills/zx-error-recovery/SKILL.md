---
name: zx-error-recovery
description: Use when a ZX operation fails or behaves unexpectedly in ZX 1.2.3. Classifies malformed calls, bad/stale references, index staleness, security denials, conflicts, transaction/recovery failures, cancellation, and runtime transport errors, and prescribes the correct recovery without blind retries or bypassing safety.
license: MIT OR Apache-2.0
compatibility: zx
metadata:
  zx/version: "1.2.3"
---

# ZX Error Handling and Recovery

## Purpose

Failures from ZX are typed evidence. Read them, classify them, fix the actual cause, and only
then retry. This skill prevents the two common failure modes: blind repetition of an
identical failing call, and bypassing ZX security/limits with other tools.

## Activation conditions

- An MCP/CLI ZX operation returned `ok:false`, a non-zero exit, a timeout, or an unexpected
  result shape.
- ZX reports `BAD_REF`, `STALE`, `STALE_INDEX`, `SECURITY`, `CONFLICT`, `TRANSACTION`,
  `VERIFY_FAILED`, `CANCELED`, `ENGINE`, `MALFORMED`, `INVALID_ARGUMENT`, `UNSUPPORTED_OP`.
- The runtime/MCP connection itself fails (server gone, transport closed, no tools).

## When NOT to use

- The failure is a normal project test/build failure caused by the user's code; that is
  product behavior, not a ZX tool failure. Fix the code, not the call.
- There is no observed failure; do not pre-emptively retry successful operations.

## Preconditions / required information

- Exact failure payload: `error`, `detail`, `engine_code` (if present), `retryable`,
  `fs_changed`, `recover`, and any `hint`.
- What you were doing: operation, arguments, workspace, and whether a mutation happened.
- Current workspace state (`zx status`) if the failure suggests index/metadata problems.

## Workflow

1. **Capture the failure verbatim** (do not paraphrase away codes).
2. **Classify** with the table below.
3. **Check side effects**: `fs_changed` may be `true`/`false`/null. If a mutation could have
   happened, read/verify the actual files before retrying. Never assume rollback or success.
4. **Apply the class-specific recovery.**
5. **Retry once deliberately** with corrected caller/evidence; if it fails the same way,
   stop and report the exact evidence instead of looping.
6. **Report** what failed, what you changed, and what state is now verified.

## Failure classes and recovery

| Class / signal | Meaning | Correct action |
|---|---|---|
| `MALFORMED` | Request JSON shape/fields wrong; often `args` sent to unit ops (`help`,`project`,`recover`) or unknown field | Re-read `zx schema`; fix the call; no engine retry needed |
| `INVALID_ARGUMENT` | Argument value outside allowed bounds | Fix value (e.g. `search.limit` 1..20); retry |
| `BAD_REF` | Ref missing/expired (usually invalidated by a mutation) | Re-acquire with `search`/`read`/`project`; use the new ref |
| `STALE` (`engine_code` HashMismatch/IndexStale) | File/index bytes changed since caching | Re-read with `fresh:true`; re-index if needed; act on new state |
| `STALE_INDEX` / `IndexStale` | Search index missing/stale/corrupt | CLI `zx index --path <root>` (or `rebuild`), then retry |
| `SECURITY` / `PathOutsideWorkspace` | Path outside workspace or reserved `.zx` namespace | Stop. Do not bypass with shell/file tools. Report and ask |
| `CONFLICT` / `DestinationExists` / `EditConflict` | Destination exists or overlapping/stale edit plan | Inspect current state; replan; same request is not retryable |
| `TRANSACTION` (`TransactionFailed`, `RecoveryRequired`, `RecoveryJournalCorrupt`, ...) | Atomic operation failed/interrupted | Read `detail`/engine_code; verify files; run `{"op":"recover"}` when recovery is indicated; never hand-edit `.zx` |
| `VERIFY_FAILED` | Post-state does not match expectation | Read actual files/tests; do not claim success |
| `CANCELED` | Deadline/cancel at a safe checkpoint | Re-issue deliberately; cancellation does not mutate mid-commit |
| `ENGINE` (`engine_code` e.g. `WriteFailed`, `Io`, `IndexUpdateFailed`) | Engine-internal/transient failure | Record engine_code; check disk/permissions/state; retry only if recoverable/retryable; escalate if repeated |
| `UNSUPPORTED_OP`, `UNKNOWN` | Operation/version mismatch | Re-discover tools (`tools/list`/`zx schema`); do not invent |
| MCP tools missing / transport closed | Provider/server not running or wrong workspace | Ask user to re-check MCP config/`--workspace`; re-run `zx doctor`; do not fake tool calls |

## Tool usage examples (recovery)

```json
{"op":"search","args":{"q":"the exact old text","limit":5}}   // re-acquire after BAD_REF
{"op":"read","args":{"ref":"M1","fresh":true}}                // force engine-verified bytes
{"op":"recover"}                                              // interrupted transaction
```

```text
zx index --path C:\work\project       # build/refresh index (CLI)
zx index status C:\work\project       # inspect generation (read-only)
zx doctor C:\work\project             # installation/workspace/security self-checks
```

## Error-handling rules

- Never repeat an identical failing call without a diagnosed change.
- Never translate a ZX failure into an unstated success; report `ok:false` honestly.
- Never bypass `SECURITY` or resource limits using shell/file utilities.
- If `fs_changed` is null and a mutation was attempted, verify the filesystem before retry.
- Keep the user informed when recovery needs a decision (e.g. re-index, restart runtime,
  confirm which workspace is intended).

## Verification criteria

- The exact failure payload was captured and classified.
- Recovery action was specific to that class, not a blind retry.
- Post-recovery state was verified (read/verify/tests, exit codes).
- The final report matches observed results and states any remaining failure.

## Safety constraints

- Recovery must not become destructive: no deleting `.zx`, journals, or source to "reset".
- Do not install/replace executables, edit global configuration, or change PATH as a fix.
- Do not run unbounded retry loops; stop after the second identical failure and escalate.

## Supporting references

- `zx-expert/references/mcp-schema.md` — envelope fields and real failure examples.
- `zx-expert/references/known-limitations.md` — platform/known-limitation facts.
- `zx-batch-transactions` — transaction-specific recovery workflow.
