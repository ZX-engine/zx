# Generic AI integration

`zx-ai` is an internal Rust library that provides the vendor-neutral transport
and compact MCP implementation to the public `zx` executable. It does not
contain AI reasoning, a second editing engine, or a second security boundary.
The model chooses each logical operation; ZX validates and executes it.


## Deep Bug Search

The compact `bugs` operation performs one bounded `BugSearch` transport request.
It returns ranked `B...` findings plus compact evidence refs, graph/coverage data,
and explicit unexplored frontiers. Evidence refs are source-hash/generation bound
and can be read without retransmitting file IDs, hashes, paths, or offsets. The
analysis subsystem is observational; the AI agent performs any repair with normal
ZX edits/transactions and then requests analysis again.

P0 does not execute symbolic solving, concurrency schedule exploration, dynamic
proofs, or web research; deep/exhaustive responses say so in `unexplored`. See
[`deep-bug-search.md`](deep-bug-search.md).

## Compact tool surface

The compact static schema is registered by `zx mcp --workspace <root>` from the
single installed `zx.exe`. One logical tool, `zx`, accepts
`op` and `args`. The production schema exposes project, exact search, reference
read/edit, create, delete, rename/move, verify, transaction/recovery, and an
explicit bounded batch. The parser retains compatibility for the older context
and ranged-read forms, but they are not advertised to a new model. The schema
does not expose ZXWP frames, request IDs, hashes, transport names, or adaptive
edit routes.

Compact responses contain only the result needed for the next decision. Search
creates `M#` match references, reads create `R#` source references, and edits may
consume either. The adapter retains the underlying identity, hash, and byte
range and submits them to the engine, so references do not weaken stale-state
checks. References expire after a mutation, relevant index-generation change,
session end, bridge restart, or runtime endpoint/token change.

All compact JSON is strictly decoded before transport. Missing fields, wrong
types, unknown operations/fields, invalid enums, nested batches, and batches
over 16 operations are rejected locally. A batch is only the exact list supplied
by the AI; ZX does not invent operations or plans.

The original strict `operation` API remains available for compatibility. Its
operations use explicit IDs and hashes; new AI integrations should use the
compact schema.

## Transports and sandbox-compatible sessions

The chosen absolute workspace must first have valid `.zx` metadata. The host
application is responsible for authorizing that root and running the equivalent
of `zx init <root>` once when required. `zx init` targets that exact path and is
idempotent for a valid existing workspace. MCP intentionally lists its tool
before lazily starting the runtime, so `tools/list` success is not an
end-to-end readiness check; validate one read-only `{"op":"project"}` call.

- `zx stdio --workspace <root>` runs a one-request local runtime through the unified executable.
- `zx mcp --workspace <root>` exposes the compact tool through newline-framed
  MCP standard I/O inside `zx.exe`, owning one in-process ZX runtime and reference session.
- `zx ipc --endpoint <endpoint> --token-file <file> --json <request>` sends one compact request through authenticated local IPC.
- `zx bridge --endpoint <endpoint> --token-file <file> --mailbox <directory>`
  owns persistent authenticated IPC and in-memory references. Wait for its stdout
  line `{"event":"zx_mailbox_ready"}` before submitting requests; startup removes
  old-session mailbox files, so a fixed sleep is not a readiness guarantee.
- `zx mailbox --mailbox <directory> --token-file <file> --json <request>` is
  the bounded, authenticated client used when an AI sandbox cannot open the
  platform IPC endpoint directly.

`stdio`, `ipc`, and `mailbox` also accept one request on standard input when no
`--json` or `--request` argument is supplied. Benchmark clients use this existing
input path with a PowerShell literal here-string for source edits: it prevents
apostrophes or multiline HTML/CSS/JavaScript from being reinterpreted by the
shell before adapter validation. It is argument transport only, not another ZX
transport or AI-facing operation.

The Codex Windows `workspace-write` sandbox could write the task workspace but
could not open the named pipe in the pilot run. The mailbox bridge solves that
policy boundary without disabling the sandbox: the trusted parent starts the
bridge, while each model command writes an authenticated request into
`.zx/runtime`. Request filenames use internal random correlation values that are
never part of the AI schema. Atomic request/response publication and bounded
waits prevent partial-message consumption.

Architecture:

```text
AI client
  -> `zx.exe` (`mcp`, `schema`, `stdio`, `ipc`, `bridge`, `mailbox`) with the internal transport library
  -> in-process runtime or authenticated local IPC bridge
  -> ZXWP 2.2
  -> ZX runtime and engine
```

## Security and observability

The adapter does not open project source files. Workspace capabilities,
handle-relative filesystem access, identity and expected-hash checks, hard-link
rules, transaction recovery, and committed-state verification remain inside ZX.
Malformed compact requests are proven not to reach the engine. Traversal is
reported as a compact `SECURITY` error and leaves outside files unchanged.

Metrics distinguish adapter-client time, mailbox filesystem time, authenticated
ZXWP bridge time, request/response bytes, source bytes returned, and exact
duplicate reads. Exact model-only time and engine-filesystem-only time are not
available from the current Codex/runtime telemetry and are reported as unknown,
not estimated.

There is intentionally no vendor SDK, network listener, plugin host,
model-specific core logic, or autonomous planning loop. The MCP standard-I/O
surface is only another transport for the same compact adapter and ZX runtime.


## Agent-native defect discovery

The compact tool schema teaches the model the intent-level workflow directly.
`{"op":"bugs"}` is zero-configuration and defaults to the bounded fast project
survey (`BUGS-DEFAULT-CACHE`, documented contract change from the former deep
default); `depth:"deep"` and `depth:"exhaustive"` opt into heavier analysis. No
prior help/setup call is required. Agents should invoke it when debugging,
after non-trivial edits, and before claiming correctness. The result contains
evidence refs plus coverage/unexplored residual risk rather than a misleading
clean/dirty boolean.

Cache reuse note: a repeat `{"op":"bugs"}` with the same request against an
unchanged published generation returns the cached report; the workspace
freshness walk still runs first (the publication scan proves currency — a
warm scan validates the persisted generation without decoding it), so a cache
hit never bypasses external-change detection.

`{"op":"help"}` is a local adapter operation that returns compact skill recipes
without contacting the runtime. It exists for on-demand mechanics, not as a
required initialization step.
