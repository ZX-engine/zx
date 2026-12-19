# Runtime architecture

Phase 7 adds `zx-runtime`, a long-lived owner of one `ZXEngine`, one retained
workspace session, one project index, and one `ProtocolDispatcher`. Both stdio
and local IPC call the same framed-stream connection loop and dispatcher. There
is no alternate filesystem or mutation path in a transport.

## Lifecycle and recovery

Startup validates configuration and initialized workspace metadata, opens the
capability-secured session/index, runs transaction recovery, scans the index,
and then changes `Starting` to `Ready`. A runtime reports `Ready`, `Busy`,
`Stopping`, `Stopped`, or `Failed`; counters expose requests, connections,
failures, recovery events, timeouts, and response bytes without source content.

Shutdown atomically stops new dispatch, waits for in-flight operations to reach
their existing safe completion boundary, closes the retained session and
engine, and becomes `Stopped`. A bounded timeout changes the lifecycle to
`Failed`. Disconnecting a client does not cancel a mutation already executing;
the operation completes or remains recoverable by the Phase 5 journal rules.

## Concurrency and limits

IPC accepts multiple clients and uses a bounded worker set. Every connection has
an incremental bounded ZXWP decoder and response assembler. Existing engine,
index, edit, and transaction locks remain authoritative: reads/searches can
overlap, different-file edits can overlap where supported, and same-file stale
or conflicting writers receive typed failures.

Protocol request/response/frame bounds, a maximum connection count, startup,
request-observation, idle, shutdown, and accept-poll durations are configured in
`RuntimeConfig`. Response frames are written individually. The Phase 6 encoder
still materializes one bounded logical response before framing.

ZXWP 2.2 EDIT requests contain one bounded list of exact edit operations. The
persistent dispatcher keeps routing internal: one/same-file work uses the edit
engine and multi-file work uses the already-owned transaction engine. Stdio and
IPC therefore cannot select divergent mutation paths.

## Exact limitations

- A measured request deadline records an overrun but cannot preempt synchronous
  engine work. Safe cancellation points are not yet exposed by the engines.
- Synchronous Windows named-pipe streams do not expose the timeout controls used
  for Unix sockets, so Windows idle/request I/O deadlines are not enforced at
  the stream layer. Shutdown and protocol/resource bounds still apply.
- `Ready` means runtime core initialization succeeded. The IPC listener bind is
  performed immediately afterward by the transport server, and a bind failure
  is returned to the caller; transport readiness is not a separate lifecycle
  state.
- This is one-workspace runtime infrastructure, not a global daemon registry or
  automatic single-instance service.
- There is no network transport, watcher, plugin runtime, language adapter, or
  AI behavior inside the runtime. The external `zx-ai` process only translates
  generic JSON tool calls to this runtime's canonical ZXWP requests.

These limitations keep Phase 7 partially complete until cross-platform CI is
observed and the documented deadline/readiness gaps are deliberately accepted
or closed.
