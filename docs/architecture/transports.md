# Runtime transports

## Shared contract

Stdio and IPC carry the canonical ZXWP bytes without a second codec. The shared
connection loop handles fragmented and coalesced frames, request correlation,
streamed responses, malformed input, metrics, dispatch, and graceful shutdown.
Diagnostics use stderr; stdio stdout contains protocol bytes only. No TCP or
other network listener exists.

Both transports are internal caller surfaces: a `zx runtime` process starts
only when its parent is the trusted ZX executable itself (the MCP adapter's
child layout) and the adapter's `ZX_INTERNAL_RUNTIME=1` sentinel is present.
An environment variable set by a terminal user alone cannot forge that
parent-image identity, so direct terminal invocation stays refused even when
the sentinel is provisioned manually.

## Stdio

`zx runtime stdio --workspace <path>` reads ZXWP from stdin and writes ZXWP to
stdout. EOF performs a graceful shutdown. Stdio is intended for a directly
spawned, lifetime-coupled client and does not require the IPC token handshake.

## Local IPC

`zx runtime ipc --workspace <path> --endpoint <endpoint> --token-file <file>`
serves concurrent authenticated connections. Windows uses a local-only named
pipe identifier; Linux and macOS use an absolute Unix-domain socket path. Unix
creates the parent directory as mode `0700` and requests socket mode `0600`.

The first request on every IPC connection must be `Authenticate` with the
32-byte random token. Comparison is constant-time. A missing, malformed, or
incorrect token receives a typed denial and closes only that connection. Token
files must be small regular files; Unix rejects group/other permission bits.
Windows currently relies on the named-pipe security descriptor supplied by the
OS/library plus the mandatory bearer token and does not independently audit a
token file ACL.

Clients can disconnect and reconnect without rebuilding runtime state. Protocol
failure, timeout, or authentication failure is connection-local. `runtime stop`
uses an authenticated shutdown request; the listener stops accepting, drains
workers, and removes/reclaims the local endpoint through the platform library.

Peer credentials are queried when supported, but token possession is the
implemented application authorization decision. Same-user malware or a process
that can read the token remains outside the complete protection boundary.
