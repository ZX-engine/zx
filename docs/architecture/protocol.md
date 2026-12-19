# ZX wire protocol (ZXWP) — Phase 6

ZXWP is the transport-neutral, vendor-neutral byte protocol above `zx-core`.
It accepts only explicit operations and delegates them to the existing index,
search, edit, transaction, and verification engines. It contains no listener,
daemon, session runtime, networking, AI behavior, retry policy, or second
filesystem/editing implementation.

## Envelopes and operations

Every request and response carries protocol version `2.13` and a 16-byte
`RequestId`. A response is either one compact typed result or one typed error;
the request ID is copied exactly even on an execution failure.

Version 2.13 supports hello/capabilities, index scan, exact search, explicit
context, full/byte/line read, adaptive edit, create, delete, rename,
transaction, recovery, verification, generic/read-only agent batching, one-pass
search-and-read, and bounded source-state-bound `BugSearch`. Flat edits carry an
explicit `replace_file` intent byte and bug reports carry an analysis-completeness
state plus compiler/Layer-B coverage counters. Mutating
batches use `Edit`, whose exact operation list is routed internally to a minimal
same-file path, fused same-file path, or the existing multi-file `Transaction`
engine. Explicit mixed-operation transactions remain available.
Search returns identifiers, paths, exact byte and line/column positions,
indexed hashes, block IDs, skips, and statistics without implicit snippets.
Source bytes appear only in an explicitly requested read/context result.

## Canonical codec and framing

There is one codec. Integers are fixed-width little-endian, enums use one-byte
tags, IDs and hashes use their fixed binary forms, and strings/byte vectors use
32-bit length prefixes. Fields have a single canonical order. Decoding rejects
unknown operations, unknown enum values, invalid UTF-8, trailing fields, and
nonzero reserved frame bytes. The current v2 codec has no optional wire fields: an added or
unknown field is therefore a malformed v2 message rather than being guessed or
silently ignored. A semantic schema change requires a compatible minor version
or a new major version.

Version 2 is a deliberate major change from 1.0: EDIT now carries a bounded list
of complete `EditOperation` records (file ID, expected hash, exact byte range,
replacement). ZX can therefore select a transaction without a strategy field.

Each frame is:

```text
magic "ZXWP" (4) | major u16 | minor u16 | kind u8 | reserved zero (3)
payload length u32 | payload | BLAKE3(payload envelope)[0..16]
```

Small responses use one response frame. Larger bounded responses use a start
frame (request ID, total length, chunk count, whole-message BLAKE3), numbered
chunk frames, and an end frame. The incremental decoder retains at most one
partial bounded frame and clears buffered state after any error. The response
assembler rejects interleaving, ID mismatch, repeated/skipped/out-of-order
chunks, incorrect totals, and checksum mismatch. The supplied assembler is a
bounded convenience for materializing a typed response; a future transport may
consume chunk frames directly without accumulating the response.

## Limits

The default limits, returned by capabilities, are:

| Bound | Default |
|---|---:|
| request | 8 MiB |
| encoded response payload | 16 MiB |
| frame payload | 256 KiB |
| operations per edit/transaction/batch | 256 |
| result items | 10,000 |
| nested batch depth | 4 |
| identifier string | 64 bytes |
| relative path | 4 KiB |
| read/context source bytes | 4 MiB |

Declared lengths and aggregate encoded sizes are checked before their data is
accepted. Limits fail with typed errors; commands and source bytes are never
silently truncated. The implementation does not negotiate limits in Phase 6;
both endpoints use the capabilities result and the configured decoder limits.

## Errors and security

Protocol errors distinguish version, malformed/unknown input, invalid
arguments, request/response bounds, invalid identifiers, stale index/file,
edit conflict, transaction/verification failure, filesystem security failure,
unsupported operation, and internal engine failure. An optional stable engine
error code is retained; messages are diagnostic only and bounded to 512 bytes.

Wire input is untrusted. Protocol paths reject empty, absolute, parent, Windows
drive/UNC, and case-insensitive `.zx` source paths before dispatch. This is an
early filter, not the security boundary. All reads and mutations ultimately use
the retained `WorkspaceFs` capability and the existing ID/hash/identity/range,
hard-link, transaction, and verification checks. `zx-protocol` has no ambient
path or filesystem handle. It never searches, retries, or mutates unless the
corresponding explicit operation is present.

## Measured release baseline

The 2026-08-21 Windows GNU release run (`protocol_baseline`) measured 10,000
iterations: request encode 761,771/s, request decode 991,129/s, response encode
545,530/s, and response decode 711,653/s. Representative request frames
were search 89 bytes, range read 114, edit 132, and one-operation transaction
137. A 100-operation capabilities batch was 153 bytes versus 11,400 bytes for
100 representative individual range-read envelopes (the operations are not
semantically identical; this comparison isolates envelope/batching overhead).

A 4 MiB bounded response encoded in 14.638 ms and decoded in 12.624 ms as 19
frames and 4,195,429 wire bytes. The real capabilities/search/context/range
read/edit/verify workflow transferred 616 request bytes and 877 response bytes:
44 requested source bytes, 3 replacement bytes, 0 repeated source bytes, and
1,446 metadata/framing bytes. No tokenizer was used and no token-savings claim
is made. Allocation counts were not measured; elapsed time, throughput, wire
bytes, and decoded bytes are reported by the harness.

Run it with:

```text
cargo run -p zx-protocol --example protocol_baseline --release
```

Phase 6 is locally implemented and verified. It remains partially complete
until the configured Windows MSVC, Linux, and macOS jobs have produced reviewed
successful results.
