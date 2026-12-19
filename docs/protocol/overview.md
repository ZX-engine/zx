# ZX Wire Protocol (ZXWP) — superseded design sketch

This pre-implementation sketch is retained for history. It is not the Phase 6
wire contract: the implemented canonical framing, limits, compatibility, tests,
and measured baseline are documented in
[`../architecture/protocol.md`](../architecture/protocol.md). In particular,
Phase 6 uses fixed ordered fields and a truncated BLAKE3 frame checksum, not the
TLV/CRC/negotiation/compression concepts below.

ZXWP is a typed, framed, local byte-stream protocol. It avoids verbose JSON on the hot path while retaining strict validation and forward-compatible fields.

## Framing

Every frame is:

```text
magic      4 bytes  "ZXWP"
major      u8
flags      u8
header_len u16 little-endian
body_len   u32 little-endian
header     TLV fields
body       message-specific TLV fields or raw chunk bytes
checksum   u32 CRC32C over bytes from major through body
```

Receivers reject bad magic, unsupported major versions, invalid lengths, duplicate singular fields, non-canonical integers, bad checksums, and frames exceeding negotiated limits before allocating the declared body. Transport EOF inside a frame is malformed input.

Header TLV fields include message kind, request ID, operation ID, transaction ID, workspace ID, stream ID, sequence number, and deadline where applicable. IDs use 16-byte opaque values. A bit flag marks terminal frames.

## TLV encoding

Fields are `(tag: unsigned LEB128, wire_type: u8, length/value)`. Wire types are unsigned integer, signed integer, fixed bytes, UTF-8, nested record, and repeated record. Integers use the shortest legal encoding. Maps are encoded as repeated key/value records sorted by canonical encoded key. Unknown tags are skipped by length and retained only by explicitly designated proxy implementations.

Canonical encoding requires ascending tag order, with repeated fields contiguous and in semantic order. Canonical bytes are used for checksums/signatures and deterministic fixtures.

## Streams

A logical response begins with metadata, continues with zero or more numbered `CHUNK` frames, and ends with a terminal result or error. Sequence numbers start at zero and cannot skip or repeat. Negotiated flow windows bound unacknowledged bytes. Cancellation identifies a request/stream; cancellation after commit intent returns `COMMIT_IN_PROGRESS` and does not interrupt recovery safety.

## Negotiation

`HELLO` advertises a minimum/maximum major and minor feature set. The server selects one major and returns explicit capabilities and limits. Major mismatch terminates the connection. Minor additions use optional tagged fields/capabilities and must preserve existing semantics.

The capability summary is intentionally small: operation families, verification levels, supported adapters, maximum frame/request/result sizes, and feature bits. Detailed help is requested per capability.

## Validation and limits

Validation occurs in this order: frame bounds, checksum, structural TLV rules, required fields, field ranges, session state, authorization, then domain conversion. Protocol DTOs do not enter engine crates directly. Default limits are implementation/configuration values announced at handshake, not hard-coded into the specification.

Compression is optional per stream, negotiated, and forbidden for secret-bearing authentication messages. Decompressed size and expansion ratio are bounded.
