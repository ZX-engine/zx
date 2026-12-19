# Content hash and file identity

## Content hash

ZX content identity version 1 is BLAKE3-256 over the exact file byte sequence. No decoding, newline normalization, Unicode normalization, BOM removal, or path data enters the digest.

- Binary representation: exactly 32 bytes.
- Human/CLI representation: 64 lowercase hexadecimal characters.
- Comparison: exact equality of all 32 bytes; never locale/case/path dependent.
- Empty file: the standard BLAKE3 digest of a zero-length byte sequence.
- Large files: incremental 64 KiB reads feed one BLAKE3 state, producing the same result as one-shot hashing. File length is not separately mixed into the digest because BLAKE3 already commits to message length.

The algorithm identity is part of the `.zx` schema/index codec. A future algorithm change requires a tagged algorithm/version and migration or full rebuild; an untagged digest must never silently change meaning.

## `FileId`

`FileId` is a uniformly random opaque 128-bit value created when a file first enters a persistent index. It is neither a path hash nor a content hash. A collision is checked against the project ID table and regenerated before publication.

- Modification: preserve the ID while path identity and index history identify the same file.
- ZX-managed rename/move: preserve the ID and atomically update its path mapping.
- Externally observed rename: preserve only when platform file identity plus watcher/reconciliation evidence is unambiguous; otherwise model delete/create.
- Deletion: tombstone the ID for the index retention window; it is not reassigned.
- Recreation at the same path: receives a new ID unless recovery evidence proves continuation of the same file.
- Copy: receives a new ID even when bytes match.
- `.zx` deletion/rebuild: IDs may be regenerated; correctness always also requires hashes/versions.

Phase 1 defined the shared identity types; the persistent index implemented in
later phases assigns and persists `FileId` values and path mappings under the
policy above. `FileId` remains an opaque session/index handle, not proof of
authorization or content freshness by itself.

