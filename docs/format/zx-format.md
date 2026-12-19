# `.zx` metadata format

## Principles

`.zx` is a disposable, reconstructible intelligence cache plus narrowly scoped transaction recovery state. It never replaces source files. Deleting it may lose IDs, cached summaries, configuration, and retained rollback history, but a subsequent scan reconstructs a correct index from the workspace.

## Layout

```text
.zx/
  manifest.zxm
  config.zxc
  index/
    gen-<generation>.zxi
  symbols/
    gen-<generation>.zxs
  relations/
    gen-<generation>.zxr
  summaries/
    gen-<generation>.zxu
  journal/
    index-<generation>.zxj
  transactions/
    <transaction-id>/
      journal-<20-digit-sequence>.zxt
      stage/
        <8-digit-operation>.bin
      undo/
        <8-digit-operation>.bin
  locks/
```

Implementations may omit empty optional directories and later compact several generation artifacts into one container. File roles and recovery semantics remain stable. `.zx` itself must be excluded from workspace indexing.

## Common container

Persistent binary artifacts use a deterministic container:

```text
magic (artifact-specific, 4 bytes)
schema major/minor
codec version
flags
header length and payload length
canonical tagged header
canonical tagged records
BLAKE3 checksum of header + records
```

Integers and tagged records use the canonical ZX TLV rules. Records are sorted by their defined primary key; strings are UTF-8 where a source path can be represented losslessly. On platforms with non-UTF-8 paths, the platform path encoding is stored as tagged bytes plus a display form. Path comparison keys are platform-aware and distinct from display strings.

Writers create a complete temporary artifact, flush it, and atomically rename it into an immutable generation name. The Phase 2 index selects the numerically highest generation filename and validates its complete checksum before use; an incomplete temporary file is never a generation candidate. A separate `current` descriptor and the general tagged container remain forward format work. Unknown required schema versions make the implemented index artifact incompatible.

### Implemented Phase 2 index container

`gen-<20-digit-generation>.zxi` uses the following deterministic schema-major-1 profile:

```text
"ZXIX"
schema major/minor (u16 LE)
generation (u64 LE)
file count (u32 LE)
path-sorted file records
BLAKE3-256 checksum of every preceding byte
```

File records use bounded length-prefixed UTF-8 relative paths, fixed-width IDs/hashes/enums, optional timestamp/platform-identity/hard-link hints, delta-independent line-start arrays, and positional block records. Decoding validates magic, schema, checksum, record/path limits, safe relative paths, line ordering, and block bounds before publication. Phase 2 rejects paths that cannot be represented losslessly as UTF-8; tagged native platform path bytes remain future compatible-format work.

## Manifest

The implemented Phase 1 `manifest.zxm` contains schema version, engine version, project/workspace IDs, created time, normalized root fingerprint (not an authorization grant), and configuration hash. It does not contain source text or secrets. Active generation/checksum descriptors, configuration generations, and clean-shutdown state remain later additive manifest work; the Phase 2 index is self-checksummed and self-published by immutable filename.

`config.zxc` contains explicit project policy: ignore rules, generated-file policy, enabled adapters, verification defaults, resource budgets, and rollback retention. Security-sensitive authorization tokens live in the OS credential/user-private runtime store, not project metadata.

## File records

A file record contains file ID, normalized relative path, comparison key, kind, language hint, exact content hash, byte length, timestamp/file-key hints, encoding/BOM/EOL/final-newline metadata, file version, and flags such as generated or binary. Directory records contain no recursive duplicate listing beyond keyed parent relationships.

Implemented positional blocks reference file IDs and contain exact byte/line ranges plus a content hash. Future symbols, relations, and summaries would additionally require producer/source provenance and freshness; none are implemented in Phase 2.

## Index generations

Generations are immutable. Phase 2 publication is a capability-relative temporary write, durable file flush, and atomic rename to a previously absent generation filename. A reader sees the previous complete generation or the next complete generation. Phase 2 does not garbage-collect old generations.

If the newest index artifact is corrupt, incompatible, or semantically inconsistent, it is marked corrupt and never served. Explicit rebuild ignores it, walks source files through `WorkspaceFs`, assigns fresh IDs without trusting invalid state, and publishes a higher valid generation. No source mutation occurs during rebuild.

## Transaction exception

`transactions/` temporarily contains staged new bytes and exact prior bytes
required for crash-safe rollback. This deliberate duplication is limited to the
transaction write set, capability-contained, and deleted only after verified
success or proven rollback. It is not searchable project data and never feeds
context.

### Implemented Phase 5 transaction journal

Every state/progress update creates a new immutable snapshot. Schema version 1
uses magic `ZXTR`, a fixed 16-byte transaction ID, state byte, `u64` sequence,
`u32` progress/count, typed operation records, and a final BLAKE3-256 checksum.
Records contain only IDs, safe relative paths, before/after hashes, filesystem
identities, encoding/line-ending metadata, and stage/undo references. Complete
source images live only in stage/undo artifacts, not in the journal.

Decoding is bounded to 16 MiB and 10,000 operations. It rejects checksum,
version, enum, length, UTF-8 path, containment, progress, and trailing-byte
violations as `RecoveryJournalCorrupt`. Unknown journal versions are retained;
ZX never guesses their meaning. The highest sequence filename is the current
snapshot. A verified journal retained by cleanup failure is safe to remove on
restart; an unfinished journal is reconciled against actual filesystem state.

## Forward compatibility and migrations

Each artifact declares schema and codec independently. Additive optional tags are minor-compatible. Required semantic changes increment the schema major. Migration writes new artifacts without modifying old ones, validates them, then changes the pointer. If migration is unavailable, reconstructible artifacts are rebuilt; unknown transaction journals are never discarded automatically.
