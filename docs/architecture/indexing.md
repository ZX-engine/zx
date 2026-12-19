# Phase 2 project file index

## Implemented scan pipeline

`zx-index` receives an already-open `WorkspaceFs`; it never accepts an ambient root path. It walks directories through capability-relative enumeration, applies `zx-project` ignore rules before opening file contents, skips symlinks/reparse points and special files, and sorts paths deterministically.

Each persistent file record contains a random stable `FileId`, relative path, kind, language hint, byte size, BLAKE3-256 content hash, encoding, line endings, indexed-state marker, modification-time hint, platform file key, hard-link count, line-start map, and positional blocks. Source contents are not stored in the index.

The generic language hint comes only from file extensions. There is no parser, syntax model, symbol graph, semantic inference, search engine, prompt logic, or AI behavior.

## Ignore rules (`IGNORE-INVENTORY`)

ZX does not read `.gitignore`, and its rules are not required to match it. `zx-project`'s `IgnoreRules` come from `.zx/config.zxc` (`ignore_rules`) via `WorkspaceSession::ignore_rules()` and are additive to fixed classification:

- **Component rules** (no separator): exact, case-sensitive, single-component match (`node_modules`).
- **Wildcard component rules** (contains `*`, no separator): single-component `*` glob, ASCII case-insensitive (`*BACKUP*`, `logs-*.txt`). `*` never spans separators, and there is no `?`, `[]`, `**`, or `!` negation.
- **Anchored subtree rules** (contains `/` or `\`): segments must match a leading run of the path's components from the workspace root. `docs/generated` matches `docs/generated/...` and the directory prefix itself, and never `src/docs/generated/...`. A trailing separator is tolerated (`docs/generated/` ≡ `docs/generated`).
- Adjacent stars behave like one; empty rules are dropped.

Precedence stays fixed: System paths (`.zx`, `.git`, `.zx-recovery-*`, case-insensitive) > authored Ignored > Hidden (`.`-prefixed components, except `.github`/`.cargo` unless `include_hidden`) > fixed Generated (`dist`/`generated` component, case-insensitive) or Binary extensions > Included. Authored rules can never demote System files.

Validation (`WorkspaceConfig::validate`) is authoritative: rules are bounded in count and length; every segment must be a plain path component (optionally with `*`), and `.`, `..`, absolute roots, and empty segments stay rejected, so rules can never escape the workspace. Configuration is rewritten only through `WorkspaceSession::replace_workspace_configuration`, which stages `.zx/config.zxc` and `.zx/manifest.zxm` together (hash- and identity-verified in one window), commits in that order, and preserves workspace identity. A crash between the two commits leaves the pair mismatched until the next open reports `InvalidConfiguration`; a rerun recovers through the identity-derived replacement path.

Retention safety: authored rules change only what the scan classifies; no rule ever deletes, moves, or rewrites a user file.

## Inventory report

`zx index inventory [--largest N] [--json]` (and `ProjectIndex::inventory`) performs a metadata-only walk — directory enumeration plus symlink metadata only, no file content reads, and no index mutation — and reports:

- the currently published generation/file count for cross-checks,
- per-disposition buckets (files and bytes) for included, ignored, generated, binary, hidden, and system entries,
- top-level directory groups ordered by descending included bytes,
- the N largest indexable files.

Unlike the scan walk, which skips excluded subtrees, the inventory intentionally descends once into excluded paths so retention decisions about them are explicit and byte-quantified. It never writes anything, and it never reports stale index data as authoritative (published state is carried alongside, not mixed into buckets).


## Incremental scan and identity

An unchanged candidate must match byte size, modification time, and platform file key. Such a record, including its hash, line map, and blocks, is reused without opening file contents. Metadata is an acceleration hint rather than source authority: exact reads hash the current open file before trusting stored positions.

Changed candidates are read and hashed again. The scanner compares metadata before and after the read and returns `PathRaceDetected` if size, modification time, or file identity changed during inspection. Added, modified, deleted, renamed, and unchanged outcomes are returned as deterministic filesystem/index state.

Rename continuity is conservative:

- Unix evidence is `(device, inode)`; Windows evidence is `(volume serial, file index)`.
- The old and new identity must each occur exactly once in the rename candidate sets.
- The current hard-link count must be one.
- Content equality alone is never treated as rename evidence.
- Replacement at the same path receives a new ID when the platform file key changed.
- If evidence is unavailable or ambiguous, ZX reports delete/add and assigns a new ID.

Hard-linked paths have independent `FileId` values. ZX records their shared platform identity and link count but never infers destructive ownership or rename continuity from an ambiguous identity. Phase 2 performs no source modifications.

## Positional blocks and line maps

Text files store exact byte offsets for line starts. LF, CRLF, lone CR, UTF-8 BOM, and BOM-marked UTF-16 LE/BE are handled without normalizing bytes. `read_lines` accepts inclusive one-based line numbers and translates them directly to a half-open byte range.

Blocks are positional, not semantic. The implemented replaceable strategy is:

1. Prefer line boundaries.
2. Do not consider a content-defined boundary before 2 KiB.
3. At eligible line boundaries, close when the first hash byte has at least five trailing zero bits.
4. Close at 64 lines or 16 KiB even without a content-defined boundary.
5. Split a single long line into at most 16 KiB byte blocks.
6. Derive `BlockId` from `FileId`, block content hash, and the occurrence count of identical prior blocks.

This keeps unchanged blocks stable when unrelated regions change, avoids global fixed-line shifts, and bounds large/minified lines. Block records contain only IDs, byte/line ranges, and hashes.

## Trigram postings (`D2`)

Every text record derived from UTF-8 bytes (plain or BOM-marked) carries a `TrigramPostings` list: the deduplicated, strictly ascending 24-bit window values of all 3-byte windows (`windows(3)`) in exactly the body bytes that the scan hashed. BOM stripping mirrors the exact-search path; UTF-16, binary, and unknown bodies carry `Unknown` postings. The list is capped at 16,384 entries — bodies above the cap abstain (`Unknown`) instead of failing the scan.

Postings are computed once per record inside `inspect_file` (the single funnel for all record construction, including publication and transaction paths) and are persisted per record in the `.zxi` artifact (schema minor 1, after the block list as a `u16` count plus strictly ascending `u24` big-endian values). Decoders accept minor 0 (records decode to `Unknown` postings) and reject minors above their own version, so older readers stay forward-safe. The encoder can still emit the legacy minor-0 layout for fixtures.

The search engine's use of postings under `Exact` mode is documented in `search.md`. Soundness rests on two facts: postings derive from the same verified bytes as the content hash, and pruning additionally requires the unchanged-candidate metadata gate used for record reuse — so an absent-match decision carries precisely the scan's content-free reuse trust.

## Exact reads and stale detection

The internal API provides `read_file(file_id)`, `read_range(file_id, start, end)`, and `read_lines(file_id, first, last)`. Ranges are half-open; lines are inclusive and one-based.

Full reads compare the returned exact bytes with the indexed hash. Range and line reads hash the same retained file handle, seek to the requested range, read only the result into the return buffer, then hash the handle again. A mismatch returns `IndexStale`; stale offsets are never silently served. This avoids returning or retaining the rest of the file, although exact validation necessarily streams the file.

## Snapshots and concurrency

The in-memory index contains metadata and lookup tables only. Readers clone an `Arc` to an immutable `IndexSnapshot`; one mutex serializes scans/rebuilds. A successor snapshot is fully built and persisted before one `RwLock` swap, so readers observe an old complete generation or a new complete generation, never partial records.

Warm publication re-shares unchanged records as `Arc<FileRecord>` clones into the successor snapshot (`INDEX-INCREMENTAL`), so an incremental publish no longer deep-clones the corpus — unchanged records keep one shared allocation across generations, and changed/created/renamed records are wrapped fresh. Deep cloning was measured at ≈2.55 ms per 3,000-record successor versus ≈0.03 ms re-shared (`crates/zx-index/examples/publication_materialize_cost.rs`).

## Persistence and recovery

Phase 2 writes `.zx/index/gen-<20-digit-generation>.zxi`. Each artifact has `ZXIX` magic, schema version (`1.1` since the trigram postings addition; minor 0 artifacts remain readable), deterministic path-sorted records, bounded lengths, and a BLAKE3 checksum. Files are written with the capability-relative create/flush/atomic-rename primitive. Generations are immutable.

The highest generation filename is the publication record for this phase. A crash before its atomic rename leaves only the prior generation; a complete new generation is immediately selectable. A corrupt newest artifact is reported as `IndexCorrupted` and is not silently replaced or used. Explicit rebuild ignores prior records, scans source authority, and atomically publishes a generation above the corrupt one.

Generation retention is implemented (`INDEX-GENERATIONS`): after every successful
atomic publication, `.zx/index` keeps exactly the newest
[`MIN_GENERATIONS_RETAINED`](crate) (3) artifacts and garbage-collects strictly older
ones. The newest artifact is never a deletion candidate (it is the publication record),
deletions are best-effort (a concurrent decode elsewhere may win a sharing race and the
next publication retries), and only files parseable as generation artifacts are touched.
Old artifacts are reconstructible cache data, so bounded loss of history only narrows
manual rollbacks. Segment compaction and a separate mutable `current` descriptor remain
future format work.

## Watcher decision and limitations

A watcher is intentionally not implemented. Cross-platform watcher events are hints requiring overflow, coalescing, and reconciliation policy; adding a partial watcher would not improve the deterministic scan boundary. Incremental scans already avoid content work for unchanged metadata.

Other Phase 2 limitations: persistent paths must be losslessly UTF-8, modification metadata can miss adversarial same-size changes whose timestamp is deliberately restored until an exact read or forced rebuild, ReFS 128-bit file identifiers are represented through the capability library's available 64-bit portable identity, and exact range validation streams the file twice to close concurrent-write windows. Search, protocol transport, edits, transactions, and language parsing are not part of this phase.
