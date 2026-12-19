# Phase 4 exact editing

`zx-edit` executes caller-selected changes; it does not discover intent, fuzzy-match text, relocate ranges, call an AI, or infer surrounding changes. The primary request is `EditOperation { file_id, expected_content_hash, start_byte, end_byte, replacement }`. Ranges are exact half-open byte offsets into the original indexed file. Insertion has equal start/end; deletion has an empty replacement.

## Validation and batching

Every edit verifies the indexed `FileId`, path, BLAKE3 hash, recognized text encoding, non-binary kind, single-link policy, current filesystem identity/hash, and range bounds before mutation. Search and read results supply the same ID/hash/range fields directly. A changed file returns `IndexStale`; ZX never searches for a similar location.

All same-file operations share one expected hash and are validated against the original bytes. Ranges are sorted deterministically. Identical ranges return `DuplicateEdit`; intersecting ranges and two edits beginning at the same offset return `OverlappingEdits`. Non-overlapping edits are compiled in one ascending pass into the exact result, which is equivalent to descending in-place application while avoiding repeated buffer shifts. Cross-file atomic batches are rejected until Phase 5; independent files have per-file atomicity only.

## Atomic commit and index publication

`WorkspaceFs::replace_file_atomic` opens the existing leaf and its parent through the retained workspace capability, verifies identity/hash/link count, creates a `cap_tempfile::TempFile` in that opened parent, copies permissions, writes and flushes all replacement bytes, synchronizes file content/metadata, hashes the temporary file, revalidates the destination, then performs one parent-relative replace. It reads the committed target and verifies exact bytes/hash afterward. Pre-replacement errors leave the original name and bytes intact; test injection covers temporary creation, write, flush, verification, and replacement boundaries.

After replacement, `ProjectIndex::publish_edited_file` re-inspects only the edited file, preserves its logical `FileId`, rebuilds its blocks and line map, persists a checksum-protected successor generation, and then publishes the immutable snapshot. If persistence fails after the filesystem commit, the API returns `IndexUpdateFailed` with the explicit state “file mutation succeeded but index update failed”; an explicit index rebuild is the recovery path. It never reports synchronized success in that state.

Create is create-only and rejects an existing destination. Rename/move requires an exact source ID/hash/identity, a single hard link, an explicit contained destination, and no destination collision. Delete requires the same preconditions. Recursive directory mutation is absent.

## Content fidelity

The engine supports the text encodings already recognized by the filesystem layer: UTF-8, UTF-8 BOM, UTF-16 LE BOM, and UTF-16 BE BOM. The complete resulting byte sequence must remain valid and retain the original encoding. This rejects edits that split a UTF-8 sequence, UTF-16 code unit sequence, or remove/change a BOM. Unchanged bytes, BOM, LF, CRLF, CR, mixed endings, final newline, and Unicode remain byte-identical unless the requested replacement explicitly covers those bytes. Binary and unknown/lossy encodings reject.

## Concurrency and scope

All `EditEngine` instances in the process share a workspace/file-ID lock registry. Same-file requests serialize; a request prepared against the losing old hash returns `IndexStale`. Different files can prepare and commit concurrently, while index generation publication remains serialized. Create/rename/delete use a namespace lock. These locks coordinate ZX instances in one process, not arbitrary external writers; external changes are detected by repeated identity/hash validation. The capability boundary prevents substituted symlink/junction/reparse paths from escaping the workspace.

Phase 4 intentionally contains no multi-file transaction, rollback journal, crash recovery engine, protocol runtime, daemon, fuzzy editor, parser, or autonomous behavior.

## Phase 8 adaptive execution

The public wire operation remains `EDIT`; callers supply exact `EditOperation`
values and never select an implementation strategy. One range uses a minimal
single-range planner. Two or more ranges for the same file/hash use one fused
ascending materialization. Multiple file IDs are grouped deterministically and
delegated by the protocol dispatcher to the Phase 5 transaction engine.

The minimal/fused path acquires the process file lock, opens and verifies the
source through its authorized parent capability, and retains both handles while
constructing the result. It reuses that verified source read instead of the
former editor read plus replacement read. Commit still reopens and hashes the
live name immediately before replace, uses a synchronized same-directory
temporary, and verifies committed bytes. Index publication remains targeted.
No in-place path was kept because it would weaken atomic replacement.
