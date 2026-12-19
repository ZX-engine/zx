# Transactions, rollback, recovery, and verification

## Implemented transaction model

`TransactionEngine` accepts an ordered, non-empty list of exact edit, create,
delete, and rename operations. Each edit/delete/rename carries a `FileId` and
expected BLAKE3 content hash. Unsupported combinations on one file ID and
duplicate/colliding destinations are rejected rather than reordered.

The explicit states are:

```text
Created -> Validated -> Prepared -> Committing -> Committed
                                                   |
                                                   v
                                               Verifying -> Verified

validation/preparation failure -> Failed
commit failure + proven restoration -> RolledBack
ambiguous restoration/index/verification failure -> RecoveryRequired
```

Every method enforces its required predecessor. `Committed` is recorded only
after every filesystem operation succeeds. `Verified` is recorded only after
filesystem and index verification succeeds.

## Validation and staging

Validation processes the entire operation list before final-file mutation. It
checks IDs, indexed/current hashes, filesystem identities, single-link policy,
text encoding, byte ranges, path containment, source uniqueness, and create or
rename destination absence. Phase 4's pure range preparation remains the edit
implementation.

Preparation creates `.zx/transactions/<transaction-id>/stage` and `undo`
through the retained workspace capability. It writes complete result images for
edits/creates and exact original images for edits/deletes. Every artifact uses a
unique create-only capability-relative write. Final target names remain
unchanged. Staged edit/create bytes are hashed again immediately before commit.

## Commit guarantee

ZX does not claim simultaneous multi-file visibility. A transaction provides a
deterministically ordered commit with exact preconditions, durable recovery
intent, reverse rollback, and post-commit verification. Another process can
observe a prefix while commit is in progress. ZX never reports that prefix as a
successful transaction.

Each step uses the Phase 1/4 capability-relative primitive:

- edit: expected-hash/identity atomic replacement;
- create: create-only write;
- delete: expected-hash/identity removal;
- rename: expected-hash/identity move to an absent destination.

After every successful step, ZX appends a new journal snapshot. After all steps,
one index reconciliation scans actual source state and publishes one immutable
generation while preserving affected logical IDs. Search results remain bound
to their old generation/hash and become stale.

## Journal format

Journal files are immutable, append-only snapshots named
`journal-<20-digit-sequence>.zxt`. Schema version 1 contains magic `ZXTR`,
transaction ID, explicit state, sequence, completed-step count, a bounded list
of typed operations, paths, IDs, hashes, identities, encodings, line endings,
and artifact paths, followed by BLAKE3-256 over all preceding bytes.

The decoder limits the journal to 16 MiB and 10,000 operations, validates UTF-8
workspace-relative paths, enum values, lengths, checksum, version, and complete
consumption. It never deserializes source contents; staged and undo bytes are
separate integrity-checked artifacts. A corrupt/truncated/unknown journal is
rejected and retained.

## Rollback and crash recovery

Rollback walks the proven applied prefix in reverse. It restores an edit only
when the current hash is the transaction result, removes a create only when its
hash matches, restores a deletion only while its path is absent, and reverses a
rename only when source/destination state exactly matches. Undo bytes must hash
to the journaled original. Any unexpected state is preserved and returns
`RecoveryConflict`/`RecoveryRequired`.

Restart recovery scans every transaction directory. It does not trust only the
last progress counter: it classifies every operation from actual path/hash/
identity state and accepts only a final-state prefix followed by an original-
state suffix. This closes the crash window between a completed filesystem step
and its next journal write, and also makes interrupted rollback idempotent.
Recognizable prefixes are rolled back, then the index is reconciled and the
original state is verified. Verified or fully rolled-back journals are cleanup
only.

## Verification

`zx-verify` reads actual files through `WorkspaceFs`; it does not trust staging
or in-memory buffers. For every expected path it checks existence, content hash,
size when supplied, encoding, and line endings. It then checks the published
index record's `FileId`, path, size, hash, encoding, line endings, filesystem
identity, and link count. Deleted and renamed-away paths must be absent from both
filesystem and index. Index scanning reconstructs line maps and positional
blocks, so those derived structures come from the verified bytes.

## Deliberate limits

- There is no completed-transaction history or user-requested historical undo;
  recovery artifacts are removed after verified success or proven rollback.
- The process-wide writer mutex coordinates clones of one engine; independent
  engine instances converge through exact filesystem preconditions.
- Filesystem and index files are individually synchronized, but this version
  does not expose a portable parent-directory `fsync` guarantee on every OS.
- Recovery deterministically rolls back interrupted work; it does not guess
  whether a caller would prefer finalization.
- No CLI/runtime recovery command is needed yet; `WorkspaceSession` exposes the
  engine and the later runtime startup can invoke recovery before accepting writes.
