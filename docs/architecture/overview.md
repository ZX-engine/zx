# Architecture overview

## Invariants

1. Real workspace files are authoritative. The index, summaries, and relations can always be rebuilt.
2. Every mutation is explicit, preconditioned, staged, verified, and journaled. Ambiguity is an error.
3. A generic byte/text path works without a language adapter. Adapters only add intelligence.
4. The engine is independent of CLI, daemon transport, and future AI adapters.
5. Context APIs return references and bounded excerpts by default, never an unrequested repository dump.
6. All paths are workspace-relative identities resolved through the filesystem security boundary.
7. Persistent formats, wire protocol, and product releases have separate versions.

## Layers

```text
AI adapter / CLI
        |
   ZX wire protocol
        |
daemon + long-lived runtime
        |
      ZXEngine
  +-----+------+----------+----------+
  | project/index | context | editing | transactions/verify
  +-----+------+----------+----------+
        |
  secured filesystem
        |
 authoritative workspace files
```

The daemon owns runtime lifetimes and transport sessions. A runtime owns one or more `WorkspaceSession`s. A session owns cached index state and coordinates services. `ZXEngine` exposes use cases but delegates filesystem, indexing, search, context, editing, transactions, and verification to their crates.

## Concurrency model

- Immutable snapshots serve concurrent reads without holding a workspace-wide write lock.
- Each indexed file has a monotonically increasing `FileVersion`; snapshots also carry an index generation.
- A transaction resolves targets against one snapshot, then acquires deterministic, normalized-path write locks for its write set.
- Locks are acquired in bytewise normalized-path order to prevent deadlock.
- Before staging and again immediately before replacement, ZX re-reads metadata/content hashes. A mismatch produces `STALE_VERSION` or `HASH_MISMATCH`.
- Index publication is copy-on-write: a completed filesystem commit produces one new visible index generation. Watcher events are coalesced and reconciled after commit.
- No service may hold a workspace lock while running a build, test, parser subprocess, or sending protocol output.

## Identity model

- `WorkspaceId` identifies an authorized root for a runtime registration.
- `ProjectId` is persisted in `.zx/manifest.zxm`. If `.zx` is deleted, a new ID may be created; correctness cannot depend on it surviving metadata deletion.
- `FileId` is an opaque persisted ID mapped to a normalized relative path. A ZX-managed rename preserves it. Rebuild may reassign it.
- `BlockId` and `SymbolId` are adapter-scoped opaque IDs tied to a file version. Adapters should preserve them across unambiguous incremental changes, but callers must still supply a version/hash precondition.
- `AnchorId` names an anchor recipe plus surrounding-content fingerprints. It is not authority by itself.
- `ContentHash` is BLAKE3 over exact file bytes; `VersionId` identifies the index snapshot/version tuple.

Stable means stable across an ordinary incremental session and ZX-managed moves where defined, not immortal across deletion of all metadata. Hash/version preconditions provide safety when identity becomes stale.

## Core request flow

1. Authenticate session and authorize workspace.
2. Decode and size-check a typed request.
3. Resolve opaque IDs to normalized workspace-relative paths.
4. Resolve targets against a versioned snapshot.
5. For reads, return bounded compact results. For writes, create a transaction plan.
6. Lock, revalidate, stage, apply in memory, and verify.
7. Persist the journal intent, replace files safely, publish an index generation, and record outcome.
8. Stream a typed response and terminal acknowledgement.

## Cross-platform policy

Platform-specific behavior is behind narrow traits in `zx-fs` and `zx-runtime`. Windows uses named pipes and platform-safe replacement; macOS/Linux use Unix-domain sockets and same-filesystem rename primitives. Capability negotiation reports differences. Tests exercise Windows, macOS, and Linux in CI; no core API embeds Unix-only path or process assumptions.

## Explicit non-goals for the first milestone

- No mandatory Git integration.
- No mandatory parser, build system, or package manager.
- No remote network service.
- No promise of atomic multi-file visibility to unrelated external processes; ZX guarantees recoverable all-or-rollback semantics through journaling.
- No language-specific structural edit until the corresponding adapter proves support.

