---
name: zx-batch-transactions
description: Use when an AI agent needs multiple ZX reads batched for efficiency, or needs safe multi-file atomic changes with rollback and restart recovery via ZX transactions. Covers when to use batch vs transaction, per-item outcomes, rollback/recovery, and transaction limitations in ZX 1.2.3.
license: MIT OR Apache-2.0
compatibility: zx
metadata:
  zx/version: "1.2.3"
---

# ZX Batch and Transactions

## Purpose

Choose the right multi-operation mechanism and use it safely:

- **`batch`** — 1..16 independent **read-only** compact operations collapsed into one request.
  Results preserve input order and per-item status (a failed item does not erase siblings; in
  the sequential fallback, every submitted operation still gets an explicit outcome,
  including `NOT_EXECUTED` for items skipped after a failure).
- **`transaction`** — 1..256 **mutation** operations executed atomically: validate → prepare
  (stage + undo artifacts + journal) → apply → verify, with rollback on failure and
  idempotent recovery after interruption.

## Activation conditions

- Two or more independent reads/searches/inspects are needed in one step → `batch`.
- A change spans multiple files and must be all-or-nothing → `transaction`.
- After a failed/interrupted transaction, or when `recover`/`RECOVERY_REQUIRED` appears.

## When NOT to use

- One file/one read: a plain `read`/`search`/`edit` is cheaper; do not wrap everything.
- Independent **mutations** do not get atomicity from `batch`; `batch` is read-only.
- A single edit that already has an exact ref: plain `edit` is simpler than a transaction.
- Do not invent new batch/transaction contracts; this is the 1.2.3 behavior.

## Preconditions / required information

- Readiness gate passed; refs for every target acquired after the last mutation.
- For transactions: every file read/validated in its current state; exact insertion points.
- Destination paths must not exist (create/rename) or must be intended (edit/delete).
- User authorization for the multi-file change.

## Workflow — batch (read-only)

1. Ensure all items are read-only primitives: `search`, `read`, `context`, `inspect`,
   `verify`, `read_many`, `project`, `recover`.
2. Send `{"op":"batch","args":{"operations":[{"op":"search","args":{"q":"a"}},
   {"op":"read","args":{"ref":"M1"}}]}}`.
3. Read `results[i]` in input order; each item has its own `ok`. Handle failures per item.
4. If any item says `NOT_EXECUTED`, treat it as not performed and issue it deliberately later
   (for example with a re-acquired ref).

## Workflow — transaction (atomic mutation)

1. Acquire refs and read each target range; prepare exact edit text/offsets.
2. Build operations (compact transaction schema, tagged by `kind`):

```json
{"op":"transaction","args":{"operations":[
  {"kind":"edit","ref":"R1","text":"new body"},
  {"kind":"create","path":"src/new.rs","content":"pub fn new() {}\n"},
  {"kind":"delete","ref":"P4"},
  {"kind":"rename","ref":"P5","to":"src/moved.rs"}
]}}
```

   - `edit`: `ref` + `text` (exact replacement of the read span) or relative `edits`
     `[{start,end,text}]`; whole-file rewrites require explicit intent via a full-span read.
   - `create`: `path`, `content`, optional `mkdir_parents` — accepted only when all parents
     already exist; otherwise rejected before mutation (no directory residue).
   - `delete`/`rename`: current `ref`; rename requires `to`.
3. Send and inspect the envelope: `ok:true` with changed/verified counts, or a typed
   `TRANSACTION`/`CONFLICT`/`STALE`/`INVALID_ARGUMENT` failure.
4. On failure: the engine rolls back applied operations to the original filesystem state
   (verify with reads/tests). Do not retry blindly; re-read current state first.
5. If interrupted (process crash, `RECOVERY_REQUIRED`, or `recover` evidence): call
   `{"op":"recover"}` (or CLI/restart path that runs recovery) and read the report; never
   delete journal/transaction data by hand.
6. Run focused project tests/build and `verify` on touched refs.

## Tool usage examples

```json
{"op":"batch","args":{"operations":[
  {"op":"search","args":{"q":"TODO","limit":5}},
  {"op":"inspect","args":{"q":"unwrap()","limit":3}}
]}}

{"op":"transaction","args":{"operations":[
  {"kind":"edit","ref":"R1","text":"fn main() {}\n"},
  {"kind":"create","path":"docs/NOTES.md","content":"# Notes\n"}
]}}

{"op":"recover"}
```

## Error handling

- Batch item failure: inspect that item's typed error; do not discard sibling results.
  `BAD_REF` inside a batch cannot be recovered in a later item automatically — reacquire.
- `TRANSACTION` failure: read `detail`/`engine_code`; distinguish validation failure (nothing
  applied) from commit failure (rollback attempted). Verify actual files with reads/tests.
- `CONFLICT`: destination appeared or duplicate target; re-read state and replan.
- `STALE`/`STALE_INDEX`: something changed between read and prepare; re-read/re-index, then
  rebuild the transaction from current evidence.
- `SECURITY`: forbidden path (e.g. reserved `.zx`, absolute/traversal) — do not work around.
- Recovery errors (`RECOVERY_REQUIRED`, corrupt journal): report evidence; never delete
  `.zx/transactions` manually; ask the user before destructive recovery actions.

## Verification criteria

- Batch result count equals submitted operation count; per-item `ok` reviewed.
- Transaction success observed with changed/verified counts; focused tests/build passed.
- Original untouched files verified unchanged; intended files contain expected content.
- Recovery result observed after any interruption; no duplicate/missing operations.
- On failure, rollback state was actually read back, not assumed.

## Safety constraints

- Batch only read-only operations; never assume a batch is atomic for writes.
- Transactions must be built from post-mutation-current refs; do not include stale refs.
- Keep transactions bounded and coherent; do not mix unrelated risky changes.
- Never create parent-tree mutations inside a transaction expecting rollback of directories.
- Do not hand-edit journal/undo/stage files or delete `.zx` state.

## Supporting references

- `zx-file-engineering` — reading and ref acquisition.
- `zx-error-recovery` — classification of TRANSACTION/STALE/SECURITY failures.
- `zx-expert/references/mcp-schema.md` — argument bounds and envelope fields.
