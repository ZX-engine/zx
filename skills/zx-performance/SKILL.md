---
name: zx-performance
description: Use when an agent wants token- and time-efficient ZX usage in ZX 1.2.3: bounded reads, inspect/read_many/batch selection, avoiding redundant scans/initializations, ref reuse and invalidation, context budgeting, and accurate cancellation/performance expectations.
license: MIT OR Apache-2.0
compatibility: zx
metadata:
  zx/version: "1.2.3"
---

# ZX Performance-Aware Workflows

## Purpose

Get correct results with the fewest calls and the smallest context. ZX is designed for
bounded, deterministic operations; most inefficiency comes from repeated full reads,
repeated initialization, oversized batches, and blind retries.

## Activation conditions

- The task involves many reads/searches or a large codebase.
- Context is filling up or the agent is about to repeat an earlier query.
- The user asks for efficiency, latency, or cost-aware workflows.

## When NOT to use

- A single small read/edit where a focused call is already minimal.
- Correctness requires reading a full file (e.g. formatting-sensitive whole-file work) —
  then read it deliberately, not extensively as a habit.

## Preconditions / required information

- Readiness gate passed once per workspace/session (do not re-init/re-index repeatedly).
- Index built for search.
- An idea of the target (symbols/paths) from the user request or a quick `project`.

## Workflow

1. **Readiness once**: verify version/workspace/index once, then work. Do not repeat
   `zx init`/`zx index`/`zx doctor` on every message unless state may have changed.
2. **Orient cheaply**: `{"op":"project"}` gives indexed paths + `P#` refs. Use them instead
   of re-listing.
3. **Search narrowly**: exact literal `q`; set `dir` and `limit` (1..20). Avoid broad
   single-letter queries. `ci:true` only when necessary.
4. **Prefer composite reads**: `inspect` (search + bounded context) and `read_many`
   (several refs in one request) over N single calls. `context` expands only the match you
   need. Prefer `lines` ranges over `full` when the task allows.
5. **Batch independent reads**: `batch` with 1..16 read-only primitives when no native
   composite covers the set. Inspect per-item `NOT_EXECUTED`/failures.
6. **Transactions for atomic multi-file writes**: one transaction instead of N edits when
   the change must be all-or-nothing. Keep the operation set coherent.
7. **Reuse refs until a mutation**: refs are cheap handles with verified identity. After
   any successful mutation, re-acquire only what the next step needs — do not recompute the
   whole model.
8. **Do not loop failures**: classify (see `zx-error-recovery`); a repeated identical call
   is waste. Do not run parallel duplicate scans.
9. **Cancellation awareness**: cancellation stops the owned runtime process tree and never
   delivers a cancelled response (verified 40/40 in 1.2.3). The 100 ms latency target is
   **OPEN**: measured 33/40 within budget, p95 133.03 ms, max 217.30 ms on a busy host.
   Expect occasional tail latency; do not claim the target is met and do not lower it.
10. **Report usage honestly**: only cite token/latency numbers you actually measured from
    real interfaces; otherwise mark UNVERIFIED.

## Tool usage examples

```json
{"op":"project"}
{"op":"inspect","args":{"q":"TODO","limit":5,"before":2,"after":3}}
{"op":"read_many","args":{"items":[{"ref":"M1"},{"ref":"M2"},{"ref":"M3"}]}}
{"op":"batch","args":{"operations":[
  {"op":"search","args":{"q":"old","limit":5}},
  {"op":"inspect","args":{"q":"new","limit":3}}
]}}
{"op":"transaction","args":{"operations":[
  {"kind":"edit","ref":"R1","text":"..."},
  {"kind":"edit","ref":"R2","text":"..."}
]}}
```

## Error handling

- `BAD_REF`/`STALE` after mutations is expected, not a reason for full rescans: re-acquire
  the smallest needed evidence.
- `CANCELED` → narrow the query/scope and re-issue once; do not spam retries.
- Timeout/latency spikes → report measured behavior; reduce scope instead of repeating.

## Verification criteria

- No duplicate scan/initialization in the same unchanged workspace/session.
- Composite/batch operations used where they fit; per-item outcomes inspected.
- Evidence refs remain valid at use time (post-mutation re-acquisition).
- Performance claims backed by actual measurements, with limitations stated.

## Safety constraints

- Efficiency must not justify skipping required verification (see `zx-verification`).
- Do not weaken limits by inventing larger `limit`/batch sizes; schema bounds are enforced.
- Do not cache and reuse stale refs after mutations.
- Do not parallelize writes or probe the engine with unbounded loops.

## Supporting references

- `zx-file-engineering` and `zx-batch-transactions` — operation selection.
- `zx-expert/references/known-limitations.md` — measured cancellation facts and open items.
