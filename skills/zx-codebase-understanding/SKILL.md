---
name: zx-codebase-understanding
description: Use when an AI agent must understand an unfamiliar ZX-managed project before changing it: map structure, locate definitions and references, trace related modules, review defect evidence, and decide a minimal change set without unrelated edits.
license: MIT OR Apache-2.0
compatibility: zx
metadata:
  zx/version: "1.2.3"
---

# ZX Codebase Understanding

## Purpose

Build an accurate mental model of a project using ZX evidence before editing: what exists,
where behavior lives, how modules relate, what defects are known, and what the smallest
credible change is. ZX provides indexed search, bounded context reads, project inventories,
and bounded defect surveys — not dependency-graph "magic".

## Activation conditions

- The project is unfamiliar or the requested change touches unknown code.
- The user asks for architecture understanding, bug investigation, impact analysis, or a
  safe refactor plan.
- You are about to make a non-trivial multi-file change.

## When NOT to use

- You already have current, verified evidence for the exact area (avoid redundant scans).
- The task is purely mechanical on one already-read span (use `zx-file-engineering`).
- ZX is unavailable or the workspace is not ready → start with `zx-project-readiness`.

## Preconditions / required information

- Readiness gate passed; index built for search.
- The user's goal and acceptance criteria (what "better/correct" means for this task).
- Read-only intent first: no edits until the model is sufficient.

## Workflow

1. **Inventory the project (bounded)**: `{"op":"project"}` for indexed files/`P#` refs.
   Optionally CLI `zx index status --path <root>`/`zx index inventory --path <root>` for
   index scope/health (read-only status).
2. **Locate the entry surface**: search exact identifiers from the user's description
   (`fn name`, command strings, route literals, config keys). Use `ci:true` only when needed.
3. **Read the minimum context**: `inspect` for match + lines; `read_many` for several known
   refs; `context` to expand around a match. Follow call sites outward instead of opening
   whole trees.
4. **Map relationships**: repeat search for the key symbols across directories; group by
   module/crate. Record which files are definition sites vs call sites.
5. **Defect evidence (when relevant)**: `{"op":"bugs"}` (fast survey, no setup) or
   `depth:"deep"` for heavier bounded analysis. Treat findings as evidence to verify, and
   read `coverage`/`residual_risk`/`unexplored` fields. Zero findings ≠ zero defects.
6. **Form the minimal change set**: name files, exact spans, ordering, and the verification
   commands. Prefer the fewest files that satisfy the goal; avoid incidental refactors.
7. **Proceed to change** via `zx-file-engineering`/`zx-batch-transactions`, then verify.

## Tool usage examples

```json
{"op":"project"}
{"op":"search","args":{"q":"handle_request","limit":10}}
{"op":"search","args":{"q":"Config::new","ci":true,"dir":"crates","limit":10}}
{"op":"inspect","args":{"q":"fn main","limit":3,"before":2,"after":4}}
{"op":"read_many","args":{"items":[{"ref":"M1"},{"ref":"M2"},{"ref":"M3"}]}}
{"op":"bugs","args":{"depth":"fast"}}
{"op":"bugs","args":{"depth":"deep","dir":"src"}}
```

## Error handling

- `STALE_INDEX`/missing index → build/refresh with `zx index --path <root>` before searching.
- `BAD_REF` → re-run the finding operation, then continue; refs expire after mutations.
- `CANCELED` → the analysis stopped safely; narrow the query/scope and re-issue.
- `SECURITY` → the requested inspection is outside the workspace; report, do not bypass.
- `ENGINE` + `engine_code` → record exact evidence; avoid repeating identical failing calls.
- If `bugs` reports truncated/unexplored areas, state that the model is incomplete rather
  than claiming full coverage.

## Verification criteria

- The final model cites concrete ZX evidence (searches, read refs, defect findings).
- Every file proposed for change was read in its current state.
- Change set is minimal and justified; unrelated files/refactors excluded.
- Known-unknowns (unexplored areas, missing index) are reported honestly.

## Safety constraints

- Exploration is read-only; do not edit while still mapping unless the user asked for it.
- Do not run broad destructive commands or rewrite modules to "understand" them.
- Do not claim full code coverage; report bounded-search limitations.
- Do not use the analyzer's zero findings to conclude the code is defect-free.

## Supporting references

- `zx-file-engineering` — ref-based reads and edits.
- `zx-mcp-operations` — exact operation shapes.
- `zx-performance` — efficient exploration strategies.
