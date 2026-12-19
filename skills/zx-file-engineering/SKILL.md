---
name: zx-file-engineering
description: Use for ZX-based file engineering in a ready workspace: listing indexed files, exact search, bounded reads, creating files, exact edits, rename/move, delete, and read-after-write verification. Use instead of shell read/write when ZX supports the operation.
license: MIT OR Apache-2.0
compatibility: zx
metadata:
  zx/version: "1.2.3"
---

# ZX File Engineering

## Purpose

Perform source-file inspection and modification through the ZX engine with exact, verified,
reference-based operations: `project`, `search`, `inspect`, `read`, `read_many`, `context`,
`create`, `edit`, `rename`/`move`, `delete`, plus `verify`. This keeps edits inside the
workspace, identity-checked, and traceable.

## Activation conditions

- The workspace passed `zx-project-readiness` and search index is built if search is needed.
- The task requires reading or changing project files and ZX is available.
- You need exact, hash-checked edits rather than heuristic rewrites.

## When NOT to use

- The file is outside the workspace (ZX will reject it; do not bypass).
- The task needs binary generation, package installation, or build-system setup outside
  ZX's file operations — use the project's own tools for those, while keeping source edits
  in ZX when ZX supports them.
- The workspace is not initialized/indexed → finish readiness first.

## Preconditions / required information

- Workspace root and MCP scope confirmed (`zx-project-readiness`).
- Index built for search (`zx index --path <root>`; `zx index status <root>` to check).
- For edits: a **current** reference (`M#`/`R#`/`P#`) for the target, acquired after the
  last mutation, plus the exact old text or offsets inside that referenced range.

## Workflow

1. **Orient cheaply**: `{"op":"project"}` for indexed files and `P#` refs. Avoid full-tree
   scans via repeated searches.
2. **Find**: `{"op":"search","args":{"q":"literal","limit":10}}` (exact literal; `ci:true`
   for case-insensitive; `dir` to scope). `inspect` if you need surrounding lines at once.
3. **Read before editing**: `read` with `ref` (bounded by `lines` or `full` when necessary),
   or `read_many` for multiple known refs. The read response carries file identity/hash and
   `content_state` (`fresh`/`reused`); `fresh:true` forces engine-verified bytes.
4. **Create**: `{"op":"create","args":{"path":"src/thing.rs","content":"..."}}`
   (`mkdir_parents` optional for new parent directories in a single-file create).
5. **Edit**: use the reference and an exact selector, e.g.
   `{"op":"edit","args":{"changes":[{"ref":"M1","old":"old text","text":"new text"}]}}`
   For a whole-file replacement, include the full-file span and `replace_file:true` — the
   engine refuses implicit whole-file destruction. Use `transaction` for multiple files.
6. **Rename/move**: `{"op":"rename","args":{"ref":"P1","to":"src/new_name.rs"}}`
   (`move` is an accepted alias for the same operation).
7. **Delete**: `{"op":"delete","args":{"ref":"P1"}}` — only when the user explicitly asked
   to delete that file.
8. **Verify**: `{"op":"verify","args":{"refs":["E1"]}}` after mutations, then run the real
   project tests/build for the touched area. Re-acquire refs after every mutation.

## Tool usage examples (valid 1.2.3 shapes)

```json
{"op":"project"}
{"op":"search","args":{"q":"fn main","limit":5}}
{"op":"search","args":{"q":"TODO","ci":true,"dir":"src","limit":10}}
{"op":"inspect","args":{"q":"unsafe","limit":3,"before":2,"after":3}}
{"op":"read","args":{"ref":"M1"}}
{"op":"read","args":{"ref":"M1","lines":{"first":1,"last":40}}}
{"op":"read_many","args":{"items":[{"ref":"M1"},{"ref":"R2"}]}}
{"op":"create","args":{"path":"src/new.rs","content":"pub fn new() {}\n"}}
{"op":"edit","args":{"changes":[{"ref":"M2","old":"old","text":"new"}]}}
{"op":"rename","args":{"ref":"P2","to":"src/renamed.rs"}}
{"op":"delete","args":{"ref":"P3"}}
{"op":"verify","args":{"refs":["E1"]}}
```

## Error handling

- `BAD_REF`: the ref expired. Re-run `search`/`read` and use the new ref; never reuse the
  old number. Common after `create`/`edit`/`rename`/`delete`/`transaction`.
- `STALE`/`STALE_INDEX`: cached/read bytes or index generation changed. Re-read with
  `fresh:true`, re-index if needed, then act on the new state.
- `CONFLICT`: destination exists or duplicate operation; inspect the actual state and ask
  the user if the intended action is still right.
- `SECURITY`: rejected path/scope; stop (no bypass, no shell write).
- `MALFORMED`/`INVALID_ARGUMENT`: wrong shape/bounds; re-check the schema
  (`zx schema` / `zx-expert/references/mcp-schema.md`).
- `VERIFY_FAILED`: the file no longer matches the expected state; inspect before retrying.
- If an edit's `old` selector is not found inside the referenced range, re-read the range
  and use exact text from the current bytes; do not guess.

## Verification criteria

- Each edit was based on a ref acquired after the last mutation.
- `verify` observed for touched refs; real focused tests/build run and exit codes captured.
- The final file content was read back (or verified) — not assumed.
- Reported changed files match actual responses.

## Safety constraints

- Never edit a file you have not read in its current state.
- Whole-file replacement requires explicit `replace_file:true` and user intent.
- Do not delete files unless explicitly requested; do not touch `.zx`, config, secrets, or
  files outside the workspace.
- Do not use shell redirection/`sed` to bypass ZX; if ZX cannot express the operation,
  report it and ask the user.

## Supporting references

- `zx-expert/references/mcp-schema.md` — exact args/bounds.
- `zx-verification` — read-after-write/test evidence discipline.
- `zx-error-recovery` — typed failure handling.
