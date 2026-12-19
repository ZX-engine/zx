---
name: zx-project-readiness
description: Mandatory ZX workspace discovery and readiness gate for AI agents. Use before searching, editing, building, or generating anything in a project when ZX is available, and whenever ZX reports missing/invalid metadata, an uninitialized workspace, or a workspace-scope mismatch. Solves the "agent starts coding before ZX is initialized" problem.
license: MIT OR Apache-2.0
compatibility: zx
metadata:
  zx/version: "1.2.3"
---

# ZX Project Readiness — discover, initialize, verify, then work

## Purpose

An OpenCode/MCP connection to ZX does **not** mean the project is initialized, indexed, or
bound to the directory the user means. This skill defines the mandatory readiness workflow
and the decision procedure for the three real cases:

1. workspace already initialized and valid;
2. existing project directory, not initialized;
3. empty/new project directory.

Readiness means: correct workspace root, valid `.zx` metadata, correct MCP scope, required
operation availability, and safety to modify. **Do not start project modifications before
the readiness gate passes.** Initialization itself is a CLI action; the MCP `zx` tool has no
init operation.

## Activation conditions

- First contact with a project in this session.
- The user asks to search/read/edit/build/test a project through ZX.
- ZX returns `metadata: missing`, "run `zx init`", a different-workspace-root error, or
  operations fail immediately on a workspace that should work.
- You are about to call `project`, `search`, `bugs`, `edit`, `create`, or `transaction` for
  the first time in a project.

## When NOT to use

- Another tool/provider is the task's explicit subject and ZX is not part of the workflow.
- The user only asks a question that does not require the project (no workspace access).
- You do not have permission to modify the project; readiness can still be checked
  read-only, but do not initialize or index without authorization.

## Preconditions / required information

- The intended project root (ask the user if ambiguous; do not assume the current directory).
- Access to the `zx` CLI (for `init`, `status`, `info`, `index`, `doctor`) and/or the MCP
  tool (for `help`, `project`, search/read/edit operations).
- Engine version (`zx --version`), expected release 1.2.3.

## Workflow

### Phase A — Workspace discovery (read-only)

1. `pwd` / current directory: know where you are.
2. `zx status <project-root>`: read `metadata: valid|missing|invalid`, configuration state,
   index state, workspace path.
3. `zx info <project-root>`: confirm workspace and project paths and language manifests.
4. `zx doctor <project-root>` when security/configuration matters: containment self-check,
   metadata/config validity, runtime availability.
5. Inspect (without modifying) whether `<root>/.zx` exists. Do not open/edit `.zx` files.
6. Determine whether the MCP server points at this root. The launch command contains
   `zx.exe mcp --workspace <WORKSPACE>`; if the provider does not expose it, ask the user or
   OBSERVE one `project` response scope and confirm with the user before writing. Never
   assume the connection root is the intended root.

**Never** assume `zx init` happened because the MCP tool is listed.

### Phase B — Initialization decision

**Case 1 — already initialized and valid** (`metadata: valid`, paths match):
- Do not re-initialize.
- Verify the index if you need search: `zx index status <root>`; build/refresh with
  `zx index --path <root>` if missing/stale (indexing is a CLI action).
- Continue to Phase C.

**Case 2 — existing project, not initialized** (`metadata: missing`, source files present):
- Preserve all source files. Do not copy/recreate the project.
- Initialize through the supported interface only: `zx init <absolute-project-root>`.
- It writes only `.zx` metadata; it does not touch source files. Re-run
  `zx status <root>` and require `metadata: valid`.
- Index when the task needs search: `zx index --path <root>`.
- Continue to Phase C.

**Case 3 — empty/new project**:
- `zx init <absolute-project-root>` then `zx status <root>` (require `metadata: valid`).
- Index after the project has files (`zx index --path <root>`); search requires an index,
  but `bugs` fast can run without setup.
- Continue to Phase C.

If initialization is not permitted or metadata is invalid in a way you cannot fix safely
(e.g. manifest belongs to a different workspace root, corrupt `.zx`, user-owned state):
**stop**, report the exact error and evidence, ask the user for the specific decision. Never
delete/recreate `.zx` or "fix" it by guessing.

### Phase C — Readiness gate (all must hold)

- [ ] Intended workspace root confirmed and equals the MCP `--workspace` scope.
- [ ] Engine version verified (`zx --version`).
- [ ] `zx status` reports `metadata: valid (schema 1.0)`.
- [ ] `zx info` reports the expected project/workspace paths.
- [ ] Configuration valid; `zx doctor` self-checks pass (or the failure is understood).
- [ ] Index state known; index built/refreshed if search is needed.
- [ ] A harmless MCP call succeeds (`{"op":"help"}`; then `{"op":"project"}` if appropriate).
- [ ] `zx-project-readiness` checklist reference (`references/readiness-checklist.md`) complete.

If any item fails: resolve it first; do not spend tokens scanning files through other tools
as a workaround.

### Phase D — Continue with the task

- Use ZX operations for inspection and modification; select the focused skill
  (`zx-file-engineering`, `zx-batch-transactions`, `zx-codebase-understanding`, ...).
- Do not repeat readiness steps on every message of the same session unless the workspace,
  version, or MCP scope may have changed (e.g. user switched project/server).
- Re-verify before writes if the workspace changed externally or after a runtime failure.

## Tool usage examples

```text
# Discovery / decision (CLI, read-only)
zx --version
zx status C:\work\project
zx info   C:\work\project
zx doctor C:\work\project
zx index status C:\work\project
```

```json
{"op":"help"}
{"op":"project"}
```

```text
# Case 2/3 initialization (CLI, supported interface only)
zx init C:\work\project
zx index --path C:\work\project
zx status C:\work\project
```

## Error handling

- `metadata: missing` → Case 2/3; run `zx init` (if authorized).
- `metadata belongs to a different workspace root` → the `.zx` belongs to another path.
  Do not delete it. Ask the user which root is intended; the manifest binds the root.
- Corrupt/invalid metadata → report the exact reason; do not overwrite by hand.
- MCP calls fail while CLI status is valid → likely MCP `--workspace` scope mismatch or a
  stale/dead server; ask the user to re-check the provider's workspace argument.
- Search fails with stale/missing index → `zx index --path <root>`; do not search via
  other tools as a substitute when ZX search is the intended path.
- `SECURITY` on operations → path outside the workspace; never bypass with shell tools.

## Verification criteria

- `zx status` output captured (metadata valid, configuration valid) before the first change.
- `zx info`/`zx doctor` results recorded for the intended root.
- Index state and build action recorded when search is used.
- Successful harmless MCP call after readiness.
- No source files were modified by initialization/indexing.

## Safety constraints

- `zx init`/`zx index` add engine metadata/index data; they must not overwrite source.
- Never delete, reset, or hand-edit `.zx`.
- Never initialize a path other than the confirmed intended project root.
- Do not create a second copy of the project to "make ZX work".
- Do not silently change the user's MCP configuration; report and ask.

## Required information / supporting reference

- `references/readiness-checklist.md` — copy/paste gate checklist and three-case decision tree.
- `zx-expert/references/workspace-metadata.md` — what `.zx` contains and its failure modes.

## Examples

Existing Rust project, not initialized:
1. `zx --version` → `zx 1.2.3`.
2. `zx status C:\work\api` → `metadata: missing (run `zx init`)`.
3. `zx init C:\work\api` then `zx status C:\work\api` → `metadata: valid (schema 1.0)`.
4. `zx index --path C:\work\api` → generation built.
5. `{"op":"project"}` returns path refs; now load `zx-file-engineering` and work.
