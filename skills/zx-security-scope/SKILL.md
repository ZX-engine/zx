---
name: zx-security-scope
description: Use whenever ZX works with paths, scopes, reserved engine data, or user-authorization boundaries. Explains the real ZX 1.2.3 workspace confinement and reserved `.zx` policy, correct scope handling, and the rule against bypassing ZX security with other tools.
license: MIT OR Apache-2.0
compatibility: zx
metadata:
  zx/version: "1.2.3"
---

# ZX Security and Scope

## Purpose

ZX enforces one workspace boundary and reserves its own metadata namespace. This skill
teaches the rules so agents ask for the right scope, stay inside it, treat denials as
correct behavior, and never undermine the engine's protection.

## Activation conditions

- A ZX operation takes a path/scope (`create.path`, `search.dir`, `inspect.dir`,
  `bugs.dir`, `rename.to`, transaction create/rename targets).
- A `SECURITY` failure occurs, or a path could resolve outside the workspace.
- The user asks to read/modify `.zx`, absolute paths, parent directories, or system files.
- You are about to use a non-ZX tool to work around a ZX denial.

## When NOT to use

- The operation is purely by ref inside a workspace and has no client-supplied path.
- You are not using ZX; but the good-practice rule (do not bypass the user's tool safety
  model) still applies in spirit.

## Preconditions / required information

- Confirmed workspace root and MCP `--workspace` scope (`zx-project-readiness`).
- The exact path/scope you intend to pass, normalized as the operator intends.
- User intent/authorization for any destructive or out-of-scope request.

## Workflow

1. **Confirm scope**: the workspace root is the only allowed base. All client paths are
   workspace-relative; refs (`P#`,`M#`,`R#`,`E#`) are safer than raw paths.
2. **Use refs when possible**: paths accepted by a surface are validated at both the tool
   and engine boundary; refs avoid ambiguity.
3. **Respect the reserved namespace**: `.zx` is engine metadata. It must not be searched,
   read through scoped tools, created into, renamed into, deleted from, or targeted by
   transactions. This includes normalized/case/ADS/trailing-dot variants (`.ZX`, `./.zx`,
   `.zx/index/...`, `.zx:stream`, `.zx.` etc.). `.zxfoo`, `my.zx`, `project.zx` and normal
   nested project directories are legitimate names.
4. **Stay inside**: absolute paths, drive-relative (`C:foo`), UNC/verbatim prefixes
   (`\\server\...`, `\\?\...`), `..` traversal, and symlink/reparse escapes are rejected by
   design. The filesystem layer resolves through capability-relative handles and existing
   tests cover symlink/junction/reparse containment.
5. **On `SECURITY`**: stop. Report the exact operation and message. Do not retry variants,
   do not rewrite the path with another tool, do not ask the engine to delete metadata.
6. **Escalate only through the user**: if a task genuinely needs a different root or
   privileged access, explain why and let the user decide/perform it.
7. **Authorization**: file creation/editing is allowed only for the user's requested task;
   deletion, mass rewrites, config changes, executable changes, and global config changes
   require explicit user instruction.

## Tool usage examples (safe)

```json
{"op":"search","args":{"q":"secret","dir":"src","limit":5}}
{"op":"create","args":{"path":"src/feature.rs","content":"..."}}
{"op":"rename","args":{"ref":"P2","to":"src/feature_v2.rs"}}
```

Forbidden by policy (engine will deny or the agent must not attempt):
`../outside`, `C:\Windows\...`, `\\server\share`, `.zx/config.zxc`, `.zx/...`, `.ZX/...`,
symlinked paths that escape the workspace.

## Error handling

- `SECURITY` / engine `PathOutsideWorkspace`, `SymlinkEscape`, `ReparsePointEscape`,
  `PathRaceDetected`, `PermissionDenied` → treat as a hard boundary; report, do not bypass.
- Reserved-namespace rejection (`.zx` variants) → correct behavior; choose a user path.
- Path-race/reparse errors → do not resort to shell writes; report and ask the user.

## Verification criteria

- Every path/scope used is workspace-relative and inside the intended project.
- No operation was retried with a normalized trick after a security denial.
- Reserved namespace untouched; `.zx` content not modified by the agent.
- User authorization recorded for destructive operations.

## Safety constraints

- Never bypass ZX with shell/redirection/symlink tricks when ZX denies a path or scope.
- Never hand-edit `.zx` metadata or transaction journals.
- Never seek secrets/credentials or files outside the declared workspace.
- Never change global tool configuration, PATH, or installed executables as part of a task.
- Do not claim protection for untested Windows variants: 8.3 short-name aliases and
  non-ASCII case variants are **NOT TESTED** in 1.2.3; do not promise them.

## Supporting references

- `zx-expert/references/known-limitations.md` — tested vs untested security variants.
- `zx-project-readiness` — establish the correct workspace/scope first.
- `zx-error-recovery` — classification workflow.
