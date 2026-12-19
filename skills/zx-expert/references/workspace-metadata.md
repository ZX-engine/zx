# ZX workspace metadata — what `zx init` creates and how to verify it

## Model

A ZX workspace is an ordinary project directory plus a `.zx` metadata directory at its root.
The `.zx` directory is reserved engine data: never edit it by hand, never ask ZX to search or
modify inside it, and never write application files into it.

## `zx init [PATH]`

Verified CLI contract (1.2.3): `zx init [PATH]` — PATH defaults to `.`; the command is
described as "Initialize the minimal reconstructible `.zx` metadata foundation".

It creates/writes:

| Artifact | Content |
|---|---|
| `.zx/` | metadata root |
| `.zx/config.zxc` | encoded `WorkspaceConfig` (ignore rules, hidden-file policy, limits) with checksum. In default workspaces this is a small binary record (about 0.1 KB). |
| `.zx/manifest.zxm` | checksum-protected manifest: magic `ZXMF`, schema 1.0, `zx_version`, random `project_id`, random `workspace_id`, `workspace_root_hash` (SHA-256 of the workspace root path bytes), `config_hash`, creation time. |
| `.zx/runtime/locks/index/`, `.zx/runtime/locks/transactions/` | empty runtime lock directories used by the runtime. |

It does **not** build the search index, write application files, or modify the project source.
Indexing is a separate CLI action: `zx index --path <DIR>` (bare `zx index` scans/revalidates
the workspace selected by `--path`).

## Idempotence and failure modes (source-verified)

- Re-running `zx init` on a workspace with valid metadata is a no-op success (validates and
  returns).
- If `.zx/config.zxc` exists but differs from the current initialization defaults, init fails
  instead of overwriting.
- If `.zx/manifest.zxm` exists but belongs to a different workspace root
  (`workspace_root_hash` mismatch), init fails closed: `metadata belongs to a different
  workspace root`. It will not silently re-bind another root's metadata.
- If metadata is corrupt/invalid, commands report the reason; do not delete/recreate `.zx`
  without user approval and evidence.

## Check the workspace (read-only)

```powershell
zx --version                     # confirm 1.2.3 (or the expected release)
zx status <PATH>                 # version, workspace/project, metadata state, config, index state
zx info <PATH>                   # workspace/project paths, metadata, manifests, languages
zx doctor <PATH>                 # installation, access, metadata, containment self-check, runtime
```

`zx status` reports `metadata: missing (run `zx init`)` when the workspace is not initialized.
That is the authoritative "not ready" signal — an MCP connection alone is not.

## MCP scope

The MCP server is bound to one workspace:
`zx.exe mcp --workspace <WORKSPACE>`. Every operation is relative to that root and confined by
the filesystem capability layer. If the MCP server's `--workspace` does not match the project
the user means, ask the user to correct the launch/configuration; do not operate on the wrong
tree and do not silently re-initialize a different directory.

## Safe initialization procedure for existing projects

1. Confirm the intended project root and current directory.
2. Run `zx status <root>` (read-only) and record the result.
3. If uninitialized: run `zx init <root>` — it only adds `.zx` metadata; it never touches
   existing source files.
4. Re-run `zx status <root>`; require `metadata: valid`.
5. Verify MCP scope (`--workspace`) equals the intended root, then proceed.
6. If metadata is valid already, do not re-initialize — proceed.
