# ZX Setup — AI application integrations

The ZX installer can connect the installed `zx.exe` MCP server to AI clients that
are **actually present** on the PC. This directory contains the complete
implementation and its isolated test suites.

## Files

| File | Role |
|---|---|
| `ZX-Setup.iss` | Inno Setup 6 wizard, including the `Connect ZX to your AI applications` page. |
| `tools/zx-setup.ps1` | Setup helper: backup/rollback, post-install verification, mode dispatcher. |
| `tools/zx-ai-integrations.ps1` | Detection, configuration merge/removal, state, ZX engine probe. |
| `build-setup.ps1` | Reproducible build: payload, artwork, Inno compile, manifest, checksums. |
| `tests/Test-AiIntegrations.ps1` | Isolated helper tests: detection, linking, idempotency, rollback, errors. |
| `tests/Test-SetupInstall.ps1` | Silent install/uninstall end-to-end test against the compiled Setup. |
| `tests/Test-SetupUI.ps1` | Drives the real wizard with UI Automation and checks the connect page. |

## Detection matrix

| Application | Detection evidence | Configuration target | Verification |
|---|---|---|---|
| Claude Code | `claude --version` returns `(Claude Code)` | `%USERPROFILE%\.claude.json` via `claude mcp add -s user` | `claude mcp get zx` reports **Connected** |
| OpenAI Codex | `codex --version` returns `codex-cli` | `$CODEX_HOME\config.toml` (`[mcp_servers.zx]`) | `codex mcp list` lists `zx`; restart required |
| OpenCode | `opencode --version` exits 0 | `~/.config/opencode/opencode.jsonc` (`mcp.zx`, `type: local`) | `opencode mcp list` reports `zx connected` |
| Claude Desktop | `claude.exe` in known install paths or its uninstall registry entry | `%APPDATA%\Claude\claude_desktop_config.json` (`mcpServers.zx`) | file read-back; restart required |
| Cursor | `Cursor.exe` in known install paths or its uninstall registry entry | `%USERPROFILE%\.cursor\mcp.json` (`mcpServers.zx`) | file read-back; restart required |
| VS Code + GitHub Copilot | `Code.exe` exists **and** `--list-extensions` lists `github.copilot` or `github.copilot-chat` | `%APPDATA%\Code\User\mcp.json` (`servers.zx`, `type: stdio`) | file read-back; restart required |
| Other MCP application | never claimed as detected | `%LOCALAPPDATA%\ZX\integrations\other-mcp-server.json` | snippet read-back; manual step |

A folder alone is never accepted as proof: Claude Code, Codex, OpenCode and the
VS Code Copilot check all execute a real command. Claude Desktop and Cursor are
desktop bundles, so their executable/registry evidence is the strongest signal
available without launching a GUI.

## Safety rules

- Only applications that were detected **and selected** are modified.
- Every existing configuration file is backed up next to itself before the
  first write (`*.zx-setup-backup-<timestamp>`).
- JSON/JSONC files are patched with a small scanner, so comments, key order and
  unrelated settings survive byte-for-byte; they are never re-serialised.
  Codex TOML is rewritten only around the `[mcp_servers.zx]` table.
- Removal is limited to a `zx` entry whose command points at the executable
  being installed/uninstalled; a foreign `zx` entry is left untouched.
- Re-running the installer is idempotent: exactly one `zx` entry exists per
  client and unchanged files keep their hash.
- A failed write restores the backup (or deletes a newly created file).
- Read-only/locked/corrupt configurations produce a `failed` result and are not
  truncated.
- `success` is only reported after an application-side health check; a file
  write alone can never produce `success`. Other applications report
  `needs-action` with "restart the application" guidance.
- The ZX engine must answer a real `zx stdio --workspace <root>` project request
  before any configuration is written.

## Workspace

The optional `Project workspace` field is initialised with the idempotent
`zx init <root>` and written as an absolute path. When left empty, integrations
use `.` (the application's own project folder), which must already be a ZX
workspace; this is stated on the page.

## Running the tests

```powershell
$setup = 'C:\path\to\ZX-Setup-1.2.3-x64.exe'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-AiIntegrations.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-SetupInstall.ps1 -SetupPath $setup
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-SetupUI.ps1 -SetupPath $setup
```

The helper and install tests redirect `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`
and `CODEX_HOME` to a temporary sandbox, so the developer's real AI client
settings are never opened for writing. The UI test additionally installs into a
sandbox directory with `/TASKS=""` so the real user `PATH` is untouched.

## Uninstall

`[UninstallRun]` calls `apps-uninstall`, which removes only entries recorded in
`%LOCALAPPDATA%\ZX\setup-integrations.json` and only when their command matches
the uninstalled `zx.exe`. The uninstaller does **not** delete the install
folder wholesale, so a pre-existing `Programs\ZX\bin` layout is preserved.
