# ZX Setup — isolated integration tests for the AI application linker.
#
# Runs entirely against temporary directories: USERPROFILE, APPDATA,
# LOCALAPPDATA, CODEX_HOME and ProgramFiles are redirected for the child
# processes, so the real user configuration is never opened for writing.
# Run with Windows PowerShell 5.1 (the engine Setup uses):
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File Test-AiIntegrations.ps1
[CmdletBinding()]
param(
    [string]$Root,
    [switch]$KeepArtifacts
)

$ErrorActionPreference = 'Stop'
$script:SetupRoot = Split-Path -Parent $PSScriptRoot
$script:WorkspaceRoot = Split-Path -Parent (Split-Path -Parent $script:SetupRoot)
$script:Helper = Join-Path $script:SetupRoot 'tools\zx-setup.ps1'
$script:PowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$script:Checks = New-Object System.Collections.Generic.List[object]
$script:TestPath = $env:PATH
$script:RealUserProfile = $env:USERPROFILE
$script:RealAppData = $env:APPDATA

if (-not (Test-Path -LiteralPath $script:Helper -PathType Leaf)) { throw "setup helper not found: $($script:Helper)" }

$zxCandidate = Join-Path $script:WorkspaceRoot 'target\release\zx.exe'
if (-not (Test-Path -LiteralPath $zxCandidate -PathType Leaf)) { $zxCandidate = Join-Path $script:SetupRoot 'payload\zx.exe' }
if (-not (Test-Path -LiteralPath $zxCandidate -PathType Leaf)) { throw 'release zx.exe not found (build or payload required)' }
$script:ZxSource = $zxCandidate

if (-not $Root) { $Root = Join-Path $env:TEMP ('zx-ai-tests-' + (Get-Date -Format 'yyyyMMdd-HHmmss')) }
if (Test-Path -LiteralPath $Root) { Remove-Item -LiteralPath $Root -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Root | Out-Null
$script:Root = (Resolve-Path -LiteralPath $Root).Path
$script:ReportPath = Join-Path $script:Root 'test-report.txt'
$script:Results = Join-Path $script:Root 'results'

function Write-TestLine([string]$Text) {
    Write-Output $Text
    Add-Content -LiteralPath $script:ReportPath -Value $Text -Encoding UTF8
}

function Check([string]$Name, [bool]$Condition, [string]$Detail = '') {
    $script:Checks.Add([pscustomobject]@{ Name = $Name; Ok = $Condition; Detail = $Detail })
    if ($Condition) { Write-TestLine "PASS  $Name" }
    else { Write-TestLine "FAIL  $Name  $Detail" }
}

function CheckValue([string]$Name, $Actual, $Expected) {
    $ok = ([string]$Actual -eq [string]$Expected)
    Check $Name $ok "expected '$Expected', got '$Actual'"
}

function Write-Fixture([string]$Path, [string]$Content) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    [System.IO.File]::WriteAllText($Path, $Content, (New-Object System.Text.UTF8Encoding($false)))
}

function Read-KvFile([string]$Path) {
    $map = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $map }
    $section = ''
    foreach ($line in (Get-Content -LiteralPath $Path -Encoding UTF8)) {
        $text = ([string]$line).Trim()
        if ($text -eq '' -or $text.StartsWith(';')) { continue }
        if ($text.StartsWith('[') -and $text.EndsWith(']')) {
            $section = $text.Substring(1, $text.Length - 2)
            $map[$section] = @{}
            continue
        }
        if ($section -eq '') { continue }
        $index = $text.IndexOf('=')
        if ($index -lt 1) { continue }
        $map[$section][$text.Substring(0, $index)] = $text.Substring($index + 1)
    }
    return $map
}

function Use-IsolatedRoot([string]$Base) {
    $env:USERPROFILE = Join-Path $Base 'home'
    $env:APPDATA = Join-Path $Base 'appdata'
    $env:LOCALAPPDATA = Join-Path $Base 'localappdata'
    $env:CODEX_HOME = Join-Path $Base 'home\.codex'
    # $HOME is a read-only automatic variable in PowerShell; set the process
    # environment entry directly for the child processes that consult it.
    [Environment]::SetEnvironmentVariable('HOME', (Join-Path $Base 'home'), 'Process')
    [Environment]::SetEnvironmentVariable('ProgramFiles', (Join-Path $Base 'pf'), 'Process')
    [Environment]::SetEnvironmentVariable('ProgramFiles(x86)', (Join-Path $Base 'pf86'), 'Process')
    foreach ($dir in @($env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA, $env:CODEX_HOME, (Join-Path $Base 'pf'), (Join-Path $Base 'pf86'))) {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    }
}

function Invoke-SetupHelper([string[]]$Arguments) {
    $output = & $script:PowerShell -NoProfile -ExecutionPolicy Bypass -File $script:Helper @Arguments 2>&1 | Out-String
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
}

function Get-FileSha([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Add-FakeVsCode([string]$Base, [bool]$WithCopilot) {
    $dir = Join-Path $Base 'localappdata\Programs\Microsoft VS Code'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $exe = Join-Path $dir 'Code.exe'
    if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force }
    if ($WithCopilot) {
        $source = @"
using System;
class FakeCode {
  static int Main(string[] args) {
    if (args.Length > 0 && args[0] == "--list-extensions") {
      Console.WriteLine("github.copilot");
      Console.WriteLine("github.copilot-chat");
      return 0;
    }
    return 2;
  }
}
"@
    } else {
        $source = @"
using System;
class FakeCode {
  static int Main(string[] args) {
    if (args.Length > 0 && args[0] == "--list-extensions") {
      Console.WriteLine("ms-python.python");
      return 0;
    }
    return 2;
  }
}
"@
    }
    Add-Type -TypeDefinition $source -OutputAssembly $exe -OutputType ConsoleApplication
    return $exe
}

function Write-AiFixtures([string]$Base) {
    $testHome = Join-Path $Base 'home'
    $appdata = Join-Path $Base 'appdata'
    $local = Join-Path $Base 'localappdata'
    Write-Fixture (Join-Path $testHome '.claude.json') @'
{
  "mcpServers": {
    "other": {
      "type": "stdio",
      "command": "other.exe",
      "args": ["--serve"]
    }
  },
  "projects": {
    "C:\\work\\demo": { "allowedTools": [] }
  },
  "numStartups": 3
}
'@
    Write-Fixture (Join-Path $testHome '.codex\config.toml') @'
model = "gpt-5"

[mcp_servers.other]
command = "other.exe"
args = ["--serve"]
'@
    Write-Fixture (Join-Path $testHome '.config\opencode\opencode.jsonc') @'
{
  // user comment must survive
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "other": {
      "type": "local",
      "command": ["other.exe"],
      "enabled": true
    }
  },
  "skills": { "paths": ["C:\\tools\\skills"], "urls": [] }
}
'@
    Write-Fixture (Join-Path $appdata 'Claude\claude_desktop_config.json') @'
{
  "mcpServers": {
    "other": { "command": "other.exe", "args": ["--serve"] }
  },
  "globalShortcut": "Ctrl+Shift+Space"
}
'@
    Write-Fixture (Join-Path $testHome '.cursor\mcp.json') @'
{
  "mcpServers": {
    "other": { "command": "other.exe", "args": ["--serve"] }
  }
}
'@
    Write-Fixture (Join-Path $appdata 'Code\User\mcp.json') @'
{
  "servers": {
    "other": { "type": "stdio", "command": "other.exe", "args": ["--serve"] }
  },
  "inputs": []
}
'@
    # Fake installed applications. Claude Desktop and Cursor are detected from
    # their executable; VS Code is detected by executing its extension probe.
    $null = Write-Fixture (Join-Path $local 'AnthropicClaude\claude.exe') 'fake'
    $null = Write-Fixture (Join-Path $local 'Programs\Cursor\Cursor.exe') 'fake'
    $null = Add-FakeVsCode $Base $true
}

function New-TestRoot([string]$Name) {
    $base = Join-Path $script:Root $Name
    New-Item -ItemType Directory -Force -Path $base | Out-Null
    Use-IsolatedRoot $base
    $zxDir = Join-Path $base 'ZX'
    New-Item -ItemType Directory -Force -Path $zxDir | Out-Null
    Copy-Item -LiteralPath $script:ZxSource -Destination (Join-Path $zxDir 'zx.exe') -Force
    $workspace = Join-Path $base 'workspace'
    New-Item -ItemType Directory -Force -Path $workspace | Out-Null
    Write-Fixture (Join-Path $workspace 'README.md') '# demo workspace'
    return [pscustomobject]@{ Base = $base; ZxDir = $zxDir; ZxExe = (Join-Path $zxDir 'zx.exe'); Workspace = $workspace; Results = $script:Results }
}

function Get-ZxEntryCount([string]$Path, [string]$Pattern) {
    if (-not (Test-Path -LiteralPath $Path)) { return 0 }
    return ([regex]::Matches((Get-Content -Raw -LiteralPath $Path), $Pattern)).Count
}

Write-TestLine "ZX AI integration tests"
Write-TestLine "helper: $($script:Helper)"
Write-TestLine "zx:     $($script:ZxSource)"
Write-TestLine "root:   $($script:Root)"
Write-TestLine ''

# Keep only the tools the helper legitimately needs; the real config directories
# are never on any path used for writing.
$realToolPath = @(
    (Join-Path $env:SystemRoot 'System32'),
    (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0'),
    (Join-Path $env:SystemRoot 'System32\Wbem'),
    $env:SystemRoot,
    (Join-Path $script:RealUserProfile '.local\bin'),
    (Join-Path $script:RealAppData 'npm'),
    'C:\Program Files\nodejs'
) -join ';'
$env:PATH = $realToolPath

try {
    # ---- A. discovery with every supported application present -----------
    $ctx = New-TestRoot 'present'
    Write-AiFixtures $ctx.Base
    $discovery = Join-Path $ctx.Base 'discovery.ini'
    $run = Invoke-SetupHelper @('-Mode', 'discover', '-AppDir', $ctx.ZxDir, '-ZxPath', $ctx.ZxExe, '-ResultPath', $discovery, '-LogPath', (Join-Path $ctx.Base 'discover.log'))
    CheckValue 'A1 discovery helper exit code' $run.ExitCode 0
    $map = Read-KvFile $discovery
    foreach ($id in @('claude-code', 'codex', 'opencode', 'claude-desktop', 'cursor', 'vscode')) {
        CheckValue "A2 detected $id" $map["app:$id"].detected '1'
        CheckValue "A3 integrable $id" $map["app:$id"].integrable '1'
    }
    CheckValue 'A4 other is not detected' $map['app:other'].detected '0'
    CheckValue 'A5 other is offered as manual setup' $map['app:other'].integrable '1'
    CheckValue 'A6 nothing is connected before installation' $map['app:opencode'].connected '0'

    # ---- B. link every application ---------------------------------------
    $apps = 'claude-code,codex,opencode,claude-desktop,cursor,vscode,other'
    $resultPath = Join-Path $ctx.Base 'install-results.ini'
    $statePath = Join-Path $ctx.Base 'setup-integrations.json'
    $run = Invoke-SetupHelper @('-Mode', 'apps-install', '-AppDir', $ctx.ZxDir, '-ZxPath', $ctx.ZxExe, '-Apps', $apps, '-Workspace', $ctx.Workspace, '-ResultPath', $resultPath, '-StatePath', $statePath, '-LogPath', (Join-Path $ctx.Base 'install.log'))
    CheckValue 'B1 apps-install helper exit code' $run.ExitCode 0
    $results = Read-KvFile $resultPath
    CheckValue 'B2 claude-code linked and verified' $results['app:claude-code'].status 'success'
    CheckValue 'B3 opencode linked and verified' $results['app:opencode'].status 'success'
    CheckValue 'B4 codex configuration written' $results['app:codex'].status 'needs-action'
    CheckValue 'B5 claude desktop configuration written' $results['app:claude-desktop'].status 'needs-action'
    CheckValue 'B6 cursor configuration written' $results['app:cursor'].status 'needs-action'
    CheckValue 'B7 vscode configuration written' $results['app:vscode'].status 'needs-action'
    CheckValue 'B8 generic snippet written' $results['app:other'].status 'needs-action'
    Check 'B9 workspace initialised by the installer' (Test-Path -LiteralPath (Join-Path $ctx.Workspace '.zx') -PathType Container)

    $claude = Join-Path $ctx.Base 'home\.claude.json'
    $claudeAfter = Get-Content -Raw -LiteralPath $claude | ConvertFrom-Json
    CheckValue 'B10 claude-code zx command' $claudeAfter.mcpServers.zx.command $ctx.ZxExe
    Check 'B11 claude-code preserved other server' ($null -ne $claudeAfter.mcpServers.other)
    Check 'B12 claude-code preserved projects' ($null -ne $claudeAfter.projects)
    Check 'B13 claude-code args use the workspace' (($claudeAfter.mcpServers.zx.args -join ' ') -match [regex]::Escape($ctx.Workspace))

    $codex = Join-Path $ctx.Base 'home\.codex\config.toml'
    $codexText = Get-Content -Raw -LiteralPath $codex
    CheckValue 'B14 codex has one zx table' (([regex]::Matches($codexText, '(?m)^\[mcp_servers\.zx\]')).Count) 1
    Check 'B15 codex preserved other table' ($codexText -match '(?m)^\[mcp_servers\.other\]')
    Check 'B16 codex preserved model' ($codexText -match 'model\s*=\s*"gpt-5"')
    Check 'B17 codex zx command' ($codexText.Contains($ctx.ZxExe))

    $opencode = Join-Path $ctx.Base 'home\.config\opencode\opencode.jsonc'
    $opencodeText = Get-Content -Raw -LiteralPath $opencode
    CheckValue 'B18 opencode has one zx server' (([regex]::Matches($opencodeText, '"zx"\s*:')).Count) 1
    Check 'B19 opencode preserved comment' ($opencodeText.Contains('// user comment must survive'))
    Check 'B20 opencode preserved schema' ($opencodeText.Contains('"$schema"'))
    Check 'B21 opencode preserved other server' ($opencodeText -match '"other"\s*:')
    Check 'B22 opencode zx command' ($opencodeText.Contains($ctx.ZxExe.Replace('\', '\\')))

    $desktop = Join-Path $ctx.Base 'appdata\Claude\claude_desktop_config.json'
    $desktopAfter = Get-Content -Raw -LiteralPath $desktop | ConvertFrom-Json
    CheckValue 'B23 claude desktop zx command' $desktopAfter.mcpServers.zx.command $ctx.ZxExe
    Check 'B24 claude desktop preserved other server' ($null -ne $desktopAfter.mcpServers.other)
    CheckValue 'B25 claude desktop preserved shortcut' $desktopAfter.globalShortcut 'Ctrl+Shift+Space'

    $cursor = Join-Path $ctx.Base 'home\.cursor\mcp.json'
    $cursorAfter = Get-Content -Raw -LiteralPath $cursor | ConvertFrom-Json
    CheckValue 'B26 cursor zx command' $cursorAfter.mcpServers.zx.command $ctx.ZxExe
    Check 'B27 cursor preserved other server' ($null -ne $cursorAfter.mcpServers.other)

    $vscode = Join-Path $ctx.Base 'appdata\Code\User\mcp.json'
    $vscodeAfter = Get-Content -Raw -LiteralPath $vscode | ConvertFrom-Json
    CheckValue 'B28 vscode zx type' $vscodeAfter.servers.zx.type 'stdio'
    CheckValue 'B29 vscode zx command' $vscodeAfter.servers.zx.command $ctx.ZxExe
    Check 'B30 vscode preserved other server' ($null -ne $vscodeAfter.servers.other)
    Check 'B31 vscode preserved inputs' ($null -ne $vscodeAfter.inputs)

    Check 'B32 state file written' (Test-Path -LiteralPath $statePath -PathType Leaf)

    # ---- C. re-running is idempotent -------------------------------------
    $before = @{}
    foreach ($path in @($opencode, $codex, $desktop, $cursor, $vscode)) { $before[$path] = Get-FileSha $path }
    $run = Invoke-SetupHelper @('-Mode', 'apps-install', '-AppDir', $ctx.ZxDir, '-ZxPath', $ctx.ZxExe, '-Apps', $apps, '-Workspace', $ctx.Workspace, '-ResultPath', $resultPath, '-StatePath', $statePath, '-LogPath', (Join-Path $ctx.Base 'install2.log'))
    CheckValue 'C1 second apps-install exit code' $run.ExitCode 0
    foreach ($path in @($opencode, $codex, $desktop, $cursor, $vscode)) {
        CheckValue "C2 idempotent $(Split-Path -Leaf $path)" (Get-FileSha $path) $before[$path]
    }
    CheckValue 'C3 opencode still one zx server' (([regex]::Matches((Get-Content -Raw -LiteralPath $opencode), '"zx"\s*:')).Count) 1
    CheckValue 'C4 codex still one zx table' (([regex]::Matches((Get-Content -Raw -LiteralPath $codex), '(?m)^\[mcp_servers\.zx\]')).Count) 1

    # ---- D. unlink --------------------------------------------------------
    $run = Invoke-SetupHelper @('-Mode', 'apps-uninstall', '-AppDir', $ctx.ZxDir, '-ZxPath', $ctx.ZxExe, '-StatePath', $statePath, '-LogPath', (Join-Path $ctx.Base 'uninstall.log'))
    CheckValue 'D1 apps-uninstall exit code' $run.ExitCode 0
    $claudeAfter = Get-Content -Raw -LiteralPath $claude | ConvertFrom-Json
    Check 'D2 claude-code zx removed' ($null -eq $claudeAfter.mcpServers.zx)
    Check 'D3 claude-code other preserved' ($null -ne $claudeAfter.mcpServers.other)
    $codexText = Get-Content -Raw -LiteralPath $codex
    Check 'D4 codex zx removed' (-not ($codexText -match '(?m)^\[mcp_servers\.zx\]'))
    Check 'D5 codex other preserved' ($codexText -match '(?m)^\[mcp_servers\.other\]')
    $opencodeText = Get-Content -Raw -LiteralPath $opencode
    Check 'D6 opencode zx removed' (-not ($opencodeText -match '"zx"\s*:'))
    Check 'D7 opencode other preserved' ($opencodeText -match '"other"\s*:')
    Check 'D8 opencode comment preserved' ($opencodeText.Contains('// user comment must survive'))
    $desktopAfter = Get-Content -Raw -LiteralPath $desktop | ConvertFrom-Json
    Check 'D9 claude desktop zx removed' ($null -eq $desktopAfter.mcpServers.zx)
    Check 'D10 claude desktop other preserved' ($null -ne $desktopAfter.mcpServers.other)
    $cursorAfter = Get-Content -Raw -LiteralPath $cursor | ConvertFrom-Json
    Check 'D11 cursor zx removed' ($null -eq $cursorAfter.mcpServers.zx)
    $vscodeAfter = Get-Content -Raw -LiteralPath $vscode | ConvertFrom-Json
    Check 'D12 vscode zx removed' ($null -eq $vscodeAfter.servers.zx)
    CheckValue 'D13 state file removed' (Test-Path -LiteralPath $statePath -PathType Leaf) $false
    Check 'D14 backup created for opencode' (@(Get-ChildItem -LiteralPath (Split-Path -Parent $opencode) -Filter 'opencode.jsonc.zx-setup-backup-*').Count -ge 1)

    # ---- E. an empty machine detects nothing -----------------------------
    $empty = New-TestRoot 'absent'
    $env:PATH = @(
        (Join-Path $env:SystemRoot 'System32'),
        (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0')
    ) -join ';'
    $emptyDiscovery = Join-Path $empty.Base 'discovery.ini'
    $run = Invoke-SetupHelper @('-Mode', 'discover', '-AppDir', $empty.ZxDir, '-ZxPath', $empty.ZxExe, '-ResultPath', $emptyDiscovery, '-LogPath', (Join-Path $empty.Base 'discover.log'))
    CheckValue 'E1 empty discovery exit code' $run.ExitCode 0
    $map = Read-KvFile $emptyDiscovery
    foreach ($id in @('claude-code', 'codex', 'opencode', 'claude-desktop', 'cursor', 'vscode')) {
        CheckValue "E2 absent $id" $map["app:$id"].detected '0'
    }

    # ---- F. corrupt configuration is left untouched ----------------------
    $env:PATH = $realToolPath
    $ctx = New-TestRoot 'corrupt'
    Write-AiFixtures $ctx.Base
    $desktop = Join-Path $ctx.Base 'appdata\Claude\claude_desktop_config.json'
    Write-Fixture $desktop '{ "mcpServers": {'
    $before = Get-FileSha $desktop
    $resultPath = Join-Path $ctx.Base 'results.ini'
    $run = Invoke-SetupHelper @('-Mode', 'apps-install', '-AppDir', $ctx.ZxDir, '-ZxPath', $ctx.ZxExe, '-Apps', 'claude-desktop', '-Workspace', '.', '-ResultPath', $resultPath, '-StatePath', (Join-Path $ctx.Base 'state.json'), '-LogPath', (Join-Path $ctx.Base 'install.log'))
    $results = Read-KvFile $resultPath
    CheckValue 'F1 corrupt config reported as failed' $results['app:claude-desktop'].status 'failed'
    CheckValue 'F2 corrupt config not modified' (Get-FileSha $desktop) $before

    # ---- G. locked configuration is reported, never truncated ------------
    Write-AiFixtures $ctx.Base
    $before = Get-FileSha $desktop
    $stream = [System.IO.File]::Open($desktop, 'Open', 'ReadWrite', 'None')
    try {
        $run = Invoke-SetupHelper @('-Mode', 'apps-install', '-AppDir', $ctx.ZxDir, '-ZxPath', $ctx.ZxExe, '-Apps', 'claude-desktop', '-Workspace', '.', '-ResultPath', $resultPath, '-StatePath', (Join-Path $ctx.Base 'state.json'), '-LogPath', (Join-Path $ctx.Base 'install.log'))
    } finally {
        $stream.Dispose()
    }
    $results = Read-KvFile $resultPath
    CheckValue 'G1 locked config reported as failed' $results['app:claude-desktop'].status 'failed'
    CheckValue 'G2 locked config not modified' (Get-FileSha $desktop) $before

    # ---- H. uninstall never removes a foreign zx entry -------------------
    $ctx = New-TestRoot 'foreign'
    Write-AiFixtures $ctx.Base
    $cursor = Join-Path $ctx.Base 'home\.cursor\mcp.json'
    $statePath = Join-Path $ctx.Base 'state.json'
    $resultPath = Join-Path $ctx.Base 'results.ini'
    $null = Invoke-SetupHelper @('-Mode', 'apps-install', '-AppDir', $ctx.ZxDir, '-ZxPath', $ctx.ZxExe, '-Apps', 'cursor', '-Workspace', '.', '-ResultPath', $resultPath, '-StatePath', $statePath, '-LogPath', (Join-Path $ctx.Base 'install.log'))
    $foreign = (Get-Content -Raw -LiteralPath $cursor).Replace([string]$ctx.ZxExe.Replace('\', '\\'), 'C:\\Other\\zx.exe')
    Write-Fixture $cursor $foreign
    $null = Invoke-SetupHelper @('-Mode', 'apps-uninstall', '-AppDir', $ctx.ZxDir, '-ZxPath', $ctx.ZxExe, '-StatePath', $statePath, '-LogPath', (Join-Path $ctx.Base 'uninstall.log'))
    $cursorAfter = Get-Content -Raw -LiteralPath $cursor | ConvertFrom-Json
    Check 'H1 foreign zx entry preserved' ($null -ne $cursorAfter.mcpServers.zx)
    CheckValue 'H2 foreign zx command unchanged' $cursorAfter.mcpServers.zx.command 'C:\Other\zx.exe'

    # ---- I. real MCP endpoint handshake ----------------------------------
    $probe = Join-Path $ctx.Base 'probe'
    New-Item -ItemType Directory -Force -Path $probe | Out-Null
    . (Join-Path $script:SetupRoot 'tools\zx-ai-integrations.ps1')
    $init = Invoke-AiProbe $ctx.ZxExe @('init', $probe) 20000
    CheckValue 'I1 probe workspace init' $init.ExitCode 0
    $endpoint = Test-ZxStdioEndpoint -ZxPath $ctx.ZxExe -Workspace $probe
    Check 'I2 ZX engine project probe' ([bool]$endpoint.Ok) ([string]$endpoint.Detail)

    # ---- J. true absence of Copilot makes VS Code non-integrable ---------
    $ctx = New-TestRoot 'nocopilot'
    $null = Write-Fixture (Join-Path $ctx.Base 'localappdata\AnthropicClaude\claude.exe') 'fake'
    $null = Add-FakeVsCode $ctx.Base $false
    $discovery = Join-Path $ctx.Base 'discovery.ini'
    $null = Invoke-SetupHelper @('-Mode', 'discover', '-AppDir', $ctx.ZxDir, '-ZxPath', $ctx.ZxExe, '-ResultPath', $discovery, '-LogPath', (Join-Path $ctx.Base 'discover.log'))
    $map = Read-KvFile $discovery
    CheckValue 'J1 VS Code detected without Copilot' $map['app:vscode'].detected '1'
    CheckValue 'J2 VS Code not integrable without Copilot' $map['app:vscode'].integrable '0'
} catch {
    Check 'unexpected test runner error' $false $_.Exception.Message
} finally {
    $failed = @($script:Checks | Where-Object { -not $_.Ok })
    Write-TestLine ''
    Write-TestLine ("RESULT: {0} passed, {1} failed, {2} total" -f ($script:Checks.Count - $failed.Count), $failed.Count, $script:Checks.Count)
    Write-TestLine "report: $($script:ReportPath)"
    if (-not $KeepArtifacts) {
        # Keep the report but remove the large isolated trees.
        Get-ChildItem -LiteralPath $script:Root -Directory | Where-Object { $_.Name -ne 'results' } | ForEach-Object {
            try { Remove-Item -LiteralPath $_.FullName -Recurse -Force } catch { }
        }
    }
    if ($failed.Count -gt 0) { exit 1 } else { exit 0 }
}
