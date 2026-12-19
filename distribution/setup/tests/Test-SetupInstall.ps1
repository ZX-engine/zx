# ZX Setup — end-to-end silent install/uninstall test.
#
# Installs the compiled Setup into a temporary directory while redirecting the
# helper's user folders (USERPROFILE/APPDATA/LOCALAPPDATA/CODEX_HOME) to a
# sandbox, so the real AI-application settings are never written. The real
# ZX setup state file is snapshotted and restored after the test.
#
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File Test-SetupInstall.ps1 ^
#       -SetupPath ..\output\ZX-Setup-1.2.3-x64.exe
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SetupPath,
    [string]$Root,
    [switch]$KeepArtifacts
)

$ErrorActionPreference = 'Stop'
$script:PowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$script:Checks = New-Object System.Collections.Generic.List[object]
$script:RealUserProfile = $env:USERPROFILE
$script:RealAppData = $env:APPDATA
$script:RealLocalAppData = $env:LOCALAPPDATA
$script:RealState = Join-Path $env:LOCALAPPDATA 'ZX\setup-integrations.json'

if (-not (Test-Path -LiteralPath $SetupPath -PathType Leaf)) { throw "Setup package not found: $SetupPath" }
$SetupPath = (Resolve-Path -LiteralPath $SetupPath).Path
if (-not $Root) { $Root = Join-Path $env:TEMP ('zx-setup-e2e-' + (Get-Date -Format 'yyyyMMdd-HHmmss')) }
if (Test-Path -LiteralPath $Root) { Remove-Item -LiteralPath $Root -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Root | Out-Null
$script:Root = (Resolve-Path -LiteralPath $Root).Path
$script:ReportPath = Join-Path $script:Root 'report.txt'

function Check([string]$Name, [bool]$Condition, [string]$Detail = '') {
    $script:Checks.Add([pscustomobject]@{ Name = $Name; Ok = $Condition; Detail = $Detail })
    $line = if ($Condition) { "PASS  $Name" } else { "FAIL  $Name  $Detail" }
    Write-Output $line
    Add-Content -LiteralPath $script:ReportPath -Value $line -Encoding UTF8
}

function CheckValue([string]$Name, $Actual, $Expected) {
    Check $Name ([string]$Actual -eq [string]$Expected) "expected '$Expected', got '$Actual'"
}

function Write-Fixture([string]$Path, [string]$Content) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    [System.IO.File]::WriteAllText($Path, $Content, (New-Object System.Text.UTF8Encoding($false)))
}

function Start-WithEnvironment([string]$File, [string]$Arguments, [hashtable]$Environment, [int]$TimeoutMs = 300000) {
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $File
    $startInfo.Arguments = $Arguments
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    foreach ($key in $Environment.Keys) { $startInfo.EnvironmentVariables[$key] = [string]$Environment[$key] }
    $process = [System.Diagnostics.Process]::Start($startInfo)
    if (-not $process.WaitForExit($TimeoutMs)) {
        try { $process.Kill() } catch { }
        return -1
    }
    $process.WaitForExit()
    return $process.ExitCode
}

$setupDir = Join-Path $script:Root 'sandbox'
$sandboxHome = Join-Path $setupDir 'home'
$appdata = Join-Path $setupDir 'appdata'
$localappdata = Join-Path $setupDir 'localappdata'
$installDir = Join-Path $setupDir 'app'
$skillsDir = Join-Path $setupDir 'skills'
foreach ($dir in @($sandboxHome, $appdata, $localappdata, $installDir, $skillsDir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }

$sandboxState = Join-Path $sandboxHome 'AppData\Local\ZX\setup-integrations.json'
$environment = @{
    'USERPROFILE'   = $sandboxHome
    'APPDATA'       = $appdata
    'LOCALAPPDATA'  = $localappdata
    'HOME'          = $sandboxHome
    'CODEX_HOME'    = (Join-Path $sandboxHome '.codex')
    'ProgramFiles'  = (Join-Path $setupDir 'pf')
    'ProgramFiles(x86)' = (Join-Path $setupDir 'pf86')
}
New-Item -ItemType Directory -Force -Path (Join-Path $sandboxHome '.codex') | Out-Null
# Simulate an older ZX layout sharing the install folder: uninstall must not
# delete files this installer did not put there.
New-Item -ItemType Directory -Force -Path (Join-Path $installDir 'bin') | Out-Null
Write-Fixture (Join-Path $installDir 'bin\zx.exe') 'legacy-layout'
New-Item -ItemType Directory -Force -Path $environment['ProgramFiles'] | Out-Null
New-Item -ItemType Directory -Force -Path $environment['ProgramFiles(x86)'] | Out-Null

# Existing user configuration that must survive the install and the uninstall.
Write-Fixture (Join-Path $sandboxHome '.claude.json') @'
{
  "mcpServers": { "other": { "type": "stdio", "command": "other.exe", "args": [] } },
  "projects": { "C:\\work\\demo": { "allowedTools": [] } },
  "numStartups": 2
}
'@
Write-Fixture (Join-Path $sandboxHome '.codex\config.toml') @'
model = "gpt-5"

[mcp_servers.other]
command = "other.exe"
args = []
'@
Write-Fixture (Join-Path $sandboxHome '.config\opencode\opencode.jsonc') @'
{
  // keep me
  "mcp": { "other": { "type": "local", "command": ["other.exe"], "enabled": true } },
  "skills": { "paths": [], "urls": [] }
}
'@

$pathBefore = [Environment]::GetEnvironmentVariable('Path', 'User')
$stateBackup = ''
if (Test-Path -LiteralPath $script:RealState) {
    $stateBackup = "$($script:RealState).e2e-backup-" + (Get-Date -Format 'yyyyMMdd-HHmmss')
    Copy-Item -LiteralPath $script:RealState -Destination $stateBackup -Force
    Remove-Item -LiteralPath $script:RealState -Force
}

try {
    $installLog = Join-Path $script:Root 'install.log'
    $arguments = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LANG=english' +
        ' /DIR="' + $installDir + '" /TASKS="" /APPS="claude-code,codex,opencode,other"' +
        ' /SkillsDir="' + $skillsDir + '" /LOG="' + $installLog + '"'
    $exit = Start-WithEnvironment -File $SetupPath -Arguments $arguments -Environment $environment
    CheckValue 'E1 silent install exit code' $exit 0
    Check 'E2 installed zx.exe present' (Test-Path -LiteralPath (Join-Path $installDir 'zx.exe') -PathType Leaf)
    Check 'E3 installation marker written' (Test-Path -LiteralPath (Join-Path $installDir '.zx-install.json') -PathType Leaf)

    $installed = Join-Path $installDir 'zx.exe'
    if (Test-Path -LiteralPath $installed) {
        $version = (& $installed --version | Out-String).Trim()
        CheckValue 'E4 installed binary version' $version 'zx 1.2.3'
    }

    $claude = Join-Path $sandboxHome '.claude.json'
    $claudeJson = Get-Content -Raw -LiteralPath $claude | ConvertFrom-Json
    CheckValue 'E5 Claude Code zx command' $claudeJson.mcpServers.zx.command $installed
    Check 'E6 Claude Code preserved other server' ($null -ne $claudeJson.mcpServers.other)
    Check 'E7 Claude Code preserved projects' ($null -ne $claudeJson.projects)

    $codex = Get-Content -Raw -LiteralPath (Join-Path $sandboxHome '.codex\config.toml')
    CheckValue 'E8 Codex has one zx table' (([regex]::Matches($codex, '(?m)^\[mcp_servers\.zx\]')).Count) 1
    Check 'E9 Codex preserved other table' ($codex -match '(?m)^\[mcp_servers\.other\]')

    $opencode = Get-Content -Raw -LiteralPath (Join-Path $sandboxHome '.config\opencode\opencode.jsonc')
    CheckValue 'E10 OpenCode has one zx entry' (([regex]::Matches($opencode, '"zx"\s*:')).Count) 1
    Check 'E11 OpenCode preserved comment' ($opencode.Contains('// keep me'))
    Check 'E12 OpenCode preserved other server' ($opencode -match '"other"\s*:')
    Check 'E13 OpenCode zx type is local' ($opencode -match '"type"\s*:\s*"local"')

    $snippet = Join-Path $localappdata 'ZX\integrations\other-mcp-server.json'
    Check 'E14 generic MCP snippet written' (Test-Path -LiteralPath $snippet -PathType Leaf)

    Check 'E15 setup state recorded' (Test-Path -LiteralPath $sandboxState -PathType Leaf)
    $state = Get-Content -Raw -LiteralPath $sandboxState | ConvertFrom-Json
    Check 'E16 Claude Code state success' ($state.apps.'claude-code'.status -eq 'success')
    Check 'E17 OpenCode state success' ($state.apps.'opencode'.status -eq 'success')
    Check 'E18 Codex state needs-action' ($state.apps.'codex'.status -eq 'needs-action')
    Check 'E19 generic state needs-action' ($state.apps.'other'.status -eq 'needs-action')
    CheckValue 'E20 PATH untouched by silent install' ([Environment]::GetEnvironmentVariable('Path', 'User')) $pathBefore

    # The installed binary must satisfy the application health check exactly
    # like it does in the isolated helper tests.
    $claudeExe = Get-Command claude -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($claudeExe) {
        $probeScript = Join-Path $script:Root 'claude-probe.ps1'
        Write-Fixture $probeScript ("`$env:USERPROFILE='" + $sandboxHome + "'; `$env:APPDATA='" + $appdata + "'; `$env:LOCALAPPDATA='" + $localappdata + "'`r`n& '" + $claudeExe.Source + "' mcp list 2>&1 | Out-String")
        $claudeList = & $script:PowerShell -NoProfile -ExecutionPolicy Bypass -File $probeScript | Out-String
        Check 'E21 installed Claude Code reports Connected' ($claudeList -match 'zx:.*Connected') $claudeList.Trim()
    } else {
        Check 'E21 installed Claude Code reports Connected' $false 'claude CLI not available on this machine'
    }

    $uninstaller = Join-Path $installDir 'unins000.exe'
    Check 'E22 uninstaller present' (Test-Path -LiteralPath $uninstaller -PathType Leaf)
    $uninstallLog = Join-Path $script:Root 'uninstall.log'
    $exit = Start-WithEnvironment -File $uninstaller -Arguments ('/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG="' + $uninstallLog + '"') -Environment $environment
    # Inno's uninstaller relaunches itself from the temp folder, so wait for the
    # installed executable to disappear rather than trusting the first process.
    $deadline = [DateTime]::UtcNow.AddSeconds(90)
    while ([DateTime]::UtcNow -lt $deadline -and (Test-Path -LiteralPath (Join-Path $installDir 'zx.exe'))) {
        Start-Sleep -Milliseconds 300
    }
    CheckValue 'E23 silent uninstall exit code' $exit 0
    Check 'E24 install directory removed' (-not (Test-Path -LiteralPath (Join-Path $installDir 'zx.exe')))
    Check 'E24b pre-existing legacy zx.exe preserved' ((Test-Path -LiteralPath (Join-Path $installDir 'bin\zx.exe')) -and ((Get-Content -Raw -LiteralPath (Join-Path $installDir 'bin\zx.exe')).Trim() -eq 'legacy-layout'))

    $claudeJson = Get-Content -Raw -LiteralPath $claude | ConvertFrom-Json
    Check 'E25 Claude Code zx removed' ($null -eq $claudeJson.mcpServers.zx)
    Check 'E26 Claude Code other preserved' ($null -ne $claudeJson.mcpServers.other)
    $codex = Get-Content -Raw -LiteralPath (Join-Path $sandboxHome '.codex\config.toml')
    Check 'E27 Codex zx removed' (-not ($codex -match '(?m)^\[mcp_servers\.zx\]'))
    Check 'E28 Codex other preserved' ($codex -match '(?m)^\[mcp_servers\.other\]')
    $opencode = Get-Content -Raw -LiteralPath (Join-Path $sandboxHome '.config\opencode\opencode.jsonc')
    Check 'E29 OpenCode zx removed' (-not ($opencode -match '"zx"\s*:'))
    Check 'E30 OpenCode comment preserved' ($opencode.Contains('// keep me'))
    Check 'E31 generic snippet removed' (-not (Test-Path -LiteralPath $snippet))
    Check 'E32 setup state removed' (-not (Test-Path -LiteralPath $sandboxState))
    CheckValue 'E33 PATH untouched by uninstall' ([Environment]::GetEnvironmentVariable('Path', 'User')) $pathBefore
} catch {
    Check 'unexpected e2e error' $false $_.Exception.Message
} finally {
    if ($stateBackup -and (Test-Path -LiteralPath $stateBackup)) {
        if (Test-Path -LiteralPath $script:RealState) { Remove-Item -LiteralPath $script:RealState -Force }
        Copy-Item -LiteralPath $stateBackup -Destination $script:RealState -Force
        Remove-Item -LiteralPath $stateBackup -Force
    } elseif (Test-Path -LiteralPath $script:RealState) {
        Remove-Item -LiteralPath $script:RealState -Force -ErrorAction SilentlyContinue
    }
    $failed = @($script:Checks | Where-Object { -not $_.Ok })
    Write-Output ''
    Write-Output ("RESULT: {0} passed, {1} failed, {2} total" -f ($script:Checks.Count - $failed.Count), $failed.Count, $script:Checks.Count)
    Write-Output "root: $($script:Root)"
    if (-not $KeepArtifacts) {
        if ($failed.Count -eq 0) { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }
    }
    if ($failed.Count -gt 0) { exit 1 } else { exit 0 }
}
