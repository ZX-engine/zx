# ZX Setup integration and verification helper.
#
# Invoked by the ZX Setup wizard (Inno Setup). It owns the operations that are
# easier to express safely in PowerShell than in Pascal:
#   * backup / rollback of an existing installation,
#   * post-install verification (binary hash, version, PATH, skills),
#   * AI application discovery and MCP linking (see zx-ai-integrations.ps1),
#   * targeted JSONC merge/removal of only the `zx` entry in OpenCode.
#
# It never touches any configuration unless the user selected the matching
# application in the Setup wizard.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('backup', 'rollback', 'verify', 'opencode-install', 'opencode-uninstall', 'discover', 'apps-install', 'apps-uninstall')]
    [string]$Mode,
    [string]$AppDir,
    [string]$BackupDir,
    [string]$ConfigPath,
    [string]$Version = '1.2.3',
    [string]$ExpectedSha256,
    [switch]$ExpectPath,
    [switch]$ExpectOpenCode,
    [string]$SkillsDir,
    [string]$ZxPath,
    [string]$Apps,
    [string]$Workspace,
    [string]$ResultPath,
    [string]$StatePath,
    [string]$LogPath
)

$ErrorActionPreference = 'Stop'

# Setup can be launched from a shell whose PSModulePath belongs to another
# PowerShell version (for example PowerShell 7). Windows PowerShell would then
# be unable to auto-load Get-FileHash/ConvertFrom-Json/ConvertTo-Json from its
# own module directory, so restore that directory before anything else runs.
$ownModulePath = Join-Path $PSHOME 'Modules'
$modulePaths = @()
if ($env:PSModulePath) { $modulePaths = @($env:PSModulePath -split ';' | Where-Object { $_ }) }
if ($modulePaths -notcontains $ownModulePath) {
    $env:PSModulePath = (@($ownModulePath) + $modulePaths) -join ';'
}
$null = Import-Module Microsoft.PowerShell.Utility -ErrorAction SilentlyContinue

function Write-Result([bool]$Ok, [string]$Message) {
    if ($Ok) { Write-Output "ZX-SETUP-OK: $Message"; exit 0 }
    Write-Output "ZX-SETUP-ERROR: $Message"; exit 1
}

function Normalize-PathText([string]$Value) {
    if ($null -eq $Value) { return '' }
    return $Value.Trim().TrimEnd('\').ToLowerInvariant()
}

# The AI application integration functions live in a separate, testable file.
# It is dot-sourced first so every mode (including the legacy OpenCode modes)
# shares one JSONC scanner and one backup/verification implementation.
. (Join-Path $PSScriptRoot 'zx-ai-integrations.ps1')

if ($LogPath) { Set-AiLogPath $LogPath }
Write-AiLog "zx-setup mode=$Mode appDir=$AppDir version=$Version"

# ---- Modes ----------------------------------------------------------------
try {
    switch ($Mode) {
        'backup' {
            if (-not $AppDir -or -not $BackupDir) { Write-Result $false 'backup requires AppDir and BackupDir' }
            if (-not (Test-Path -LiteralPath $AppDir -PathType Container)) { Write-Result $true 'nothing to back up' }
            if (Test-Path -LiteralPath $BackupDir) { Remove-Item -LiteralPath $BackupDir -Recurse -Force }
            New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
            Copy-Item -Path (Join-Path $AppDir '*') -Destination $BackupDir -Recurse -Force
            Write-AiLog "backed up existing installation to $BackupDir"
            Write-Result $true "backed up existing installation to $BackupDir"
        }
        'rollback' {
            if (-not $AppDir -or -not $BackupDir) { Write-Result $false 'rollback requires AppDir and BackupDir' }
            if (-not (Test-Path -LiteralPath $BackupDir -PathType Container)) { Write-Result $false "backup directory not found: $BackupDir" }
            if (Test-Path -LiteralPath $AppDir) { Remove-Item -LiteralPath $AppDir -Recurse -Force }
            New-Item -ItemType Directory -Force -Path $AppDir | Out-Null
            Copy-Item -Path (Join-Path $BackupDir '*') -Destination $AppDir -Recurse -Force
            Write-AiLog "previous installation restored from $BackupDir"
            Write-Result $true 'previous installation restored'
        }
        'verify' {
            if (-not $AppDir) { Write-Result $false 'verify requires AppDir' }
            $exe = Join-Path $AppDir 'zx.exe'
            if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { Write-Result $false "installed executable missing: $exe" }
            if ($ExpectedSha256) {
                $actual = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($actual -ne $ExpectedSha256.ToLowerInvariant()) { Write-Result $false "executable hash mismatch (expected $ExpectedSha256, got $actual)" }
            }
            $reported = (& $exe --version | Out-String).Trim()
            if ($LASTEXITCODE -ne 0) { Write-Result $false 'installed zx executable failed its version probe' }
            $expectedVersion = "zx $Version"
            if ($reported -ne $expectedVersion) { Write-Result $false "installed version mismatch (expected $expectedVersion, got $reported)" }
            if ($ExpectPath) {
                $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
                $normalized = Normalize-PathText $userPath
                if (-not $normalized.Split(';').Contains((Normalize-PathText $AppDir))) { Write-Result $false "user PATH does not contain $AppDir" }
            }
            if ($ExpectOpenCode) {
                if (-not $ConfigPath -or -not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { Write-Result $false 'OpenCode configuration missing after integration' }
                if (-not (Test-AiConfigConnected -Path $ConfigPath -ZxPath $exe -Kind 'jsonc')) { Write-Result $false 'OpenCode configuration does not contain a zx entry for the installed executable' }
            }
            if ($SkillsDir) {
                if (-not (Test-Path -LiteralPath $SkillsDir -PathType Container)) { Write-Result $false "Skills directory missing: $SkillsDir" }
                $count = @(Get-ChildItem -LiteralPath $SkillsDir -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'SKILL.md') }).Count
                if ($count -lt 10) { Write-Result $false "expected 10 installed ZX skills, found $count" }
            }
            Write-AiLog "verification passed for ZX $Version at $AppDir"
            Write-Result $true "verified ZX $Version at $AppDir$([Environment]::NewLine)PATH entry and integration checks passed"
        }
        'opencode-install' {
            if (-not $ConfigPath) { Write-Result $false 'OpenCode integration selected but no configuration was found' }
            $exe = if ($ZxPath) { $ZxPath } else { Join-Path $AppDir 'zx.exe' }
            $backup = Update-OpenCodeConfig -Path $ConfigPath -ExecutablePath $exe -Workspace (Get-AiWorkspace $Workspace)
            Write-AiLog "OpenCode configuration updated at $ConfigPath (backup: $backup)"
            Write-Result $true "OpenCode configuration updated at $ConfigPath (unrelated settings preserved)"
        }
        'opencode-uninstall' {
            if (-not $ConfigPath -or -not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { Write-Result $true 'no OpenCode configuration to clean up' }
            $exe = if ($ZxPath) { $ZxPath } else { Join-Path $AppDir 'zx.exe' }
            Remove-OpenCodeConfig -Path $ConfigPath -ExecutablePath $exe
            Write-Result $true 'ZX OpenCode integration removed if it belonged to this installation (other MCP servers preserved)'
        }
        'discover' {
            if (-not $ResultPath) { Write-Result $false 'discover requires ResultPath' }
            $exe = if ($ZxPath) { $ZxPath } else { Join-Path $AppDir 'zx.exe' }
            $items = Get-AiDiscovery $exe
            Write-AiDiscovery -Path $ResultPath -Items $items
            Write-Output 'ZX-SETUP-OK: AI application discovery complete'
            exit 0
        }
        'apps-install' {
            if (-not $AppDir) { Write-Result $false 'apps-install requires AppDir' }
            $exe = if ($ZxPath) { $ZxPath } else { Join-Path $AppDir 'zx.exe' }
            Invoke-AiInstall -Apps $Apps -ZxPath $exe -Workspace $Workspace -ResultPath $ResultPath -StatePath $StatePath
            Write-Output 'ZX-SETUP-OK: AI application linking complete'
            exit 0
        }
        'apps-uninstall' {
            if (-not $AppDir) { Write-Result $false 'apps-uninstall requires AppDir' }
            $exe = if ($ZxPath) { $ZxPath } else { Join-Path $AppDir 'zx.exe' }
            Invoke-AiUninstall -ZxPath $exe -StatePath $StatePath
            Write-Output 'ZX-SETUP-OK: AI application links removed'
            exit 0
        }
    }
} catch {
    Write-AiLog "unhandled $Mode failure: $($_.Exception.Message)" 'ERROR'
    Write-Output "ZX-SETUP-ERROR: $($_.Exception.Message)"
    exit 1
}
