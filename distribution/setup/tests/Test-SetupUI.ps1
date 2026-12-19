# ZX Setup — interactive wizard test for the "Connect ZX to your AI applications" page.
#
# Launches the real installer UI, drives it with UI Automation, verifies that the
# detected applications are listed and selected, completes the installation and
# checks the resulting configuration. All user folders are redirected to a
# sandbox, so no real AI application settings are touched.
#
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File Test-SetupUI.ps1 ^
#       -SetupPath ..\output\ZX-Setup-1.2.3-x64.exe
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SetupPath,
    [string]$Root,
    [string]$EvidenceDir,
    [switch]$KeepArtifacts,
    [switch]$SkipUninstall
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class ZxUiWin {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
}
"@

$script:Checks = New-Object System.Collections.Generic.List[object]
$script:PowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$script:WorkspaceRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
$script:RealPath = [Environment]::GetEnvironmentVariable('Path', 'User')

if (-not (Test-Path -LiteralPath $SetupPath -PathType Leaf)) { throw "Setup package not found: $SetupPath" }
$SetupPath = (Resolve-Path -LiteralPath $SetupPath).Path
if (-not $Root) { $Root = Join-Path $env:TEMP ('zx-setup-ui-' + (Get-Date -Format 'yyyyMMdd-HHmmss')) }
if (Test-Path -LiteralPath $Root) { Remove-Item -LiteralPath $Root -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Root | Out-Null
$script:Root = (Resolve-Path -LiteralPath $Root).Path
if (-not $EvidenceDir) { $EvidenceDir = Join-Path $script:WorkspaceRoot ('evidence\setup_ui_' + (Get-Date -Format 'yyyy-MM-dd')) }
New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null
$script:EvidenceDir = $EvidenceDir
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

$sandbox = Join-Path $script:Root 'sandbox'
$sandboxHome = Join-Path $sandbox 'home'
$appdata = Join-Path $sandbox 'appdata'
$localappdata = Join-Path $sandbox 'localappdata'
$installDir = Join-Path $sandbox 'programs\ZX'
$skillsDir = Join-Path $sandbox 'skills'
foreach ($dir in @($sandboxHome, $appdata, $localappdata, $skillsDir, (Join-Path $sandboxHome '.codex'))) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }

# Fake installed clients: the detection code must see real executables, not
# just folders, and the VS Code probe must actually run the extension query.
Write-Fixture (Join-Path $localappdata 'AnthropicClaude\claude.exe') 'fake'
Write-Fixture (Join-Path $localappdata 'Programs\Cursor\Cursor.exe') 'fake'
$codeDir = Join-Path $localappdata 'Programs\Microsoft VS Code'
New-Item -ItemType Directory -Force -Path $codeDir | Out-Null
$codeExe = Join-Path $codeDir 'Code.exe'
$codeSource = @'
using System;
class FakeCodeUi {
  static int Main(string[] args) {
    if (args.Length > 0 && args[0] == "--list-extensions") {
      Console.WriteLine("github.copilot");
      Console.WriteLine("github.copilot-chat");
      return 0;
    }
    return 2;
  }
}
'@
Add-Type -TypeDefinition $codeSource -OutputAssembly $codeExe -OutputType ConsoleApplication

Write-Fixture (Join-Path $sandboxHome '.claude.json') @'
{
  "mcpServers": { "other": { "type": "stdio", "command": "other.exe", "args": [] } },
  "numStartups": 1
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
  // keep this comment
  "mcp": { "other": { "type": "local", "command": ["other.exe"], "enabled": true } }
}
'@
Write-Fixture (Join-Path $appdata 'Claude\claude_desktop_config.json') '{ "mcpServers": { "other": { "command": "other.exe", "args": [] } } }'
Write-Fixture (Join-Path $sandboxHome '.cursor\mcp.json') '{ "mcpServers": { "other": { "command": "other.exe", "args": [] } } }'
Write-Fixture (Join-Path $appdata 'Code\User\mcp.json') '{ "servers": { "other": { "type": "stdio", "command": "other.exe", "args": [] } } }'

$environment = @{
    'USERPROFILE'       = $sandboxHome
    'APPDATA'           = $appdata
    'LOCALAPPDATA'      = $localappdata
    'HOME'              = $sandboxHome
    'CODEX_HOME'        = (Join-Path $sandboxHome '.codex')
    'ProgramFiles'      = (Join-Path $sandbox 'pf')
    'ProgramFiles(x86)' = (Join-Path $sandbox 'pf86')
}
New-Item -ItemType Directory -Force -Path $environment['ProgramFiles'] | Out-Null
New-Item -ItemType Directory -Force -Path $environment['ProgramFiles(x86)'] | Out-Null

$startInfo = New-Object System.Diagnostics.ProcessStartInfo
$startInfo.FileName = $SetupPath
$startInfo.Arguments = '/LANG=english /DIR="' + $installDir + '" /TASKS="" /SkillsDir="' + $skillsDir + '" /LOG="' + (Join-Path $script:Root 'setup.log') + '"'
$startInfo.UseShellExecute = $false
foreach ($key in $environment.Keys) { $startInfo.EnvironmentVariables[$key] = [string]$environment[$key] }
$loader = [System.Diagnostics.Process]::Start($startInfo)

function Get-InstallerWindow {
    $element = [System.Windows.Automation.AutomationElement]::RootElement
    $condition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $script:UiPid)
    return $element.FindFirst([System.Windows.Automation.TreeScope]::Children, $condition)
}

function Get-UiTexts($Window) {
    $texts = New-Object System.Collections.Generic.List[string]
    $all = $Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    foreach ($element in $all) {
        if ($element.Current.Name) { $texts.Add([string]$element.Current.Name) }
    }
    return $texts
}

function Wait-ForText([string]$Pattern, [int]$TimeoutSeconds = 60) {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        Start-Sleep -Milliseconds 400
        $window = Get-InstallerWindow
        if ($null -eq $window) { continue }
        foreach ($text in (Get-UiTexts $window)) {
            if ($text -match $Pattern) { return $text }
        }
    }
    return ''
}

function Invoke-UiButton([string]$Name, [int]$TimeoutSeconds = 30) {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        $window = Get-InstallerWindow
        if ($null -eq $window) { Start-Sleep -Milliseconds 300; continue }
        $condition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $Name)
        $button = $window.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $condition)
        if ($null -ne $button -and $button.Current.IsEnabled) {
            $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
            return $true
        }
        Start-Sleep -Milliseconds 300
    }
    return $false
}

function Save-Screenshot([string]$Name) {
    $process = Get-Process -Id $script:UiPid -ErrorAction SilentlyContinue
    if (-not $process) { return }
    $rect = New-Object ZxUiWin+RECT
    [void][ZxUiWin]::GetWindowRect($process.MainWindowHandle, [ref]$rect)
    $width = $rect.Right - $rect.Left
    $height = $rect.Bottom - $rect.Top
    if ($width -le 0 -or $height -le 0) { return }
    $bitmap = New-Object System.Drawing.Bitmap($width, $height)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.CopyFromScreen($rect.Left, $rect.Top, 0, 0, (New-Object System.Drawing.Size($width, $height)))
    $path = Join-Path $script:EvidenceDir $Name
    $bitmap.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
    $graphics.Dispose()
    $bitmap.Dispose()
    Write-Output "screenshot: $path"
}

try {
    # The Inno loader relaunches itself from a temporary folder; the visible
    # wizard belongs to that child process, not to the process we started.
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $script:UiPid = 0
    while ($watch.Elapsed.TotalSeconds -lt 90 -and $script:UiPid -eq 0) {
        Start-Sleep -Milliseconds 400
        $children = Get-CimInstance Win32_Process -Filter ("ParentProcessId=" + $loader.Id) -ErrorAction SilentlyContinue
        foreach ($child in $children) {
            $candidate = Get-Process -Id $child.ProcessId -ErrorAction SilentlyContinue
            if ($candidate -and $candidate.MainWindowTitle -match 'Setup') {
                $script:UiPid = $candidate.Id
                break
            }
        }
        if ($loader.HasExited -and $script:UiPid -eq 0) {
            $candidate = Get-Process | Where-Object { $_.MainWindowTitle -match 'Setup - ZX' } | Select-Object -First 1
            if ($candidate) { $script:UiPid = $candidate.Id }
        }
    }
    Check 'U1 installer window appeared' ($script:UiPid -ne 0)
    if ($script:UiPid -eq 0) { throw 'installer window did not appear' }
    Start-Sleep -Milliseconds 800
    Save-Screenshot 'ui-01-welcome.png'

    Check 'U2 welcome step advanced' (Invoke-UiButton 'Next' 30)
    Start-Sleep -Milliseconds 700
    Check 'U3 directory step advanced' (Invoke-UiButton 'Next' 30)
    Start-Sleep -Milliseconds 700
    Check 'U4 tasks step advanced' (Invoke-UiButton 'Next' 30)

    $summary = Wait-ForText 'of 7 supported applications detected' 90
    Check 'U5 connect page scanned applications' ($summary -ne '') $summary
    Check 'U6 six applications detected' ($summary -match '^6 of 7')
    Check 'U7 all detected applications ready' ($summary -match '6 ready to connect')
    $window = Get-InstallerWindow
    $items = New-Object System.Collections.Generic.List[string]
    $listItems = $window.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::ListItem)))
    foreach ($item in $listItems) { $items.Add($item.Current.Name) }
    Check 'U8 seven application rows shown' ($items.Count -eq 7) ($items -join ' | ')
    foreach ($expected in @('Claude Code', 'OpenAI Codex', 'OpenCode', 'Claude Desktop', 'Cursor', 'VS Code + GitHub Copilot', 'Other MCP application')) {
        Check ("U9 row present: " + $expected) ([bool]($items | Where-Object { $_ -match [regex]::Escape($expected) }))
    }
    Save-Screenshot 'ui-02-connect-page.png'

    Check 'U10 connect step advanced' (Invoke-UiButton 'Next' 30)
    Start-Sleep -Milliseconds 800
    Check 'U11 install started' (Invoke-UiButton 'Install' 60)
    Save-Screenshot 'ui-03-ready-page.png'
    $finish = ''
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($watch.Elapsed.TotalSeconds -lt 240) {
        Start-Sleep -Milliseconds 800
        $window = Get-InstallerWindow
        if ($null -eq $window) { continue }
        $condition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, 'Finish')
        $button = $window.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $condition)
        if ($null -ne $button -and $button.Current.IsEnabled) { $finish = 'Finish'; break }
    }
    Check 'U12 finished page reached' ($finish -eq 'Finish')
    Start-Sleep -Milliseconds 500
    Save-Screenshot 'ui-04-finished-page.png'
    $setupLog = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'setup.log')
    Check 'U13 post-install verification passed' ($setupLog -match 'verification passed')
    Check 'U14 no verification warning shown' (-not ($setupLog -match 'verification did not pass'))

    $installed = Join-Path $installDir 'zx.exe'
    Check 'U15 installed executable present' (Test-Path -LiteralPath $installed -PathType Leaf)
    $claude = Get-Content -Raw -LiteralPath (Join-Path $sandboxHome '.claude.json') | ConvertFrom-Json
    CheckValue 'U16 Claude Code linked' $claude.mcpServers.zx.command $installed
    Check 'U17 Claude Code other preserved' ($null -ne $claude.mcpServers.other)
    $codex = Get-Content -Raw -LiteralPath (Join-Path $sandboxHome '.codex\config.toml')
    CheckValue 'U18 Codex linked' (([regex]::Matches($codex, '(?m)^\[mcp_servers\.zx\]')).Count) 1
    $opencode = Get-Content -Raw -LiteralPath (Join-Path $sandboxHome '.config\opencode\opencode.jsonc')
    CheckValue 'U19 OpenCode linked' (([regex]::Matches($opencode, '"zx"\s*:')).Count) 1
    Check 'U20 OpenCode comment preserved' ($opencode.Contains('// keep this comment'))
    $desktop = Get-Content -Raw -LiteralPath (Join-Path $appdata 'Claude\claude_desktop_config.json') | ConvertFrom-Json
    CheckValue 'U21 Claude Desktop linked' $desktop.mcpServers.zx.command $installed
    $cursor = Get-Content -Raw -LiteralPath (Join-Path $sandboxHome '.cursor\mcp.json') | ConvertFrom-Json
    CheckValue 'U22 Cursor linked' $cursor.mcpServers.zx.command $installed
    $vscode = Get-Content -Raw -LiteralPath (Join-Path $appdata 'Code\User\mcp.json') | ConvertFrom-Json
    CheckValue 'U23 VS Code linked' $vscode.servers.zx.command $installed
    CheckValue 'U24 VS Code stdio type' $vscode.servers.zx.type 'stdio'
    $statePath = Join-Path $sandboxHome 'AppData\Local\ZX\setup-integrations.json'
    Check 'U25 setup state recorded' (Test-Path -LiteralPath $statePath -PathType Leaf)
    if (Test-Path -LiteralPath $statePath) {
        $state = Get-Content -Raw -LiteralPath $statePath | ConvertFrom-Json
        CheckValue 'U26 state contains six applications' (@($state.apps.PSObject.Properties).Count) 6
    }

    Check 'U27 wizard finished' (Invoke-UiButton 'Finish' 30)
    Start-Sleep -Seconds 2
    Check 'U28 installer exited' (-not [bool](Get-Process -Id $script:UiPid -ErrorAction SilentlyContinue))
    CheckValue 'U29 PATH untouched' ([Environment]::GetEnvironmentVariable('Path', 'User')) $script:RealPath

    if (-not $SkipUninstall) {
        $uninstaller = Join-Path $installDir 'unins000.exe'
        if (Test-Path -LiteralPath $uninstaller) {
            $unInfo = New-Object System.Diagnostics.ProcessStartInfo
            $unInfo.FileName = $uninstaller
            $unInfo.Arguments = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART'
            $unInfo.UseShellExecute = $false
            foreach ($key in $environment.Keys) { $unInfo.EnvironmentVariables[$key] = [string]$environment[$key] }
            $un = [System.Diagnostics.Process]::Start($unInfo)
            $null = $un.WaitForExit(120000)
            $deadline = [DateTime]::UtcNow.AddSeconds(90)
            while ([DateTime]::UtcNow -lt $deadline -and (Test-Path -LiteralPath $installed)) { Start-Sleep -Milliseconds 300 }
            Check 'U30 uninstall removed the executable' (-not (Test-Path -LiteralPath $installed))
            $claudeAfter = Get-Content -Raw -LiteralPath (Join-Path $sandboxHome '.claude.json') | ConvertFrom-Json
            Check 'U31 uninstall removed Claude Code link' ($null -eq $claudeAfter.mcpServers.zx)
            Check 'U32 uninstall preserved Claude Code settings' ($null -ne $claudeAfter.mcpServers.other)
            $opencodeAfter = Get-Content -Raw -LiteralPath (Join-Path $sandboxHome '.config\opencode\opencode.jsonc')
            Check 'U33 uninstall removed OpenCode link' (-not ($opencodeAfter -match '"zx"\s*:'))
            Check 'U34 uninstall preserved OpenCode comment' ($opencodeAfter.Contains('// keep this comment'))
        } else {
            Check 'U30 uninstaller present' $false
        }
    }
} catch {
    Check 'unexpected UI test error' $false $_.Exception.Message
} finally {
    if ($script:UiPid -ne 0) {
        $still = Get-Process -Id $script:UiPid -ErrorAction SilentlyContinue
        if ($still) { try { $still.CloseMainWindow() | Out-Null } catch { }; Start-Sleep -Seconds 1; if (-not $still.HasExited) { try { $still.Kill() } catch { } } }
    }
    if (-not $loader.HasExited) { try { $loader.Kill() } catch { } }
    $failed = @($script:Checks | Where-Object { -not $_.Ok })
    Write-Output ''
    Write-Output ("RESULT: {0} passed, {1} failed, {2} total" -f ($script:Checks.Count - $failed.Count), $failed.Count, $script:Checks.Count)
    Write-Output "screenshots: $($script:EvidenceDir)"
    Write-Output "root: $($script:Root)"
    if (-not $KeepArtifacts -and $failed.Count -eq 0) { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }
    if ($failed.Count -gt 0) { exit 1 } else { exit 0 }
}
