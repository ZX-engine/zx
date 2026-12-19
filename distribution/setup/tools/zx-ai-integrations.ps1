# ZX Setup — AI application discovery and MCP integration helper.
#
# Dot-sourced by tools\zx-setup.ps1. It owns only Setup-time discovery and
# linking of supported AI clients. Rules enforced here:
#   * an application is "detected" only after an executable/CLI probe succeeds;
#   * every configuration edit is preceded by a timestamped backup;
#   * merges replace only the `zx` server entry and preserve the rest of the
#     file byte-for-byte outside that entry (JSON/JSONC files are patched with a
#     small scanner, never re-serialised as a whole);
#   * removal is limited to an entry whose command points at the ZX executable
#     that is being installed/uninstalled;
#   * nothing is written for an application that was not detected and selected;
#   * a link is reported as `success` only after an application-side health
#     check, never merely because a file write succeeded.

$ErrorActionPreference = 'Stop'

$Script:AiAppOrder = @('claude-code', 'codex', 'opencode', 'claude-desktop', 'cursor', 'vscode', 'other')
$Script:AiAppNames = @{
    'claude-code' = 'Claude Code'
    'codex' = 'OpenAI Codex'
    'opencode' = 'OpenCode'
    'claude-desktop' = 'Claude Desktop'
    'cursor' = 'Cursor'
    'vscode' = 'VS Code + GitHub Copilot'
    'other' = 'Other MCP application'
}
$Script:AiLogPath = ''

function Set-AiLogPath([string]$Path) {
    $Script:AiLogPath = $Path
    if ($Path) {
        $parent = Split-Path -Parent $Path
        if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
        try { [System.IO.File]::WriteAllText($Path, '', (New-Object System.Text.UTF8Encoding($false))) } catch { }
    }
}

function Write-AiLog([string]$Message, [string]$Level = 'INFO') {
    $line = '[{0}] {1} {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level.ToUpperInvariant(), $Message
    if ($Script:AiLogPath) {
        try { Add-Content -LiteralPath $Script:AiLogPath -Value $line -Encoding UTF8 } catch { }
    }
}

function Write-AiWarning([string]$Message) {
    Write-AiLog $Message 'WARN'
    Write-Output "ZX-SETUP-WARNING: $Message"
}

function Get-AiEnv([string]$Name, [string]$Fallback) {
    $value = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($value)) { return $Fallback }
    return $value
}

function Get-AiHome {
    return Get-AiEnv 'USERPROFILE' $env:USERPROFILE
}

function Get-AiAppData {
    return Get-AiEnv 'APPDATA' $env:APPDATA
}

function Get-AiLocalAppData {
    return Get-AiEnv 'LOCALAPPDATA' $env:LOCALAPPDATA
}

function Get-AiCommandPath([string]$Name) {
    $command = Get-Command $Name -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $command) { return '' }
    if ($command.PSObject.Properties.Name -contains 'Source' -and $command.Source) { return $command.Source }
    if ($command.PSObject.Properties.Name -contains 'Path' -and $command.Path) { return $command.Path }
    return ''
}

function Remove-AiAnsi([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return [regex]::Replace($Text, ([char]27).ToString() + '\[[0-9;?]*[ -/]*[@-~]', '')
}

function Quote-AiArgument([string]$Value) {
    if ($null -eq $Value) { return '""' }
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $escaped = $Value -replace '(\\*)"', '$1$1\"'
    return '"' + $escaped + '"'
}

# Runs a native command with a hard timeout. npm-installed CLIs on Windows are
# often .ps1/.cmd shims, so the launcher is chosen from the extension. Output is
# drained asynchronously to avoid a full pipe deadlocking the probe.
function Invoke-AiProbe([string]$Executable, [string[]]$Arguments, [int]$TimeoutMs = 15000) {
    if (-not $Executable) { throw 'probe executable is empty' }
    $extension = [System.IO.Path]::GetExtension($Executable).ToLowerInvariant()
    if ($extension -eq '.ps1') {
        $launcher = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $argumentLine = '-NoProfile -ExecutionPolicy Bypass -File ' + (Quote-AiArgument $Executable)
        foreach ($item in $Arguments) { $argumentLine += ' ' + (Quote-AiArgument $item) }
    } elseif ($extension -eq '.cmd' -or $extension -eq '.bat') {
        $launcher = Join-Path $env:SystemRoot 'System32\cmd.exe'
        $inner = '""' + $Executable + '"'
        foreach ($item in $Arguments) { $inner += ' ' + (Quote-AiArgument $item) }
        $inner += '"'
        $argumentLine = '/d /s /c ' + $inner
    } else {
        $launcher = $Executable
        $argumentLine = ($Arguments | ForEach-Object { Quote-AiArgument $_ }) -join ' '
    }

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $launcher
    $startInfo.Arguments = $argumentLine
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $startInfo.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) { return [pscustomobject]@{ ExitCode = -1; Output = ''; Error = 'process did not start'; TimedOut = $false } }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        try { $process.StandardInput.Close() } catch { }
        $exited = $process.WaitForExit($TimeoutMs)
        if (-not $exited) {
            try { $process.Kill() } catch { }
            try { [void]$process.WaitForExit(5000) } catch { }
            return [pscustomobject]@{
                ExitCode = -1
                Output = (Remove-AiAnsi ([string]$stdoutTask.Result)).Trim()
                Error = 'probe timed out after ' + $TimeoutMs + ' ms'
                TimedOut = $true
            }
        }
        $process.WaitForExit()
        $stdout = ''
        $stderr = ''
        try { $stdout = [string]$stdoutTask.Result } catch { }
        try { $stderr = [string]$stderrTask.Result } catch { }
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            Output = (Remove-AiAnsi $stdout).Trim()
            Error = (Remove-AiAnsi $stderr).Trim()
            TimedOut = $false
        }
    } finally {
        $process.Dispose()
    }
}

function Find-AiExecutable([string[]]$Candidates) {
    foreach ($candidate in $Candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) { return $candidate }
    }
    return ''
}

function Find-AiRegistryExecutable([string[]]$NamePatterns, [string[]]$RelativeCandidates) {
    $roots = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($root in $roots) {
        $entries = @(Get-ItemProperty -Path $root -ErrorAction SilentlyContinue)
        foreach ($entry in $entries) {
            $displayName = [string]$entry.DisplayName
            if (-not $displayName) { continue }
            $matched = $false
            foreach ($pattern in $NamePatterns) {
                if ($displayName -match $pattern) { $matched = $true; break }
            }
            if (-not $matched) { continue }
            $installLocation = [string]$entry.InstallLocation
            if (-not $installLocation) { continue }
            foreach ($relative in $RelativeCandidates) {
                $candidate = Join-Path $installLocation $relative
                if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
            }
        }
    }
    return ''
}

function Get-AiConfigText([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    try { return (Get-Content -Raw -LiteralPath $Path) } catch { return '' }
}

# ---- JSON/JSONC scanning ---------------------------------------------------
# The scanner walks the text while ignoring comments and string contents so a
# single member can be located or replaced without touching the rest of the
# file. This is what keeps user formatting, comments and key order intact.

function Skip-AiJsonTrivia([string]$Text, [int]$Index) {
    while ($Index -lt $Text.Length) {
        $ch = $Text[$Index]
        if ([char]::IsWhiteSpace($ch)) { $Index++; continue }
        if ($ch -eq '/' -and $Index + 1 -lt $Text.Length) {
            $next = $Text[$Index + 1]
            if ($next -eq '/') {
                $Index += 2
                while ($Index -lt $Text.Length -and $Text[$Index] -ne "`n") { $Index++ }
                continue
            }
            if ($next -eq '*') {
                $Index += 2
                while ($Index + 1 -lt $Text.Length -and -not ($Text[$Index] -eq '*' -and $Text[$Index + 1] -eq '/')) { $Index++ }
                $Index += 2
                continue
            }
        }
        break
    }
    return $Index
}

function Skip-AiJsonString([string]$Text, [int]$Index) {
    $Index++
    while ($Index -lt $Text.Length) {
        $ch = $Text[$Index]
        if ($ch -eq '\') { $Index += 2; continue }
        if ($ch -eq '"') { return $Index + 1 }
        $Index++
    }
    throw 'unterminated JSON string'
}

function Find-AiJsonDelimiter([string]$Text, [int]$OpenIndex, [char]$Open, [char]$Close) {
    $depth = 0
    $i = $OpenIndex
    while ($i -lt $Text.Length) {
        $i = Skip-AiJsonTrivia -Text $Text -Index $i
        if ($i -ge $Text.Length) { break }
        $ch = $Text[$i]
        if ($ch -eq '"') { $i = Skip-AiJsonString -Text $Text -Index $i; continue }
        if ($ch -eq $Open) { $depth++ }
        elseif ($ch -eq $Close) {
            $depth--
            if ($depth -eq 0) { return $i }
        }
        $i++
    }
    throw "unmatched $Open"
}

function Find-AiJsonProperty([string]$Text, [int]$ObjectOpenIndex, [string]$PropertyName) {
    $close = Find-AiJsonDelimiter -Text $Text -OpenIndex $ObjectOpenIndex -Open '{' -Close '}'
    $i = $ObjectOpenIndex + 1
    while ($i -lt $close) {
        $i = Skip-AiJsonTrivia -Text $Text -Index $i
        if ($i -ge $close) { break }
        if ($Text[$i] -ne '"') {
            $i++
            continue
        }
        $nameStart = $i
        $nameEnd = Skip-AiJsonString -Text $Text -Index $i
        $key = $Text.Substring($nameStart + 1, $nameEnd - $nameStart - 2)
        $i = Skip-AiJsonTrivia -Text $Text -Index $nameEnd
        if ($i -ge $close -or $Text[$i] -ne ':') { $i = $nameEnd; continue }
        $valueStart = Skip-AiJsonTrivia -Text $Text -Index ($i + 1)
        if ($valueStart -ge $close) { break }
        $ch = $Text[$valueStart]
        if ($ch -eq '{') {
            $valueEnd = (Find-AiJsonDelimiter -Text $Text -OpenIndex $valueStart -Open '{' -Close '}') + 1
        } elseif ($ch -eq '[') {
            $valueEnd = (Find-AiJsonDelimiter -Text $Text -OpenIndex $valueStart -Open '[' -Close ']') + 1
        } elseif ($ch -eq '"') {
            $valueEnd = Skip-AiJsonString -Text $Text -Index $valueStart
        } else {
            $valueEnd = $valueStart
            while ($valueEnd -lt $close -and ',}]/ ' -notcontains $Text[$valueEnd]) { $valueEnd++ }
        }
        if ($key -eq $PropertyName) {
            return @{
                NameStart = $nameStart
                NameEnd = $nameEnd
                ValueStart = $valueStart
                ValueEnd = $valueEnd
                ObjectOpen = $ObjectOpenIndex
                ObjectClose = $close
            }
        }
        $i = $valueEnd
    }
    return $null
}

function Get-AiJsonObjectOpen([string]$Text) {
    $i = Skip-AiJsonTrivia -Text $Text -Index 0
    while ($i -lt $Text.Length -and $Text[$i] -ne '{') { $i++ }
    if ($i -ge $Text.Length) { throw 'configuration has no JSON object' }
    return $i
}

function Format-AiJsonString([string]$Value) {
    $escaped = $Value.Replace('\', '\\').Replace('"', '\"').Replace("`r", '\r').Replace("`n", '\n').Replace("`t", '\t')
    return '"' + $escaped + '"'
}

function Get-AiLineIndent([string]$Text, [int]$Index) {
    $lineStart = $Text.LastIndexOf("`n", [Math]::Max(0, $Index - 1))
    $lineStart++
    $i = $lineStart
    $indent = ''
    while ($i -lt $Text.Length -and ($Text[$i] -eq ' ' -or $Text[$i] -eq "`t")) {
        $indent += $Text[$i]
        $i++
    }
    return $indent
}

function Test-AiJsoncText([string]$Text) {
    # Remove comments and trailing commas without disturbing string contents,
    # then validate the result with the platform JSON parser.
    $builder = New-Object System.Text.StringBuilder
    $i = 0
    $inString = $false
    while ($i -lt $Text.Length) {
        $ch = $Text[$i]
        if ($inString) {
            [void]$builder.Append($ch)
            if ($ch -eq '\' -and $i + 1 -lt $Text.Length) { [void]$builder.Append($Text[$i + 1]); $i += 2; continue }
            if ($ch -eq '"') { $inString = $false }
            $i++
            continue
        }
        if ($ch -eq '"') { $inString = $true; [void]$builder.Append($ch); $i++; continue }
        if ($ch -eq '/' -and $i + 1 -lt $Text.Length -and $Text[$i + 1] -eq '/') {
            $i += 2
            while ($i -lt $Text.Length -and $Text[$i] -ne "`n") { $i++ }
            continue
        }
        if ($ch -eq '/' -and $i + 1 -lt $Text.Length -and $Text[$i + 1] -eq '*') {
            $i += 2
            while ($i + 1 -lt $Text.Length -and -not ($Text[$i] -eq '*' -and $Text[$i + 1] -eq '/')) { $i++ }
            $i += 2
            continue
        }
        [void]$builder.Append($ch)
        $i++
    }
    $stripped = $builder.ToString()
    $cleanBuilder = New-Object System.Text.StringBuilder
    $inString = $false
    for ($j = 0; $j -lt $stripped.Length; $j++) {
        $ch = $stripped[$j]
        if ($inString) {
            [void]$cleanBuilder.Append($ch)
            if ($ch -eq '\' -and $j + 1 -lt $stripped.Length) { [void]$cleanBuilder.Append($stripped[$j + 1]); $j++; continue }
            if ($ch -eq '"') { $inString = $false }
            continue
        }
        if ($ch -eq '"') { $inString = $true; [void]$cleanBuilder.Append($ch); continue }
        if ($ch -eq ',') {
            $k = $j + 1
            while ($k -lt $stripped.Length -and [char]::IsWhiteSpace($stripped[$k])) { $k++ }
            if ($k -lt $stripped.Length -and ($stripped[$k] -eq '}' -or $stripped[$k] -eq ']')) { continue }
        }
        [void]$cleanBuilder.Append($ch)
    }
    $clean = $cleanBuilder.ToString()
    $null = $clean | ConvertFrom-Json
    return $clean
}

function Test-AiJsonObjectHasMembers([string]$Text, [int]$ObjectOpenIndex) {
    $i = Skip-AiJsonTrivia -Text $Text -Index ($ObjectOpenIndex + 1)
    if ($i -ge $Text.Length) { return $false }
    return ($Text[$i] -eq '"')
}

# Replaces the value of an existing member or inserts a new `"<Name>": <Value>`
# member into the object at ObjectOpenIndex. The inserted value text must already
# be indented relative to the object (see New-AiJsonEntryBlock).
function Set-AiJsonMember([string]$Text, [int]$ObjectOpenIndex, [string]$Name, [string]$ValueText) {
    $existing = Find-AiJsonProperty -Text $Text -ObjectOpenIndex $ObjectOpenIndex -PropertyName $Name
    if ($null -ne $existing) {
        return $Text.Substring(0, [int]$existing.ValueStart) + $ValueText + $Text.Substring([int]$existing.ValueEnd)
    }
    $close = Find-AiJsonDelimiter -Text $Text -OpenIndex $ObjectOpenIndex -Open '{' -Close '}'
    $objectIndent = Get-AiLineIndent -Text $Text -Index $ObjectOpenIndex
    $memberIndent = $objectIndent + '  '
    $member = "`r`n" + $memberIndent + (Format-AiJsonString $Name) + ': ' + $ValueText
    if (Test-AiJsonObjectHasMembers -Text $Text -ObjectOpenIndex $ObjectOpenIndex) {
        # Insert as the first member; the existing members keep their layout.
        return $Text.Substring(0, $ObjectOpenIndex + 1) + $member + ',' + $Text.Substring($ObjectOpenIndex + 1)
    }
    # Empty object (or comments only): insert before the closing brace. Comments
    # do not need a separator, so no trailing comma is introduced.
    return $Text.Substring(0, $close) + $member + "`r`n" + $objectIndent + $Text.Substring($close)
}

function Remove-AiJsonMember([string]$Text, $Member) {
    $nameStart = [int]$Member.NameStart
    $valueEnd = [int]$Member.ValueEnd
    $i = Skip-AiJsonTrivia -Text $Text -Index $valueEnd
    if ($i -lt $Text.Length -and $Text[$i] -eq ',') {
        $before = $Text.Substring(0, $nameStart).TrimEnd()
        if ($before.EndsWith(',')) { $before = $before.Substring(0, $before.Length - 1).TrimEnd() }
        return $before + $Text.Substring($i + 1)
    }
    $before = $Text.Substring(0, $nameStart).TrimEnd()
    if ($before.EndsWith(',')) { $before = $before.Substring(0, $before.Length - 1).TrimEnd() }
    return $before + $Text.Substring($valueEnd)
}

function New-AiJsonEntryBlock([string]$Kind, [string]$ZxPath, [string]$Workspace) {
    $exe = Format-AiJsonString $ZxPath
    $ws = Format-AiJsonString $Workspace
    $lines = New-Object System.Collections.Generic.List[string]
    [void]$lines.Add('{')
    if ($Kind -eq 'jsonc') {
        [void]$lines.Add('      "type": "local",')
        [void]$lines.Add('      "command": [')
        [void]$lines.Add("        $exe,")
        [void]$lines.Add('        "mcp",')
        [void]$lines.Add('        "--workspace",')
        [void]$lines.Add("        $ws")
        [void]$lines.Add('      ],')
        [void]$lines.Add("      `"cwd`": $ws,")
        [void]$lines.Add('      "enabled": true,')
        [void]$lines.Add('      "timeout": 120000')
    } elseif ($Kind -eq 'vscode') {
        [void]$lines.Add('      "type": "stdio",')
        [void]$lines.Add("      `"command`": $exe,")
        [void]$lines.Add('      "args": [')
        [void]$lines.Add('        "mcp",')
        [void]$lines.Add('        "--workspace",')
        [void]$lines.Add("        $ws")
        [void]$lines.Add('      ]')
    } else {
        [void]$lines.Add("      `"command`": $exe,")
        [void]$lines.Add('      "args": [')
        [void]$lines.Add('        "mcp",')
        [void]$lines.Add('        "--workspace",')
        [void]$lines.Add("        $ws")
        [void]$lines.Add('      ]')
    }
    [void]$lines.Add('    }')
    return ($lines -join "`r`n")
}

function Get-AiJsonContainerName([string]$Kind) {
    switch ($Kind) {
        'claude-json' { return 'mcpServers' }
        'jsonc' { return 'mcp' }
        'vscode' { return 'servers' }
        default { return 'mcpServers' }
    }
}

function Test-AiJsonServerOwned([string]$Text, [string]$ContainerName, [string]$ZxPath) {
    try {
        $rootOpen = Get-AiJsonObjectOpen -Text $Text
        $container = Find-AiJsonProperty -Text $Text -ObjectOpenIndex $rootOpen -PropertyName $ContainerName
        if ($null -eq $container) { return $false }
        $containerOpen = [int]$container.ValueStart
        if ($Text[$containerOpen] -ne '{') { return $false }
        $zx = Find-AiJsonProperty -Text $Text -ObjectOpenIndex $containerOpen -PropertyName 'zx'
        if ($null -eq $zx) { return $false }
        if (-not $ZxPath) { return $true }
        $entryText = $Text.Substring([int]$zx.ValueStart, [int]$zx.ValueEnd - [int]$zx.ValueStart)
        # JSON escapes every separator as \\; TOML/CLI text uses a single \.
        $normalized = $entryText.Replace('\\\\', '\').Replace('\\', '\').Replace('/', '\').ToLowerInvariant()
        $expected = $ZxPath.Replace('/', '\').ToLowerInvariant()
        return $normalized.Contains($expected)
    } catch {
        return $false
    }
}

function Test-AiConfigConnected([string]$Path, [string]$ZxPath, [string]$Kind) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    if ($Kind -eq 'manual') { return $true }
    $text = Get-AiConfigText $Path
    if ([string]::IsNullOrWhiteSpace($text)) { return $false }
    if ($Kind -eq 'toml') {
        if ($text -notmatch '(?m)^\s*\[mcp_servers\.zx\]') { return $false }
        if (-not $ZxPath) { return $true }
        $table = [regex]::Match($text, '(?ms)^\s*\[mcp_servers\.zx\]\s*.*?(?=^\s*\[|\z)')
        if (-not $table.Success) { return $false }
        return $table.Value.ToLowerInvariant().Contains($ZxPath.ToLowerInvariant())
    }
    return Test-AiJsonServerOwned -Text $text -ContainerName (Get-AiJsonContainerName $Kind) -ZxPath $ZxPath
}

# ---- detection -------------------------------------------------------------

function New-AiDetection {
    param(
        [string]$Id,
        [bool]$Detected,
        [bool]$Integrable,
        [string]$Detail,
        [string]$ConfigPath = '',
        [string]$Kind = '',
        [bool]$Connected = $false
    )
    return [ordered]@{
        id = $Id
        name = $Script:AiAppNames[$Id]
        detected = $Detected
        integrable = $Integrable
        detail = $Detail
        config = $ConfigPath
        kind = $Kind
        connected = $Connected
    }
}

function Get-ClaudeCodeDetection {
    $command = Get-AiCommandPath 'claude'
    $detail = 'Claude Code CLI not found'
    $detected = $false
    if ($command) {
        $probe = Invoke-AiProbe $command @('--version') 15000
        if (-not $probe.TimedOut -and $probe.ExitCode -eq 0 -and $probe.Output -match 'Claude Code') {
            $detected = $true
            $firstLine = ($probe.Output -split "`r?`n")[0]
            $detail = "Claude Code CLI found: $command ($firstLine)"
        } else {
            $detail = "Claude Code probe failed: $command"
        }
    }
    $configDir = Get-AiEnv 'CLAUDE_CONFIG_DIR' ''
    if ($configDir) {
        $config = Join-Path $configDir '.claude.json'
    } else {
        $config = Join-Path (Get-AiHome) '.claude.json'
    }
    $connected = $false
    if ($detected) { $connected = Test-AiConfigConnected -Path $config -ZxPath $Script:AiCurrentZxPath -Kind 'claude-json' }
    return New-AiDetection -Id 'claude-code' -Detected $detected -Integrable $detected -Detail $detail -ConfigPath $config -Kind 'claude-json' -Connected $connected
}

function Get-CodexDetection {
    $command = Get-AiCommandPath 'codex'
    $detail = 'Codex CLI not found'
    $detected = $false
    if ($command) {
        $probe = Invoke-AiProbe $command @('--version') 15000
        if (-not $probe.TimedOut -and $probe.ExitCode -eq 0 -and $probe.Output -match 'codex-cli') {
            $detected = $true
            $firstLine = ($probe.Output -split "`r?`n")[0]
            $detail = "Codex CLI found: $command ($firstLine)"
        } else {
            $detail = "Codex probe failed: $command"
        }
    }
    $codexHome = Get-AiEnv 'CODEX_HOME' (Join-Path (Get-AiHome) '.codex')
    $config = Join-Path $codexHome 'config.toml'
    $connected = $false
    if ($detected) { $connected = Test-AiConfigConnected -Path $config -ZxPath $Script:AiCurrentZxPath -Kind 'toml' }
    return New-AiDetection -Id 'codex' -Detected $detected -Integrable $detected -Detail $detail -ConfigPath $config -Kind 'toml' -Connected $connected
}

function Get-OpenCodeDetection {
    $command = Get-AiCommandPath 'opencode'
    $detail = 'OpenCode CLI not found'
    $detected = $false
    if ($command) {
        $probe = Invoke-AiProbe $command @('--version') 15000
        if (-not $probe.TimedOut -and $probe.ExitCode -eq 0) {
            $detected = $true
            $firstLine = ($probe.Output -split "`r?`n")[0]
            $detail = "OpenCode CLI found: $command ($firstLine)"
        } else {
            $detail = "OpenCode probe failed: $command"
        }
    }
    $candidates = @(
        (Join-Path (Get-AiHome) '.config\opencode\opencode.jsonc'),
        (Join-Path (Get-AiHome) '.config\opencode\opencode.json'),
        (Join-Path (Get-AiLocalAppData) 'opencode\opencode.jsonc'),
        (Join-Path (Get-AiLocalAppData) 'opencode\opencode.json')
    )
    $config = ''
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $config = $candidate; break }
    }
    if (-not $config) { $config = $candidates[0] }
    $connected = $false
    if ($detected) { $connected = Test-AiConfigConnected -Path $config -ZxPath $Script:AiCurrentZxPath -Kind 'jsonc' }
    return New-AiDetection -Id 'opencode' -Detected $detected -Integrable $detected -Detail $detail -ConfigPath $config -Kind 'jsonc' -Connected $connected
}

function Get-ClaudeDesktopDetection {
    $programFiles = Get-AiEnv 'ProgramFiles' $env:ProgramFiles
    $programFilesX86 = Get-AiEnv 'ProgramFiles(x86)' ${env:ProgramFiles(x86)}
    $candidates = @(
        (Join-Path (Get-AiLocalAppData) 'AnthropicClaude\claude.exe'),
        (Join-Path (Get-AiLocalAppData) 'Programs\Claude\Claude.exe'),
        (Join-Path $programFiles 'Claude\Claude.exe'),
        (Join-Path $programFilesX86 'Claude\Claude.exe')
    )
    $exe = Find-AiExecutable $candidates
    if (-not $exe) {
        $exe = Find-AiRegistryExecutable @('^Claude(\s|$)', 'Claude Desktop') @('claude.exe', 'Claude.exe')
    }
    $detected = [bool]$exe
    $detail = if ($detected) { "Claude Desktop found: $exe" } else { 'Claude Desktop not found' }
    $config = Join-Path (Get-AiAppData) 'Claude\claude_desktop_config.json'
    $connected = $false
    if ($detected) { $connected = Test-AiConfigConnected -Path $config -ZxPath $Script:AiCurrentZxPath -Kind 'json' }
    return New-AiDetection -Id 'claude-desktop' -Detected $detected -Integrable $detected -Detail $detail -ConfigPath $config -Kind 'json' -Connected $connected
}

function Get-CursorDetection {
    $programFiles = Get-AiEnv 'ProgramFiles' $env:ProgramFiles
    $candidates = @(
        (Join-Path (Get-AiLocalAppData) 'Programs\Cursor\Cursor.exe'),
        (Join-Path (Get-AiLocalAppData) 'Cursor\Cursor.exe'),
        (Join-Path $programFiles 'Cursor\Cursor.exe')
    )
    $exe = Find-AiExecutable $candidates
    if (-not $exe) { $exe = Find-AiRegistryExecutable @('^Cursor(\s|$)') @('Cursor.exe') }
    $detected = [bool]$exe
    $detail = if ($detected) { "Cursor found: $exe" } else { 'Cursor not found' }
    $config = Join-Path (Get-AiHome) '.cursor\mcp.json'
    $connected = $false
    if ($detected) { $connected = Test-AiConfigConnected -Path $config -ZxPath $Script:AiCurrentZxPath -Kind 'json' }
    return New-AiDetection -Id 'cursor' -Detected $detected -Integrable $detected -Detail $detail -ConfigPath $config -Kind 'json' -Connected $connected
}

function Get-VsCodeDetection {
    $programFiles = Get-AiEnv 'ProgramFiles' $env:ProgramFiles
    $candidates = @(
        (Join-Path (Get-AiLocalAppData) 'Programs\Microsoft VS Code\Code.exe'),
        (Join-Path $programFiles 'Microsoft VS Code\Code.exe')
    )
    $exe = Find-AiExecutable $candidates
    $copilot = $false
    $detail = if ($exe) { "VS Code found: $exe" } else { 'Visual Studio Code not found' }
    if ($exe) {
        $probe = Invoke-AiProbe $exe @('--list-extensions') 20000
        if (-not $probe.TimedOut -and $probe.ExitCode -eq 0) {
            if ($probe.Output -match '(?im)^\s*github\.copilot(-chat)?\s*$') {
                $copilot = $true
                $detail = "$detail; GitHub Copilot extension detected"
            } else {
                $detail = "$detail; GitHub Copilot extension not installed"
            }
        } else {
            $detail = "$detail; Copilot extension check failed"
        }
    }
    $config = Join-Path (Get-AiAppData) 'Code\User\mcp.json'
    $integrable = $exe -and $copilot
    $connected = $false
    if ($exe) { $connected = Test-AiConfigConnected -Path $config -ZxPath $Script:AiCurrentZxPath -Kind 'vscode' }
    return New-AiDetection -Id 'vscode' -Detected ([bool]$exe) -Integrable ([bool]$integrable) -Detail $detail -ConfigPath $config -Kind 'vscode' -Connected $connected
}

function Get-OtherDetection {
    return New-AiDetection -Id 'other' -Detected $false -Integrable $true -Detail 'Generic MCP setup. Setup writes a copyable snippet; you add it to the application manually.' -ConfigPath '' -Kind 'manual' -Connected $false
}

function Get-AiDiscovery([string]$ZxPath) {
    $Script:AiCurrentZxPath = $ZxPath
    $items = [ordered]@{}
    foreach ($id in $Script:AiAppOrder) {
        try {
            switch ($id) {
                'claude-code' { $items[$id] = Get-ClaudeCodeDetection }
                'codex' { $items[$id] = Get-CodexDetection }
                'opencode' { $items[$id] = Get-OpenCodeDetection }
                'claude-desktop' { $items[$id] = Get-ClaudeDesktopDetection }
                'cursor' { $items[$id] = Get-CursorDetection }
                'vscode' { $items[$id] = Get-VsCodeDetection }
                'other' { $items[$id] = Get-OtherDetection }
            }
        } catch {
            Write-AiLog "detection failed for ${id}: $($_.Exception.Message)" 'WARN'
            $items[$id] = New-AiDetection -Id $id -Detected $false -Integrable ($id -eq 'other') -Detail "Detection failed: $($_.Exception.Message)" -ConfigPath '' -Kind ''
        }
        $items[$id].name = $Script:AiAppNames[$id]
        if ($items[$id].detected -and $items[$id].config -and $ZxPath) {
            $items[$id].connected = Test-AiConfigConnected -Path $items[$id].config -ZxPath $ZxPath -Kind $items[$id].kind
        }
        Write-AiLog ("discovery {0}: detected={1} integrable={2} connected={3} :: {4}" -f $id, $items[$id].detected, $items[$id].integrable, $items[$id].connected, $items[$id].detail)
    }
    return $items
}

function Write-AiIni([string]$Path, [System.Collections.IDictionary]$Sections, [string[]]$Keys) {
    if (-not $Path) { throw 'result/discovery path is required' }
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($section in $Sections.Keys) {
        [void]$lines.Add("[$section]")
        $entry = $Sections[$section]
        foreach ($key in $Keys) {
            if ($entry.Contains($key)) {
                $value = [string]$entry[$key]
                $value = $value.Replace("`r", ' ').Replace("`n", ' ')
                [void]$lines.Add("$key=$value")
            }
        }
        [void]$lines.Add('')
    }
    # UTF-8 with BOM: Setup reads the hand-off file with LoadStringsFromFile,
    # which decodes UTF-8, so non-ASCII user paths survive the process boundary.
    $encoding = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllLines($Path, $lines, $encoding)
}

function Write-AiDiscovery([string]$Path, [System.Collections.IDictionary]$Items) {
    $sections = [ordered]@{}
    foreach ($id in $Script:AiAppOrder) {
        $item = $Items[$id]
        $sections["app:$id"] = [ordered]@{
            name = $item.name
            detected = $(if ($item.detected) { '1' } else { '0' })
            integrable = $(if ($item.integrable) { '1' } else { '0' })
            connected = $(if ($item.connected) { '1' } else { '0' })
            detail = $item.detail
            config = $item.config
            kind = $item.kind
        }
    }
    Write-AiIni -Path $Path -Sections $sections -Keys @('name', 'detected', 'integrable', 'connected', 'detail', 'config', 'kind')
}

# ---- backups ---------------------------------------------------------------

function Backup-AiConfig([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backup = "$Path.zx-setup-backup-$stamp"
    $counter = 1
    while (Test-Path -LiteralPath $backup) {
        $backup = "$Path.zx-setup-backup-$stamp-$counter"
        $counter++
    }
    Copy-Item -LiteralPath $Path -Destination $backup -Force
    return $backup
}

function Restore-AiConfig([string]$Path, [string]$Backup) {
    if ($Backup -and (Test-Path -LiteralPath $Backup -PathType Leaf)) {
        Copy-Item -LiteralPath $Backup -Destination $Path -Force
    }
}

function Remove-AiBackupIfUnchanged([string]$Path, [string]$Backup) {
    if (-not $Backup -or -not (Test-Path -LiteralPath $Backup -PathType Leaf)) { return }
    try {
        if ((Test-Path -LiteralPath $Path -PathType Leaf) -and
            ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq (Get-FileHash -LiteralPath $Backup -Algorithm SHA256).Hash)) {
            Remove-Item -LiteralPath $Backup -Force
        }
    } catch { }
}

# ---- JSON merge/removal ----------------------------------------------------

function Merge-AiJsonConfig([string]$Path, [string]$Kind, [string]$ZxPath, [string]$Workspace) {
    $existed = Test-Path -LiteralPath $Path -PathType Leaf
    $backup = ''
    if ($existed) {
        $backup = Backup-AiConfig $Path
    } else {
        $parent = Split-Path -Parent $Path
        if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    }
    try {
        $text = ''
        if ($existed) {
            $text = Get-Content -Raw -LiteralPath $Path
            if ([string]::IsNullOrWhiteSpace($text)) { $text = '{}' }
        } else {
            $text = "{}`r`n"
        }
        $text = $text.TrimStart([char]0xFEFF)
        $rootOpen = Get-AiJsonObjectOpen -Text $text
        $containerName = Get-AiJsonContainerName $Kind
        $entry = New-AiJsonEntryBlock -Kind $Kind -ZxPath $ZxPath -Workspace $Workspace
        $container = Find-AiJsonProperty -Text $text -ObjectOpenIndex $rootOpen -PropertyName $containerName
        if ($null -eq $container) {
            $containerText = "{" + "`r`n" + '    "zx": ' + $entry + "`r`n" + '  }'
            $text = Set-AiJsonMember -Text $text -ObjectOpenIndex $rootOpen -Name $containerName -ValueText $containerText
        } else {
            if ($text[[int]$container.ValueStart] -ne '{') { throw "$containerName is not a JSON object" }
            $text = Set-AiJsonMember -Text $text -ObjectOpenIndex ([int]$container.ValueStart) -Name 'zx' -ValueText $entry
        }
        $null = Test-AiJsoncText -Text $text
        [System.IO.File]::WriteAllText($Path, $text, (New-Object System.Text.UTF8Encoding($false)))
        if (-not (Test-AiConfigConnected -Path $Path -ZxPath $ZxPath -Kind $Kind)) {
            throw 'configuration verification failed: the zx server entry was not readable after the write'
        }
        Write-AiLog "merged $Kind entry into $Path (backup: $backup)"
        return $backup
    } catch {
        if ($existed) {
            Restore-AiConfig $Path $backup
        } else {
            Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Remove-AiJsonConfig([string]$Path, [string]$Kind, [string]$ZxPath) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $text = Get-Content -Raw -LiteralPath $Path
    if ([string]::IsNullOrWhiteSpace($text)) { return }
    $text = $text.TrimStart([char]0xFEFF)
    $rootOpen = Get-AiJsonObjectOpen -Text $text
    $containerName = Get-AiJsonContainerName $Kind
    $container = Find-AiJsonProperty -Text $text -ObjectOpenIndex $rootOpen -PropertyName $containerName
    if ($null -eq $container) { return }
    $containerOpen = [int]$container.ValueStart
    if ($text[$containerOpen] -ne '{') { return }
    $zx = Find-AiJsonProperty -Text $text -ObjectOpenIndex $containerOpen -PropertyName 'zx'
    if ($null -eq $zx) { return }
    $entryText = $text.Substring([int]$zx.ValueStart, [int]$zx.ValueEnd - [int]$zx.ValueStart)
    $normalizedEntry = $entryText.Replace('\\\\', '\').Replace('\\', '\').Replace('/', '\').ToLowerInvariant()
    $expectedEntry = $ZxPath.Replace('/', '\').ToLowerInvariant()
    if ($ZxPath -and -not $normalizedEntry.Contains($expectedEntry)) { return }
    $backup = Backup-AiConfig $Path
    try {
        $updated = Remove-AiJsonMember -Text $text -Member $zx
        $null = Test-AiJsoncText -Text $updated
        [System.IO.File]::WriteAllText($Path, $updated, (New-Object System.Text.UTF8Encoding($false)))
        Write-AiLog "removed zx entry from $Path (backup: $backup)"
    } catch {
        Restore-AiConfig $Path $backup
        throw
    }
}

# ---- OpenCode (JSONC) ------------------------------------------------------

function New-AiTomlString([string]$Value) {
    if ($Value.Contains("'")) {
        return '"' + $Value.Replace('\', '\\').Replace('"', '\"') + '"'
    }
    return "'" + $Value + "'"
}

function Merge-AiCodexToml([string]$Path, [string]$ZxPath, [string]$Workspace) {
    $existed = Test-Path -LiteralPath $Path -PathType Leaf
    $backup = ''
    if ($existed) { $backup = Backup-AiConfig $Path }
    try {
        $text = ''
        if ($existed) { $text = Get-Content -Raw -LiteralPath $Path }
        $exe = New-AiTomlString $ZxPath
        $ws = New-AiTomlString $Workspace
        $block = "[mcp_servers.zx]`r`ncommand = $exe`r`nargs = [""mcp"", ""--workspace"", $ws]`r`ncwd = $ws`r`n"
        # Drop any previous zx table, then append one canonical table at the end
        # of the file. This keeps the merge byte-for-byte idempotent while every
        # other table, comment and key stays untouched.
        $pattern = '(?ms)^\[mcp_servers\.zx\][^\r\n]*\r?\n.*?(?=^\[|\z)'
        $text = [regex]::Replace($text, $pattern, '', 1)
        $text = $text.TrimEnd()
        if ($text.Length -gt 0) {
            $text = $text + "`r`n`r`n" + $block
        } else {
            $text = $block
        }
        $parent = Split-Path -Parent $Path
        if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
        [System.IO.File]::WriteAllText($Path, $text, (New-Object System.Text.UTF8Encoding($false)))
        $verify = Get-Content -Raw -LiteralPath $Path
        $tables = ([regex]::Matches($verify, '(?m)^\s*\[mcp_servers\.zx\]')).Count
        if ($tables -ne 1) { throw "Codex configuration verification failed: expected one zx table, found $tables" }
        if (-not $verify.Contains($ZxPath)) { throw 'Codex configuration verification failed: zx command missing' }
        Write-AiLog "merged Codex TOML entry into $Path (backup: $backup)"
        return $backup
    } catch {
        if ($existed) {
            Restore-AiConfig $Path $backup
        } else {
            Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Remove-AiCodexToml([string]$Path, [string]$ZxPath) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $text = Get-Content -Raw -LiteralPath $Path
    $pattern = '(?ms)^\[mcp_servers\.zx\][^\r\n]*\r?\n.*?(?=^\[|\z)'
    $match = [regex]::Match($text, $pattern)
    if (-not $match.Success) { return }
    if ($ZxPath -and -not $match.Value.Contains($ZxPath)) { return }
    $backup = Backup-AiConfig $Path
    try {
        $updated = [regex]::Replace($text, $pattern, '', 1).TrimEnd() + "`r`n"
        [System.IO.File]::WriteAllText($Path, $updated, (New-Object System.Text.UTF8Encoding($false)))
        Write-AiLog "removed zx table from $Path (backup: $backup)"
    } catch {
        Restore-AiConfig $Path $backup
        throw
    }
}

# ---- OpenCode configuration (kept here so it can be unit tested) -----------

function Update-OpenCodeConfig([string]$Path, [string]$ExecutablePath, [string]$Workspace = '.') {
    return Merge-AiJsonConfig -Path $Path -Kind 'jsonc' -ZxPath $ExecutablePath -Workspace $Workspace
}

function Remove-OpenCodeConfig([string]$Path, [string]$ExecutablePath) {
    Remove-AiJsonConfig -Path $Path -Kind 'jsonc' -ZxPath $ExecutablePath
}

# ---- ZX engine endpoint verification --------------------------------------

function Get-AiProbeWorkspace([string]$ZxPath) {
    $probe = Join-Path (Join-Path (Get-AiLocalAppData) 'ZX') 'integrations\mcp-probe'
    if (-not (Test-Path -LiteralPath $probe)) { New-Item -ItemType Directory -Force -Path $probe | Out-Null }
    if (-not (Test-Path -LiteralPath (Join-Path $probe '.zx') -PathType Container)) {
        $init = Invoke-AiProbe $ZxPath @('init', $probe) 20000
        if ($init.ExitCode -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $probe '.zx') -PathType Container)) {
            Write-AiLog "probe workspace initialization failed: $($init.Output) $($init.Error)" 'WARN'
            return ''
        }
    }
    return $probe
}

function Initialize-AiWorkspace([string]$ZxPath, [string]$Workspace) {
    if (-not $Workspace -or $Workspace -eq '.') { return $true }
    if (-not (Test-Path -LiteralPath $Workspace -PathType Container)) { return $false }
    if (Test-Path -LiteralPath (Join-Path $Workspace '.zx') -PathType Container) { return $true }
    $init = Invoke-AiProbe $ZxPath @('init', $Workspace) 30000
    if ($init.ExitCode -ne 0) {
        Write-AiLog "workspace initialization failed for $Workspace : $($init.Output) $($init.Error)" 'WARN'
        return $false
    }
    return (Test-Path -LiteralPath (Join-Path $Workspace '.zx') -PathType Container)
}

function Invoke-AiProbeWithInput([string]$Executable, [string[]]$Arguments, [string]$InputText, [int]$TimeoutMs = 20000) {
    if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) { throw "executable not found: $Executable" }
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $Executable
    $startInfo.Arguments = ($Arguments | ForEach-Object { Quote-AiArgument $_ }) -join ' '
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $startInfo.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) { return [pscustomobject]@{ ExitCode = -1; Output = ''; Error = 'process did not start'; TimedOut = $false } }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $process.StandardInput.WriteLine($InputText)
        try { $process.StandardInput.Close() } catch { }
        $exited = $process.WaitForExit($TimeoutMs)
        if (-not $exited) {
            try { $process.Kill() } catch { }
            try { [void]$process.WaitForExit(5000) } catch { }
            return [pscustomobject]@{ ExitCode = -1; Output = ''; Error = 'probe timed out after ' + $TimeoutMs + ' ms'; TimedOut = $true }
        }
        $process.WaitForExit()
        $stdout = ''
        $stderr = ''
        try { $stdout = [string]$stdoutTask.Result } catch { }
        try { $stderr = [string]$stderrTask.Result } catch { }
        return [pscustomobject]@{ ExitCode = $process.ExitCode; Output = (Remove-AiAnsi $stdout).Trim(); Error = (Remove-AiAnsi $stderr).Trim(); TimedOut = $false }
    } finally {
        try { $process.StandardInput.Close() } catch { }
        if (-not $process.HasExited) { try { $process.Kill() } catch { } }
        try { $process.Dispose() } catch { }
    }
}

# Proves that the installed executable can actually answer a request for the
# chosen workspace. `zx stdio` is the existing one-request transport (the same
# engine behind `zx mcp`), so no second protocol stack is introduced here.
function Test-ZxStdioEndpoint([string]$ZxPath, [string]$Workspace, [int]$TimeoutMs = 25000) {
    if (-not (Test-Path -LiteralPath $ZxPath -PathType Leaf)) {
        return [pscustomobject]@{ Ok = $false; Detail = "ZX executable not found: $ZxPath" }
    }
    try {
        $probe = Invoke-AiProbeWithInput -Executable $ZxPath -Arguments @('stdio', '--workspace', $Workspace) -InputText '{"op":"project"}' -TimeoutMs $TimeoutMs
        if ($probe.TimedOut) { throw "the ZX engine did not answer within $TimeoutMs ms" }
        if ($probe.ExitCode -ne 0) { throw "zx stdio exited with code $($probe.ExitCode): $($probe.Error)" }
        if ($probe.Output -notmatch '"ok"\s*:\s*true') { throw 'zx stdio did not return the compact ok payload' }
        Write-AiLog "ZX engine endpoint verified at $ZxPath for workspace $Workspace"
        return [pscustomobject]@{ Ok = $true; Detail = "The ZX engine answered a project request for the workspace: $Workspace" }
    } catch {
        Write-AiLog "ZX engine endpoint probe failed: $($_.Exception.Message)" 'WARN'
        return [pscustomobject]@{ Ok = $false; Detail = $_.Exception.Message }
    }
}
# ---- state -----------------------------------------------------------------

function Get-AiStatePath([string]$StatePath) {
    if ($StatePath) { return $StatePath }
    return Join-Path (Join-Path (Get-AiLocalAppData) 'ZX') 'setup-integrations.json'
}

function Read-AiState([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [pscustomobject]@{ schema = 1; apps = [pscustomobject]@{} }
    }
    try {
        $state = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
        if ($null -eq $state -or $state.PSObject.Properties.Name -notcontains 'apps') { throw 'invalid state' }
        return $state
    } catch {
        $backup = "$Path.zx-setup-backup-" + (Get-Date -Format 'yyyyMMdd-HHmmss')
        Copy-Item -LiteralPath $Path -Destination $backup -Force
        return [pscustomobject]@{ schema = 1; apps = [pscustomobject]@{} }
    }
}

function Save-AiState([string]$Path, $State) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    $State | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $Path -Encoding utf8
}

function Set-AiStateEntry($State, [string]$Id, [string]$Config, [string]$Backup, [string]$Kind, [string]$Status) {
    $entry = [pscustomobject]@{
        config = $Config
        backup = $Backup
        kind = $Kind
        status = $Status
        linked_utc = (Get-Date).ToUniversalTime().ToString('o')
    }
    if ($State.apps.PSObject.Properties.Name -contains $Id) {
        $State.apps.$Id = $entry
    } else {
        Add-Member -InputObject $State.apps -NotePropertyName $Id -NotePropertyValue $entry
    }
}

# ---- results ---------------------------------------------------------------

function New-AiResult([string]$Status, [string]$Message, [string]$Backup = '', [string]$Config = '', [string]$Evidence = '') {
    return [ordered]@{ status = $Status; message = $Message; backup = $Backup; config = $Config; evidence = $Evidence }
}

function Get-AiWorkspace([string]$Workspace) {
    if ([string]::IsNullOrWhiteSpace($Workspace)) { return '.' }
    $value = $Workspace.Trim()
    if ($value -eq '.') { return '.' }
    if (-not [System.IO.Path]::IsPathRooted($value)) { return '' }
    return [System.IO.Path]::GetFullPath($value).TrimEnd('\')
}

# ---- per-application installers -------------------------------------------

function Install-AiClaudeCode([string]$ZxPath, [string]$Workspace, $Detection) {
    $command = Get-AiCommandPath 'claude'
    if (-not $command) { return New-AiResult 'failed' 'Claude Code CLI was not found at install time' }
    $config = [string]$Detection.config
    $backup = Backup-AiConfig $config
    try {
        $existing = Invoke-AiProbe $command @('mcp', 'get', 'zx') 20000
        $hasEntry = ($existing.ExitCode -eq 0 -and $existing.Output -match 'zx:')
        if ($hasEntry) {
            $owned = $existing.Output.Replace('\\\\', '\').ToLowerInvariant().Contains($ZxPath.ToLowerInvariant())
            if (-not $owned) {
                return New-AiResult 'failed' 'An existing zx MCP entry points to a different executable; it was left unchanged' $backup $config
            }
            $removed = Invoke-AiProbe $command @('mcp', 'remove', 'zx', '-s', 'user') 20000
            if ($removed.ExitCode -ne 0) { throw "claude mcp remove failed: $($removed.Output) $($removed.Error)" }
        }
        $add = Invoke-AiProbe $command @('mcp', 'add', '--transport', 'stdio', '--scope', 'user', 'zx', '--', $ZxPath, 'mcp', '--workspace', $Workspace) 30000
        if ($add.ExitCode -ne 0) { throw "claude mcp add failed: $($add.Output) $($add.Error)" }
        $verify = Invoke-AiProbe $command @('mcp', 'get', 'zx') 20000
        if ($verify.ExitCode -ne 0 -or $verify.Output -notmatch 'zx:') { throw 'Claude Code did not list the zx entry after configuration' }
        if ($verify.Output -match '(?i)connected') {
            return New-AiResult 'success' 'Claude Code reports the ZX MCP server as Connected' $backup $config 'claude-mcp-get: Connected'
        }
        return New-AiResult 'needs-action' 'Claude Code stored the ZX entry but did not report it as Connected yet; open a new Claude Code session and run /mcp' $backup $config 'claude-mcp-get: entry present'
    } catch {
        Restore-AiConfig $config $backup
        return New-AiResult 'failed' $_.Exception.Message $backup $config
    }
}

function Install-AiCodex([string]$ZxPath, [string]$Workspace, $Detection) {
    $config = [string]$Detection.config
    $backup = ''
    try {
        $backup = Merge-AiCodexToml -Path $config -ZxPath $ZxPath -Workspace $Workspace
        $command = Get-AiCommandPath 'codex'
        if ($command) {
            $list = Invoke-AiProbe $command @('mcp', 'list') 25000
            if (-not $list.TimedOut -and $list.Output -match '(?m)^\s*zx\s') {
                return New-AiResult 'needs-action' 'Codex configuration contains the ZX server; restart Codex and run /mcp to load it' $backup $config 'codex mcp list: zx present'
            }
        }
        return New-AiResult 'needs-action' 'Codex configuration was written and read back; restart Codex and run /mcp to load it' $backup $config 'file read-back'
    } catch {
        return New-AiResult 'failed' $_.Exception.Message $backup $config
    }
}

function Install-AiOpenCode([string]$ZxPath, [string]$Workspace, $Detection) {
    $config = [string]$Detection.config
    try {
        $backup = Update-OpenCodeConfig -Path $config -ExecutablePath $ZxPath -Workspace $Workspace
        $command = Get-AiCommandPath 'opencode'
        if ($command) {
            $list = Invoke-AiProbe $command @('mcp', 'list') 30000
            if (-not $list.TimedOut -and $list.Output -match '(?im)^\s*[•\-]?\s*[✓√]\s*zx\s+connected') {
                return New-AiResult 'success' 'OpenCode reports the ZX MCP server as connected' $backup $config 'opencode mcp list: zx connected'
            }
            return New-AiResult 'needs-action' 'OpenCode configuration was written and validated; restart OpenCode and open its MCP list to confirm' $backup $config 'file read-back'
        }
        return New-AiResult 'needs-action' 'OpenCode configuration was written and validated; restart OpenCode to load the ZX server' $backup $config 'file read-back'
    } catch {
        return New-AiResult 'failed' $_.Exception.Message '' $config
    }
}

function Install-AiJsonClient([string]$ZxPath, [string]$Workspace, $Detection, [string]$Kind, [string]$Label) {
    $config = [string]$Detection.config
    try {
        $backup = Merge-AiJsonConfig -Path $config -Kind $Kind -ZxPath $ZxPath -Workspace $Workspace
        return New-AiResult 'needs-action' "$Label configuration was written and read back; restart the application and inspect its MCP tools" $backup $config 'file read-back'
    } catch {
        return New-AiResult 'failed' $_.Exception.Message '' $config
    }
}

function Install-AiManual([string]$ZxPath, [string]$Workspace, $Detection) {
    $directory = Join-Path (Join-Path (Get-AiLocalAppData) 'ZX') 'integrations'
    if (-not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Force -Path $directory | Out-Null }
    $path = Join-Path $directory 'other-mcp-server.json'
    $entry = [ordered]@{
        mcpServers = [ordered]@{
            zx = [ordered]@{
                command = $ZxPath
                args = @('mcp', '--workspace', $Workspace)
            }
        }
    }
    $entry | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $path -Encoding utf8
    $readBack = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json
    if (-not $readBack.mcpServers.zx.command -or $readBack.mcpServers.zx.command -ne $ZxPath) {
        return New-AiResult 'failed' 'The generic MCP snippet could not be verified after writing' '' $path
    }
    return New-AiResult 'needs-action' "Generic MCP snippet written to $path; add it to the other application's MCP configuration manually" '' $path 'snippet read-back'
}

function Install-AiOne([string]$Id, [string]$ZxPath, [string]$Workspace, $Detection) {
    switch ($Id) {
        'claude-code' { return Install-AiClaudeCode $ZxPath $Workspace $Detection }
        'codex' { return Install-AiCodex $ZxPath $Workspace $Detection }
        'opencode' { return Install-AiOpenCode $ZxPath $Workspace $Detection }
        'claude-desktop' { return Install-AiJsonClient $ZxPath $Workspace $Detection 'json' 'Claude Desktop' }
        'cursor' { return Install-AiJsonClient $ZxPath $Workspace $Detection 'json' 'Cursor' }
        'vscode' { return Install-AiJsonClient $ZxPath $Workspace $Detection 'vscode' 'Visual Studio Code' }
        'other' { return Install-AiManual $ZxPath $Workspace $Detection }
        default { return New-AiResult 'failed' "Unsupported application id: $Id" }
    }
}

function Invoke-AiInstall([string]$Apps, [string]$ZxPath, [string]$Workspace, [string]$ResultPath, [string]$StatePath) {
    if (-not $ResultPath) { throw 'apps-install requires ResultPath' }
    $workspaceValue = Get-AiWorkspace $Workspace
    if (-not $workspaceValue) { throw "the project workspace must be an absolute path: $Workspace" }
    $selected = @()
    if ($Apps) { $selected = $Apps.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } }
    Write-AiLog "apps-install selected: $($selected -join ', '); workspace: $workspaceValue; zx: $ZxPath"

    $workspaceReady = $true
    if ($workspaceValue -ne '.') {
        $workspaceReady = Initialize-AiWorkspace -ZxPath $ZxPath -Workspace $workspaceValue
        if (-not $workspaceReady) {
            Write-AiLog "workspace is not usable: $workspaceValue" 'WARN'
        }
    }

    $endpoint = $null
    if ($workspaceReady) {
        # "." means "the application's project folder"; the helper cannot know
        # that folder, so the binary is proven against the product's own
        # initialised probe workspace instead.
        $probeWorkspace = $workspaceValue
        if ($workspaceValue -eq '.') {
            $probeWorkspace = Get-AiProbeWorkspace $ZxPath
            if (-not $probeWorkspace) {
                $endpoint = [pscustomobject]@{ Ok = $false; Detail = 'the product MCP probe workspace could not be initialised' }
            }
        }
        if ($null -eq $endpoint) {
            $endpoint = Test-ZxStdioEndpoint -ZxPath $ZxPath -Workspace $probeWorkspace
        }
        if (-not $endpoint.Ok -and $workspaceValue -ne '.' -and $endpoint.Ok -eq $false) {
            # Distinguish a broken binary from a workspace-specific failure by
            # probing the product's own initialised workspace.
            $probe = Get-AiProbeWorkspace $ZxPath
            if ($probe) {
                $binaryProbe = Test-ZxStdioEndpoint -ZxPath $ZxPath -Workspace $probe
                if ($binaryProbe.Ok) {
                    $endpoint = [pscustomobject]@{ Ok = $false; Detail = "the selected workspace did not answer the ZX engine: $($endpoint.Detail)" }
                } else {
                    $endpoint = $binaryProbe
                }
            }
        }
    } else {
        $endpoint = [pscustomobject]@{ Ok = $false; Detail = "the workspace could not be initialised: $workspaceValue" }
    }
    if (-not $endpoint.Ok) {
        Write-AiLog "ZX engine endpoint verification failed: $($endpoint.Detail)" 'WARN'
    }

    $discovery = Get-AiDiscovery $ZxPath
    $results = [ordered]@{}
    $state = Read-AiState (Get-AiStatePath $StatePath)
    foreach ($id in $Script:AiAppOrder) {
        if ($selected -notcontains $id) { continue }
        $detection = $discovery[$id]
        if ($id -ne 'other' -and -not $detection.detected) {
            $results["app:$id"] = New-AiResult 'failed' "$($detection.name) was not detected; no configuration was modified"
            continue
        }
        if ($id -ne 'other' -and -not $detection.integrable) {
            $results["app:$id"] = New-AiResult 'failed' "$($detection.detail); no configuration was modified"
            continue
        }
        if (-not $endpoint.Ok -and $id -ne 'other') {
            $results["app:$id"] = New-AiResult 'failed' "The ZX engine endpoint could not be verified ($($endpoint.Detail)); no configuration was modified"
            continue
        }
        if (-not $workspaceReady) {
            $results["app:$id"] = New-AiResult 'failed' "The workspace could not be initialised for ZX: $workspaceValue"
            continue
        }
        try {
            $result = Install-AiOne $id $ZxPath $workspaceValue $detection
        } catch {
            $result = New-AiResult 'failed' $_.Exception.Message
        }
        if ($endpoint.Ok -and $id -ne 'other' -and $result.status -ne 'failed') {
            $result.message = $result.message + ' ZX engine endpoint probe: passed.'
        }
        $results["app:$id"] = $result
        Write-AiLog ("result {0}: {1} :: {2}" -f $id, $result.status, $result.message)
        if ($result.status -eq 'success' -or $result.status -eq 'needs-action') {
            if ($result.config) {
                Set-AiStateEntry $state $id $result.config ([string]$result.backup) $detection.kind $result.status
            }
        }
    }
    Save-AiState (Get-AiStatePath $StatePath) $state
    $sections = [ordered]@{}
    foreach ($id in $Script:AiAppOrder) {
        $key = "app:$id"
        if ($results.Contains($key)) {
            $sections[$key] = [ordered]@{
                name = $Script:AiAppNames[$id]
                status = $results[$key].status
                message = $results[$key].message
                backup = $results[$key].backup
                evidence = $results[$key].evidence
            }
        }
    }
    Write-AiIni -Path $ResultPath -Sections $sections -Keys @('name', 'status', 'message', 'backup', 'evidence')
}

function Invoke-AiUninstall([string]$ZxPath, [string]$StatePath) {
    $statePathValue = Get-AiStatePath $StatePath
    if (-not (Test-Path -LiteralPath $statePathValue -PathType Leaf)) { return }
    $state = Read-AiState $statePathValue
    foreach ($id in $Script:AiAppOrder) {
        if ($state.apps.PSObject.Properties.Name -notcontains $id) { continue }
        $entry = $state.apps.$id
        try {
            switch ($id) {
                'claude-code' {
                    $command = Get-AiCommandPath 'claude'
                    if ($command) {
                        $get = Invoke-AiProbe $command @('mcp', 'get', 'zx') 20000
                        if ($get.ExitCode -eq 0 -and $get.Output -match 'zx:') {
                            $owned = $get.Output.Replace('\\\\', '\').ToLowerInvariant().Contains($ZxPath.ToLowerInvariant())
                            if ($owned) {
                                $removed = Invoke-AiProbe $command @('mcp', 'remove', 'zx', '-s', 'user') 20000
                                if ($removed.ExitCode -ne 0) { Write-AiWarning "claude mcp remove failed: $($removed.Output)" }
                            }
                        }
                    }
                }
                'codex' { Remove-AiCodexToml -Path $entry.config -ZxPath $ZxPath }
                'opencode' { Remove-OpenCodeConfig -Path $entry.config -ExecutablePath $ZxPath }
                'claude-desktop' { Remove-AiJsonConfig -Path $entry.config -Kind 'json' -ZxPath $ZxPath }
                'cursor' { Remove-AiJsonConfig -Path $entry.config -Kind 'json' -ZxPath $ZxPath }
                'vscode' { Remove-AiJsonConfig -Path $entry.config -Kind 'vscode' -ZxPath $ZxPath }
                'other' {
                    if ($entry.config -and (Test-Path -LiteralPath $entry.config -PathType Leaf)) {
                        Remove-Item -LiteralPath $entry.config -Force
                        Write-AiLog "removed generic MCP snippet $($entry.config)"
                    }
                }
            }
        } catch {
            Write-AiWarning "could not remove $id integration: $($_.Exception.Message)"
        }
    }
    Remove-Item -LiteralPath $statePathValue -Force -ErrorAction SilentlyContinue
}
