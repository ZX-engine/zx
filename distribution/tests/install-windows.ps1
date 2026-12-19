[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Archive)

$ErrorActionPreference = "Stop"
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
$installer = Join-Path $root "distribution\install.ps1"
$checksum = "$Archive.sha256"
$temporary = Join-Path ([IO.Path]::GetTempPath()) ("zx-install-test-" + [guid]::NewGuid())
$install = Join-Path $temporary "bin"
$workspace = Join-Path $temporary "workspace"
$originalPath = $env:Path
New-Item -ItemType Directory -Path $workspace | Out-Null
Set-Content -Encoding utf8 -LiteralPath (Join-Path $workspace "sample.txt") -Value "needle"
Set-Content -Encoding ascii -LiteralPath (Join-Path $workspace "Cargo.toml") -Value "[package]`nname='zx-install-fixture'`nversion='0.1.0'`n"
function Invoke-Zx([string[]]$Arguments) {
    & $zx @Arguments
    if ($LASTEXITCODE -ne 0) { throw "zx command failed: $($Arguments -join ' ')" }
}
try {
    & $installer -Archive $Archive -ChecksumFile $checksum -InstallDirectory $install -PathScope Process
    if ($env:Path -notlike "*$install*") { throw "process PATH was not updated" }
    if ($env:Path -notlike "*$originalPath*") { throw "unrelated PATH entries were lost" }
    $zx = Join-Path $install "zx.exe"
    $zxAi = Join-Path $install "zx-ai.exe"
    Invoke-Zx @("--version")
    if (Test-Path -LiteralPath $zxAi) { throw "single-executable install unexpectedly left zx-ai.exe" }

    $helpText = (Invoke-Zx @("help") | Out-String)
    foreach ($commandName in @("schema", "mcp", "mailbox", "bridge", "stdio", "ipc", "help")) {
        if ($helpText -notmatch [regex]::Escape($commandName)) { throw "unified zx help omits transport command: $commandName" }
    }
    $schema = ((Invoke-Zx @("schema") | Out-String) | ConvertFrom-Json)
    if ($schema.name -ne "zx" -or $null -eq $schema.inputSchema) { throw "installed zx tool schema is invalid" }
    $mcpHelp = (Invoke-Zx @("mcp", "--help") | Out-String)
    if ($mcpHelp -notmatch '(?m)Usage:.*zx.*mcp') { throw "installed zx has no usable MCP command" }
    Invoke-Zx @("doctor", $workspace)
    Invoke-Zx @("init", $workspace)

    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $zx
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    [void]$psi.ArgumentList.Add("mcp")
    [void]$psi.ArgumentList.Add("--workspace")
    [void]$psi.ArgumentList.Add($workspace)
    $mcpProcess = [Diagnostics.Process]::new()
    $mcpProcess.StartInfo = $psi
    try {
        [void]$mcpProcess.Start()
        $mcpOutTask = $mcpProcess.StandardOutput.ReadToEndAsync()
        $mcpErrTask = $mcpProcess.StandardError.ReadToEndAsync()
        $mcpMessages = @(
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"zx-installer-test","version":"1.0"}}}'
            '{"jsonrpc":"2.0","method":"notifications/initialized"}'
            '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"zx","arguments":{"op":"project"}}}'
        )
        foreach ($message in $mcpMessages) { $mcpProcess.StandardInput.WriteLine($message) }
        $mcpProcess.StandardInput.Close()
        $mcpExited = $mcpProcess.WaitForExit(20000)
        if (-not $mcpExited) { try { $mcpProcess.Kill($true) } catch { try { $mcpProcess.Kill() } catch {} }; throw "installed zx MCP did not exit on stdin EOF" }
        $mcpStdout = $mcpOutTask.GetAwaiter().GetResult()
        $mcpStderr = $mcpErrTask.GetAwaiter().GetResult()
        if ($mcpProcess.ExitCode -ne 0) { throw "installed zx MCP failed: $mcpStderr" }
        $mcpResponses = @($mcpStdout -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
        $mcpInit = $mcpResponses | Where-Object { $_.id -eq 1 } | Select-Object -First 1
        $mcpCall = $mcpResponses | Where-Object { $_.id -eq 2 } | Select-Object -First 1
        if ($mcpInit.result.serverInfo.name -ne "zx") { throw "MCP server identity is not zx" }
        if ($mcpCall.result.isError -eq $true) { throw "MCP project tool failed: $($mcpCall.result.content[0].text)" }
        $mcpProject = $mcpCall.result.content[0].text | ConvertFrom-Json
        if ($mcpProject.ok -ne $true) { throw "MCP project operation did not return ok=true" }
    } finally { $mcpProcess.Dispose() }

    Invoke-Zx @("status", $workspace)
    Invoke-Zx @("read", "sample.txt", "--workspace", $workspace)
    Invoke-Zx @("index", "--path", $workspace)
    Invoke-Zx @("search", "needle", "--workspace", $workspace)
    $lock = [IO.File]::Open($zx, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    try {
        try {
            & $installer -Archive $Archive -ChecksumFile $checksum -InstallDirectory $install -PathScope None
            throw "locked executable unexpectedly upgraded"
        } catch {
            if ($_.Exception.Message -like "*unexpectedly upgraded*") { throw }
            if (-not (Test-Path -LiteralPath $zx)) { throw "failed locked upgrade lost the existing executable" }
        }
    } finally { $lock.Dispose() }
    try {
        & $installer -Archive $Archive -ChecksumFile $checksum -InstallDirectory $install -PathScope None -TestFailAfterBackup
        throw "interrupted upgrade unexpectedly succeeded"
    } catch {
        if ($_.Exception.Message -like "*unexpectedly succeeded*") { throw }
        Invoke-Zx @("--version")
    }
    & $installer -Archive $Archive -ChecksumFile $checksum -InstallDirectory $install -PathScope Process
    & $installer -Action Uninstall -InstallDirectory $install -PathScope Process
    if ((Test-Path -LiteralPath $zx) -or (Test-Path -LiteralPath $zxAi)) {
        throw "uninstall left an executable behind"
    }
    & $installer -Archive $Archive -ChecksumFile $checksum -InstallDirectory $install -PathScope None
    $unowned = Join-Path $temporary "unowned"
    New-Item -ItemType Directory -Path $unowned | Out-Null
    Set-Content -Encoding ascii -LiteralPath (Join-Path $unowned "sentinel.txt") -Value "unrelated"
    try {
        & $installer -Archive $Archive -ChecksumFile $checksum -InstallDirectory $unowned -PathScope None
        throw "unowned install collision unexpectedly succeeded"
    } catch {
        if ($_.Exception.Message -like "*unexpectedly succeeded*") { throw }
        if (-not (Test-Path -LiteralPath (Join-Path $unowned "sentinel.txt"))) { throw "install collision damaged unrelated data" }
    }
    try {
        & $installer -Action Uninstall -InstallDirectory $unowned -PathScope None
        throw "unowned uninstall collision unexpectedly succeeded"
    } catch {
        if ($_.Exception.Message -like "*unexpectedly succeeded*") { throw }
        if (-not (Test-Path -LiteralPath (Join-Path $unowned "sentinel.txt"))) { throw "uninstall collision damaged unrelated data" }
    }
    $badChecksum = Join-Path $temporary "bad.sha256"
    Set-Content -Encoding ascii -LiteralPath $badChecksum -Value (('0' * 64) + "  artifact.zip")
    try {
        & $installer -Archive $Archive -ChecksumFile $badChecksum -InstallDirectory (Join-Path $temporary "bad") -PathScope None
        throw "checksum mismatch unexpectedly installed"
    } catch {
        if ($_.Exception.Message -notlike "*checksum mismatch*") { throw }
    }
    $malformedStage = Join-Path $temporary "malformed-stage"
    New-Item -ItemType Directory -Path $malformedStage | Out-Null
    Copy-Item -LiteralPath $zx -Destination (Join-Path $malformedStage "zx.exe")
    Copy-Item -LiteralPath (Join-Path $root "README.md") -Destination (Join-Path $malformedStage "README.md")
    Set-Content -Encoding utf8 -LiteralPath (Join-Path $malformedStage "release.json") -Value '{broken'
    $malformedArchive = Join-Path $temporary "malformed.zip"
    Compress-Archive -Path (Join-Path $malformedStage '*') -DestinationPath $malformedArchive
    $malformedHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $malformedArchive).Hash.ToLowerInvariant()
    $malformedChecksum = Join-Path $temporary "malformed.sha256"
    Set-Content -Encoding ascii -LiteralPath $malformedChecksum -Value "$malformedHash  malformed.zip"
    try {
        & $installer -Archive $malformedArchive -ChecksumFile $malformedChecksum -InstallDirectory (Join-Path $temporary "malformed") -PathScope None
        throw "malformed release metadata unexpectedly installed"
    } catch {
        if ($_.Exception.Message -like "*unexpectedly installed*") { throw }
    }
    $wrongArchitectureStage = Join-Path $temporary "wrong-architecture-stage"
    New-Item -ItemType Directory -Path $wrongArchitectureStage | Out-Null
    Copy-Item -LiteralPath $zx -Destination (Join-Path $wrongArchitectureStage "zx.exe")
    Copy-Item -LiteralPath (Join-Path $root "README.md") -Destination (Join-Path $wrongArchitectureStage "README.md")
    $installedRelease = Get-Content -Raw -LiteralPath (Join-Path $install "release.json") | ConvertFrom-Json
    $wrongTarget = if ($installedRelease.target -like 'aarch64-*') {
        'x86_64-pc-windows-msvc'
    } else {
        'aarch64-pc-windows-msvc'
    }
    [ordered]@{
        schema = 1
        product = "ZX Engine"
        version = $installedRelease.version
        target = $wrongTarget
        binary = "zx.exe"
    } | ConvertTo-Json | Set-Content -Encoding utf8 -LiteralPath (Join-Path $wrongArchitectureStage "release.json")
    $wrongArchitectureArchive = Join-Path $temporary "wrong-architecture.zip"
    Compress-Archive -Path (Join-Path $wrongArchitectureStage '*') -DestinationPath $wrongArchitectureArchive
    $wrongArchitectureHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $wrongArchitectureArchive).Hash.ToLowerInvariant()
    $wrongArchitectureChecksum = Join-Path $temporary "wrong-architecture.sha256"
    Set-Content -Encoding ascii -LiteralPath $wrongArchitectureChecksum -Value "$wrongArchitectureHash  wrong-architecture.zip"
    try {
        & $installer -Archive $wrongArchitectureArchive -ChecksumFile $wrongArchitectureChecksum -InstallDirectory (Join-Path $temporary "wrong-architecture") -PathScope None
        throw "wrong-architecture release unexpectedly installed"
    } catch {
        if ($_.Exception.Message -like "*unexpectedly installed*") { throw }
        if ($_.Exception.Message -notlike "*does not match Windows host architecture*") { throw }
    }
    Write-Output "Windows same-version reinstall/uninstall/reinstall/adversarial test: passed"
} finally {
    $env:Path = $originalPath
    if (Test-Path -LiteralPath $temporary) { Remove-Item -Recurse -Force -LiteralPath $temporary }
}
