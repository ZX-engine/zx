[CmdletBinding()]
param(
    [ValidateSet("Install", "Uninstall")][string]$Action = "Install",
    [string]$Archive,
    [string]$ChecksumFile,
    [string]$InstallDirectory = (Join-Path $env:LOCALAPPDATA "Programs\ZX"),
    [ValidateSet("User", "Process", "None")][string]$PathScope = "User",
    [Parameter(DontShow = $true)][switch]$TestFailAfterBackup
)

$ErrorActionPreference = "Stop"
$InstallDirectory = [IO.Path]::GetFullPath($InstallDirectory)

function Update-ZxPath([bool]$Add) {
    if ($PathScope -eq "None") { return }
    $target = if ($PathScope -eq "User") {
        [Environment]::GetEnvironmentVariable("Path", "User")
    } else { $env:Path }
    $entries = @($target -split ';' | Where-Object { $_ })
    $ownedPath = $InstallDirectory.TrimEnd('\')
    $owned = $entries | Where-Object { -not $_.Trim().TrimEnd('\').Equals($ownedPath, [StringComparison]::OrdinalIgnoreCase) }
    if ($Add) { $owned += $InstallDirectory }
    $updated = $owned -join ';'
    if ($PathScope -eq "User") {
        [Environment]::SetEnvironmentVariable("Path", $updated, "User")
    } else { $env:Path = $updated }
}

if ($Action -eq "Uninstall") {
    if (Test-Path -LiteralPath $InstallDirectory) {
        if (-not (Test-Path -LiteralPath (Join-Path $InstallDirectory ".zx-install.json") -PathType Leaf)) {
            throw "refusing to uninstall a directory not owned by ZX"
        }
        Remove-Item -Recurse -Force -LiteralPath $InstallDirectory
    }
    Update-ZxPath $false
    Write-Output "ZX uninstalled from $InstallDirectory"
    exit 0
}

if (-not $Archive -or -not $ChecksumFile) {
    throw "Install requires -Archive and -ChecksumFile"
}
$Archive = [IO.Path]::GetFullPath($Archive)
$ChecksumFile = [IO.Path]::GetFullPath($ChecksumFile)
if (-not (Test-Path -LiteralPath $Archive -PathType Leaf)) { throw "archive not found" }
if (-not (Test-Path -LiteralPath $ChecksumFile -PathType Leaf)) { throw "checksum file not found" }
$expected = ((Get-Content -Raw -LiteralPath $ChecksumFile).Trim() -split '\s+')[0].ToLowerInvariant()
if ($expected -notmatch '^[0-9a-f]{64}$') { throw "checksum file is malformed" }
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "SHA-256 checksum mismatch; installation aborted" }

# Validate the complete ZIP namespace before extraction. A matching checksum
# authenticates only the supplied archive bytes; it does not make traversal,
# duplicate, directory, or symlink-like members safe to extract.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($Archive)
try {
    $requiredEntries = @("zx.exe", "README.md", "release.json")
    if ($zip.Entries.Count -ne $requiredEntries.Count) {
        throw "archive must contain exactly three release files"
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $zip.Entries) {
        if ([string]::IsNullOrEmpty($entry.Name) -or $entry.FullName -ne $entry.Name) {
            throw "archive contains a directory or nested/path-qualified member"
        }
        if ($requiredEntries -notcontains $entry.Name) {
            throw "archive contains an unexpected release member: $($entry.FullName)"
        }
        if (-not $seen.Add($entry.Name)) {
            throw "archive contains duplicate release members"
        }
        $unixType = (($entry.ExternalAttributes -shr 16) -band 0xF000)
        if ($unixType -eq 0xA000) {
            throw "archive contains a symbolic-link release member"
        }
    }
    foreach ($required in $requiredEntries) {
        if (-not $seen.Contains($required)) { throw "archive member set is invalid" }
    }
} finally {
    $zip.Dispose()
}

$parent = Split-Path -Parent $InstallDirectory
New-Item -ItemType Directory -Force -Path $parent | Out-Null
$stage = Join-Path $parent (".zx-install-" + [guid]::NewGuid())
$backup = Join-Path $parent (".zx-backup-" + [guid]::NewGuid())
try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    Expand-Archive -LiteralPath $Archive -DestinationPath $stage
    $binary = Join-Path $stage "zx.exe"
    if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw "archive does not contain zx.exe" }
    $releaseMetadata = Join-Path $stage "release.json"
    if (-not (Test-Path -LiteralPath $releaseMetadata -PathType Leaf)) { throw "archive release metadata is missing" }
    try { $release = Get-Content -Raw -LiteralPath $releaseMetadata | ConvertFrom-Json } catch {
        throw "archive release metadata is malformed"
    }
    if ($release.schema -ne 1 -or $release.product -ne "ZX Engine" -or
        $release.binary -ne "zx.exe" -or $release.target -notmatch 'windows-msvc$' -or
        $release.version -notmatch '^\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?$') {
        throw "archive release metadata is invalid"
    }
    $targetArchitecture = switch -Regex ($release.target) {
        '^x86_64-pc-windows-msvc$' { 'X64'; break }
        '^aarch64-pc-windows-msvc$' { 'Arm64'; break }
        '^i686-pc-windows-msvc$' { 'X86'; break }
        default { throw "archive release target architecture is unsupported" }
    }
    $hostArchitecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    if ($targetArchitecture -ne $hostArchitecture) {
        throw "archive target architecture $targetArchitecture does not match Windows host architecture $hostArchitecture"
    }
    $reportedVersion = (& $binary --version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw "packaged zx executable failed its version probe" }
    if ($reportedVersion -ne "zx $($release.version)") { throw "packaged zx executable version does not match release metadata" }
    $mcpHelp = (& $binary mcp --help | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $mcpHelp -notmatch '(?m)Usage:.*zx.*mcp') { throw "packaged zx executable does not expose the embedded MCP command" }
    $schemaText = (& $binary schema | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw "packaged zx executable schema command failed" }
    try { $schema = $schemaText | ConvertFrom-Json } catch { throw "packaged zx executable returned malformed tool schema" }
    if ($schema.name -ne "zx" -or $null -eq $schema.inputSchema) { throw "packaged zx executable tool schema is invalid" }

    [ordered]@{ schema = 1; product = "ZX Engine"; version = $release.version; target = $release.target } |
        ConvertTo-Json | Set-Content -Encoding utf8 -LiteralPath (Join-Path $stage ".zx-install.json")
    if (Test-Path -LiteralPath $InstallDirectory) {
        if (-not (Test-Path -LiteralPath (Join-Path $InstallDirectory ".zx-install.json") -PathType Leaf)) {
            throw "refusing to overwrite a directory not owned by ZX"
        }
        $existingBinary = Join-Path $InstallDirectory "zx.exe"
        try {
            $exclusive = [IO.File]::Open($existingBinary, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            $exclusive.Dispose()
        } catch {
            throw "existing ZX executable is locked; installation aborted"
        }
        Move-Item -LiteralPath $InstallDirectory -Destination $backup
    }
    if ($TestFailAfterBackup) { throw "injected interruption after backup" }
    Move-Item -LiteralPath $stage -Destination $InstallDirectory
    Update-ZxPath $true
    if (Test-Path -LiteralPath $backup) { Remove-Item -Recurse -Force -LiteralPath $backup }
    Write-Output "ZX installed at $InstallDirectory"
} catch {
    if (Test-Path -LiteralPath $stage) { Remove-Item -Recurse -Force -LiteralPath $stage }
    if (-not (Test-Path -LiteralPath $InstallDirectory) -and (Test-Path -LiteralPath $backup)) {
        Move-Item -LiteralPath $backup -Destination $InstallDirectory
    }
    throw
}
