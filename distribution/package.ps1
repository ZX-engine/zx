[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Target,
    [string]$OutputDirectory = "release",
    [string]$BinaryPath,
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$repository = Split-Path -Parent $PSScriptRoot
$manifest = Get-Content -Raw -LiteralPath (Join-Path $repository "Cargo.toml")
$versionMatch = [regex]::Match($manifest, '(?m)^version\s*=\s*"([^"]+)"')
if (-not $versionMatch.Success) { throw "workspace version was not found" }
$version = $versionMatch.Groups[1].Value
$isWindowsTarget = $Target -match 'windows'
$binaryName = if ($isWindowsTarget) { "zx.exe" } else { "zx" }


if (-not $BinaryPath) {
    $BinaryPath = Join-Path $repository "target/$Target/release/$binaryName"
}
if (-not $SkipBuild) {
    & cargo build --locked --release --package zx-cli --target $Target
    if ($LASTEXITCODE -ne 0) { throw "cargo release build failed for $Target" }
}
$BinaryPath = [IO.Path]::GetFullPath($BinaryPath)
if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    throw "release binary does not exist: $BinaryPath"
}


$outputRoot = [IO.Path]::GetFullPath((Join-Path $repository $OutputDirectory))
$output = Join-Path $outputRoot ("artifacts/" + $Target)
New-Item -ItemType Directory -Force -Path $output | Out-Null
$stage = Join-Path ([IO.Path]::GetTempPath()) ("zx-package-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    Copy-Item -LiteralPath $BinaryPath -Destination (Join-Path $stage $binaryName)
    Copy-Item -LiteralPath (Join-Path $repository "README.md") -Destination $stage
    [ordered]@{
        schema = 1
        product = "ZX Engine"
        version = $version
        target = $Target
        binary = $binaryName
    } | ConvertTo-Json | Set-Content -Encoding utf8 -LiteralPath (Join-Path $stage "release.json")
    $archiveEpoch = [DateTime]::SpecifyKind([DateTime]::new(1980, 1, 1), [DateTimeKind]::Utc)
    Get-ChildItem -File -LiteralPath $stage | ForEach-Object { $_.LastWriteTimeUtc = $archiveEpoch }
    $artifactBase = "zx-v$version-$Target"
    if ($isWindowsTarget) {
        $archive = Join-Path $output "$artifactBase.zip"
        if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
        Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $archive -CompressionLevel Optimal
    } else {
        $archive = Join-Path $output "$artifactBase.tar.gz"
        if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
        & tar -czf $archive -C $stage $binaryName README.md release.json
        if ($LASTEXITCODE -ne 0) { throw "tar archive creation failed" }
    }
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
    $size = (Get-Item -LiteralPath $archive).Length
    $checksum = "$hash  $([IO.Path]::GetFileName($archive))`n"
    Set-Content -NoNewline -Encoding ascii -LiteralPath "$archive.sha256" -Value $checksum
    [ordered]@{
        schema = 1
        product = "ZX Engine"
        version = $version
        target = $Target
        file = [IO.Path]::GetFileName($archive)
        size_bytes = $size
        sha256 = $hash
    } | ConvertTo-Json | Set-Content -Encoding utf8 -LiteralPath "$archive.json"
    Write-Output $archive
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -Recurse -Force -LiteralPath $stage }
}
