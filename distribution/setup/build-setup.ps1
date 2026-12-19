# Builds the genuine, verified ZX Setup package for Windows x64.
#
# This script only uses the existing distribution layer: it takes the verified
# release executable, the canonical skills pack and the Setup integration
# helper, renders the wizard artwork, compiles the single-file Inno Setup
# installer, then emits the download manifest used by the public website.
[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [string]$ReleaseExe,
    [string]$SkillsSource,
    [switch]$SkipAssets
)

$ErrorActionPreference = 'Stop'
$setupRoot = $PSScriptRoot
$repo = [IO.Path]::GetFullPath((Join-Path $setupRoot '..\..'))
$workspace = [IO.Path]::GetFullPath((Join-Path $repo '..'))
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $workspace 'release_website\downloads'
}
if (-not $ReleaseExe) {
    $ReleaseExe = Join-Path $workspace 'target\release\zx.exe'
}
if (-not $SkillsSource) {
    $SkillsSource = Join-Path $repo 'skills'
}

$cargoToml = Get-Content -Raw -LiteralPath (Join-Path $repo 'Cargo.toml')
$version = ([regex]::Match($cargoToml, '(?m)^version\s*=\s*"([^"]+)"')).Groups[1].Value
if (-not $version) { throw 'workspace version was not found' }

if (-not (Test-Path -LiteralPath $ReleaseExe -PathType Leaf)) {
    throw "release executable not found: $ReleaseExe"
}
$reportedVersion = (& $ReleaseExe --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $reportedVersion -ne "zx $version") {
    throw "release executable version mismatch: expected 'zx $version', got '$reportedVersion'"
}
$exeHash = (Get-FileHash -LiteralPath $ReleaseExe -Algorithm SHA256).Hash.ToLowerInvariant()

$payload = Join-Path $setupRoot 'payload'
if (Test-Path -LiteralPath $payload) { Remove-Item -LiteralPath $payload -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $payload 'tools') | Out-Null
Copy-Item -LiteralPath $ReleaseExe -Destination (Join-Path $payload 'zx.exe')

# The integration helper is checked in under tools/ and copied into every build.
$helper = Join-Path $setupRoot 'tools\zx-setup.ps1'
if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) { throw "setup helper missing: $helper" }
Copy-Item -LiteralPath $helper -Destination (Join-Path $payload 'tools\zx-setup.ps1') -Force
$aiHelper = Join-Path $setupRoot 'tools\zx-ai-integrations.ps1'
if (-not (Test-Path -LiteralPath $aiHelper -PathType Leaf)) { throw "AI integration helper missing: $aiHelper" }
Copy-Item -LiteralPath $aiHelper -Destination (Join-Path $payload 'tools\zx-ai-integrations.ps1') -Force
$skillsTarget = Join-Path $payload 'skills'
New-Item -ItemType Directory -Force -Path $skillsTarget | Out-Null
$skillDirs = @(Get-ChildItem -LiteralPath $SkillsSource -Directory | Sort-Object Name)
if ($skillDirs.Count -lt 10) { throw "expected the canonical skill collection, found $($skillDirs.Count) skills" }
foreach ($skill in $skillDirs) {
    Copy-Item -LiteralPath $skill.FullName -Destination (Join-Path $skillsTarget $skill.Name) -Recurse -Force
}

if (-not $SkipAssets) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $setupRoot 'generate-assets.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'Setup artwork generation failed' }
}
foreach ($asset in @('zx.ico', 'wizard-large.bmp', 'wizard-small.bmp')) {
    if (-not (Test-Path -LiteralPath (Join-Path $setupRoot "assets\$asset") -PathType Leaf)) {
        throw "Setup asset missing: $asset"
    }
}

$iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if (-not $iscc) {
    $candidate = 'C:\ProgramData\chocolatey\bin\ISCC.exe'
    if (Test-Path -LiteralPath $candidate) { $iscc = @{ Source = $candidate } }
}
if (-not $iscc) { throw 'Inno Setup compiler (ISCC.exe) was not found' }
$isccPath = if ($iscc.Source) { $iscc.Source } else { $iscc.Path }

$setupOutput = Join-Path $setupRoot 'output'
if (Test-Path -LiteralPath $setupOutput) { Remove-Item -LiteralPath $setupOutput -Recurse -Force }
New-Item -ItemType Directory -Force -Path $setupOutput | Out-Null

Push-Location $setupRoot
try {
    & $isccPath "/DZXVersion=$version" "/DZXExpectedSha=$exeHash" 'ZX-Setup.iss' 2>&1 | ForEach-Object { $_ }
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

$setupName = "ZX-Setup-$version-x64.exe"
$setupPath = Join-Path $setupOutput $setupName
if (-not (Test-Path -LiteralPath $setupPath -PathType Leaf)) {
    throw "compiled Setup package is missing: $setupPath"
}
$setupHash = (Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash.ToLowerInvariant()
$setupSize = (Get-Item -LiteralPath $setupPath).Length

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
Copy-Item -LiteralPath $setupPath -Destination (Join-Path $OutputDirectory $setupName) -Force
$checksumLine = "$setupHash  $setupName`n"
Set-Content -NoNewline -LiteralPath (Join-Path $OutputDirectory "$setupName.sha256") -Value $checksumLine -Encoding ascii

$manifest = [ordered]@{
    schema = 1
    product = 'ZX Engine'
    version = $version
    packages = @(
        [ordered]@{
            platform = 'windows'
            arch = 'x64'
            label = 'Windows 10/11 (x64)'
            file = $setupName
            size_bytes = $setupSize
            sha256 = $setupHash
            verified = $true
        }
    )
}
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'manifest.json') -Encoding utf8

[ordered]@{
    schema = 1
    product = 'ZX Engine'
    version = $version
    built_utc = (Get-Date).ToUniversalTime().ToString('o')
    release_exe = $ReleaseExe
    release_exe_sha256 = $exeHash
    setup_file = $setupName
    setup_sha256 = $setupHash
    setup_size_bytes = $setupSize
    skills_included = $skillDirs.Count
    output_directory = $OutputDirectory
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $setupOutput 'setup-build.json') -Encoding utf8

Write-Output "Setup: $setupPath"
Write-Output "SHA256: $setupHash"
Write-Output "Size: $setupSize bytes"
Write-Output "Manifest: $(Join-Path $OutputDirectory 'manifest.json')"


