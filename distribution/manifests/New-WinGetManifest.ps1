[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z0-9]+([.-][A-Za-z0-9]+)+$')][string]$PackageIdentifier,
    [Parameter(Mandatory = $true)][string]$Publisher,
    [Parameter(Mandatory = $true)][string]$License,
    [Parameter(Mandatory = $true)][ValidatePattern('^\d+\.\d+\.\d+([.-][A-Za-z0-9.-]+)?$')][string]$Version,
    [Parameter(Mandatory = $true)][uri]$X64Url,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$X64Sha256,
    [uri]$Arm64Url,
    [ValidatePattern('^$|^[0-9A-Fa-f]{64}$')][string]$Arm64Sha256,
    [string]$OutputDirectory = "release/manifests/winget"
)

$ErrorActionPreference = "Stop"
if ($X64Url.Scheme -ne "https") { throw "WinGet artifact URL must use HTTPS" }
if (($Arm64Url -and -not $Arm64Sha256) -or ($Arm64Sha256 -and -not $Arm64Url)) {
    throw "ARM64 URL and checksum must be supplied together"
}
if ($Arm64Url -and $Arm64Url.Scheme -ne "https") { throw "WinGet ARM64 URL must use HTTPS" }

$repository = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$output = [IO.Path]::GetFullPath((Join-Path $repository $OutputDirectory))
New-Item -ItemType Directory -Force -Path $output | Out-Null
$safePublisher = $Publisher.Replace('"', '""')
$installers = @"
PackageIdentifier: $PackageIdentifier
PackageVersion: $Version
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: zx.exe
    PortableCommandAlias: zx
Installers:
  - Architecture: x64
    InstallerUrl: $X64Url
    InstallerSha256: $($X64Sha256.ToUpperInvariant())
"@
if ($Arm64Url) {
    $installers += @"
  - Architecture: arm64
    InstallerUrl: $Arm64Url
    InstallerSha256: $($Arm64Sha256.ToUpperInvariant())
"@
}
$installers += "ManifestType: installer`nManifestVersion: 1.9.0`n"
$versionManifest = "PackageIdentifier: $PackageIdentifier`nPackageVersion: $Version`nDefaultLocale: en-US`nManifestType: version`nManifestVersion: 1.9.0`n"
$locale = @"
PackageIdentifier: $PackageIdentifier
PackageVersion: $Version
PackageLocale: en-US
Publisher: "$safePublisher"
PackageName: ZX Engine
License: "$($License.Replace('"', '""'))"
ShortDescription: Local capability-secured project execution engine
Tags:
  - developer-tools
  - rust
ManifestType: defaultLocale
ManifestVersion: 1.9.0
"@
Set-Content -Encoding utf8 -LiteralPath (Join-Path $output "$PackageIdentifier.installer.yaml") -Value $installers
Set-Content -Encoding utf8 -LiteralPath (Join-Path $output "$PackageIdentifier.yaml") -Value $versionManifest
Set-Content -Encoding utf8 -LiteralPath (Join-Path $output "$PackageIdentifier.locale.en-US.yaml") -Value $locale
Write-Output $output
