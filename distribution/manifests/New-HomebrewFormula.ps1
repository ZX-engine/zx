[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^\d+\.\d+\.\d+([.-][A-Za-z0-9.-]+)?$')][string]$Version,
    [Parameter(Mandatory = $true)][uri]$Homepage,
    [Parameter(Mandatory = $true)][uri]$MacosArm64Url,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$MacosArm64Sha256,
    [Parameter(Mandatory = $true)][uri]$MacosX64Url,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$MacosX64Sha256,
    [string]$Output = "release/manifests/homebrew/zx.rb"
)

$ErrorActionPreference = "Stop"
if ($MacosArm64Url.Scheme -ne "https" -or $MacosX64Url.Scheme -ne "https") {
    throw "Homebrew release URLs must use HTTPS"
}
if ($Homepage.Scheme -ne "https") { throw "Homebrew homepage must use HTTPS" }
$repository = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$path = [IO.Path]::GetFullPath((Join-Path $repository $Output))
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path) | Out-Null
$formula = @"
class Zx < Formula
  desc "Local capability-secured project execution engine"
  homepage "$Homepage"
  version "$Version"

  on_arm do
    url "$MacosArm64Url"
    sha256 "$($MacosArm64Sha256.ToLowerInvariant())"
  end
  on_intel do
    url "$MacosX64Url"
    sha256 "$($MacosX64Sha256.ToLowerInvariant())"
  end

  def install
    bin.install "zx"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/zx --version")
    system bin/"zx", "doctor", testpath
  end
end
"@
Set-Content -Encoding utf8 -LiteralPath $path -Value $formula
Write-Warning "Formula source generated but not published. Replace the homepage before submission."
Write-Output $path
