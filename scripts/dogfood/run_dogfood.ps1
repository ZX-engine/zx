$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Zx = Join-Path $Root "target\release\zx.exe"
$RequestFile = Join-Path $PSScriptRoot "bugs_request.json"

if (-not (Test-Path $RequestFile)) {
    throw "Dogfood request file is missing: $RequestFile"
}

if (-not (Test-Path $Zx)) {
    Write-Host "Building integrated ZX executable..."
    Push-Location $Root
    try {
        cargo build --release -p zx-cli
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }
}

Write-Host "Ensuring ZX workspace metadata is initialized..."
& $Zx init $Root
if ($LASTEXITCODE -ne 0) {
    throw "ZX workspace initialization failed with exit code $LASTEXITCODE"
}

Write-Host "Running real ZX deep bug search against dogfood_cases..."
$RuntimeDirectory = Join-Path $env:TEMP ("zx-dogfood-runtime-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $RuntimeDirectory -Force | Out-Null
$RuntimeZX = Join-Path $RuntimeDirectory 'zx.exe'
$DogfoodExitCode = 1
try {
    Copy-Item -LiteralPath $Zx -Destination $RuntimeZX -Force
    $BuiltHash = (Get-FileHash -LiteralPath $Zx -Algorithm SHA256).Hash
    $RuntimeHash = (Get-FileHash -LiteralPath $RuntimeZX -Algorithm SHA256).Hash
    if ($BuiltHash -ne $RuntimeHash) { throw "Temporary trusted ZX runtime copy failed its SHA-256 check." }
    & $Zx stdio `
        --workspace $Root `
        --zx-binary $RuntimeZX `
        --request $RequestFile `
        --timeout-ms 120000 `
        --trace
    $DogfoodExitCode = $LASTEXITCODE
}
finally {
    if (Test-Path -LiteralPath $RuntimeDirectory) { Remove-Item -LiteralPath $RuntimeDirectory -Recurse -Force -ErrorAction SilentlyContinue }
}
exit $DogfoodExitCode
