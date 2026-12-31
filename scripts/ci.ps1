# Local CI: run unit tests and build binaries (use -Release for optimized build).
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File prosvet\scripts\ci.ps1 [-Release]
param([switch]$Release)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = "C:\prosvet-build" }
Push-Location $root
try {
    cargo test --lib
    if ($LASTEXITCODE -ne 0) { throw "unit tests failed" }
    if ($Release) {
        cargo build --release --bin prosvet --bin prosvet-cli
    } else {
        cargo build --bins
    }
    if ($LASTEXITCODE -ne 0) { throw "build failed" }
    Write-Host "CI OK"
} finally {
    Pop-Location
}
