# Build an auto-update manifest (latest.json) for the current dist build.
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\make_update_manifest.ps1 `
#       [-BaseUrl "https://github.com/Flow-Labs-Team/Prosvet/releases/download/v1.0.12"] [-Notes "What's new"]
# Output: dist\latest.json and ..\latest.json (repo root, served from main).
param(
  [string]$BaseUrl = "",
  [string]$Notes = "",
  [string]$Version = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$dist = Join-Path $root "dist"
$exe = Join-Path $dist "Prosvet\Prosvet.exe"
$cli = Join-Path $dist "Prosvet\Prosvet-cli.exe"
if (-not (Test-Path -LiteralPath $exe)) { throw "missing $exe" }
if (-not (Test-Path -LiteralPath $cli)) { throw "missing $cli" }

if ([string]::IsNullOrWhiteSpace($Version)) {
    $cargo = Get-Content (Join-Path $root "Cargo.toml") -Raw -Encoding UTF8
    $m = [regex]::Match($cargo, '(?m)^version\s*=\s*"([^"]+)"')
    if ($m.Success) { $Version = $m.Groups[1].Value } else { throw "version not found in Cargo.toml" }
}
$Version = $Version.TrimStart("v")
if ([string]::IsNullOrWhiteSpace($BaseUrl)) {
    $BaseUrl = "https://github.com/Flow-Labs-Team/Prosvet/releases/download/v$Version"
}

function Get-Sha256([string]$path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
}

$base = $BaseUrl.TrimEnd("/")
$manifest = [ordered]@{
    version   = $Version
    url       = "$base/Prosvet.exe"
    sha256    = (Get-Sha256 $exe)
    url_cli   = "$base/Prosvet-cli.exe"
    sha256_cli = (Get-Sha256 $cli)
    notes     = $Notes
}
$json = $manifest | ConvertTo-Json -Depth 4
$utf8 = New-Object Text.UTF8Encoding($false)
$out = Join-Path $dist "latest.json"
[IO.File]::WriteAllText($out, $json, $utf8)
# Корневой latest.json читается приложением (raw.githubusercontent.com/.../main/latest.json).
$rootOut = Join-Path $root "latest.json"
[IO.File]::WriteAllText($rootOut, $json, $utf8)
Write-Host "OK: $out and $rootOut (version $Version)"
