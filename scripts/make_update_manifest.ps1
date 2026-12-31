# Build an auto-update manifest (latest.json) for the current dist build.
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File prosvet\scripts\make_update_manifest.ps1 `
#       -BaseUrl "https://your-host.example/prosvet" -Notes "What's new"
# Output: dist\latest.json (schema matches src/update.rs Manifest).
param(
  [string]$BaseUrl = "https://example.com/prosvet",
  [string]$Notes = "",
  [string]$Version = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$dist = Join-Path $root "dist"
$exe = Join-Path $dist "Prosvet\Prosvet.exe"
$cli = Join-Path $dist "Prosvet\Prosvet-cli.exe"
if (-not (Test-Path $exe)) { throw "missing $exe" }

if ([string]::IsNullOrWhiteSpace($Version)) {
    $cargo = Get-Content (Join-Path $root "Cargo.toml") -Raw -Encoding UTF8
    $m = [regex]::Match($cargo, '(?m)^version\s*=\s*"([^"]+)"')
    if ($m.Success) { $Version = $m.Groups[1].Value } else { throw "version not found in Cargo.toml" }
}
$Version = $Version.TrimStart("v")

function Get-Sha256([string]$path) {
    return (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLowerInvariant()
}

$base = $BaseUrl.TrimEnd("/")
$manifest = [ordered]@{
    version   = $Version
    url       = "$base/Prosvet.exe"
    sha256    = (Get-Sha256 $exe)
    url_cli   = "$base/Prosvet-cli.exe"
    sha256_cli = if (Test-Path $cli) { (Get-Sha256 $cli) } else { "" }
    notes     = $Notes
}
$json = $manifest | ConvertTo-Json -Depth 4
$out = Join-Path $dist "latest.json"
[IO.File]::WriteAllText($out, $json, (New-Object Text.UTF8Encoding($false)))
Write-Host "OK: $out (version $Version)"
