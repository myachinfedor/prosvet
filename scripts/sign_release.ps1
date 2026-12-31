# Sign Prosvet.exe, Prosvet-cli.exe and the installer with Authenticode (signtool).
# Requires a code-signing certificate (SmartScreen reputation builds over time).
# Usage (certificate in CurrentUser\My by thumbprint):
#   $env:PROSVET_CERT_THUMBPRINT = "ABCDEF..."
#   powershell -NoProfile -ExecutionPolicy Bypass -File prosvet\scripts\sign_release.ps1
# Or with a PFX file:
#   $env:PROSVET_CERT_PFX = "C:\path\cert.pfx"; $env:PROSVET_CERT_PASSWORD = "secret"
#   powershell -NoProfile -ExecutionPolicy Bypass -File prosvet\scripts\sign_release.ps1
param(
  [string]$Thumbprint = $env:PROSVET_CERT_THUMBPRINT,
  [string]$PfxPath = $env:PROSVET_CERT_PFX,
  [string]$PfxPassword = $env:PROSVET_CERT_PASSWORD,
  [string]$Timestamp = "http://timestamp.digicert.com"
)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$dist = Join-Path $root "dist"

$signtool = $null
$cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
if ($cmd) { $signtool = $cmd.Source }
if (-not $signtool) {
    $kits = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending
    if ($kits) { $signtool = $kits[0].FullName }
}
if (-not $signtool) { throw "signtool.exe not found (install Windows SDK)" }

$files = @(
    (Join-Path $dist "Prosvet\Prosvet.exe"),
    (Join-Path $dist "Prosvet\Prosvet-cli.exe")
) + @(Get-ChildItem $dist -Filter "Prosvet-Setup-*.exe" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
$files = @($files | Where-Object { Test-Path $_ })
if ($files.Count -eq 0) { throw "no files to sign in $dist" }

if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
    $auth = @("/f", $PfxPath)
    if (-not [string]::IsNullOrWhiteSpace($PfxPassword)) { $auth += @("/p", $PfxPassword) }
} elseif (-not [string]::IsNullOrWhiteSpace($Thumbprint)) {
    $auth = @("/sha1", $Thumbprint.Trim())
} else {
    throw "no certificate: set PROSVET_CERT_THUMBPRINT or PROSVET_CERT_PFX"
}

foreach ($f in $files) {
    Write-Host "signing $f"
    & $signtool sign /fd SHA256 /tr $Timestamp /td SHA256 @auth $f
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed for $f" }
    & $signtool verify /pa /v $f | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "signtool verify failed for $f" }
}
Write-Host "OK: signed $($files.Count) file(s)"
