# Build Prosvet release + Inno Setup installer (dist\Prosvet-Setup-1.0.11.exe)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
& (Join-Path $PSScriptRoot "build.ps1")
if ($LASTEXITCODE -ne 0) { throw "build.ps1 failed" }
$candidates = @(
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
    (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
    (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")
)
$iscc = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) {
    throw "ISCC.exe не найден. Установите Inno Setup 6: winget install JRSoftware.InnoSetup"
}
& $iscc (Join-Path $root "installer\Prosvet.iss")
if ($LASTEXITCODE -ne 0) { throw "ISCC failed" }
Write-Host "OK: dist\Prosvet-Setup-1.0.11.exe"
