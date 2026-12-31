# Live smoke for strategy-driven native engine (run as Administrator).
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File prosvet\scripts\e2e_native_strategy.ps1 `
#       -Strategy "general (ALT13).bat" -GroupStrategies "google=general (ALT).bat"
param(
  [string]$Dist = (Join-Path (Split-Path $PSScriptRoot -Parent) "dist\Prosvet"),
  [string]$Strategy = "general (ALT13).bat",
  [string]$GroupStrategies = "",
  [int]$Seconds = 8,
  [string]$Log = "$env:TEMP\prosvet-e2e-native.log"
)
$ErrorActionPreference = "Stop"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script as Administrator (WinDivert intercept needs elevation)"
}
$cli = Join-Path $Dist "Prosvet-cli.exe"
$rt = Join-Path $Dist "runtime"
if (-not (Test-Path $cli)) { throw "missing $cli" }
$env:PROSVET_NATIVE_STRATEGY = $Strategy
$env:PROSVET_GROUP_STRATEGIES = $GroupStrategies
$env:PROSVET_TLS_PROFILE = "alt13"
$env:PROSVET_AUTOTTOL = ""
$p = Start-Process -FilePath $cli -ArgumentList "intercept `"$rt`"" -RedirectStandardOutput $Log -RedirectStandardError "$Log.err" -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 1200
$results = @()
foreach ($u in @("https://x.com", "https://discord.com", "https://www.youtube.com", "https://soundcloud.com")) {
    $code = & curl.exe -s -o NUL -w "%{http_code}" --max-time 5 $u
    $results += "$u=$code"
}
Start-Sleep -Milliseconds ([Math]::Max(500, ($Seconds - 4) * 1000))
try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
Write-Host ("strategy: " + $Strategy + " | groups: " + $GroupStrategies)
Write-Host ("curl: " + ($results -join " "))
Write-Host "--- intercept log (head) ---"
Get-Content $Log -Encoding UTF8 -TotalCount 3
Write-Host "--- intercept log (tail) ---"
Get-Content $Log -Encoding UTF8 | Select-Object -Last 2
