# Write dist\SHA256SUMS.txt for the current release artifacts (LF line endings,
# no BOM). Fails if any of the four artifacts is missing.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$dist = Join-Path $root "dist"
$m = Select-String -Path (Join-Path $root "Cargo.toml") -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $m) { throw "version not found in Cargo.toml" }
$ver = $m.Matches[0].Groups[1].Value
$files = @(
    (Join-Path $dist "Prosvet-$ver.zip"),
    (Join-Path $dist "Prosvet-Setup-$ver.exe"),
    (Join-Path $dist "Prosvet\Prosvet.exe"),
    (Join-Path $dist "Prosvet\Prosvet-cli.exe")
)
foreach ($f in $files) {
    if (-not (Test-Path -LiteralPath $f)) { throw "missing release artifact: $f" }
}
$lines = @()
foreach ($f in $files) {
    $rel = $f.Substring($dist.Length + 1).Replace('\', '/')
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLower()
    $lines += "$h  $rel"
}
$out = Join-Path $dist "SHA256SUMS.txt"
[IO.File]::WriteAllText($out, (($lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
$lines | ForEach-Object { Write-Output $_ }
