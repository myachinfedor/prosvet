# Build Prosvet (release) and copy artifacts into dist\Prosvet.
# Target dir is kept on an ASCII path (C:\prosvet-build) because the mingw
# linker cannot handle non-ASCII paths in the project directory.
$ErrorActionPreference = "Stop"
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
$env:CARGO_TARGET_DIR = "C:\prosvet-build"
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    cargo test --lib
    if ($LASTEXITCODE -ne 0) { throw "tests failed" }
    cargo build --release --bin prosvet --bin prosvet-cli
    if ($LASTEXITCODE -ne 0) { throw "build failed" }
    function Update-Binary([string]$src, [string]$dst) {
        if (-not (Test-Path -LiteralPath $src)) { throw "build output missing: $src" }
        try {
            Copy-Item $src $dst -Force -ErrorAction Stop
        } catch {
            # Running Prosvet.exe is locked: rename-swap it and put the new build in place.
            $old = "$dst.old"
            if (Test-Path $old) {
                try { Remove-Item $old -Force -ErrorAction Stop }
                catch { $old = "$dst.$([DateTime]::Now.ToString('HHmmss')).old" }
            }
            Move-Item $dst $old -Force
            Copy-Item $src $dst -Force
            Write-Host "NOTE: $dst was locked; old file moved to $old (restart Prosvet to load the new build)"
        }
    }
    Update-Binary "C:\prosvet-build\release\prosvet.exe" "$root\dist\Prosvet\Prosvet.exe"
    Update-Binary "C:\prosvet-build\release\prosvet-cli.exe" "$root\dist\Prosvet\Prosvet-cli.exe"
    Write-Host "OK: dist\Prosvet\Prosvet.exe updated"
} finally {
    Pop-Location
}
