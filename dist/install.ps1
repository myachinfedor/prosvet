# Просвет — установка (запускать без прав администратора)
$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "Prosvet"
if (-not (Test-Path (Join-Path $src "Prosvet.exe"))) {
    throw "Рядом с install.ps1 должна лежать папка Prosvet с Prosvet.exe"
}
$dst = Join-Path $env:LOCALAPPDATA "Programs\Prosvet"
New-Item -ItemType Directory -Force -Path $dst | Out-Null
Get-Process Prosvet,Prosvet-cli,winws2 -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 600
& (Join-Path $env:SystemRoot "System32\robocopy.exe") $src $dst /E /XF "*-user.txt" "*.old" "*.new" "*.tmp" /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "copy failed" }
$uninst = Join-Path $PSScriptRoot "uninstall.ps1"
if (Test-Path -LiteralPath $uninst) { Copy-Item -LiteralPath $uninst (Join-Path $dst "uninstall.ps1") -Force }
$exe = Join-Path $dst "Prosvet.exe"
$ws = New-Object -ComObject WScript.Shell
$lnkPath = Join-Path ([Environment]::GetFolderPath("Desktop")) "Просвет.lnk"
$lnk = $ws.CreateShortcut($lnkPath)
$lnk.TargetPath = $exe
$lnk.WorkingDirectory = $dst
$lnk.Description = "Просвет — обход DPI-блокировок"
$lnk.Save()
$startLnk = Join-Path ([Environment]::GetFolderPath("Programs")) "Просвет.lnk"
$lnk2 = $ws.CreateShortcut($startLnk)
$lnk2.TargetPath = $exe
$lnk2.WorkingDirectory = $dst
$lnk2.Save()
Write-Host ""
Write-Host "Просвет установлен в: $dst"
Write-Host "Ярлык «Просвет» создан на рабочем столе и в меню Пуск."
Write-Host "Запустите его и нажмите большую кнопку питания (потребуется подтверждение UAC)."
