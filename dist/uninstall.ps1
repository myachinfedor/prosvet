# Просвет — удаление (откатывает системный DoH и hosts-блок Prosvet)
$ErrorActionPreference = "SilentlyContinue"
$dst = Join-Path $env:LOCALAPPDATA "Programs\Prosvet"
$cli = Join-Path $dst "Prosvet-cli.exe"
$hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
$dohBackup = Join-Path $env:APPDATA "Prosvet\doh_backup.json"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$hasHostsBlock = $false
if (Test-Path $hostsPath) {
    $h = Get-Content $hostsPath -Raw -ErrorAction SilentlyContinue
    if ($h -and $h.Contains("# >>> PROSVET HOSTS BEGIN")) { $hasHostsBlock = $true }
}
$hasDoh = Test-Path $dohBackup

# Для отката DoH/hosts нужны права администратора — перезапускаемся с UAC
if (-not $isAdmin -and ($hasHostsBlock -or $hasDoh)) {
    $argLine = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"'
    if ($args -contains "-Purge") { $argLine += ' -Purge' }
    try {
        $p = Start-Process powershell -Verb RunAs -ArgumentList $argLine -PassThru -Wait
        if ($p.ExitCode -eq 0) { exit 0 }
    } catch {}
}

Get-Process Prosvet,Prosvet-cli,winws2 -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800

# Откат системных изменений: DNS-over-HTTPS и hosts
if (Test-Path $cli) {
    & $cli doh off 2>$null | Out-Null
    & $cli hosts remove 2>$null | Out-Null
} else {
    if ($hasDoh -and $isAdmin) {
        $bk = Get-Content $dohBackup -Raw | ConvertFrom-Json
        foreach ($e in @($bk)) {
            $idx = [int]$e.index
            if ($e.dhcp) {
                Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction SilentlyContinue | Out-Null
            } else {
                Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @($e.servers) -ErrorAction SilentlyContinue | Out-Null
            }
        }
        Remove-Item $dohBackup -Force -ErrorAction SilentlyContinue
        Clear-DnsClientCache -ErrorAction SilentlyContinue
    }
    if ($hasHostsBlock -and $isAdmin) {
        $h = Get-Content $hostsPath -Raw -ErrorAction SilentlyContinue
        $re = '(?ms)^' + [regex]::Escape('# >>> PROSVET HOSTS BEGIN') + '.*?' + [regex]::Escape('# <<< PROSVET HOSTS END <<<') + '\r?\n?'
        $new = [regex]::Replace($h, $re, '')
        [IO.File]::WriteAllText($hostsPath, $new, (New-Object Text.UTF8Encoding($false)))
    }
}

Remove-Item (Join-Path ([Environment]::GetFolderPath("Desktop")) "Просвет.lnk") -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path ([Environment]::GetFolderPath("Programs")) "Просвет.lnk") -Force -ErrorAction SilentlyContinue
& schtasks /Delete /TN "Prosvet" /F 2>$null | Out-Null
if (Test-Path $dst) { Remove-Item $dst -Recurse -Force -ErrorAction SilentlyContinue }
Remove-Item (Join-Path $env:APPDATA "Prosvet\update") -Recurse -Force -ErrorAction SilentlyContinue

if ($args -contains "-Purge") {
    Remove-Item (Join-Path $env:APPDATA "Prosvet") -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Удалены программа, ярлыки, задача автозапуска, системный DoH/hosts и настройки."
} else {
    Write-Host "Программа, ярлыки и задача автозапуска удалены; системный DoH и hosts возвращены в исходное состояние. Настройки остались в %APPDATA%\Prosvet (удалить: uninstall.ps1 -Purge)."
}
