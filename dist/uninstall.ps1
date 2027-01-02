# Просвет — удаление (откатывает системный DoH и hosts-блок Prosvet)
$ErrorActionPreference = "Continue"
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
# Системный DNS мог остаться на 127.0.0.1/DoH-серверах Prosvet даже без doh_backup.json.
$hasProsvetDns = $false
try {
    $dns = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue
    foreach ($d in @($dns)) {
        if ($d.ServerAddresses -contains '45.11.45.11' -or $d.ServerAddresses -contains '217.146.2.63' -or ($hasDoh -and $d.ServerAddresses -contains '127.0.0.1')) {
            $hasProsvetDns = $true
        }
    }
} catch {}

$needRollback = ($hasHostsBlock -or $hasDoh -or $hasProsvetDns)
# Для отката DoH/hosts нужны права администратора — перезапускаемся с UAC.
# Если UAC отклонён или повышенный процесс завершился с ошибкой — НЕ удаляем
# программу (иначе DNS/hosts останутся сломанными, а чинить будет нечем).
if (-not $isAdmin -and $needRollback) {
    $argLine = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"'
    if ($args -contains "-Purge") { $argLine += ' -Purge' }
    try {
        $psExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
        $p = Start-Process $psExe -Verb RunAs -ArgumentList $argLine -PassThru -Wait
        if ($p -and $p.ExitCode -eq 0) { exit 0 }
        Write-Host "Отмена UAC или ошибка отката системных настроек — удаление прервано, программа оставлена."
        exit 1
    } catch {
        Write-Host "Не удалось получить права администратора — удаление прервано, программа оставлена."
        exit 1
    }
}

Get-Process Prosvet,Prosvet-cli,winws2 -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800

$rollbackOk = $true
# Откат системных изменений: DNS-over-HTTPS и hosts
if ($hasDoh -or $hasProsvetDns) {
    if (Test-Path $cli) {
        & $cli doh off 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { $rollbackOk = $false }
    } elseif ($isAdmin) {
        $restored = $false
        if ($hasDoh) {
            try {
                $bk = Get-Content $dohBackup -Raw | ConvertFrom-Json
                foreach ($e in @($bk)) {
                    $idx = [int]$e.index
                    if ($e.dhcp) {
                        Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction Stop | Out-Null
                    } else {
                        Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @($e.servers) -ErrorAction Stop | Out-Null
                    }
                }
                Remove-Item $dohBackup -Force -ErrorAction SilentlyContinue
                Clear-DnsClientCache -ErrorAction SilentlyContinue
                $restored = $true
            } catch { $restored = $false }
        } else {
            # Без бэкапа трогаем только адреса, которые ставит Prosvet (не 1.1.1.1/8.8.8.8).
            try {
                foreach ($i in Get-NetIPInterface -AddressFamily IPv4) {
                    if ($i.ConnectionState -ne 'Connected') { continue }
                    $d = Get-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
                    if ($d -and ($d.ServerAddresses -contains '45.11.45.11' -or $d.ServerAddresses -contains '217.146.2.63' -or $d.ServerAddresses -contains '127.0.0.1')) {
                        Set-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -ResetServerAddresses -ErrorAction Stop | Out-Null
                    }
                }
                Clear-DnsClientCache -ErrorAction SilentlyContinue
                $restored = $true
            } catch { $restored = $false }
        }
        if (-not $restored) { $rollbackOk = $false }
    } else {
        $rollbackOk = $false
    }
}
if ($hasHostsBlock) {
    if (Test-Path $cli) {
        & $cli hosts remove 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { $rollbackOk = $false }
    } elseif ($isAdmin) {
        try {
            $h = [IO.File]::ReadAllText($hostsPath, [Text.Encoding]::UTF8)
            $re = '(?ms)^' + [regex]::Escape('# >>> PROSVET HOSTS BEGIN') + '.*?' + [regex]::Escape('# <<< PROSVET HOSTS END <<<') + '\r?\n?'
            $new = [regex]::Replace($h, $re, '')
            [IO.File]::WriteAllText($hostsPath, $new, (New-Object Text.UTF8Encoding($false)))
        } catch { $rollbackOk = $false }
    } else {
        $rollbackOk = $false
    }
}
if (-not $rollbackOk) {
    Write-Host "Не удалось вернуть системный DNS/hosts — удаление прервано, программа оставлена. Запустите uninstall.ps1 от имени администратора."
    exit 1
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
