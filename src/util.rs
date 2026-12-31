use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_hms() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

pub fn now_hm() -> String {
    chrono::Local::now().format("%H:%M").to_string()
}

pub fn format_unix(secs: u64) -> String {
    match chrono::DateTime::from_timestamp(secs as i64, 0) {
        Some(dt) => dt
            .with_timezone(&chrono::Local)
            .format("%d.%m.%Y %H:%M")
            .to_string(),
        None => "—".into(),
    }
}

pub fn fmt_duration(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

pub fn human_bytes(n: u64) -> String {
    if n >= 1_048_576 {
        format!("{:.1} МБ", n as f64 / 1_048_576.0)
    } else if n >= 1024 {
        format!("{:.0} КБ", n as f64 / 1024.0)
    } else {
        format!("{} Б", n)
    }
}

pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Windows 10/11 "app mode" light theme flag from the registry.
pub fn system_prefers_light() -> bool {
    use std::os::windows::process::CommandExt;
    let out = Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "/v",
            "AppsUseLightTheme",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match out {
        Ok(o) => {
            let s = String::from_utf8_lossy(&o.stdout);
            s.contains("0x1")
        }
        Err(_) => false,
    }
}

/// Хэш текущей конфигурации IPv4-адресов интерфейсов: меняется при смене
/// сети/Wi-Fi (DHCP-адрес, подключение/отключение адаптера). Используется
/// контроллером для обнаружения смены сети и перепроверки доступности.
pub fn net_fingerprint() -> u64 {
    #[cfg(windows)]
    unsafe {
        use windows::Win32::NetworkManagement::IpHelper::{GetIpAddrTable, MIB_IPADDRTABLE};
        let mut size = 0u32;
        let _ = GetIpAddrTable(None, &mut size, false);
        if size == 0 {
            return 0;
        }
        let mut buf = vec![0u8; size as usize];
        if GetIpAddrTable(
            Some(buf.as_mut_ptr() as *mut MIB_IPADDRTABLE),
            &mut size,
            false,
        ) != 0
        {
            return 0;
        }
        let table = &*(buf.as_ptr() as *const MIB_IPADDRTABLE);
        let n = (table.dwNumEntries as usize).min(buf.len() / std::mem::size_of::<u32>());
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), n);
        let mut vals: Vec<(u32, u32)> = rows
            .iter()
            .filter_map(|r| {
                if r.dwAddr == 0 {
                    return None;
                }
                let first = *r.dwAddr.to_ne_bytes().first().unwrap_or(&0);
                if first == 127 {
                    return None; // loopback
                }
                Some((r.dwAddr, r.dwIndex))
            })
            .collect();
        vals.sort_unstable();
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for (addr, idx) in vals {
            h ^= ((addr as u64) << 32) | idx as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }
    #[cfg(not(windows))]
    {
        0
    }
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows".into())
}

/// "Prosvet" scheduled task for autostart with highest privileges.
pub fn autostart_enabled() -> bool {
    use std::os::windows::process::CommandExt;
    Command::new("schtasks")
        .args(["/Query", "/TN", "Prosvet"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Legacy Flowseal service `zapret` (installed via service.bat) is running.
pub fn zapret_service_running() -> bool {
    use std::os::windows::process::CommandExt;
    match Command::new("sc")
        .args(["query", "zapret"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .to_ascii_uppercase()
            .contains("RUNNING"),
        Err(_) => false,
    }
}

/// Stop the legacy `zapret` service so two winws2 instances don't conflict.
/// Returns true if a running service was stopped.
pub fn stop_legacy_zapret() -> bool {
    use std::os::windows::process::CommandExt;
    if !zapret_service_running() {
        return false;
    }
    let _ = Command::new("sc")
        .args(["stop", "zapret"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    for _ in 0..25 {
        std::thread::sleep(Duration::from_millis(150));
        if !zapret_service_running() {
            break;
        }
    }
    true
}

/// Завершить оставшиеся процессы winws2 (осиротевшие после сбоя или
/// остановленную службу zapret), чтобы два движка не конфликтовали.
pub fn kill_winws2_processes() {
    use std::os::windows::process::CommandExt;
    let _ = Command::new("taskkill")
        .args(["/IM", "winws2.exe", "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    std::thread::sleep(Duration::from_millis(150));
}

pub fn set_autostart(enable: bool, start_minimized: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    if enable {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut tr = format!("\"{}\" --start", exe.display());
        if start_minimized {
            tr.push_str(" --minimized");
        }
        let out = Command::new("schtasks")
            .args([
                "/Create", "/TN", "Prosvet", "/TR", &tr, "/SC", "ONLOGON", "/RL", "HIGHEST",
                "/F",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            let msg = String::from_utf8_lossy(&out.stderr);
            let msg2 = String::from_utf8_lossy(&out.stdout);
            Err(format!(
                "не удалось создать задачу автозапуска (нужны права администратора): {} {}",
                msg.trim(),
                msg2.trim()
            ))
        }
    } else {
        let out = Command::new("schtasks")
            .args(["/Delete", "/TN", "Prosvet", "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() || !autostart_enabled() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn net_fingerprint_is_stable() {
        let a = super::net_fingerprint();
        let b = super::net_fingerprint();
        assert_eq!(a, b);
    }
}
