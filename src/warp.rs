//! Интеграция с установленным Cloudflare WARP (1.1.1.1) для Apex Legends.
//!
//! На части провайдеров серверы EA/Cloudflare недоступны на уровне IP — DPI-обход
//! (zapret/Prosvet) тут не помогает, а WARP меняет маршрут/адрес выхода.
//! Мы не держим WARP включённым постоянно: только пока запущен Apex Legends
//! (`r5apex*.exe`) и только если WARP установлен (`warp-cli.exe`) и включена
//! настройка `apex_warp`. После выхода игры WARP выключается, если его включили
//! мы сами.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarpStatus {
    Connected,
    Connecting,
    Disconnected,
    NotFound,
    Unknown,
}

impl WarpStatus {
    pub fn label(self) -> &'static str {
        match self {
            WarpStatus::Connected => "подключён",
            WarpStatus::Connecting => "подключение…",
            WarpStatus::Disconnected => "выключен",
            WarpStatus::NotFound => "warp-cli.exe не найден",
            WarpStatus::Unknown => "неизвестно",
        }
    }
}

/// Найти `warp-cli.exe`: env-переопределение (для тестов/нестандартной установки),
/// стандартные каталоги Cloudflare WARP и PATH.
pub fn find_cli() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("PROSVET_WARP_CLI") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(base) = std::env::var_os(var) {
            let base = PathBuf::from(base);
            dirs.push(base.join("Cloudflare").join("Cloudflare WARP"));
            dirs.push(base.join("Cloudflare WARP"));
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            dirs.push(dir);
        }
    }
    for d in dirs {
        let p = d.join("warp-cli.exe");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Запустить `warp-cli` с таймаутом; вернуть (код, объединённый stdout+stderr).
fn run(args: &[&str], timeout: Duration) -> Result<(i32, String), String> {
    let cli = find_cli().ok_or_else(|| "warp-cli.exe не найден".to_string())?;
    let mut cmd = Command::new(&cli);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(crate::util::CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("запуск warp-cli: {}", e))?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("warp-cli: таймаут".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("warp-cli: {}", e)),
        }
    };
    let mut out = String::new();
    if let Some(mut s) = child.stdout.take() {
        let _ = s.read_to_string(&mut out);
    }
    let mut err = String::new();
    if let Some(mut s) = child.stderr.take() {
        let _ = s.read_to_string(&mut err);
    }
    if !err.trim().is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&err);
    }
    Ok((status.code().unwrap_or(-1), out))
}

pub fn parse_status(text: &str) -> WarpStatus {
    for line in text.lines() {
        let l = line.trim().to_ascii_lowercase();
        let v = l
            .strip_prefix("status update:")
            .or_else(|| l.strip_prefix("state:"))
            .map(|s| s.trim());
        if let Some(v) = v {
            if v.starts_with("connected") {
                return WarpStatus::Connected;
            }
            if v.starts_with("connecting") {
                return WarpStatus::Connecting;
            }
            if v.starts_with("disconnected") {
                return WarpStatus::Disconnected;
            }
        }
    }
    let l = text.to_ascii_lowercase();
    if l.contains("status update: connected") || l.contains("state: connected") {
        WarpStatus::Connected
    } else if l.contains("connecting") {
        WarpStatus::Connecting
    } else if l.contains("disconnected") {
        WarpStatus::Disconnected
    } else {
        WarpStatus::Unknown
    }
}

pub fn status() -> WarpStatus {
    if find_cli().is_none() {
        return WarpStatus::NotFound;
    }
    match run(&["--accept-tos", "status"], Duration::from_secs(4)) {
        Ok((_, out)) => parse_status(&out),
        Err(_) => WarpStatus::Unknown,
    }
}

/// Включить WARP. Если регистрации ещё нет — пробуем зарегистрировать
/// бесплатный WARP и повторить подключение.
pub fn connect() -> Result<String, String> {
    match status() {
        WarpStatus::Connected | WarpStatus::Connecting => return Ok("already connected".into()),
        WarpStatus::NotFound => return Err("warp-cli.exe не найден".into()),
        _ => {}
    }
    let (code, out) = run(&["--accept-tos", "connect"], Duration::from_secs(20))?;
    let low = out.to_ascii_lowercase();
    if code == 0 || low.contains("success") {
        return Ok(out);
    }
    if low.contains("registration") || low.contains("register") {
        let _ = run(&["--accept-tos", "registration", "new"], Duration::from_secs(25));
        let (code2, out2) = run(&["--accept-tos", "connect"], Duration::from_secs(20))?;
        let low2 = out2.to_ascii_lowercase();
        if code2 == 0 || low2.contains("success") {
            return Ok(out2);
        }
        return Err(if out2.trim().is_empty() {
            "warp-cli connect: ошибка".into()
        } else {
            out2.trim().to_string()
        });
    }
    Err(if out.trim().is_empty() {
        "warp-cli connect: ошибка".into()
    } else {
        out.trim().to_string()
    })
}

pub fn disconnect() -> Result<(), String> {
    if find_cli().is_none() {
        return Ok(());
    }
    match run(&["--accept-tos", "disconnect"], Duration::from_secs(10)) {
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Процесс Apex Legends (DX11/DX12).
pub fn is_apex_exe(exe_lower: &str) -> bool {
    matches!(exe_lower, "r5apex.exe" | "r5apex_dx12.exe" | "r5apex_d3d12.exe")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_warp_status_formats() {
        assert_eq!(
            parse_status("Status update: Connected\n"),
            WarpStatus::Connected
        );
        assert_eq!(
            parse_status("Status update: Disconnected\nReason: Manual Disconnection\n"),
            WarpStatus::Disconnected
        );
        assert_eq!(
            parse_status("Status update: Connecting\n"),
            WarpStatus::Connecting
        );
        assert_eq!(parse_status("STATE: CONNECTED\n"), WarpStatus::Connected);
        assert_eq!(parse_status("STATE: DISCONNECTED\n"), WarpStatus::Disconnected);
        assert_eq!(parse_status("garbage"), WarpStatus::Unknown);
    }

    #[test]
    fn apex_executables_are_detected() {
        assert!(is_apex_exe("r5apex.exe"));
        assert!(is_apex_exe("r5apex_dx12.exe"));
        assert!(!is_apex_exe("steam.exe"));
        assert!(!is_apex_exe("notepad.exe"));
    }
}
