//! Сбор диагностики для тестеров: `%APPDATA%\Prosvet\diagnostics\diag-<дата>.zip`.
//! Внутри: report.txt (версия, ОС, ipconfig, proxy, процессы, hosts-блок),
//! config.sanitized.json (секрет Telegram замаскирован), хвосты логов
//! engine.log / tg_proxy.log, meta_edges.json, doh_backup.json,
//! switch_history.json, events.json и последний check_report.json.

use crate::backend::{CheckReport, HistoryEntry};
use crate::config::{Config, Paths};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct DiagInput<'a> {
    pub cfg: &'a Config,
    pub report: Option<&'a CheckReport>,
    pub history: &'a [HistoryEntry],
    pub summary: String,
    pub events: Vec<String>,
}

fn run_capture(program: &str, args: &[&str]) -> String {
    use std::os::windows::process::CommandExt;
    match std::process::Command::new(program)
        .args(args)
        .creation_flags(crate::util::CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => {
            let mut s = String::from_utf8_lossy(&o.stdout).to_string();
            if !o.stderr.is_empty() {
                s.push_str("\n[stderr]\n");
                s.push_str(&String::from_utf8_lossy(&o.stderr));
            }
            s.trim().to_string()
        }
        Err(e) => format!("(не удалось запустить {}: {})", program, e),
    }
}

fn relevant_processes() -> String {
    const HINTS: &[&str] = &[
        "prosvet",
        "winws",
        "windivert",
        "avp",
        "kav",
        "kaspersky",
        "msmpeng",
        "nortonsecurity",
        "avast",
        "avg",
        "drweb",
        "eset",
        "ekrn",
        "bitdefender",
        "mbam",
        "mcafee",
        "sophos",
        "vipre",
        "panda",
        "webroot",
        "comodo",
    ];
    let mut v: Vec<String> = crate::procs::enumerate_processes()
        .into_iter()
        .filter(|p| {
            let n = p.exe_lower();
            HINTS.iter().any(|h| n.contains(h))
        })
        .map(|p| format!("{} (pid {})", p.name, p.pid))
        .collect();
    v.sort();
    v.dedup();
    if v.is_empty() {
        "(нет)".into()
    } else {
        v.join(", ")
    }
}

fn hosts_prosvet_block() -> String {
    let hosts = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join(r"System32\drivers\etc\hosts");
    let Ok(text) = std::fs::read_to_string(&hosts) else {
        return "(hosts недоступен)".into();
    };
    let mut out = String::new();
    let mut in_block = false;
    for line in text.lines() {
        if line.contains("PROSVET HOSTS BEGIN") {
            in_block = true;
        }
        if in_block {
            out.push_str(line);
            out.push('\n');
        }
        if line.contains("PROSVET HOSTS END") {
            in_block = false;
        }
    }
    if out.is_empty() {
        "(блок Prosvet в hosts отсутствует)".into()
    } else {
        out
    }
}

/// Скопировать хвост файла (не больше `max_bytes`) с заголовком.
fn write_tail(dst: &Path, src: &Path, max_bytes: u64) {
    let Ok(mut f) = std::fs::File::open(src) else {
        return;
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > max_bytes {
        let _ = f.seek(SeekFrom::Start(len - max_bytes));
    }
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    let mut data = format!(
        "# {} (tail {} of {} bytes)\n",
        src.display(),
        buf.len(),
        len
    )
    .into_bytes();
    data.extend_from_slice(&buf);
    let _ = std::fs::write(dst, data);
}

/// Вытащить из всего engine.log строки встроенного WARP (и начала сессий),
/// чтобы они не терялись, даже если хвост 1.5 МБ занят обычными progress-логами.
fn write_warp_lines(dst: &Path, src: &Path) {
    let Ok(data) = std::fs::read(src) else {
        return;
    };
    let text = String::from_utf8_lossy(&data);
    let mut out = String::new();
    for line in text.lines() {
        let l = line.trim_end();
        if l.contains("warp-tunnel") || l.starts_with("intercept:") {
            out.push_str(l);
            out.push('\n');
            if out.len() > 2_000_000 {
                break;
            }
        }
    }
    let _ = std::fs::write(dst, out);
}

fn sanitized_config(cfg: &Config) -> Config {
    let mut c = cfg.clone();
    if !c.tg_proxy_secret.trim().is_empty() {
        c.tg_proxy_secret = "***".into();
    }
    c
}

/// Собрать диагностику и вернуть путь к zip (или к папке, если zip не удался).
pub fn collect(paths: &Paths, input: &DiagInput) -> Result<String, String> {
    let base = paths.data_dir.join("diagnostics");
    std::fs::create_dir_all(&base).map_err(|e| e.to_string())?;
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let mut dir = base.join(format!("diag-{}", stamp));
    let mut n = 2;
    while dir.exists() {
        dir = base.join(format!("diag-{}-{}", stamp, n));
        n += 1;
    }
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    let mut rep = String::new();
    rep.push_str(&format!(
        "Просвет {}\nВремя: {}\n\n",
        crate::VERSION,
        chrono::Local::now().format("%d.%m.%Y %H:%M:%S")
    ));
    rep.push_str(&input.summary);
    rep.push_str("\n\n=== Версия ОС ===\n");
    rep.push_str(&run_capture("cmd", &["/C", "ver"]));
    rep.push_str("\n\n=== DNS-серверы (PowerShell) ===\n");
    rep.push_str(&run_capture(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-DnsClientServerAddress -AddressFamily IPv4,IPv6 | Where-Object { $_.ServerAddresses } | ForEach-Object { \"$($_.InterfaceAlias) [$($_.AddressFamily)]: $($_.ServerAddresses -join ', ')\" }",
        ],
    ));
    rep.push_str("\n\n=== Сеть: IP и шлюзы (PowerShell) ===\n");
    rep.push_str(&run_capture(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-NetIPConfiguration | ForEach-Object { \"$($_.InterfaceAlias): IPv4=$($_.IPv4Address.IPAddress -join ',') GW=$($_.IPv4DefaultGateway.NextHop -join ',')\" }",
        ],
    ));
    rep.push_str("\n\n=== netsh winhttp show proxy ===\n");
    rep.push_str(&run_capture("netsh", &["winhttp", "show", "proxy"]));
    rep.push_str("\n\n=== Переменные proxy ===\n");
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ] {
        if let Ok(v) = std::env::var(k) {
            rep.push_str(&format!("{}={}\n", k, v));
        }
    }
    rep.push_str("\n=== Релевантные процессы ===\n");
    rep.push_str(&relevant_processes());
    rep.push_str("\n\n=== hosts: блок Prosvet ===\n");
    rep.push_str(&hosts_prosvet_block());
    rep.push('\n');
    // UTF-8 BOM — чтобы report.txt нормально открывался в Блокноте Windows.
    let mut rep_bytes = vec![0xEF, 0xBB, 0xBF];
    rep_bytes.extend_from_slice(rep.as_bytes());
    let _ = std::fs::write(dir.join("report.txt"), rep_bytes);

    if let Ok(s) = serde_json::to_string_pretty(&sanitized_config(input.cfg)) {
        let _ = std::fs::write(dir.join("config.sanitized.json"), s);
    }
    write_tail(
        &dir.join("engine.log"),
        &paths.logs().join("engine.log"),
        1_500_000,
    );
    let warp_log = paths.logs().join("warp_tunnel.log");
    if warp_log.exists() {
        write_tail(&dir.join("warp_tunnel.log"), &warp_log, 768_000);
    } else {
        write_warp_lines(&dir.join("warp_tunnel.log"), &paths.logs().join("engine.log"));
    }
    write_tail(
        &dir.join("tg_proxy.log"),
        &paths.logs().join("tg_proxy.log"),
        1_000_000,
    );
    for name in ["meta_edges.json", "doh_backup.json"] {
        let src = paths.data_dir.join(name);
        if src.exists() {
            let _ = std::fs::copy(&src, dir.join(name));
        }
    }
    if let Ok(s) = serde_json::to_string_pretty(input.history) {
        let _ = std::fs::write(dir.join("switch_history.json"), s);
    }
    if let Ok(s) = serde_json::to_string_pretty(&input.events) {
        let _ = std::fs::write(dir.join("events.json"), s);
    }
    if let Some(r) = input.report {
        if let Ok(s) = serde_json::to_string_pretty(r) {
            let _ = std::fs::write(dir.join("check_report.json"), s);
        }
    }

    // Zip через Compress-Archive (PowerShell есть на Windows 10/11).
    let zip = base.join(format!(
        "{}.zip",
        dir.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("diag")
    ));
    let _ = std::fs::remove_file(&zip);
    let ps = format!(
        "Compress-Archive -Path '{}' -DestinationPath '{}' -Force",
        dir.join("*").display().to_string().replace('\'', "''"),
        zip.display().to_string().replace('\'', "''")
    );
    let _ = run_capture(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &ps,
        ],
    );
    if zip.exists() {
        let _ = std::fs::remove_dir_all(&dir);
        Ok(zip.display().to_string())
    } else {
        Ok(dir.display().to_string())
    }
}

/// Замаскированный конфиг (для тестов/повторного использования).
pub fn sanitized_config_json(cfg: &Config) -> String {
    serde_json::to_string_pretty(&sanitized_config(cfg)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_secret_is_masked() {
        let mut cfg = Config::default();
        cfg.tg_proxy_secret = "0123456789abcdef0123456789abcdef".into();
        let s = sanitized_config_json(&cfg);
        assert!(!s.contains("0123456789abcdef"));
        assert!(s.contains("\"***\""));
        let c2 = sanitized_config(&cfg);
        assert_eq!(c2.tg_proxy_secret, "***");
        assert_eq!(c2.tg_proxy_port, cfg.tg_proxy_port);
    }
}
