//! Проверка доступности сервисов: полное TLS-рукопожатие через переданный
//! сокет (DPI обычно рвёт соединение на ClientHello, поэтому TCP-connect
//! недостаточно).

use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeResult {
    pub name: String,
    pub host: String,
    pub ok: bool,
    pub ms: u64,
    pub error: String,
    /// доступность через встроенный Telegram-прокси (прямая проверка не прошла)
    #[serde(default)]
    pub via_proxy: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Target {
    pub id: &'static str,
    pub name: &'static str,
    pub host: &'static str,
}

pub const TARGETS: &[Target] = &[
    Target { id: "discord", name: "Discord", host: "discord.com" },
    Target { id: "youtube", name: "YouTube", host: "www.youtube.com" },
    Target { id: "instagram", name: "Instagram", host: "www.instagram.com" },
    Target { id: "telegram", name: "Telegram", host: "telegram.org" },
    Target { id: "twitch", name: "Twitch", host: "www.twitch.tv" },
    Target { id: "x", name: "X (Twitter)", host: "x.com" },
    Target { id: "soundcloud", name: "SoundCloud", host: "soundcloud.com" },
    Target { id: "facebook", name: "Facebook", host: "www.facebook.com" },
    Target { id: "whatsapp", name: "WhatsApp", host: "web.whatsapp.com" },
    Target { id: "viber", name: "Viber", host: "www.viber.com" },
    Target { id: "signal", name: "Signal", host: "signal.org" },
    Target { id: "linkedin", name: "LinkedIn", host: "www.linkedin.com" },
    Target { id: "tiktok", name: "TikTok", host: "www.tiktok.com" },
    Target { id: "threads", name: "Threads", host: "www.threads.net" },
    Target { id: "meduza", name: "Meduza", host: "meduza.io" },
    Target { id: "bbc", name: "BBC", host: "www.bbc.com" },
    Target { id: "dw", name: "DW", host: "www.dw.com" },
    Target { id: "svoboda", name: "Радио Свобода", host: "www.svoboda.org" },
    Target { id: "patreon", name: "Patreon", host: "www.patreon.com" },
    Target { id: "rutracker", name: "RuTracker", host: "rutracker.org" },
];

/// Short list used by the autopilot (faster sweep). Только заблокированные
/// сервисы: Twitch/Spotify/Steam открываются напрямую и исключены из проверок.
/// Telegram исключён: при IP-блокировке он работает через встроенный
/// MTProto→WebSocket прокси (tg_proxy) и не зависит от DPI-стратегии —
/// иначе `telegram.org` всегда давал бы ложный провал в автопилоте.
pub const AUTOPILOT_TARGETS: &[&str] = &["discord", "youtube", "instagram", "x", "soundcloud"];

/// Резолв A-записи через встроенный DoH (doh.sb → NextDNS → google → cloudflare).
/// Используется для диагностики DNS-блокировки и при включённом `doh_enabled`.
pub fn doh_resolve_a(host: &str) -> Result<Vec<Ipv4Addr>, String> {
    crate::doh::resolve_a(host)
}

fn try_addrs(
    host: &str,
    started: Instant,
    deadline: Instant,
    addrs: &[SocketAddr],
) -> Result<u64, String> {
    let connector = native_tls::TlsConnector::builder()
        .build()
        .map_err(|e| format!("TLS init: {}", e))?;
    let mut last_err = String::from("нет адресов");
    let candidates: Vec<&SocketAddr> = addrs.iter().take(6).collect();
    let n = candidates.len().max(1);
    for (idx, addr) in candidates.into_iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < Duration::from_millis(80) {
            break;
        }
        // Делим оставшийся дедлайн между кандидатами, чтобы заблокированный IP
        // не съел всё время и был шанс достучаться до рабочего (Meta и др.).
        let mut budget = remaining / (n - idx).max(1) as u32;
        if budget > Duration::from_millis(1500) {
            budget = Duration::from_millis(1500);
        }
        if budget < Duration::from_millis(80) {
            break;
        }
        match TcpStream::connect_timeout(addr, budget) {
            Ok(stream) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining < Duration::from_millis(80) {
                    last_err = "TLS: таймаут".into();
                    break;
                }
                let _ = stream.set_read_timeout(Some(remaining));
                let _ = stream.set_write_timeout(Some(remaining));
                match connector.connect(host, stream) {
                    Ok(_tls) => return Ok(started.elapsed().as_millis() as u64),
                    Err(e) => {
                        last_err = format!("TLS: {}", short_err(&e.to_string()));
                    }
                }
            }
            Err(e) => {
                last_err = format!("TCP: {}", short_err(&e.to_string()));
            }
        }
    }
    Err(last_err)
}

pub fn probe_host(host: &str, timeout_ms: u64) -> Result<u64, String> {
    probe_host_ex(host, timeout_ms, false)
}

/// Проверка TLS-рукопожатия. При `use_doh` адреса резолвятся встроенным DoH
/// (живёт даже при DNS-блокировке провайдера); иначе системный DNS.
pub fn probe_host_ex(host: &str, timeout_ms: u64, use_doh: bool) -> Result<u64, String> {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(timeout_ms.max(300));
    let mut doh_fail: Option<String> = None;
    if use_doh {
        // При включённом DoH резолвим только через него: если адреса получены —
        // пробуем TLS именно по ним (без двойной попытки и двойного таймаута).
        match crate::doh::resolve_a(host) {
            Ok(ips) if !ips.is_empty() => {
                let addrs: Vec<SocketAddr> = ips
                    .iter()
                    .map(|ip| SocketAddr::new(std::net::IpAddr::V4(*ip), 443))
                    .collect();
                // DoH-резолв Meta-доменов может перебирать reachable IP (1–2 с);
                // TLS-рукопожатию даём собственный бюджет времени.
                let tls_deadline = Instant::now() + Duration::from_millis(timeout_ms.max(300));
                return try_addrs(host, started, tls_deadline, &addrs);
            }
            Ok(_) => return Err("DoH: нет A-записей".into()),
            Err(e) => doh_fail = Some(format!("DoH: {}", short_err(&e))),
        }
    }
    let addrs: Vec<SocketAddr> = match (host, 443).to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => {
            if let Some(err) = doh_fail {
                return Err(err);
            }
            return Err(match doh_resolve_a(host) {
                Ok(ips) if !ips.is_empty() => format!(
                    "DNS: не резолвится; через DoH есть {} — включите DNS через HTTPS",
                    ips[0]
                ),
                _ => format!("DNS: {}", e),
            });
        }
    };
    if addrs.is_empty() {
        return Err(doh_fail.unwrap_or_else(|| "DNS: нет адресов".into()));
    }
    try_addrs(host, started, deadline, &addrs)
}

fn short_err(s: &str) -> String {
    let s = s.replace('\n', " ");
    let s = s.trim();
    if s.chars().count() > 90 {
        s.chars().take(90).collect::<String>() + "…"
    } else {
        s.to_string()
    }
}

pub fn probe_list(targets: &[Target], timeout_ms: u64) -> Vec<ProbeResult> {
    probe_list_ex(targets, timeout_ms, false)
}

pub fn probe_list_ex(targets: &[Target], timeout_ms: u64, use_doh: bool) -> Vec<ProbeResult> {
    let results: Vec<ProbeResult> = std::thread::scope(|scope| {
        let handles: Vec<_> = targets
            .iter()
            .map(|t| {
                scope.spawn(move || {
                    let host = t.host;
                    let name = t.name;
                    match probe_host_ex(host, timeout_ms, use_doh) {
                        Ok(ms) => ProbeResult {
                            name: name.to_string(),
                            host: host.to_string(),
                            ok: true,
                            ms,
                            error: String::new(),
                            via_proxy: false,
                        },
                        Err(error) => ProbeResult {
                            name: name.to_string(),
                            host: host.to_string(),
                            ok: false,
                            ms: 0,
                            error,
                            via_proxy: false,
                        },
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or(ProbeResult {
                name: "?".into(),
                host: "?".into(),
                ok: false,
                ms: 0,
                error: "поток проверки аварийно завершился".into(),
                via_proxy: false,
            }))
            .collect()
    });
    results
}

pub fn probe_all(timeout_ms: u64) -> Vec<ProbeResult> {
    probe_list(TARGETS, timeout_ms)
}

pub fn probe_all_ex(timeout_ms: u64, use_doh: bool) -> Vec<ProbeResult> {
    probe_list_ex(TARGETS, timeout_ms, use_doh)
}

pub fn probe_autopilot(timeout_ms: u64) -> Vec<ProbeResult> {
    probe_autopilot_ex(timeout_ms, false)
}

pub fn probe_autopilot_ex(timeout_ms: u64, use_doh: bool) -> Vec<ProbeResult> {
    let targets: Vec<Target> = TARGETS
        .iter()
        .filter(|t| AUTOPILOT_TARGETS.contains(&t.id))
        .copied()
        .collect();
    probe_list_ex(&targets, timeout_ms, use_doh)
}

/// Цели мониторинга auto_switch: только сервисы, которые обход реально может
/// починить (без DNS-блокировок Instagram/Facebook/WhatsApp и Telegram).
pub const HEALTH_TARGETS: &[&str] = &["discord", "youtube", "x", "soundcloud", "rutracker", "twitch"];

pub fn probe_health(timeout_ms: u64, use_doh: bool) -> Vec<ProbeResult> {
    let targets: Vec<Target> = TARGETS
        .iter()
        .filter(|t| HEALTH_TARGETS.contains(&t.id))
        .copied()
        .collect();
    probe_list_ex(&targets, timeout_ms, use_doh)
}
