//! Native-движок, шаг 1: режим наблюдения через WinDivert (FLAG_SNIFF).
//! Пакеты только копируются (не перехватываются), поэтому режим безопасен и не
//! влияет на сеть. Он проверяет на живом трафике готовые блоки `native.rs`
//! (разбор IPv4/TCP/UDP, TLS ClientHello SNI, QUIC Initial, DomainMatcher)
//! и станет основой для desync-действий (fake/split/seqovl).

use crate::native::{is_quic_initial, parse_tls_client_hello, DomainMatcher};
use crate::windivert::{Handle, FLAG_SNIFF};
use std::path::Path;

#[derive(Debug, Default, Clone)]
pub struct SniffStats {
    pub packets: u64,
    pub tcp443: u64,
    pub udp443: u64,
    pub tls_hello: u64,
    pub quic_initial: u64,
    pub sni_found: u64,
    pub matched: u64,
    pub sample_sni: Vec<String>,
}

/// Разбор IPv4/IPv6-пакета: (протокол, src_port, dst_port, payload L4).
pub fn parse_ip_payload(pkt: &[u8]) -> Option<(u8, u16, u16, &[u8])> {
    let info = crate::desync::ip_info(pkt)?;
    let l4 = &pkt[info.l4..info.total];
    match info.proto {
        6 => {
            if l4.len() < 20 {
                return None;
            }
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let doff = ((l4[12] >> 4) as usize) * 4;
            if doff < 20 || doff > l4.len() {
                return None;
            }
            Some((6, sport, dport, &l4[doff..]))
        }
        17 => {
            if l4.len() < 8 {
                return None;
            }
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            Some((17, sport, dport, &l4[8..]))
        }
        _ => None,
    }
}

/// Наблюдение за исходящим трафиком порта 443: считает TLS ClientHello/QUIC
/// Initial и домены, совпавшие с matcher. Требует прав администратора.
pub fn sniff(
    dll: &Path,
    filter: &str,
    max_packets: u64,
    matcher: &DomainMatcher,
) -> Result<SniffStats, String> {
    sniff_timed(dll, filter, max_packets, 0, matcher)
}

/// То же, но с idle-таймаутом приёма (мс): по таймауту (ERROR_NO_DATA=232) цикл
/// завершается и возвращает накопленную статистику. Нужно для CLI/диагностики.
pub fn sniff_timed(
    dll: &Path,
    filter: &str,
    max_packets: u64,
    idle_timeout_ms: u64,
    matcher: &DomainMatcher,
) -> Result<SniffStats, String> {
    let handle = Handle::open(dll, filter, FLAG_SNIFF)?;
    if idle_timeout_ms > 0 {
        handle.set_recv_timeout(idle_timeout_ms);
    }
    let mut stats = SniffStats::default();
    let mut buf = vec![0u8; 65535];
    while stats.packets < max_packets {
        let n = match handle.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if e.contains("код 232") => break, // ERROR_NO_DATA — таймаут
            Err(e) => return Err(e),
        };
        stats.packets += 1;
        let Some((proto, _sp, dp, payload)) = parse_ip_payload(&buf[..n]) else {
            continue;
        };
        if dp != 443 {
            continue;
        }
        match proto {
            6 => {
                stats.tcp443 += 1;
                if let Some(info) = parse_tls_client_hello(payload) {
                    stats.tls_hello += 1;
                    if let Some(sni) = info.sni {
                        stats.sni_found += 1;
                        if matcher.matches(&sni) {
                            stats.matched += 1;
                        }
                        if stats.sample_sni.len() < 12 && !stats.sample_sni.contains(&sni) {
                            stats.sample_sni.push(sni);
                        }
                    }
                }
            }
            17 => {
                stats.udp443 += 1;
                if is_quic_initial(payload) {
                    stats.quic_initial += 1;
                }
            }
            _ => {}
        }
    }
    Ok(stats)
}

/// Фильтр WinDivert для наблюдения (узкий: только исходящий 443).
pub const SNIFF_FILTER: &str = "outbound and (tcp.DstPort == 443 or udp.DstPort == 443)";

/// Фильтр для перехвата (native-режим, flags=0): исходящие порты ALT13 +
/// Discord Media (2053,2083,2087,2096,8443), DoT/DoQ (853), Telegram MTProto
/// (5222) и голос Discord.
pub const INTERCEPT_FILTER: &str = "outbound and (tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443 or tcp.DstPort == 853 or tcp.DstPort == 5222 or udp.DstPort == 443 or udp.DstPort == 853 or (udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 50000 and udp.DstPort <= 50100))";

/// Фильтр второго (SNIFF) хэндла для autottl: входящие ответы серверов,
/// по их TTL/Hop Limit оценивается число хопов до сервера (orig_ttl - incoming_ttl).
pub const INBOUND_TTL_FILTER: &str = "inbound and (tcp.SrcPort == 443 or udp.SrcPort == 443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443 or tcp.SrcPort == 853 or udp.SrcPort == 853 or tcp.SrcPort == 5222)";

#[derive(Debug, Default, Clone)]
pub struct InterceptStats {
    pub packets: u64,
    pub bypassed: u64,
    pub passed: u64,
    pub errors: u64,
    /// Сколько пакетов отправлено в составе desync (фейки + фрагменты).
    pub desync_packets: u64,
    pub by_domain_tls: u64,
    pub by_googlevideo: u64,
    pub by_youtube: u64,
    pub by_ip_quic: u64,
    pub by_domain_quic: u64,
    pub by_discord_voice: u64,
    pub by_ip_tls: u64,
    pub by_telegram: u64,
    pub by_dot: u64,
    /// Потоки защищённых процессов, пропущенные без единого изменения.
    pub protected_skipped: u64,
    /// Сколько потоков получило TTL фейка через autottl и последний TTL.
    pub autottl_flows: u64,
    pub autottl_last_ttl: u8,
}

fn record_profile(stats: &mut InterceptStats, p: crate::flow::Profile) {
    match p {
        crate::flow::Profile::DomainTls => stats.by_domain_tls += 1,
        crate::flow::Profile::Googlevideo => stats.by_googlevideo += 1,
        crate::flow::Profile::Youtube => stats.by_youtube += 1,
        crate::flow::Profile::IpQuic => stats.by_ip_quic += 1,
        crate::flow::Profile::DomainQuic => stats.by_domain_quic += 1,
        crate::flow::Profile::DiscordVoice => stats.by_discord_voice += 1,
        crate::flow::Profile::IpTls => stats.by_ip_tls += 1,
        crate::flow::Profile::Telegram => stats.by_telegram += 1,
        crate::flow::Profile::Dot => stats.by_dot += 1,
        _ => {}
    }
}

/// Native-режим: перехват (WinDivert flags=0), планирование через
/// `planner::plan_packet` (ALT13-профили) и отправка результата обратно.
/// Каждый принятый пакет обязательно отправляется: либо как есть, либо
/// фейками + оригиналом, либо фрагментами (multisplit/hostfakesplit).
/// Экспериментально, для запуска нужны права администратора (CLI: intercept).
pub fn run_intercept(
    dll: &Path,
    filter: &str,
    routing: &crate::planner::NativeRouting,
    blobs: &crate::planner::Alt13Blobs,
    opts: &crate::planner::PlanOpts,
    cfg: &crate::config::Config,
    mut progress: impl FnMut(&InterceptStats),
) -> Result<InterceptStats, String> {
    use crate::flow::FlowTable;
    use crate::planner::{flow_key_of, plan_packet, PacketCtx, Plan};
    use std::collections::{HashMap, HashSet};
    // Режим встроенного WARP для Apex Legends: broad-фильтр + тот же хэндл,
    // трафик целевых процессов уходит в туннель, остальные пакеты идут через
    // обычный DPI-планировщик ниже.
    let tunnel_mode = std::env::var("PROSVET_APEX_TUNNEL")
        .map(|v| v == "1")
        .unwrap_or(false);
    let mut warp: Option<crate::warp_tunnel::WarpTunnel> = None;
    let mut tunnel_filter: Option<String> = None;
    if tunnel_mode {
        let data_dir = std::env::var_os("PROSVET_DATA")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("APPDATA")
                    .map(|a| std::path::PathBuf::from(a).join("Prosvet"))
            });
        if let Some(dir) = data_dir {
            match crate::warp_tunnel::WarpTunnel::start(&dir) {
                Ok((w, f)) => {
                    tunnel_filter = Some(f);
                    warp = Some(w);
                }
                Err(e) => {
                    println!("warp-tunnel: init failed: {} -> normal mode", e);
                }
            }
        } else {
            println!("warp-tunnel: data dir not set -> normal mode");
        }
    }
    let open_filter = tunnel_filter.as_deref().unwrap_or(filter);
    let handle = Handle::open(dll, open_filter, 0)?;
    if warp.is_some() {
        handle.set_recv_timeout(2);
    }
    let mut table = FlowTable::new(16384, 120_000);
    let mut stats = InterceptStats::default();
    let mut buf = vec![0u8; 65535];
    let mut addr = [0u8; 128];

    // autottl: фоновый SNIFF-хэндл собирает TTL/Hop Limit входящих пакетов по IP сервера
    let ttl_map: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, u8>>> =
        std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let sniff_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if opts.autottl.is_some() {
        if let Ok(sh) = Handle::open(dll, INBOUND_TTL_FILTER, FLAG_SNIFF) {
            let map = ttl_map.clone();
            let stop = sniff_stop.clone();
            std::thread::spawn(move || {
                let _ = sh.set_recv_timeout(500);
                let mut sbuf = vec![0u8; 65535];
                loop {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    match sh.recv(&mut sbuf) {
                        Ok(n) => {
                            let parsed: Option<(std::net::IpAddr, u8)> = if n >= 20 && (sbuf[0] >> 4) == 4 && sbuf[8] > 0 {
                                Some((
                                    std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                                        sbuf[12], sbuf[13], sbuf[14], sbuf[15],
                                    )),
                                    sbuf[8],
                                ))
                            } else if n >= 40 && (sbuf[0] >> 4) == 6 && sbuf[7] > 0 {
                                let mut a = [0u8; 16];
                                a.copy_from_slice(&sbuf[8..24]);
                                Some((std::net::IpAddr::V6(std::net::Ipv6Addr::from(a)), sbuf[7]))
                            } else {
                                None
                            };
                            if let Some((ip, ttl)) = parsed {
                                if let Ok(mut g) = map.lock() {
                                    if g.len() > 4096 {
                                        g.clear();
                                    }
                                    let e = g.entry(ip).or_insert(ttl);
                                    if ttl > *e {
                                        *e = ttl;
                                    }
                                }
                            }
                        }
                        Err(e) if e.contains("код 232") => continue,
                        Err(_) => break,
                    }
                }
            });
        }
    }
    // (proto, локальный порт) → процесс-владелец, TTL кэша 30 с.
    // Нужен и для Discord Voice, и для жёсткого щита native (protected_skipped).
    let mut proc_cache: HashMap<u32, (Option<crate::procs::ProcInfo>, u64)> = HashMap::new();
    let mut last_report_ms: u64 = 0;
    let mut tunnel_procs_logged: HashSet<String> = HashSet::new();
    loop {
        if let Some(w) = warp.as_mut() {
            w.poll_inbound(&handle);
            if !w.tick() {
                break;
            }
        }
        let n = match handle.recv_with_addr(&mut buf, &mut addr) {
            Ok(n) => n,
            Err(_) if warp.is_some() => continue,
            Err(e) if e.contains("код 232") => break,
            Err(e) => return Err(e),
        };
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        stats.packets += 1;

        // Встроенный WARP: только трафик процессов Apex/EA. Если handshake не
        // прошёл — fail_open, и пакет обрабатывается обычным путём ниже.
        if let Some(w) = warp.as_mut() {
            if !w.fail_open() {
                if let Some(key) = flow_key_of(&buf[..n]) {
                    let ck = ((key.proto as u32) << 16) | key.sport as u32;
                    let fresh = proc_cache
                        .get(&ck)
                        .filter(|(_, t)| now_ms.saturating_sub(*t) < 30_000)
                        .map(|(p, _)| p.clone());
                    let proc_info = match fresh {
                        Some(p) => p,
                        None => {
                            let p = if key.proto == 6 {
                                crate::procs::tcp_owner_proc(key.sport, key.dport)
                            } else {
                                crate::procs::udp_owner_proc(key.sport)
                            };
                            if proc_cache.len() > 2048 {
                                proc_cache.clear();
                            }
                            proc_cache.insert(ck, (p.clone(), now_ms));
                            p
                        }
                    };
                    let target = proc_info
                        .as_ref()
                        .map(crate::warp_tunnel::is_target_process)
                        .unwrap_or(false);
                    if target {
                        if let Some(pi) = proc_info.as_ref() {
                            let log_key = format!("{}#{}", pi.exe_lower(), pi.pid);
                            if tunnel_procs_logged.insert(log_key) {
                                println!(
                                    "warp-tunnel: target process {} pid={}",
                                    pi.name, pi.pid
                                );
                            }
                        }
                        if key.dst.is_ipv6() {
                            // Целевой процесс ходит по IPv6 — не пускаем его
                            // мимо WARP, приложение быстро откатится на IPv4.
                            stats.passed += 1;
                            if stats.packets % 50 == 0
                                || now_ms.saturating_sub(last_report_ms) >= 1500
                            {
                                last_report_ms = now_ms;
                                progress(&stats);
                            }
                            continue;
                        }
                        if w.route_outbound(&mut buf[..n]) {
                            stats.passed += 1;
                            if stats.packets % 50 == 0
                                || now_ms.saturating_sub(last_report_ms) >= 1500
                            {
                                last_report_ms = now_ms;
                                progress(&stats);
                            }
                            continue;
                        }
                    }
                }
            }
        }

        let pkt = &buf[..n];
        let plan = if let Some(key) = flow_key_of(pkt) {
            // Быстрый путь: поток уже обработан/пропущен — не парсим и не ищем процесс.
            if table.get(&key).map(|e| e.desync_done).unwrap_or(false) {
                (Plan::Pass, crate::flow::Profile::None)
            } else {
                let ck = ((key.proto as u32) << 16) | key.sport as u32;
                let fresh = proc_cache
                    .get(&ck)
                    .filter(|(_, t)| now_ms.saturating_sub(*t) < 30_000)
                    .map(|(p, _)| p.clone());
                let proc_info = match fresh {
                    Some(p) => p,
                    None => {
                        let p = if key.proto == 6 {
                            crate::procs::tcp_owner_proc(key.sport, key.dport)
                        } else {
                            crate::procs::udp_owner_proc(key.sport)
                        };
                        if proc_cache.len() > 2048 {
                            proc_cache.clear();
                        }
                        proc_cache.insert(ck, (p.clone(), now_ms));
                        p
                    }
                };
                let protected = cfg.shield_enabled
                    && proc_info
                        .as_ref()
                        .map(|p| crate::shield::match_process(p, cfg).is_some())
                        .unwrap_or(false);
                let src_exe = proc_info.as_ref().map(|p| p.exe_lower());
                // autottl: TTL фейка по последнему входящему TTL от этого IP
                let mut ttl_opts: Option<crate::planner::PlanOpts> = None;
                let eff_opts: &crate::planner::PlanOpts = if let Some((delta, mn, mx)) = opts.autottl {
                    if key.proto == 6 {
                        let inc = ttl_map.lock().ok().and_then(|g| g.get(&key.dst).copied());
                        if let Some(inc) = inc {
                            if let Some(t) = crate::native::autottl_value(inc, delta, mn, mx) {
                                let mut o = opts.clone();
                                o.fake_ttl = t;
                                ttl_opts = Some(o);
                                stats.autottl_flows += 1;
                                stats.autottl_last_ttl = t;
                            }
                        }
                    }
                    ttl_opts.as_ref().unwrap_or(opts)
                } else {
                    opts
                };
                let ctx = PacketCtx {
                    routing,
                    blobs,
                    opts: eff_opts,
                    src_exe: src_exe.as_deref(),
                    protected,
                };
                let res = plan_packet(pkt, &mut table, &ctx, now_ms);
                if protected {
                    // поток защищённого процесса — больше не проверяем до истечения TTL
                    table.mark_desync_done(&key);
                    stats.protected_skipped += 1;
                }
                res
            }
        } else {
            (Plan::Pass, crate::flow::Profile::None)
        };

        match plan {
            (Plan::Pass, _) => {
                stats.passed += 1;
                if handle.send(pkt, &addr).is_err() {
                    stats.errors += 1;
                }
            }
            (Plan::FakesThenPass(fakes), prof) => {
                stats.bypassed += 1;
                record_profile(&mut stats, prof);
                let mut failed = false;
                for f in &fakes {
                    stats.desync_packets += 1;
                    if handle.send(f, &addr).is_err() {
                        failed = true;
                    }
                }
                if handle.send(pkt, &addr).is_err() || failed {
                    stats.errors += 1;
                }
            }
            (Plan::Send(pkts), prof) => {
                stats.bypassed += 1;
                record_profile(&mut stats, prof);
                let mut failed = false;
                for f in &pkts {
                    stats.desync_packets += 1;
                    if handle.send(f, &addr).is_err() {
                        failed = true;
                    }
                }
                if failed {
                    stats.errors += 1;
                }
            }
        }
        if stats.packets % 50 == 0 || now_ms.saturating_sub(last_report_ms) >= 1500 {
            last_report_ms = now_ms;
            progress(&stats);
        }
    }
    sniff_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    progress(&stats);
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_tcp(dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        let total = 20 + 20 + payload.len();
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[9] = 6;
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[12] = 0x50;
        p.extend_from_slice(&tcp);
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn parses_ipv4_tcp_and_udp() {
        let pkt = ipv4_tcp(443, b"hello");
        let (proto, sp, dp, payload) = parse_ip_payload(&pkt).unwrap();
        assert_eq!((proto, sp, dp), (6, 50000, 443));
        assert_eq!(payload, b"hello");

        // UDP: IPv4 + 8 байт UDP + payload
        let mut u = vec![0u8; 20];
        u[0] = 0x45;
        u[2..4].copy_from_slice(&(20u16 + 8 + 3).to_be_bytes());
        u[9] = 17;
        u.extend_from_slice(&[0x01, 0xbb, 0x01, 0xbb, 0, 11, 0, 0, 1, 2, 3]);
        let (proto, sp, dp, payload) = parse_ip_payload(&u).unwrap();
        assert_eq!((proto, sp, dp, payload), (17, 443, 443, &[1u8, 2, 3][..]));

        // мусор/обрезка не паникуют
        assert!(parse_ip_payload(&[]).is_none());
        assert!(parse_ip_payload(&pkt[..12]).is_none());
        let mut bad = pkt.clone();
        bad[0] = 0x65; // IPv6
        assert!(parse_ip_payload(&bad).is_none());
        let mut bad2 = ipv4_tcp(443, b"x");
        bad2[9] = 1; // ICMP
        assert!(parse_ip_payload(&bad2).is_none());
    }
}
