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
    let handle = std::sync::Arc::new(Handle::open(dll, filter, FLAG_SNIFF)?);
    let (rx, join) = crate::windivert::spawn_reader(handle.clone());
    let mut stats = SniffStats::default();
    while stats.packets < max_packets {
        let recv_res = if idle_timeout_ms > 0 {
            rx.recv_timeout(std::time::Duration::from_millis(idle_timeout_ms))
                .map_err(|_| "timeout".to_string())
        } else {
            rx.recv().map_err(|_| "closed".to_string())
        };
        let (pkt, _addr) = match recv_res {
            Ok(p) => p,
            Err(e) if e == "timeout" => break,
            Err(e) => {
                handle.shutdown_recv();
                let _ = join.join();
                return Err(e);
            }
        };
        let buf = &pkt;
        let n = buf.len();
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
    handle.shutdown_recv();
    let _ = join.join();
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

/// Файл статуса туннеля (`apex_tunnel.status`): пишет только управляющий
/// движок (control=true), при выходе/ошибке RAII-страж сбрасывает его в "off".
struct TunnelStatus {
    path: Option<std::path::PathBuf>,
    /// Терминальный статус (failed: ...) не затираем на "off" в Drop.
    keep: std::cell::Cell<bool>,
}

impl TunnelStatus {
    fn new(path: Option<std::path::PathBuf>) -> Self {
        let g = TunnelStatus {
            path,
            keep: std::cell::Cell::new(false),
        };
        g.set("off");
        g
    }
    fn set(&self, status: &str) {
        if status.starts_with("failed") {
            self.keep.set(true);
        } else if status != "off" {
            self.keep.set(false);
        }
        let Some(p) = self.path.as_ref() else {
            return;
        };
        let tmp = p.with_extension("status.tmp");
        for _ in 0..3 {
            if std::fs::write(&tmp, status).is_ok() && std::fs::rename(&tmp, p).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = std::fs::write(p, status);
    }
}

impl Drop for TunnelStatus {
    fn drop(&mut self) {
        if !self.keep.get() {
            self.set("off");
        }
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
    use crate::windivert::Handle;
    use std::collections::{HashMap, HashSet};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TunnelRequest {
        Off,
        /// Только процессы Apex Legends / EA / лаунчеры.
        Target,
        /// Приложения из списка `warp_apps.txt` (режим «Выбранные приложения»).
        Apps,
        /// Весь исходящий IPv4.
        All,
    }
    impl TunnelRequest {
        fn label(self) -> &'static str {
            match self {
                TunnelRequest::Off => "off",
                TunnelRequest::Target => "target",
                TunnelRequest::Apps => "apps",
                TunnelRequest::All => "all",
            }
        }
    }

    // Встроенный WARP для Apex Legends: движок работает без перезапуска.
    // Prosvet.exe пишет запрос в apex_tunnel.request ("off" | "target" | "all"),
    // движок в фоне проходит preflight-handshake и только потом переключает
    // WinDivert на широкий фильтр. Пока идёт preflight, обычный обход работает.
    let data_dir: Option<std::path::PathBuf> = std::env::var_os("PROSVET_DATA")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("APPDATA").map(|a| std::path::PathBuf::from(a).join("Prosvet"))
        });
    let request_path = data_dir.as_ref().map(|d| d.join("apex_tunnel.request"));
    let status_path = data_dir.as_ref().map(|d| d.join("apex_tunnel.status"));
    let apps_path = data_dir.as_ref().map(|d| d.join("warp_apps.txt"));
    let read_apps = || -> HashSet<String> {
        let Some(p) = apps_path.as_ref() else {
            return HashSet::new();
        };
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|l| !l.is_empty())
            .map(|l| if l.ends_with(".exe") { l } else { format!("{}.exe", l) })
            .collect()
    };
    let tunnel_env = std::env::var("PROSVET_APEX_TUNNEL").ok();
    let force_off = tunnel_env.as_deref() == Some("0");
    let force_request = tunnel_env.as_deref() == Some("1");
    let force_all = std::env::var("PROSVET_APEX_TUNNEL_ALL")
        .map(|v| v == "1")
        .unwrap_or(false);
    let read_request = || -> Option<TunnelRequest> {
        if force_off {
            return Some(TunnelRequest::Off);
        }
        if force_request {
            return Some(if force_all {
                TunnelRequest::All
            } else {
                TunnelRequest::Target
            });
        }
        let Some(p) = request_path.as_ref() else {
            return Some(TunnelRequest::Off);
        };
        // Пустой/недочитанный файл (гонка записи) — «не менять состояние»,
        // а не ложное выключение туннеля.
        let text = std::fs::read_to_string(p).ok()?;
        let s = text.trim().to_ascii_lowercase();
        if s.is_empty() {
            return None;
        }
        Some(match s.as_str() {
            "target" | "1" => TunnelRequest::Target,
            "apps" => TunnelRequest::Apps,
            "all" => TunnelRequest::All,
            _ => TunnelRequest::Off,
        })
    };
    let retry_path = data_dir.as_ref().map(|d| d.join("apex_tunnel.retry"));
    let read_retry = || -> String {
        retry_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let mut last_retry = read_retry();
    let log_tunnel = |msg: &str| {
        if let Some(d) = data_dir.as_ref() {
            crate::warp_tunnel::append_log(d, msg);
        }
        println!("warp-tunnel: {}", msg);
    };

    // WinDivertRecv — блокирующий (в WinDivert 2.2 нет RECV_TIMEOUT), поэтому
    // пакеты читает фоновый поток в канал, а основной цикл ждёт с таймаутом и
    // успевает обслуживать poll_inbound/tick/управление даже в полном простое.
    let mut handle = std::sync::Arc::new(Handle::open(dll, filter, 0)?);
    let (mut pkt_rx, mut reader_join) = crate::windivert::spawn_reader(handle.clone());
    let control = data_dir.is_some() && !force_off;
    let status = TunnelStatus::new(if control { status_path.clone() } else { None });
    let parent_pid = std::env::var("PROSVET_PARENT_PID")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    let mut last_parent_check = Instant::now();
    let mut want = TunnelRequest::Off;
    let mut active_scope: Option<TunnelRequest> = None;
    let mut warp: Option<crate::warp_tunnel::WarpTunnel> = None;
    type PreflightResult = Result<(crate::warp_tunnel::WarpTunnel, String), String>;
    let mut preflight_rx: Option<mpsc::Receiver<PreflightResult>> = None;
    let mut preflight_scope: Option<TunnelRequest> = None;
    let mut preflight_cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>> = None;
    let mut next_try = Instant::now();
    // Экспоненциальная пауза между неудачными попытками WARP: если WARP
    // недоступен (handshake есть, данных нет), не долбим его каждые 15-20 с
    // и не мешаем игре/созвонам. Сброс — при смене запроса или кнопке «Повторить».
    let mut fail_streak: u32 = 0;
    let retry_delay = |streak: u32| -> Duration {
        const SECS: [u64; 5] = [15, 30, 60, 120, 300];
        Duration::from_secs(SECS[(streak as usize).min(SECS.len() - 1)])
    };
    let mut warp_apps: HashSet<String> = read_apps();
    let mut last_apps_load = Instant::now();

    let mut table = FlowTable::new(16384, 120_000);
    let mut reasm: HashMap<crate::flow::FlowKey, TcpReasm> = HashMap::new();
    let mut stats = InterceptStats::default();
    let mut buf = vec![0u8; 65535];
    let mut addr: [u8; 128];

    // autottl: фоновый SNIFF-хэндл собирает TTL/Hop Limit входящих пакетов по IP сервера
    let ttl_map: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, u8>>> =
        std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let sniff_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if opts.autottl.is_some() {
        if let Ok(sh) = Handle::open(dll, INBOUND_TTL_FILTER, FLAG_SNIFF) {
            let sh = std::sync::Arc::new(sh);
            let map = ttl_map.clone();
            let stop = sniff_stop.clone();
            std::thread::spawn(move || {
                let (rx, j) = crate::windivert::spawn_reader(sh.clone());
                loop {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    match rx.recv_timeout(Duration::from_millis(300)) {
                        Ok((sbuf, _)) => {
                            let n = sbuf.len();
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
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(_) => break,
                    }
                }
                sh.shutdown_recv();
                let _ = j.join();
            });
        }
    }
    // (proto, локальный порт) → процесс-владелец, TTL кэша 30 с.
    // Нужен и для Discord Voice, и для жёсткого щита native (protected_skipped),
    // и для определения процессов Apex/EA при туннелировании.
    let mut proc_cache: HashMap<
        crate::flow::FlowKey,
        (Option<crate::procs::ProcInfo>, u64),
    > = HashMap::new();
    let mut logged_targets: HashSet<String> = HashSet::new();
    let mut last_report_ms: u64 = 0;
    let mut last_ctrl: Option<Instant> = None;
    macro_rules! report_progress {
        ($now:expr) => {{
            let now: u64 = $now;
            if (stats.packets % 50 == 0 && now.saturating_sub(last_report_ms) >= 500)
                || now.saturating_sub(last_report_ms) >= 1500
            {
                last_report_ms = now;
                progress(&stats);
            }
        }};
    }
    loop {
        // Освобождать «зависшие» буферы reassembly по таймауту нужно на КАЖДОЙ
        // итерации: при плотном потоке пакетов recv_timeout не срабатывает.
        if !reasm.is_empty() {
            let expired: Vec<crate::flow::FlowKey> = reasm
                .iter()
                .filter(|(_, s)| s.last.elapsed() >= REASM_TIMEOUT)
                .map(|(k, _)| *k)
                .collect();
            for k in expired {
                if let Some(st) = reasm.remove(&k) {
                    release_reasm_raw(st, handle.as_ref(), &mut stats);
                }
            }
        }
        // Сторож родителя (Prosvet.exe): работает всегда, даже без активного
        // туннеля, чтобы осиротевший движок не держал WinDivert-хэндл.
        if last_parent_check.elapsed() >= Duration::from_secs(1) {
            last_parent_check = Instant::now();
            if let Some(pid) = parent_pid {
                if pid != 0 && !crate::procs::process_alive(pid) {
                    log_tunnel("parent process exited, stopping engine");
                    break;
                }
            }
        }
        // 1. Встроенный WARP: принять ответы из туннеля и обслужить таймеры.
        if let Some(w) = warp.as_mut() {
            w.poll_inbound(handle.as_ref());
            if !w.tick() {
                break;
            }
        }
        // 2. Управление туннелем раз в ~120 мс.
        if control
            && last_ctrl
                .map(|t| t.elapsed() >= Duration::from_millis(120))
                .unwrap_or(true)
        {
            last_ctrl = Some(Instant::now());
            let prev_want = want;
            if let Some(w) = read_request() {
                want = w;
            }
            let retry_now = read_retry();
            if retry_now != last_retry {
                last_retry = retry_now;
                next_try = Instant::now();
                fail_streak = 0;
            }
            // Список приложений для режима "apps" перечитываем раз в ~500 мс:
            // изменения в настройках применяются без перезапуска движка.
            if last_apps_load.elapsed() >= Duration::from_millis(500) {
                last_apps_load = Instant::now();
                let fresh = read_apps();
                if fresh != warp_apps {
                    warp_apps = fresh;
                }
            }
            // Новый запуск (off -> target/apps/all) — пробуем preflight сразу,
            // не дожидаясь паузы после прошлой неудачи.
            if want != prev_want {
                fail_streak = 0;
                if want != TunnelRequest::Off {
                    next_try = Instant::now();
                }
            }
            // Если запрос снят/сменился, пока идёт фоновый preflight — отменяем его.
            if let (Some(c), Some(sc)) = (preflight_cancel.as_ref(), preflight_scope) {
                if want == TunnelRequest::Off || want != sc {
                    c.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
            // Результат фонового preflight
            if let Some(rx) = preflight_rx.as_ref() {
                match rx.try_recv() {
                    Ok(res) => {
                        let sc = preflight_scope.take().unwrap_or(TunnelRequest::Target);
                        preflight_rx = None;
                        preflight_cancel = None;
                        match res {
                            Ok((w, flt)) => {
                                if want != TunnelRequest::Off && want == sc {
                                    match Handle::open(dll, &flt, 0) {
                                        Ok(new_handle) => {
                                            // Останавливаем читатель старого узкого
                                            // хэндла, дренируя уже снятые пакеты обратно
                                            // в стек (без потерь), и переключаемся на широкий.
                                            drain_old_reader(handle.as_ref(), &pkt_rx, reader_join);
                                            handle = std::sync::Arc::new(new_handle);
                                            let (rx2, j2) =
                                                crate::windivert::spawn_reader(handle.clone());
                                            pkt_rx = rx2;
                                            reader_join = j2;
                                            warp = Some(w);
                                            active_scope = Some(sc);
                                            fail_streak = 0;
                                            logged_targets.clear();
                                            status.set("on");
                                            log_tunnel(&format!(
                                                "tunnel active scope={}",
                                                sc.label()
                                            ));
                                        }
                                        Err(e) => {
                                            let msg = format!("failed: широкий фильтр WinDivert: {}", e);
                                            status.set(&msg);
                                            log_tunnel(&msg);
                                            next_try = Instant::now() + retry_delay(fail_streak);
                                            fail_streak = fail_streak.saturating_add(1);
                                        }
                                    }
                                } else {
                                    log_tunnel("preflight result discarded: tunnel no longer requested");
                                    status.set("off");
                                }
                            }
                            Err(e) => {
                                if want != TunnelRequest::Off && want == sc {
                                    let msg = format!(
                                        "failed: {}",
                                        crate::util::truncate_chars(&e, 140)
                                    );
                                    status.set(&msg);
                                    log_tunnel(&format!("preflight failed: {}", e));
                                    next_try = Instant::now() + retry_delay(fail_streak);
                                    fail_streak = fail_streak.saturating_add(1);
                                } else {
                                    status.set("off");
                                }
                            }
                        }
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
                        preflight_rx = None;
                        preflight_scope = None;
                        preflight_cancel = None;
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }
            // Деактивация: запрос снят, сменился scope или сработал fail-open.
            if let Some(w) = warp.as_ref() {
                let fail_open = w.fail_open();
                let scope_changed = active_scope.map(|s| s != want).unwrap_or(false);
                if fail_open || want == TunnelRequest::Off || scope_changed {
                    warp = None;
                    active_scope = None;
                    let mut restored = false;
                    for _ in 0..3 {
                        match Handle::open(dll, filter, 0) {
                            Ok(h) => {
                                drain_old_reader(handle.as_ref(), &pkt_rx, reader_join);
                                handle = std::sync::Arc::new(h);
                                let (rx2, j2) =
                                    crate::windivert::spawn_reader(handle.clone());
                                pkt_rx = rx2;
                                reader_join = j2;
                                restored = true;
                                break;
                            }
                            Err(e) => {
                                log_tunnel(&format!("narrow filter reopen failed: {}", e));
                                std::thread::sleep(Duration::from_millis(30));
                            }
                        }
                    }
                    if !restored {
                        let msg = "failed: не удалось вернуть обычный фильтр WinDivert";
                        log_tunnel(msg);
                        status.set(msg);
                        return Err(msg.to_string());
                    }
                    if fail_open {
                        let msg = "failed: WARP не отвечает (fail-open)";
                        status.set(msg);
                        log_tunnel("tunnel deactivated: fail-open");
                        next_try = Instant::now() + retry_delay(fail_streak);
                        fail_streak = fail_streak.saturating_add(1);
                    } else if scope_changed && want != TunnelRequest::Off {
                        status.set("off");
                        log_tunnel("tunnel deactivated: scope changed");
                    } else {
                        status.set("off");
                        log_tunnel("tunnel deactivated: request off");
                    }
                }
            }
            // Запуск фонового preflight по запросу (с повтором после неудачи).
            if want != TunnelRequest::Off
                && warp.is_none()
                && active_scope.is_none()
                && preflight_rx.is_none()
                && Instant::now() >= next_try
            {
                if let Some(dir) = data_dir.clone() {
                    let sc = want;
                    let (txp, rxp) = mpsc::channel();
                    preflight_rx = Some(rxp);
                    preflight_scope = Some(sc);
                    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                    preflight_cancel = Some(cancel.clone());
                    status.set("starting");
                    log_tunnel(&format!("preflight request scope={}", sc.label()));
                    let log_dir = data_dir.clone();
                    std::thread::spawn(move || {
                        let cancelled = || cancel.load(std::sync::atomic::Ordering::Relaxed);
                        let res = if cancelled() {
                            Err("preflight cancelled".to_string())
                        } else {
                            crate::warp_tunnel::load_or_register(&dir).and_then(|_| {
                                if cancelled() {
                                    Err("preflight cancelled".to_string())
                                } else {
                                    crate::warp_tunnel::WarpTunnel::start_cancellable(
                                        &dir,
                                        cancel.clone(),
                                    )
                                }
                            })
                        };
                        if let Err(e) = &res {
                            if let Some(d) = log_dir.as_ref() {
                                crate::warp_tunnel::append_log(
                                    d,
                                    &format!("preflight thread error: {}", e),
                                );
                            }
                        }
                        let _ = txp.send(res);
                    });
                }
            }
        }
        // 3. Приём пакета из WinDivert (таймаут 25 мс в обычном режиме / 2 мс в
        // туннельном — чтобы крутить poll_inbound, tick и проверку запроса).
        let recv_timeout = if warp.is_some() {
            Duration::from_millis(2)
        } else {
            Duration::from_millis(25)
        };
        let (pkt, addr_in) = match pkt_rx.recv_timeout(recv_timeout) {
            Ok(p) => p,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if !reasm.is_empty() {
                    let expired: Vec<crate::flow::FlowKey> = reasm
                        .iter()
                        .filter(|(_, s)| s.last.elapsed() >= REASM_TIMEOUT)
                        .map(|(k, _)| *k)
                        .collect();
                    for k in expired {
                        if let Some(st) = reasm.remove(&k) {
                            release_reasm_raw(st, handle.as_ref(), &mut stats);
                        }
                    }
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let mut n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        addr = addr_in;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        stats.packets += 1;

        // Встроенный WARP активен:
        //  - scope=target: в туннель уходит только трафик процессов Apex/EA
        //    (и связанных с ними лаунчеров/античитов); IPv6 целевых процессов
        //    не пропускаем мимо, чтобы игра откатилась на IPv4;
        //  - scope=all: в туннель уходит весь исходящий IPv4 (как приложение
        //    1.1.1.1), IPv6 остальных приложений идёт обычным путём.
        // Локальные/приватные адреса route_outbound не трогает. Остальные
        // пакеты обрабатываются штатным DPI-планировщиком ниже.
        if let (Some(w), Some(sc)) = (warp.as_mut(), active_scope) {
            if !w.fail_open() {
                if let Some(key) = flow_key_of(&buf[..n]) {
                    let proc_info = if key.dst.is_ipv6() {
                        None
                    } else {
                        proc_for_flow(&key, &mut proc_cache, now_ms)
                    };
                    // Discord не туннелируем через WARP (голос/медиа через WARP
                    // работает плохо): ни процесс Discord, ни его IP-диапазоны.
                    let is_discord = proc_info
                        .as_ref()
                        .is_some_and(crate::warp_tunnel::is_discord_process)
                        || match key.dst {
                            std::net::IpAddr::V4(v4) => crate::warp_tunnel::is_discord_dst(v4),
                            std::net::IpAddr::V6(_) => false,
                        };
                    let target = match sc {
                        // Весь IPv4: IPv6 и Discord не трогаем (идут обычным путём).
                        TunnelRequest::All => !key.dst.is_ipv6() && !is_discord,
                        // Выбранные приложения из warp_apps.txt.
                        TunnelRequest::Apps => proc_info
                            .as_ref()
                            .map(|pi| crate::warp_tunnel::is_selected_app(pi, &warp_apps))
                            .unwrap_or(false),
                        TunnelRequest::Target => proc_info
                            .as_ref()
                            .map(crate::warp_tunnel::is_target_process)
                            .unwrap_or(false),
                        TunnelRequest::Off => false,
                    };
                    if target {
                        if let Some(pi) = proc_info.as_ref() {
                            let log_key = format!("{}#{}", pi.exe_lower(), pi.pid);
                            if logged_targets.insert(log_key) {
                                log_tunnel(&format!(
                                    "target process {} pid={}",
                                    pi.name, pi.pid
                                ));
                            }
                        }
                        if key.dst.is_ipv6() {
                            stats.passed += 1;
                            report_progress!(now_ms);
                            continue;
                        }
                        if w.route_outbound(&mut buf[..n], &addr, handle.as_ref()) {
                            stats.passed += 1;
                            report_progress!(now_ms);
                            continue;
                        }
                    }
                }
            }
        }

        // TCP reassembly: если ClientHello/HTTP-заголовок разбит на несколько
        // сегментов, копим payload до появления SNI/Host (или таймаута 150 мс),
        // затем планируем desync по синтетическому сегменту целиком.
        let mut reasm_consume = false;
        if let Some((key, dport, seq, flags, hdr_len, payload)) = tcp_payload_parts(&buf[..n]) {
            let target_port = matches!(
                dport,
                80 | 443 | 8443 | 853 | 2053 | 2083 | 2087 | 2096 | 5222
            );
            if target_port && !payload.is_empty() && (flags & 0x07) == 0 {
                if let Some(st) = reasm.get_mut(&key) {
                    match reasm_on_segment(st, &buf[..n], &addr, seq, &payload) {
                        ReasmAction::Consume => reasm_consume = true,
                        ReasmAction::ReleaseRaw => {
                            if let Some(st) = reasm.remove(&key) {
                                release_reasm_raw(st, handle.as_ref(), &mut stats);
                            }
                            // текущий пакет обрабатывается обычным путём
                        }
                        ReasmAction::Flush(syn) => {
                            if let Some(st) = reasm.remove(&key) {
                                if syn.len() <= buf.len() {
                                    buf[..syn.len()].copy_from_slice(&syn);
                                    n = syn.len();
                                    addr = st.addr;
                                } else {
                                    release_reasm_raw(st, handle.as_ref(), &mut stats);
                                }
                            }
                        }
                    }
                } else if tcp_should_buffer(&payload) {
                    reasm.insert(
                        key,
                        TcpReasm {
                            hdr: buf[..hdr_len].to_vec(),
                            seq0: seq,
                            payload,
                            pkts: vec![(buf[..n].to_vec(), addr)],
                            addr,
                            last: Instant::now(),
                        },
                    );
                    reasm_consume = true;
                }
            }
        }
        if reasm_consume {
            stats.passed += 1;
            report_progress!(now_ms);
            continue;
        }

        let pkt = &buf[..n];
        if let Some(key) = flow_key_of(pkt) {
            if is_local_dst(key.dst) {
                stats.passed += 1;
                if handle.send(pkt, &addr).is_err() {
                    stats.errors += 1;
                }
                report_progress!(now_ms);
                continue;
            }
        }
        let plan = if let Some(key) = flow_key_of(pkt) {
            // Быстрый путь: поток уже обработан/пропущен — не парсим и не ищем процесс,
            // только продлеваем last_seen, чтобы активный поток не «протух» через TTL.
            if table.get(&key).map(|e| e.desync_done).unwrap_or(false) {
                table.touch(&key, now_ms);
                (Plan::Pass, crate::flow::Profile::None)
            } else {
                let proc_info = proc_for_flow(&key, &mut proc_cache, now_ms);
                let protected = cfg.shield_enabled
                    && proc_info
                        .as_ref()
                        .map(|p| crate::shield::match_process(p, cfg).is_some())
                        .unwrap_or(false);
                let src_exe = proc_info.as_ref().map(|p| p.exe_lower());
                // autottl: TTL фейка по последнему входящему TTL от этого IP
                let mut ttl_opts: Option<crate::planner::PlanOpts> = None;
                if let Some((delta, mn, mx)) = opts.autottl {
                    if key.proto == 6 {
                        let inc = ttl_map.lock().ok().and_then(|g| g.get(&key.dst).copied());
                        if let Some(inc) = inc {
                            let t = match crate::native::autottl_value(inc, delta, mn, mx) {
                                Some(t) => t,
                                None => {
                                    // hops==0 (TTL сервера совпал с исходным): надёжно
                                    // спрятать фейк по TTL нельзя, но и полностью
                                    // отключать desync нельзя (Meta/DPI). Минимальный
                                    // TTL=1 умирает на первом же маршрутизаторе.
                                    1
                                }
                            };
                            let mut o = opts.clone();
                            o.fake_ttl = t;
                            ttl_opts = Some(o);
                            stats.autottl_flows += 1;
                            stats.autottl_last_ttl = t;
                        }
                    }
                }
                let eff_opts: &crate::planner::PlanOpts = ttl_opts.as_ref().unwrap_or(opts);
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
        report_progress!(now_ms);
    }
    for (_, st) in reasm.drain() {
        release_reasm_raw(st, handle.as_ref(), &mut stats);
    }
    drain_old_reader(handle.as_ref(), &pkt_rx, reader_join);
    sniff_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if control {
        status.set("off");
    }
    progress(&stats);
    Ok(stats)
}

// ---- TCP reassembly для разбитых ClientHello / HTTP-заголовков ----
const REASM_MAX: usize = 4096;
const REASM_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(150);

struct TcpReasm {
    hdr: Vec<u8>,
    seq0: u32,
    payload: Vec<u8>,
    pkts: Vec<(Vec<u8>, [u8; 128])>,
    addr: [u8; 128],
    last: std::time::Instant,
}

enum ReasmAction {
    Consume,
    ReleaseRaw,
    Flush(Vec<u8>),
}

fn tcp_payload_parts(
    pkt: &[u8],
) -> Option<(crate::flow::FlowKey, u16, u32, u8, usize, Vec<u8>)> {
    let key = crate::planner::flow_key_of(pkt)?;
    if key.proto != 6 {
        return None;
    }
    let info = crate::desync::ip_info(pkt)?;
    if info.proto != 6 || info.total < info.l4 + 20 {
        return None;
    }
    let tcp = info.l4;
    let doff = ((pkt[tcp + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp + doff > info.total {
        return None;
    }
    let seq = u32::from_be_bytes([pkt[tcp + 4], pkt[tcp + 5], pkt[tcp + 6], pkt[tcp + 7]]);
    let flags = pkt[tcp + 13];
    let payload = pkt[tcp + doff..info.total].to_vec();
    Some((key, key.dport, seq, flags, tcp + doff, payload))
}

fn tcp_should_buffer(payload: &[u8]) -> bool {
    if payload.len() >= 3 && payload[0] == 0x16 && payload[1] == 0x03 {
        return parse_tls_client_hello(payload).is_none();
    }
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ", b"CONNECT ", b"PATCH ", b"DELETE ",
    ];
    if METHODS.iter().any(|m| payload.starts_with(m)) {
        let complete = crate::native::parse_http_host(payload).is_some()
            || payload.windows(4).any(|w| w == b"\r\n\r\n")
            || payload.windows(2).any(|w| w == b"\n\n");
        return !complete;
    }
    false
}

fn fix_ip_len_for_synth(pkt: &mut [u8]) {
    if pkt.is_empty() {
        return;
    }
    if pkt[0] >> 4 == 6 {
        let l = (pkt.len().saturating_sub(40)) as u16;
        pkt[4..6].copy_from_slice(&l.to_be_bytes());
    } else {
        let l = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&l.to_be_bytes());
    }
}

fn reasm_on_segment(
    st: &mut TcpReasm,
    pkt: &[u8],
    addr: &[u8; 128],
    seq: u32,
    payload: &[u8],
) -> ReasmAction {
    let covered_end = st.seq0.wrapping_add(st.payload.len() as u32);
    if seq == covered_end && st.payload.len() + payload.len() <= REASM_MAX {
        st.pkts.push((pkt.to_vec(), *addr));
        st.last = std::time::Instant::now();
        st.payload.extend_from_slice(payload);
        if !tcp_should_buffer(&st.payload) {
            let mut syn = Vec::with_capacity(st.hdr.len() + st.payload.len());
            syn.extend_from_slice(&st.hdr);
            syn.extend_from_slice(&st.payload);
            fix_ip_len_for_synth(&mut syn);
            if crate::desync::recompute_checksums(&mut syn).is_some() {
                return ReasmAction::Flush(syn);
            }
            return ReasmAction::ReleaseRaw;
        }
        ReasmAction::Consume
    } else if seq.wrapping_sub(st.seq0) < st.payload.len() as u32 {
        // Дубликат/перекрытие уже буферизованного диапазона.
        ReasmAction::Consume
    } else {
        ReasmAction::ReleaseRaw
    }
}

fn release_reasm_raw(
    st: TcpReasm,
    handle: &Handle,
    stats: &mut InterceptStats,
) {
    for (p, a) in st.pkts {
        if handle.send(&p, &a).is_ok() {
            stats.passed += 1;
        }
    }
}

/// Остановить читателя старого хэндла WinDivert, вернув в стек уже снятые
/// им, но не обработанные пакеты (intercept-хэндл нельзя просто закрыть —
/// пакеты будут потеряны).
fn drain_old_reader(
    h: &Handle,
    rx: &std::sync::mpsc::Receiver<crate::windivert::RecvPacket>,
    join: std::thread::JoinHandle<()>,
) {
    h.shutdown_recv();
    loop {
        match rx.recv_timeout(std::time::Duration::from_millis(5)) {
            Ok((pkt, addr)) => {
                let _ = h.send(&pkt, &addr);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if join.is_finished() {
                    while let Ok((pkt, addr)) = rx.try_recv() {
                        let _ = h.send(&pkt, &addr);
                    }
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = join.join();
}

/// Локальные/приватные адреса назначения: их трафик не должен проходить через
/// DPI-планировщик (фейки на loopback/LAN ломают локальные соединения).
fn is_local_dst(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || o[0] >= 224
                || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn proc_for_flow(
    key: &crate::flow::FlowKey,
    proc_cache: &mut std::collections::HashMap<
        crate::flow::FlowKey,
        (Option<crate::procs::ProcInfo>, u64),
    >,
    now_ms: u64,
) -> Option<crate::procs::ProcInfo> {
    if let Some((p, t)) = proc_cache.get(key) {
        if now_ms.saturating_sub(*t) < 10_000 {
            return p.clone();
        }
    }
    let p = if key.proto == 6 {
        crate::procs::tcp_owner_proc(key.sport, key.dport)
    } else {
        crate::procs::udp_owner_proc(key.sport)
    };
    if proc_cache.len() > 2048 {
        proc_cache.clear();
    }
    // Отрицательный результат не кэшируем: иначе первый SYN нового потока
    // (пока таблица сокетов ещё не содержит соединение) 30 с шёл бы мимо WARP/щита.
    if p.is_some() {
        proc_cache.insert(*key, (p.clone(), now_ms));
    }
    p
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
