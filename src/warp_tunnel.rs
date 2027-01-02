//! Встроенный Cloudflare WARP (WireGuard) для Apex Legends.
//!
//! Без установленного клиента 1.1.1.1: регистрируем бесплатное WARP-устройство
//! через API Cloudflare, поднимаем WireGuard-туннель (`boringtun`) и заворачиваем
//! в него только трафик процессов Apex/EA. Работает внутри native-движка поверх
//! уже открытого WinDivert-хэндла (без TUN-драйвера и без изменения адаптеров,
//! маршрутов и системного DNS).
//!
//! Fail-open: если рукопожатие WARP не завершилось за 8 с (или пропал ответ),
//! туннель отключается и трафик Apex идёт напрямую — остальные приложения не
//! затрагиваются.

use crate::desync::recompute_checksums;
use crate::procs::ProcInfo;
use crate::util;
use crate::windivert::Handle;
use base64::Engine as _;
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const WARP_API: &str = "https://api.cloudflareclient.com/v0a5641/reg";
const WARP_UA: &str = "1.1.1.1/6.38.9-5641 (Android 16.0.0)";
const WARP_CLIENT_VERSION: &str = "a-6.38.9-5641";
const CONFIG_FILE: &str = "warp_config.json";
const MSS_CLAMP: u16 = 1240;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
/// Сколько ждём хоть какой-то аутентифицированный ответ из туннеля, прежде
/// чем признать WARP мёртвым и уйти в fail-open. Раньше было 25 с — за это
/// время игра/созвон успевали отвалиться, поэтому теперь 8 с (данные через
/// WARP дополнительно проверяются ещё на preflight).
const DEAD_TIMEOUT: Duration = Duration::from_secs(8);
/// Для MASQUE поток живёт на TCP/TLS и сам сообщает о закрытии, поэтому
/// таймер «нет ответов» мягче (не ловим ложный fail-open на односторонних
/// пакетах вроде TCP ACK).
const MASQUE_DEAD_TIMEOUT: Duration = Duration::from_secs(25);
/// Таймаут проверки данных через туннель на preflight (DNS-запрос к 1.1.1.1).
const DATA_PROBE_TIMEOUT: Duration = Duration::from_millis(1800);

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WarpConfig {
    pub private_key: String,
    pub peer_public_key: String,
    pub endpoint: String,
    pub address_v4: String,
    pub reserved: Vec<u8>,
    pub client_id: String,
    pub device_id: String,
    pub token: String,
    pub created: u64,
    /// Дополнительные endpoint'ы из ответа Cloudflare API (v4/host/ports),
    /// перебираются при preflight, если основной endpoint не отвечает.
    #[serde(default)]
    pub alt_endpoints: Vec<String>,
    /// Сколько подряд preflight-попыток не удалось (для ротации идентичности
    /// и сдвига порядка endpoint'ов).
    #[serde(default)]
    pub fail_count: u32,
    /// Unix-время последней ротации идентичности (антишторм регистраций).
    #[serde(default)]
    pub last_rotate: u64,
}

pub fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONFIG_FILE)
}

pub fn load_config(data_dir: &Path) -> Option<WarpConfig> {
    let text = std::fs::read_to_string(config_path(data_dir)).ok()?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()
}

fn b64_encode(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .ok()
}

fn random_private_key() -> Result<[u8; 32], String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut k = [0u8; 32];
    rng.fill(&mut k).map_err(|_| "нет доступа к RNG".to_string())?;
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;
    Ok(k)
}

fn parse_ports(peer: &serde_json::Value) -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    if let Some(arr) = peer["endpoint"]["ports"].as_array() {
        for v in arr {
            if let Some(p) = v.as_u64() {
                if p > 0 && p <= 65535 && !ports.contains(&(p as u16)) {
                    ports.push(p as u16);
                }
            }
        }
    }
    if ports.is_empty() {
        ports.push(2408);
    }
    ports
}

fn parse_endpoint(peer: &serde_json::Value) -> String {
    let ep = &peer["endpoint"];
    let port = parse_ports(peer).first().copied().unwrap_or(2408);
    let host = ep["host"].as_str().unwrap_or("");
    if !host.is_empty() {
        if let Some((h, p)) = host.rsplit_once(':') {
            if p.parse::<u16>().ok().filter(|x| *x != 0).is_some() {
                return format!("{}:{}", h, p);
            }
            return format!("{}:{}", h, port);
        }
        return format!("{}:{}", host, port);
    }
    let v4 = ep["v4"].as_str().unwrap_or("");
    let h = v4.split(':').next().unwrap_or("");
    format!("{}:{}", h, port)
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    let s = s.trim();
    if s.is_empty() {
        return;
    }
    if !v.iter().any(|x| x == s) {
        v.push(s.to_string());
    }
}

fn split_host_port(s: &str) -> (String, Option<u16>) {
    if let Some((h, p)) = s.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (
                h.trim_matches(|c| c == '[' || c == ']').to_string(),
                if port == 0 { None } else { Some(port) },
            );
        }
    }
    (s.to_string(), None)
}

/// Кандидаты endpoint'ов из ответа Cloudflare API (кроме основного):
/// v4-адрес и имя хоста с портами из `ports` (без размножения по резолву).
fn api_alt_endpoints(peer: &serde_json::Value, primary: &str) -> Vec<String> {
    let mut out = Vec::new();
    let ports = parse_ports(peer);
    if let Some(v4) = peer["endpoint"]["v4"].as_str() {
        let host = v4.split(':').next().unwrap_or("").trim();
        if !host.is_empty() {
            for p in ports.iter().take(4) {
                push_unique(&mut out, &format!("{}:{}", host, p));
            }
        }
    }
    let host = peer["endpoint"]["host"].as_str().unwrap_or("");
    let (h, _) = split_host_port(host);
    if !h.is_empty() {
        for p in ports.iter().take(4) {
            push_unique(&mut out, &format!("{}:{}", h, p));
        }
    }
    out.retain(|x| x != primary);
    out
}

const WARP_ALT_PORTS: &[u16] = &[2408, 500, 1701, 4500, 890, 809];
const STATIC_WARP_IPS: &[&str] = &[
    "162.159.192.1",
    "162.159.193.1",
    "162.159.195.1",
    "162.159.204.1",
    "188.114.96.1",
    "188.114.97.1",
    "188.114.98.1",
    "188.114.99.1",
];

/// Полный список endpoint'ов для preflight: сохранённый/победивший, alt из
/// конфига, альтернативные UDP-порты и статические IP Cloudflare WARP.
fn endpoint_candidates(cfg: &WarpConfig) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let (host, port) = split_host_port(&cfg.endpoint);
    let port = port.unwrap_or(2408);
    push_unique(&mut out, &cfg.endpoint);
    // Сначала alt-варианты из ответа API (другие IP/порты Cloudflare),
    // затем статические IP на 2408, альтернативные порты хоста и остальные.
    for ep in cfg.alt_endpoints.iter().take(8) {
        push_unique(&mut out, ep);
    }
    for ip in STATIC_WARP_IPS {
        push_unique(&mut out, &format!("{}:2408", ip));
    }
    if port != 2408 {
        for ip in STATIC_WARP_IPS {
            push_unique(&mut out, &format!("{}:{}", ip, port));
        }
    }
    if !host.is_empty() {
        for p in WARP_ALT_PORTS {
            if *p != port {
                push_unique(&mut out, &format!("{}:{}", host, p));
            }
        }
    }
    for p in WARP_ALT_PORTS {
        if *p == 2408 {
            continue;
        }
        for ip in STATIC_WARP_IPS {
            push_unique(&mut out, &format!("{}:{}", ip, p));
        }
    }
    out.truncate(56);
    out
}

/// Зарегистрировать новый бесплатный WARP-девайс и сохранить конфиг.
pub fn register(data_dir: &Path) -> Result<WarpConfig, String> {
    let priv_bytes = random_private_key()?;
    let secret = StaticSecret::from(priv_bytes);
    let public = PublicKey::from(&secret);
    let key_b64 = b64_encode(public.as_bytes());
    let ts = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let body = serde_json::json!({
        "fcm_token": "",
        "install_id": "",
        "key": key_b64,
        "locale": "en_US",
        "model": "PC",
        "tos": ts,
        "serial_number": "",
        "os_version": "16.0.0",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
    });
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(12))
        .user_agent(WARP_UA)
        .build();
    let resp = agent
        .post(WARP_API)
        .set("CF-Client-Version", WARP_CLIENT_VERSION)
        .set("Content-Type", "application/json; charset=UTF-8")
        .set("Accept", "application/json")
        .send_string(&body.to_string())
        .map_err(|e| format!("WARP API: {}", e))?;
    let text = resp.into_string().map_err(|e| e.to_string())?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("WARP API JSON: {}", e))?;
    let cfg_obj = &v["config"];
    let peer = cfg_obj["peers"]
        .as_array()
        .and_then(|a| a.first())
        .ok_or_else(|| "WARP API: нет peer".to_string())?;
    let peer_public = peer["public_key"]
        .as_str()
        .ok_or_else(|| "WARP API: нет public_key".to_string())?
        .to_string();
    let endpoint = parse_endpoint(peer);
    let alt_endpoints = api_alt_endpoints(peer, &endpoint);
    let address_v4 = cfg_obj["interface"]["addresses"]["v4"]
        .as_str()
        .unwrap_or("172.16.0.2")
        .to_string();
    let client_id = cfg_obj["client_id"].as_str().unwrap_or("").to_string();
    let mut reserved = b64_decode(&client_id).unwrap_or_default();
    reserved.resize(3, 0);
    reserved.truncate(3);
    let token = v["token"].as_str().unwrap_or("").to_string();
    let device_id = v["id"].as_str().unwrap_or("").to_string();
    let cfg = WarpConfig {
        private_key: b64_encode(&priv_bytes),
        peer_public_key: peer_public,
        endpoint,
        address_v4,
        reserved,
        client_id,
        device_id,
        token,
        created: util::now_unix(),
        alt_endpoints,
        fail_count: 0,
        last_rotate: 0,
    };
    save_config_atomic(data_dir, &cfg)?;
    Ok(cfg)
}

/// Ротация WARP-идентичности WireGuard: текущий конфиг в backup, затем
/// регистрация нового устройства (новый ключ/reserved).
pub fn rotate_identity(data_dir: &Path) -> Result<WarpConfig, String> {
    let _g = WARP_CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let now = util::now_unix();
    if let Some(cur) = load_config(data_dir) {
        if cur.last_rotate != 0 && now.saturating_sub(cur.last_rotate) < 900 {
            return Err(format!(
                "ротация отложена (антишторм: прошло {} с из 900)",
                now.saturating_sub(cur.last_rotate)
            ));
        }
        if let Ok(json) = serde_json::to_string_pretty(&cur) {
            let path = data_dir.join("warp_config.backup.json");
            let tmp = data_dir.join(format!("warp_config.backup.json.tmp.{}", std::process::id()));
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }
    let mut cfg = register(data_dir)?;
    cfg.last_rotate = now;
    save_config_atomic(data_dir, &cfg)?;
    Ok(cfg)
}

fn save_config_atomic(data_dir: &Path, cfg: &WarpConfig) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    let tmp = data_dir.join(format!("warp_config.json.tmp.{}", std::process::id()));
    std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, config_path(data_dir)).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

/// Сериализация регистрации/загрузки устройства WARP внутри процесса:
/// параллельные preflight/check_connection не должны регистрировать два
/// устройства и перезаписывать конфиг друг друга.
static WARP_CFG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn load_or_register(data_dir: &Path) -> Result<WarpConfig, String> {
    let _g = WARP_CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = load_config(data_dir) {
        if !c.private_key.is_empty()
            && !c.peer_public_key.is_empty()
            && !c.endpoint.is_empty()
            && !c.address_v4.is_empty()
            && b64_decode(&c.private_key).map(|k| k.len() == 32).unwrap_or(false)
            && b64_decode(&c.peer_public_key).map(|k| k.len() == 32).unwrap_or(false)
        {
            return Ok(c);
        }
    }
    register(data_dir)
}

/// Процессы Apex Legends / EA App / Easy Anti-Cheat, чей трафик заворачивается
/// в WARP. Остальные процессы не затрагиваются.
pub fn is_apex_exe(exe_lower: &str) -> bool {
    exe_lower.starts_with("r5apex")
}

/// Процесс, появление которого означает скорый запуск Apex Legends
/// (лаунчер EAC `start_protected_game.exe`, `launcher.exe` из папки игры,
/// либо сам `r5apex*.exe`). Туннель включается заранее, чтобы первые
/// сетевые пакеты игры уже шли через WARP.
pub fn is_apex_launch_process(info: &ProcInfo) -> bool {
    let exe = info.exe_lower();
    if is_apex_exe(&exe) {
        return true;
    }
    if let Some(p) = info.path.as_deref() {
        let l = p.to_ascii_lowercase();
        if l.contains("\\apex legends\\")
            && (exe == "start_protected_game.exe" || exe == "launcher.exe")
        {
            return true;
        }
    }
    // Путь может быть недоступен (защищённый процесс EAC): имя
    // start_protected_game.exe достаточно однозначно указывает на запуск игры.
    exe == "start_protected_game.exe"
}

/// Приложение из пользовательского списка режима «Выбранные приложения».
pub fn is_selected_app(info: &ProcInfo, apps: &std::collections::HashSet<String>) -> bool {
    apps.contains(&info.exe_lower())
}

/// Discord и его варианты (PTB/Canary/Beta/Development/Launcher, голосовой
/// движок) не туннелируем через WARP: голос/медиа через WARP работает плохо
/// (в режиме «весь IPv4» и «весь IPv4 для Apex»).
pub fn is_discord_process(info: &ProcInfo) -> bool {
    info.exe_lower().starts_with("discord")
}

/// Голосовые/RTC- и веб-диапазоны Discord (Cloudflare): в режиме «весь IPv4»
/// тоже исключаем их из WARP, даже если процесс не определился (браузер,
/// обновлятор, дочерний процесс).
pub fn is_discord_dst(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 66.22.0.0/16 — голосовые/RTC-серверы Discord.
    if o[0] == 66 && o[1] == 22 {
        return true;
    }
    // 162.159.128.0/20 — Discord web/API/CDN/voice на Cloudflare.
    if o[0] == 162 && o[1] == 159 && (128..=143).contains(&o[2]) {
        return true;
    }
    false
}

pub fn is_target_process(info: &ProcInfo) -> bool {
    let exe = info.exe_lower();
    if is_apex_exe(&exe)
        || matches!(
            exe.as_str(),
            "origin.exe"
                | "originclientservice.exe"
                | "originwebhelperservice.exe"
                | "eadesktop.exe"
                | "eaapp.exe"
                | "eabackgroundservice.exe"
                | "ealauncher.exe"
                | "eahelper.exe"
                | "eawebviewhost.exe"
                | "eaconnect_microsoft.exe"
                | "eacefsubprocess.exe"
                | "link2ea.exe"
                | "start_protected_game.exe"
                | "epicgameslauncher.exe"
                | "epicwebhelper.exe"
                | "epiconlineservices.exe"
                | "eosoverlayrenderer.exe"
                | "eosoverlayhost.exe"
                | "steam.exe"
                | "steamwebhelper.exe"
                | "steamservice.exe"
                | "gameoverlayui.exe"
                | "steamerrorreporter.exe"
                | "gamingservices.exe"
                | "gamingservicesnet.exe"
        )
        || exe.starts_with("easyanticheat")
        || exe.starts_with("eaanticheat")
    {
        return true;
    }
    if let Some(p) = info.path.as_deref() {
        let l = p.to_ascii_lowercase();
        // Только конкретные каталоги игр/лаунчеров EA/Apex/EAC: широкие
        // подстроки вроде "\origin\" или "\epic games\" заворачивали в WARP
        // посторонние приложения.
        if l.contains("\\apex legends\\")
            || l.contains("\\electronic arts\\")
            || l.contains("\\origin games\\")
            || l.contains("\\ea games\\")
            || l.contains("\\easyanticheat")
            || l.contains("\\eaanticheat")
            || l.contains("\\ea anticheat")
            || l.contains("\\common files\\ea")
        {
            return true;
        }
    }
    false
}

/// NAT-таблица по (протокол, локальный порт): для возврата входящего пакета
/// из WARP достаточно восстановить локальный IP. Ответы игровых/матчмейкинг
/// серверов могут приходить с другого IP/порта, чем исходящий пакет, поэтому
/// привязка к remote-паре ломала бы UDP-ответы.
fn nat_key(proto: u8, local_port: u16) -> u32 {
    ((proto as u32) << 16) | local_port as u32
}

struct NatEntry {
    local_ip: Ipv4Addr,
    /// Индекс интерфейса из WINDIVERT_ADDRESS исходящего пакета — нужен для
    /// инжекта входящих пакетов (FwpsInjectNetworkReceiveAsync с IfIdx=0
    /// молча отбрасывает пакет).
    if_idx: u32,
    sub_if_idx: u32,
    seen: Instant,
}

fn addr_if_indices(addr: &[u8; 128]) -> (u32, u32) {
    let if_idx = u32::from_le_bytes([addr[16], addr[17], addr[18], addr[19]]);
    let sub_if_idx = u32::from_le_bytes([addr[20], addr[21], addr[22], addr[23]]);
    (if_idx, sub_if_idx)
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn tcp_ports(pkt: &[u8], l4: usize) -> Option<(u16, u16)> {
    if pkt.len() < l4 + 20 {
        return None;
    }
    Some((read_u16(pkt, l4), read_u16(pkt, l4 + 2)))
}

fn udp_ports(pkt: &[u8], l4: usize) -> Option<(u16, u16)> {
    if pkt.len() < l4 + 8 {
        return None;
    }
    Some((read_u16(pkt, l4), read_u16(pkt, l4 + 2)))
}

/// Ждёт ли исходящий пакет ответа (чтобы не взводить fail-open по чистым
/// TCP ACK, которые не порождают обратного трафика).
fn expects_reply(proto: u8, pkt: &[u8], ihl: usize) -> bool {
    if proto == 17 {
        return true;
    }
    if proto == 6 && pkt.len() >= ihl + 20 {
        let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
        let flags = pkt[ihl + 13];
        let payload = pkt.len().saturating_sub(ihl + doff);
        return (flags & 0x03) != 0 || payload > 0; // SYN/FIN или данные
    }
    false
}

fn is_direct_dst(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || o[0] >= 224
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

/// Ограничить TCP MSS в SYN/SYN-ACK (kind=2,len=4).
fn clamp_tcp_mss(pkt: &mut [u8], l4: usize, max_mss: u16) {
    if pkt.len() < l4 + 20 {
        return;
    }
    let doff = ((pkt[l4 + 12] >> 4) as usize) * 4;
    if doff < 20 || l4 + doff > pkt.len() {
        return;
    }
    let mut i = l4 + 20;
    let end = l4 + doff;
    while i < end {
        let kind = pkt[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= end {
            break;
        }
        let len = pkt[i + 1] as usize;
        if len < 2 || i + len > end {
            break;
        }
        if kind == 2 && len == 4 {
            let cur = read_u16(pkt, i + 2);
            if cur > max_mss {
                pkt[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
            }
            return;
        }
        i += len;
    }
}

/// Все IPv4-адреса endpoint'а (для hostname — до 4 адресов из DNS, иначе
/// фолбэк на статические IP Cloudflare с тем же портом).
fn resolve_endpoints(s: &str) -> Vec<SocketAddr> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return vec![a];
    }
    if let Ok(iter) = s.to_socket_addrs() {
        let mut v: Vec<SocketAddr> = iter.filter(|a| a.is_ipv4()).collect();
        v.sort();
        v.dedup();
        v.truncate(4);
        if !v.is_empty() {
            return v;
        }
    }
    let port = s
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(2408);
    ["162.159.192.1", "162.159.193.1", "162.159.195.1"]
        .iter()
        .filter_map(|ip| ip.parse::<Ipv4Addr>().ok())
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), port))
        .collect()
}

fn decode_key32(s: &str, what: &str) -> Result<[u8; 32], String> {
    let v = b64_decode(s).ok_or_else(|| format!("{}: bad base64", what))?;
    if v.len() != 32 {
        return Err(format!("{}: expected 32 bytes", what));
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&v);
    Ok(k)
}

const WG_LABEL_MAC1: &[u8] = b"mac1----";
const WG_LABEL_COOKIE: &[u8] = b"cookie--";

fn wg_hash_blake2s(data: &[u8]) -> [u8; 32] {
    use blake2::{Blake2s256, Digest};
    let out = Blake2s256::digest(data);
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

fn wg_mac_blake2s16(key: &[u8], data: &[u8]) -> [u8; 16] {
    use blake2::digest::consts::U16;
    use blake2::digest::{KeyInit, Mac};
    use blake2::Blake2sMac;
    let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(key)
        .expect("blake2s key length <= 32");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut r = [0u8; 16];
    r.copy_from_slice(&out);
    r
}

fn wg_mac1_key(peer_public: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(8 + 32);
    input.extend_from_slice(WG_LABEL_MAC1);
    input.extend_from_slice(peer_public);
    wg_hash_blake2s(&input)
}

fn wg_cookie_key(peer_public: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(8 + 32);
    input.extend_from_slice(WG_LABEL_COOKIE);
    input.extend_from_slice(peer_public);
    wg_hash_blake2s(&input)
}

/// Расшифровать cookie reply (type 3) от WARP-сервера: ключ
/// BLAKE2s("cookie--" || peer_public), AAD — MAC1 последнего нашего init.
fn wg_decrypt_cookie_reply(
    pkt: &[u8],
    peer_public: &[u8; 32],
    last_mac1: &[u8; 16],
) -> Option<[u8; 16]> {
    if pkt.len() < 64 || pkt[0] != 3 {
        return None;
    }
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    let key = wg_cookie_key(peer_public);
    let cipher = XChaCha20Poly1305::new_from_slice(&key).ok()?;
    let nonce = XNonce::from_slice(&pkt[8..32]);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &pkt[32..64],
                aad: last_mac1,
            },
        )
        .ok()?;
    if pt.len() != 16 {
        return None;
    }
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&pt);
    Some(buf)
}

/// Как WARP ждёт reserved-байты и MAC в handshake-init. Разные клиенты/сети
/// Cloudflare трактуют это по-разному, поэтому проверяем все 3 варианта:
/// - Standard: reserved = 0, MAC по стандартному WireGuard;
/// - ReservedMac: reserved подставлены ДО расчёта MAC1/MAC2;
/// - ReservedPost: reserved подставлены ПОСЛЕ расчёта MAC (MAC по нулевым reserved).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WgReservedMode {
    Standard,
    ReservedMac,
    ReservedPost,
}

impl WgReservedMode {
    fn label(self) -> &'static str {
        match self {
            WgReservedMode::Standard => "standard",
            WgReservedMode::ReservedMac => "reserved-mac",
            WgReservedMode::ReservedPost => "reserved-post",
        }
    }
}

const WG_RESERVED_MODES: [WgReservedMode; 3] = [
    WgReservedMode::Standard,
    WgReservedMode::ReservedMac,
    WgReservedMode::ReservedPost,
];

/// Подготовить исходящий WireGuard-пакет под выбранный вариант reserved/MAC.
/// Возвращает MAC1 отправленного handshake-init (для расшифровки cookie reply).
fn wg_finalize_packet(
    data: &mut [u8],
    reserved: [u8; 3],
    mode: WgReservedMode,
    peer_public: &[u8; 32],
    cookie: Option<&[u8; 16]>,
) -> Option<[u8; 16]> {
    if data.len() < 4 || !matches!(data[0], 1 | 2 | 4) {
        return None;
    }
    let wire_reserved = match mode {
        WgReservedMode::Standard => [0, 0, 0],
        _ => reserved,
    };
    // Data/keepalive: MAC не покрывает заголовок, достаточно reserved.
    if !(data.len() == 148 && data[0] == 1) {
        data[1] = wire_reserved[0];
        data[2] = wire_reserved[1];
        data[3] = wire_reserved[2];
        return None;
    }
    // Handshake initiation: 148 байт, MAC1 (16) + MAC2 (16) в конце.
    let mac_reserved = match mode {
        WgReservedMode::ReservedMac => reserved,
        _ => [0, 0, 0],
    };
    data[1] = mac_reserved[0];
    data[2] = mac_reserved[1];
    data[3] = mac_reserved[2];
    let mac1_off = data.len() - 32;
    let mac1 = wg_mac_blake2s16(&wg_mac1_key(peer_public), &data[..mac1_off]);
    data[mac1_off..mac1_off + 16].copy_from_slice(&mac1);
    let mac2_off = data.len() - 16;
    let mac2 = match cookie {
        Some(c) => wg_mac_blake2s16(c, &data[..mac2_off]),
        None => [0u8; 16],
    };
    data[mac2_off..].copy_from_slice(&mac2);
    // reserved в отправляемом пакете могут отличаться от тех, что были при MAC.
    data[1] = wire_reserved[0];
    data[2] = wire_reserved[1];
    data[3] = wire_reserved[2];
    Some(mac1)
}

/// Нормализовать входящий пакет WARP для boringtun: если сервер заполняет
/// reserved-байты (ненулевые), обнуляем их; для handshake response (type 2,
/// 92 байта) пересчитываем MAC1 нашим публичным ключом. Полезная нагрузка и
/// receiver_index/counter не затрагиваются.
fn wg_normalize_incoming(pkt: &mut [u8], own_public: &[u8; 32]) {
    if pkt.len() < 4 {
        return;
    }
    if pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
        pkt[1] = 0;
        pkt[2] = 0;
        pkt[3] = 0;
        if pkt.len() == 92 && pkt[0] == 2 {
            let mac1_off = pkt.len() - 32;
            let mac1 = wg_mac_blake2s16(&wg_mac1_key(own_public), &pkt[..mac1_off]);
            pkt[mac1_off..mac1_off + 16].copy_from_slice(&mac1);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn send_wg(
    sock: &UdpSocket,
    ep: SocketAddr,
    data: &mut [u8],
    reserved: [u8; 3],
    mode: WgReservedMode,
    peer_public: &[u8; 32],
    cookie: Option<&[u8; 16]>,
) -> Option<[u8; 16]> {
    let mac1 = wg_finalize_packet(data, reserved, mode, peer_public, cookie);
    let _ = sock.send_to(data, ep);
    mac1
}

/// Минимальный IPv4/UDP DNS-запрос к 1.1.1.1:53 — проверка того, что через
/// WARP реально ходят данные (а не только handshake).
fn build_udp_probe(warp_ip: Ipv4Addr) -> Vec<u8> {
    let mut dns = Vec::with_capacity(33);
    dns.extend_from_slice(&[
        0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in ["one", "one", "one", "one"] {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.push(0);
    dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    let total = 20 + 8 + dns.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&[0x13, 0x37]);
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&warp_ip.octets());
    pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
    let l4 = 20;
    pkt[l4..l4 + 2].copy_from_slice(&53535u16.to_be_bytes());
    pkt[l4 + 2..l4 + 4].copy_from_slice(&53u16.to_be_bytes());
    pkt[l4 + 4..l4 + 6].copy_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
    pkt[l4 + 8..].copy_from_slice(&dns);
    if crate::desync::recompute_checksums(&mut pkt).is_none() {
        return Vec::new();
    }
    pkt
}

#[allow(clippy::too_many_arguments)]
fn send_data_probe(
    tunn: &mut Tunn,
    outer: &UdpSocket,
    ep: SocketAddr,
    probe: &[u8],
    wg_buf: &mut Vec<u8>,
    reserved: [u8; 3],
    mode: WgReservedMode,
    peer_public: &[u8; 32],
    cookie: &Option<[u8; 16]>,
    last_mac1: &mut Option<[u8; 16]>,
) -> bool {
    let res = tunn.encapsulate(probe, wg_buf.as_mut_slice());
    match res {
        TunnResult::WriteToNetwork(data) => {
            let mac = send_wg(outer, ep, data, reserved, mode, peer_public, cookie.as_ref());
            if mac.is_some() {
                *last_mac1 = mac;
            }
            true
        }
        TunnResult::Done => true,
        _ => false,
    }
}

/// Проверка data-plane после handshake: шлём DNS-запрос через туннель и ждём
/// любой расшифрованный входящий пакет. Если ответа нет — endpoint/режим
/// считаем нерабочим, туннель не активируем (трафик не уходит в чёрную дыру).
#[allow(clippy::too_many_arguments)]
fn probe_data_plane(
    tunn: &mut Tunn,
    outer: &UdpSocket,
    ep: SocketAddr,
    reserved: [u8; 3],
    mode: WgReservedMode,
    peer_public: &[u8; 32],
    own_public: &[u8; 32],
    cookie: &mut Option<[u8; 16]>,
    last_mac1: &mut Option<[u8; 16]>,
    warp_ip: Ipv4Addr,
    wg_buf: &mut Vec<u8>,
    udp_buf: &mut Vec<u8>,
    cancelled: &dyn Fn() -> bool,
) -> bool {
    let probe = build_udp_probe(warp_ip);
    if probe.is_empty() {
        return false;
    }
    if !send_data_probe(
        tunn,
        outer,
        ep,
        &probe,
        wg_buf,
        reserved,
        mode,
        peer_public,
        cookie,
        last_mac1,
    ) {
        return false;
    }
    let deadline = Instant::now() + DATA_PROBE_TIMEOUT;
    let mut resend = Instant::now() + Duration::from_millis(600);
    while Instant::now() < deadline {
        if cancelled() {
            return false;
        }
        match outer.recv_from(udp_buf) {
            Ok((n, src)) => {
                if src.ip() != ep.ip() {
                    continue;
                }
                wg_normalize_incoming(&mut udp_buf[..n], own_public);
                if udp_buf[0] == 3 && n >= 64 {
                    if let Some(m) = *last_mac1 {
                        if let Some(c) = wg_decrypt_cookie_reply(&udp_buf[..n], peer_public, &m) {
                            *cookie = Some(c);
                            let _ = send_data_probe(
                                tunn,
                                outer,
                                ep,
                                &probe,
                                wg_buf,
                                reserved,
                                mode,
                                peer_public,
                                cookie,
                                last_mac1,
                            );
                        }
                    }
                    continue;
                }
                match tunn.decapsulate(Some(ep.ip()), &udp_buf[..n], wg_buf.as_mut_slice()) {
                    TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => return true,
                    TunnResult::WriteToNetwork(data) => {
                        let mac = send_wg(outer, ep, data, reserved, mode, peer_public, cookie.as_ref());
                        if mac.is_some() {
                            *last_mac1 = mac;
                        }
                    }
                    TunnResult::Done => {}
                    TunnResult::Err(_) => {}
                }
            }
            Err(e) => {
                if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() >= resend {
                    resend = Instant::now() + Duration::from_millis(600);
                    let _ = send_data_probe(
                        tunn,
                        outer,
                        ep,
                        &probe,
                        wg_buf,
                        reserved,
                        mode,
                        peer_public,
                        cookie,
                        last_mac1,
                    );
                }
                std::thread::sleep(Duration::from_millis(8));
            }
        }
    }
    false
}

struct Probe {
    tunn: Tunn,
    ep: SocketAddr,
    cand: String,
    mode: WgReservedMode,
    cookie: Option<[u8; 16]>,
    last_mac1: Option<[u8; 16]>,
}

/// Встроенный WARP-туннель, живущий внутри native-движка.
/// Дописать строку в отдельный журнал встроенного WARP
/// (`<data_dir>\logs\warp_tunnel.log`), который не теряется при ротации engine.log.
pub fn append_log(data_dir: &Path, msg: &str) {
    let dir = data_dir.join("logs");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("warp_tunnel.log");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{} {}", chrono::Local::now().format("%H:%M:%S"), msg);
    }
}

pub struct WarpTunnel {
    tunn: Tunn,
    outer: UdpSocket,
    endpoint: SocketAddr,
    endpoint_ip: IpAddr,
    reserved: [u8; 3],
    /// Какой вариант reserved/MAC сработал при handshake.
    reserved_mode: WgReservedMode,
    /// Публичный ключ WARP-пира (для пересчёта MAC1/MAC2).
    peer_public: [u8; 32],
    /// Наш публичный ключ (для нормализации входящих handshake response).
    own_public: [u8; 32],
    /// Cookie от сервера (cookie reply) для MAC2 при повторных handshake.
    cookie: Option<[u8; 16]>,
    /// MAC1 последнего отправленного handshake-init.
    last_mac1: Option<[u8; 16]>,
    warp_ip: Ipv4Addr,
    nat: HashMap<u32, NatEntry>,
    /// Активные TCP-соединения, чей SYN ушёл через туннель: local_port → время SYN.
    tcp_seen: HashMap<u32, Instant>,
    wg_buf: Vec<u8>,
    udp_buf: Vec<u8>,
    /// Если Some — транспорт MASQUE (CONNECT-IP); поля WireGuard выше в этом
    /// случае не используются.
    masque: Option<crate::warp_masque::MasqueTunnel>,
    /// Название активного транспорта для логов/проверки WARP.
    proto_label: &'static str,
    ready: bool,
    ready_logged: bool,
    fail_open: bool,
    fail_logged: bool,
    last_stats: Instant,
    first_tx: Option<Instant>,
    last_tx: Option<Instant>,
    last_rx: Option<Instant>,
    /// С какого момента мы шлём пакеты без аутентифицированного ответа.
    no_reply_since: Option<Instant>,
    cookie_at: Option<Instant>,
    last_timer: Instant,
    last_prune: Instant,
    log_path: PathBuf,
    pub tunneled_packets: u64,
    pub inbound_packets: u64,
    tcp_out: u64,
    udp_out: u64,
    tcp_in: u64,
    udp_in: u64,
    in_dropped: u64,
    tcp_reset: u64,
}

const PREFLIGHT_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1500);
const PREFLIGHT_TOTAL_BUDGET: Duration = Duration::from_secs(20);
/// Максимальный размер внутреннего IPv4-пакета: boringtun добавляет 32 байта
/// оверхеда и паникует, если выходной буфер меньше src.len() + 32.
const MAX_INNER_LEN: usize = 65535 - 32;

fn random_tunnel_index() -> u32 {
    let mut idx_bytes = [0u8; 4];
    {
        use ring::rand::SecureRandom as _;
        let _ = ring::rand::SystemRandom::new().fill(&mut idx_bytes);
    }
    (u32::from_le_bytes(idx_bytes) & 0xff_ffff).max(1)
}

impl WarpTunnel {
    /// Подготовить туннель по сохранённому `warp_config.json`: перебрать
    /// endpoint'ы Cloudflare WARP, дождаться WireGuard-handshake и только потом
    /// вернуть широкий фильтр WinDivert (все исходящие TCP/UDP, кроме нашего
    /// собственного UDP-сокета к WARP). Пока идёт preflight, движок продолжает
    /// работать в обычном режиме — трафик не прерывается.
    pub fn start(data_dir: &Path) -> Result<(WarpTunnel, String), String> {
        Self::start_inner(data_dir, None)
    }

    /// То же, что `start`, но с флагом отмены: движок выставляет его, когда
    /// Apex закрылся/запрос снят, чтобы не ждать preflight до 15 секунд.
    pub fn start_cancellable(
        data_dir: &Path,
        cancel: Arc<AtomicBool>,
    ) -> Result<(WarpTunnel, String), String> {
        Self::start_inner(data_dir, Some(cancel))
    }

    fn start_inner(
        data_dir: &Path,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(WarpTunnel, String), String> {
        let cancelled = || {
            cancel
                .as_ref()
                .map(|c| c.load(Ordering::Relaxed))
                .unwrap_or(false)
        };
        // Сначала пробуем MASQUE (HTTP/2 CONNECT-IP поверх TCP 443): он
        // проходит там, где DPI режет WireGuard-данные. Если MASQUE не
        // поднялся — откатываемся на обычный WireGuard.
        let masque_error: Option<String> = match Self::try_start_masque(data_dir, cancel.as_ref()) {
            Ok(v) => return Ok(v),
            Err(e) => {
                append_log(data_dir, &format!("preflight MASQUE failed: {}", e));
                if cancelled() {
                    return Err("preflight cancelled".into());
                }
                Some(e)
            }
        };
        let mut cfg = load_or_register(data_dir)?;
        let priv_bytes = decode_key32(&cfg.private_key, "private_key")?;
        let peer_bytes = decode_key32(&cfg.peer_public_key, "peer_public_key")?;
        let own_public = *PublicKey::from(&StaticSecret::from(priv_bytes)).as_bytes();
        let warp_ip: Ipv4Addr = cfg
            .address_v4
            .trim()
            .parse()
            .map_err(|e| format!("address_v4: {}", e))?;
        let mut reserved = [0u8; 3];
        for (i, b) in cfg.reserved.iter().take(3).enumerate() {
            reserved[i] = *b;
        }
        let outer = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("udp bind: {}", e))?;
        outer
            .set_nonblocking(true)
            .map_err(|e| format!("udp nonblocking: {}", e))?;
        let local_port = outer.local_addr().map_err(|e| e.to_string())?.port();
        let filter = format!(
            "outbound and (tcp.DstPort != 0 or (udp.DstPort != 0 and udp.SrcPort != {}))",
            local_port
        );
        let log_path = data_dir.join("logs").join("warp_tunnel.log");
        if let Ok(md) = std::fs::metadata(&log_path) {
            if md.len() > 1_000_000 {
                let _ = std::fs::remove_file(&log_path);
            }
        }
        let _ = std::fs::create_dir_all(data_dir.join("logs"));
        let mut wg_buf = vec![0u8; 65535 + 64];
        let mut udp_buf = vec![0u8; 65535];
        let mut candidates = endpoint_candidates(&cfg);
        // Ротация endpoint'ов: после неудач начинаем перебор с других адресов,
        // а не с того же самого.
        if cfg.fail_count > 0 && !candidates.is_empty() {
            let n = candidates.len();
            candidates.rotate_left((cfg.fail_count as usize) % n);
        }
        append_log(
            data_dir,
            &format!(
                "embedded start endpoint={} warp_ip={} mss={} udp_port={} candidates={}",
                cfg.endpoint,
                warp_ip,
                MSS_CLAMP,
                local_port,
                candidates.len()
            ),
        );
        println!(
            "warp-tunnel: embedded start endpoint={} warp_ip={} mss={} udp_port={} candidates={}",
            cfg.endpoint, warp_ip, MSS_CLAMP, local_port, candidates.len()
        );
        // Preflight: проверяем endpoint'ы (основной, alt из API, статические IP
        // и альтернативные UDP-порты) ПАРАЛЛЕЛЬНО пакетами по 12: через один
        // UDP-сокет отправляем handshake-init всем кандидатам пачки и слушаем
        // ответы. Это позволяет за ~1.5 с проверить больше endpoint'ов, чем
        // последовательный перебор (раньше за 15 с успевало провериться ~13).
        let mut targets: Vec<(String, SocketAddr)> = Vec::new();
        for cand in &candidates {
            if cancelled() {
                append_log(data_dir, "preflight cancelled");
                return Err("preflight cancelled".into());
            }
            for ep in resolve_endpoints(cand) {
                if !targets.iter().any(|(_, a)| *a == ep) {
                    targets.push((cand.clone(), ep));
                }
            }
        }
        // Дедлайн стартует после DNS-резолва: медленный/заблокированный DNS
        // не должен «съедать» всё время preflight.
        let deadline = Instant::now() + PREFLIGHT_TOTAL_BUDGET;
        const PROBE_BATCH: usize = 24;
        let mut tried = 0usize;
        let mut got_reply = false;
        let mut replies_total = 0usize;
        let mut cookie_replies = 0usize;
        let mut reply_errors = 0usize;
        let mut data_failed = 0usize;
        let mut dead: Vec<(SocketAddr, WgReservedMode)> = Vec::new();
        // Перебираем все 3 варианта reserved/MAC: сначала стандартный
        // WireGuard, затем reserved с пересчитанным MAC, затем reserved после MAC.
        // После handshake обязательно проверяем, что через туннель реально
        // идут данные (DNS-запрос к 1.1.1.1): иначе handshake может
        // установиться, а трафик уходить в «чёрную дыру».
        let winner = 'search: loop {
            let mut found: Option<(Tunn, SocketAddr, String, Option<[u8; 16]>, WgReservedMode)> =
                None;
            'probe: for mode in WG_RESERVED_MODES {
            let mut idx = 0usize;
            while idx < targets.len() && Instant::now() < deadline {
                if cancelled() {
                    append_log(data_dir, "preflight cancelled");
                    return Err("preflight cancelled".into());
                }
                let end = (idx + PROBE_BATCH).min(targets.len());
                let mut pending: Vec<Probe> = Vec::new();
                // Выбросить устаревшие датаграммы от предыдущих пачек/вариантов.
                while outer.recv_from(&mut udp_buf).is_ok() {}
                for (cand, ep) in &targets[idx..end] {
                    if dead.iter().any(|(d, m)| *d == *ep && *m == mode) {
                        continue;
                    }
                    let tunn = Tunn::new(
                        StaticSecret::from(priv_bytes),
                        PublicKey::from(peer_bytes),
                        None,
                        Some(25),
                        random_tunnel_index(),
                        None,
                    );
                    tried += 1;
                    let mut pr = Probe {
                        tunn,
                        ep: *ep,
                        cand: cand.clone(),
                        mode,
                        cookie: None,
                        last_mac1: None,
                    };
                    let mut mac1 = None;
                    if let TunnResult::WriteToNetwork(data) =
                        pr.tunn.format_handshake_initiation(&mut wg_buf, false)
                    {
                        mac1 = send_wg(
                            &outer,
                            pr.ep,
                            data,
                            reserved,
                            pr.mode,
                            &peer_bytes,
                            pr.cookie.as_ref(),
                        );
                    }
                    pr.last_mac1 = mac1;
                    pending.push(pr);
                }
                let batch_deadline = (Instant::now() + PREFLIGHT_ATTEMPT_TIMEOUT).min(deadline);
                let mut last_init = Instant::now();
                while Instant::now() < batch_deadline && !pending.is_empty() {
                    if cancelled() {
                        append_log(data_dir, "preflight cancelled");
                        return Err("preflight cancelled".into());
                    }
                    // Повтор handshake-init каждые 400 мс (UDP может теряться).
                    if last_init.elapsed() >= Duration::from_millis(400) {
                        last_init = Instant::now();
                        for pr in pending.iter_mut() {
                            if let TunnResult::WriteToNetwork(data) =
                                pr.tunn.format_handshake_initiation(&mut wg_buf, true)
                            {
                                pr.last_mac1 = send_wg(
                                    &outer,
                                    pr.ep,
                                    data,
                                    reserved,
                                    pr.mode,
                                    &peer_bytes,
                                    pr.cookie.as_ref(),
                                );
                            }
                        }
                    }
                    match outer.recv_from(&mut udp_buf) {
                        Ok((n, src)) => {
                            let Some(pos) = pending.iter().position(|p| p.ep == src) else {
                                continue;
                            };
                            got_reply = true;
                            replies_total += 1;
                            // Cookie reply (type 3, 64 байта): расшифровываем,
                            // запоминаем cookie и продолжаем ждать handshake response.
                            if n >= 64 && udp_buf[0] == 3 {
                                let last_mac = pending[pos].last_mac1;
                                if let Some(m) = last_mac {
                                    if let Some(c) =
                                        wg_decrypt_cookie_reply(&udp_buf[..n], &peer_bytes, &m)
                                    {
                                        pending[pos].cookie = Some(c);
                                        cookie_replies += 1;
                                        if cookie_replies <= 6 {
                                            append_log(
                                                data_dir,
                                                &format!(
                                                    "preflight cookie reply from {} [{}]",
                                                    src,
                                                    pending[pos].mode.label()
                                                ),
                                            );
                                        }
                                        continue;
                                    }
                                }
                            }
                            let mut pr = pending.swap_remove(pos);
                            // Входящий ответ может содержать reserved-байты — нормализуем.
                            let mut norm = udp_buf[..n].to_vec();
                            wg_normalize_incoming(&mut norm, &own_public);
                            match pr.tunn.decapsulate(Some(src.ip()), &norm, &mut wg_buf) {
                                TunnResult::WriteToNetwork(data) => {
                                    send_wg(
                                        &outer,
                                        pr.ep,
                                        data,
                                        reserved,
                                        pr.mode,
                                        &peer_bytes,
                                        pr.cookie.as_ref(),
                                    );
                                    append_log(
                                        data_dir,
                                        &format!(
                                            "preflight handshake ok: {} [{}]",
                                            pr.cand,
                                            pr.mode.label()
                                        ),
                                    );
                                    found = Some((pr.tunn, pr.ep, pr.cand, pr.cookie, pr.mode));
                                    break 'probe;
                                }
                                TunnResult::Done => {
                                    // Служебный cookie-ответ (не распознанный выше).
                                    cookie_replies += 1;
                                    if cookie_replies <= 6 {
                                        append_log(
                                            data_dir,
                                            &format!(
                                                "preflight Done reply from {} [{}]",
                                                src,
                                                pr.mode.label()
                                            ),
                                        );
                                    }
                                    pending.push(pr);
                                }
                                TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
                                    append_log(
                                        data_dir,
                                        &format!(
                                            "preflight handshake ok: {} [{}]",
                                            pr.cand,
                                            pr.mode.label()
                                        ),
                                    );
                                    found = Some((pr.tunn, pr.ep, pr.cand, pr.cookie, pr.mode));
                                    break 'probe;
                                }
                                TunnResult::Err(e) => {
                                    reply_errors += 1;
                                    append_log(
                                        data_dir,
                                        &format!(
                                            "preflight {} reply error [{}]: {:?}",
                                            src,
                                            pr.mode.label(),
                                            e
                                        ),
                                    );
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(8));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(8)),
                    }
                }
                idx = end;
            }
            }
            let Some((mut tunn, endpoint, winner_cand, mut winner_cookie, winner_mode)) = found
            else {
                break 'search None;
            };
            let mut last_mac1: Option<[u8; 16]> = None;
            if probe_data_plane(
                &mut tunn,
                &outer,
                endpoint,
                reserved,
                winner_mode,
                &peer_bytes,
                &own_public,
                &mut winner_cookie,
                &mut last_mac1,
                warp_ip,
                &mut wg_buf,
                &mut udp_buf,
                &cancelled,
            ) {
                break 'search Some((tunn, endpoint, winner_cand, winner_cookie, winner_mode));
            }
            data_failed += 1;
            append_log(
                data_dir,
                &format!(
                    "preflight data check failed: {} [{}] — no packets through WARP",
                    winner_cand,
                    winner_mode.label()
                ),
            );
            dead.push((endpoint, winner_mode));
            if Instant::now() >= deadline {
                break 'search None;
            }
        };
        let Some((tunn, endpoint, winner_cand, winner_cookie, winner_mode)) = winner else {
            let reason = if data_failed > 0 {
                crate::i18n::fmt_t(
                    "WireGuard-handshake проходит, но данные через WARP не идут (неудачных проверок: {}) — провайдер или фаервол блокирует трафик WARP",
                    &[format!("{}", data_failed)],
                )
            } else if !got_reply {
                crate::i18n::t(
                    "Нет ответов от Cloudflare WARP — UDP к WARP, вероятно, блокируется провайдером или фаерволом",
                )
                .to_string()
            } else if cookie_replies > 0 && reply_errors == 0 {
                crate::i18n::fmt_t(
                    "Cloudflare WARP присылает только cookie-ответы ({} из {}), handshake не завершён — возможно, не совпадает MAC/cookie",
                    &[format!("{}", cookie_replies), format!("{}", replies_total)],
                )
            } else {
                crate::i18n::fmt_t(
                    "Получены ответы ({}), но WireGuard-handshake не завершён (ошибок: {})",
                    &[format!("{}", replies_total), format!("{}", reply_errors)],
                )
            };
            let msg = match &masque_error {
                Some(me) => format!(
                    "preflight failed: no working WARP tunnel (tried {} endpoints): {}; MASQUE: {}",
                    tried, reason, me
                ),
                None => format!(
                    "preflight failed: no working WARP tunnel (tried {} endpoints): {}",
                    tried, reason
                ),
            };
            cfg.fail_count = cfg.fail_count.saturating_add(1);
            let _ = save_config_atomic(data_dir, &cfg);
            let mut rot = String::new();
            if cfg.fail_count >= 2 {
                match rotate_identity(data_dir) {
                    Ok(_) => rot = "; WARP-идентичность WireGuard повёрнута".to_string(),
                    Err(e) => rot = format!("; ротация идентичности WireGuard не удалась: {}", e),
                }
            }
            let msg = format!("{} (fail #{}){}", msg, cfg.fail_count, rot);
            append_log(data_dir, &msg);
            println!("warp-tunnel: {}", msg);
            return Err(msg);
        };
        // Запомнить рабочий endpoint первым, чтобы в следующий раз не перебирать.
        cfg.endpoint = winner_cand;
        cfg.fail_count = 0;
        cfg.alt_endpoints.retain(|e| e != &cfg.endpoint);
        let _ = save_config_atomic(data_dir, &cfg);
        append_log(
            data_dir,
            &format!(
                "preflight ok, WireGuard handshake established endpoint={} [{}] (tried {} endpoints)",
                cfg.endpoint,
                winner_mode.label(),
                tried
            ),
        );
        println!(
            "warp-tunnel: preflight ok, WireGuard handshake established endpoint={} [{}]",
            cfg.endpoint,
            winner_mode.label()
        );
        let now = Instant::now();
        let wt = WarpTunnel {
            tunn,
            outer,
            endpoint,
            endpoint_ip: endpoint.ip(),
            reserved,
            reserved_mode: winner_mode,
            peer_public: peer_bytes,
            own_public,
            cookie: winner_cookie,
            last_mac1: None,
            warp_ip,
            nat: HashMap::new(),
            tcp_seen: HashMap::new(),
            wg_buf,
            udp_buf,
            masque: None,
            proto_label: "WireGuard",
            ready: true,
            ready_logged: true,
            fail_open: false,
            fail_logged: false,
            last_stats: now,
            first_tx: None,
            last_tx: None,
            last_rx: Some(now),
            no_reply_since: None,
            cookie_at: if winner_cookie.is_some() { Some(now) } else { None },
            last_timer: now,
            last_prune: now,
            log_path,
            tunneled_packets: 0,
            inbound_packets: 0,
            tcp_out: 0,
            udp_out: 0,
            tcp_in: 0,
            udp_in: 0,
            in_dropped: 0,
            tcp_reset: 0,
        };
        Ok((wt, filter))
    }

    fn try_start_masque(
        data_dir: &Path,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<(WarpTunnel, String), String> {
        // Ограничиваем весь MASQUE-preflight по времени: если API/443
        // недоступны, не ждём минутами, а откатываемся на WireGuard.
        let dir = data_dir.to_path_buf();
        let cancel_owned = cancel.cloned();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("warp-masque-pre".into())
            .spawn(move || {
                let _ = tx.send(Self::try_start_masque_inner(&dir, cancel_owned.as_ref()));
            })
            .map_err(|e| format!("masque preflight thread: {}", e))?;
        match rx.recv_timeout(Duration::from_secs(16)) {
            Ok(r) => r,
            Err(_) => Err("таймаут 16 с (API/TCP 443/UDP 443 недоступны)".into()),
        }
    }

    fn try_start_masque_inner(
        data_dir: &Path,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<(WarpTunnel, String), String> {
        let mut cfg = crate::warp_masque::load_or_register(data_dir)?;
        let endpoint: SocketAddr = cfg
            .endpoint
            .trim()
            .parse()
            .map_err(|e| format!("endpoint '{}': {}", cfg.endpoint, e))?;
        // Cloudflare за одним anycast IP иногда отдаёт разные сертификаты
        // (ключ не совпадает с запиненным в конфиге) — как и usque, пробуем
        // переподключиться, пока не попадём на нужный backend.
        let warp_ip: Ipv4Addr = cfg
            .address_v4
            .trim()
            .parse()
            .map_err(|e| format!("address_v4 '{}': {}", cfg.address_v4, e))?;
        let probe = build_udp_probe(warp_ip);
        if probe.is_empty() {
            return Err("не удалось собрать проверочный пакет".into());
        }
        let mut result: Option<(crate::warp_masque::MasqueTunnel, &'static str)> = None;
        let mut errors: Vec<String> = Vec::new();
        // MASQUE HTTP/2 (TCP 443), затем MASQUE HTTP/3 (QUIC/UDP 443).
        for h3 in [false, true] {
            if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                return Err("preflight cancelled".into());
            }
            let label = if h3 { "HTTP/3 (QUIC)" } else { "HTTP/2 (TLS)" };
            match Self::connect_masque_transport(data_dir, cancel, &cfg, &probe, h3) {
                Ok(t) => {
                    result = Some((t, label));
                    break;
                }
                Err(e) => {
                    append_log(
                        data_dir,
                        &format!("preflight MASQUE {} failed: {}", label, e),
                    );
                    errors.push(format!("{}: {}", label, e));
                }
            }
        }
        let Some((tun, transport)) = result else {
            let all_err = errors.join("; ");
            cfg.fail_count = cfg.fail_count.saturating_add(1);
            let _ = crate::warp_masque::save_config(data_dir, &cfg);
            let mut rot = String::new();
            if cfg.fail_count >= 2 {
                match crate::warp_masque::rotate_identity(data_dir) {
                    Ok(_) => {
                        rot = "; WARP-идентичность MASQUE повёрнута (новая регистрация)".into()
                    }
                    Err(e) => rot = format!("; ротация идентичности MASQUE не удалась: {}", e),
                }
            }
            return Err(format!("{} (fail #{}){}", all_err, cfg.fail_count, rot));
        };
        if cfg.fail_count != 0 {
            cfg.fail_count = 0;
            let _ = crate::warp_masque::save_config(data_dir, &cfg);
        }
        append_log(
            data_dir,
            &format!(
                "preflight ok: MASQUE {} endpoint={} warp_ip={}",
                transport, endpoint, warp_ip
            ),
        );
        let filter = format!(
            "outbound and (tcp.DstPort != 0 or udp.DstPort != 0) and ip.DstAddr != {}",
            endpoint.ip()
        );
        let outer = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("udp bind: {}", e))?;
        let now = Instant::now();
        let log_path = data_dir.join("logs").join("warp_tunnel.log");
        let dummy_priv = StaticSecret::from([7u8; 32]);
        let dummy_peer = PublicKey::from(&StaticSecret::from([9u8; 32]));
        let tunn = Tunn::new(dummy_priv, dummy_peer, None, None, 1, None);
        let wt = WarpTunnel {
            tunn,
            outer,
            endpoint,
            endpoint_ip: endpoint.ip(),
            reserved: [0; 3],
            reserved_mode: WgReservedMode::Standard,
            peer_public: [0; 32],
            own_public: [0; 32],
            cookie: None,
            last_mac1: None,
            warp_ip,
            nat: HashMap::new(),
            tcp_seen: HashMap::new(),
            wg_buf: vec![0u8; 65535 + 64],
            udp_buf: vec![0u8; 65535],
            masque: Some(tun),
            proto_label: if transport.starts_with("HTTP/3") {
                "MASQUE (HTTP/3)"
            } else {
                "MASQUE (HTTP/2)"
            },
            ready: true,
            ready_logged: true,
            fail_open: false,
            fail_logged: false,
            last_stats: now,
            first_tx: None,
            last_tx: None,
            last_rx: Some(now),
            no_reply_since: None,
            cookie_at: None,
            last_timer: now,
            last_prune: now,
            log_path,
            tunneled_packets: 0,
            inbound_packets: 0,
            tcp_out: 0,
            udp_out: 0,
            tcp_in: 0,
            udp_in: 0,
            in_dropped: 0,
            tcp_reset: 0,
        };
        Ok((wt, filter))
    }

    fn connect_masque_transport(
        data_dir: &Path,
        cancel: Option<&Arc<AtomicBool>>,
        cfg: &crate::warp_masque::MasqueConfig,
        probe: &[u8],
        h3: bool,
    ) -> Result<crate::warp_masque::MasqueTunnel, String> {
        // Cloudflare за одним anycast IP иногда отдаёт разные сертификаты
        // (ключ не совпадает с запиненным в конфиге) — как и usque, пробуем
        // переподключиться, пока не попадём на нужный backend.
        let mut last_err = String::new();
        for attempt in 0..8 {
            if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                return Err("preflight cancelled".into());
            }
            let res = if h3 {
                crate::warp_masque::connect_h3(data_dir, cfg)
            } else {
                crate::warp_masque::connect_h2(data_dir, cfg)
            };
            match res {
                Ok(t) => match Self::masque_probe(&t, probe, cancel) {
                    Ok(()) => return Ok(t),
                    Err(e) => return Err(format!("данные: {}", e)),
                },
                Err(e) => {
                    append_log(
                        data_dir,
                        &format!(
                            "masque {} attempt {} failed: {}",
                            if h3 { "h3" } else { "h2" },
                            attempt + 1,
                            e
                        ),
                    );
                    let retryable = e.contains("UnknownIssuer")
                        || e.contains("certificate")
                        || e.contains("BadEncoding");
                    last_err = e;
                    if !retryable {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
        Err(last_err)
    }

    fn masque_probe(
        tun: &crate::warp_masque::MasqueTunnel,
        probe: &[u8],
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<(), String> {
        if !tun.send(probe.to_vec()) {
            return Err("не удалось отправить проверочный пакет".into());
        }
        let deadline = Instant::now() + DATA_PROBE_TIMEOUT;
        while Instant::now() < deadline {
            if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                return Err("preflight cancelled".into());
            }
            if !tun.is_alive() {
                return Err(format!(
                    "соединение закрыто ({})",
                    tun.close_reason().unwrap_or_else(|| "нет данных".into())
                ));
            }
            if tun.try_recv().is_some() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err("handshake есть, но данные через WARP не идут".into())
    }

    pub fn is_masque(&self) -> bool {
        self.masque.is_some()
    }

    pub fn fail_open(&self) -> bool {
        self.fail_open
    }

    /// Адрес WARP-endpoint, с которым установлен handshake.
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    /// Внутренний IPv4, выданный Cloudflare WARP этому устройству.
    pub fn warp_ip(&self) -> Ipv4Addr {
        self.warp_ip
    }

    fn log(&self, msg: &str) {
        if let Ok(md) = std::fs::metadata(&self.log_path) {
            if md.len() > 1_000_000 {
                let _ = std::fs::rename(&self.log_path, self.log_path.with_extension("log.old"));
            }
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
        {
            let _ = writeln!(f, "{} {}", chrono::Local::now().format("%H:%M:%S"), msg);
        }
        println!("warp-tunnel: {}", msg);
    }

    /// Завернуть исходящий IPv4-пакет целевого процесса в WARP. true — пакет
    /// обработан туннелем (в сеть напрямую не отправлять); false — пропустить
    /// как обычно (не наш протокол/адрес или fail-open).
    pub fn route_outbound(&mut self, pkt: &mut [u8], addr: &[u8; 128], handle: &Handle) -> bool {
        if self.fail_open || pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return false;
        }
        let total = read_u16(pkt, 2) as usize;
        if total < 20 || total > pkt.len() {
            return false;
        }
        let pkt = &mut pkt[..total];
        let proto = pkt[9];
        if proto != 6 && proto != 17 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || ihl > total {
            return false;
        }
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        if dst_ip == self.warp_ip || is_direct_dst(dst_ip) {
            return false;
        }
        if total > MAX_INNER_LEN {
            // Не влезет в wg_buf (boringtun паникует при dst.len() < src.len()+32) —
            // поглощаем пакет, чтобы не отправить его в обход туннеля.
            return true;
        }
        if read_u16(pkt, 6) & 0x3fff != 0 {
            // Фрагментированный IPv4 для туннелируемого адреса: не отдаём в
            // обход (утечка реального IP), поглощаем.
            return true;
        }
        let ports = if proto == 6 {
            tcp_ports(pkt, ihl)
        } else {
            udp_ports(pkt, ihl)
        };
        let Some((sport, dport)) = ports else {
            return false;
        };
        let _ = dport;
        let (if_idx, sub_if_idx) = addr_if_indices(addr);
        let now = Instant::now();
        let mut tcp_close_key: Option<u32> = None;
        if proto == 6 {
            let flags = pkt[ihl + 13];
            let key = nat_key(6, sport);
            if flags & 0x02 != 0 {
                // SYN — новое соединение, дальше его пакеты идут через WARP.
                if self.tcp_seen.len() > 8192 {
                    // Не очищаем всю таблицу (иначе активные соединения получат
                    // RST): сначала удаляем старые записи, потом самые давние.
                    self.tcp_seen
                        .retain(|_, t| now.duration_since(*t) < Duration::from_secs(300));
                    if self.tcp_seen.len() > 8192 {
                        let mut v: Vec<(u32, Instant)> = self.tcp_seen.drain().collect();
                        v.sort_unstable_by_key(|(_, t)| *t);
                        let skip = v.len() / 2;
                        for (k, t) in v.into_iter().skip(skip) {
                            self.tcp_seen.insert(k, t);
                        }
                    }
                }
                self.tcp_seen.insert(key, now);
            } else if let Some(t) = self.tcp_seen.get_mut(&key) {
                // Живое соединение: продлеваем idle-таймер, иначе долгие
                // TCP-сессии получали бы локальный RST через 10 минут.
                *t = now;
            } else {
                // TCP-соединение было установлено до включения туннеля (SYN
                // ушёл мимо). Через WARP сервер его не примет — отправляем
                // локальный RST, чтобы приложение сразу переподключилось
                // новым SYN уже через туннель.
                if flags & 0x04 != 0 {
                    return false; // сам RST закрывающегося соединения — пропускаем
                }
                if reset_local_tcp(pkt, ihl, handle, if_idx, sub_if_idx) {
                    self.tcp_reset += 1;
                }
                return true;
            }
            if flags & 0x04 != 0 {
                tcp_close_key = Some(key);
            }
        }
        let nk = nat_key(proto, sport);
        self.nat.insert(
            nk,
            NatEntry {
                local_ip: src_ip,
                if_idx,
                sub_if_idx,
                seen: now,
            },
        );
        pkt[12..16].copy_from_slice(&self.warp_ip.octets());
        if proto == 6 {
            let flags = pkt[ihl + 13];
            if flags & 0x02 != 0 && flags & 0x10 == 0 {
                clamp_tcp_mss(pkt, ihl, MSS_CLAMP);
            }
        }
        if recompute_checksums(pkt).is_none() {
            // Пакет уже изменён — поглощаем (нельзя отдавать его в обход
            // туннеля с подменённым src=warp_ip).
            self.nat.remove(&nk);
            return true;
        }
        if self.first_tx.is_none() {
            self.first_tx = Some(now);
        }
        self.last_tx = Some(now);
        // Таймер «нет ответа» взводим только пакетами, которые реально ждут
        // ответа: чистые TCP ACK не вызывают ответного трафика и раньше давали
        // ложный fail-open на живом туннеле.
        if self.ready && self.no_reply_since.is_none() && expects_reply(proto, pkt, ihl) {
            self.no_reply_since = Some(now);
        }
        if let Some(m) = &self.masque {
            if !m.send(pkt.to_vec()) {
                self.nat.remove(&nk);
                self.fail_open = true;
                if !self.fail_logged {
                    self.fail_logged = true;
                    self.log(&format!(
                        "MASQUE send failed ({}), fail-open",
                        m.close_reason().unwrap_or_else(|| "поток закрыт".into())
                    ));
                }
                return true;
            }
            self.tunneled_packets += 1;
            if proto == 6 {
                self.tcp_out += 1;
            } else {
                self.udp_out += 1;
            }
            if let Some(k) = tcp_close_key {
                self.tcp_seen.remove(&k);
            }
            return true;
        }
        let cookie = self
            .cookie
            .as_ref()
            .filter(|_| self.cookie_at.is_some_and(|t| t.elapsed() < Duration::from_secs(120)));
        let res = self.tunn.encapsulate(pkt, &mut self.wg_buf);
        match res {
            TunnResult::WriteToNetwork(data) => {
                let mac1 = send_wg(&self.outer, self.endpoint, data, self.reserved, self.reserved_mode, &self.peer_public, cookie);
                if let Some(m) = mac1 {
                    self.last_mac1 = Some(m);
                }
                self.tunneled_packets += 1;
                if proto == 6 {
                    self.tcp_out += 1;
                } else {
                    self.udp_out += 1;
                }
                if let Some(k) = tcp_close_key {
                    self.tcp_seen.remove(&k);
                }
                true
            }
            TunnResult::Done => {
                // пакет поставлен в очередь до завершения handshake/рекея
                self.tunneled_packets += 1;
                if proto == 6 {
                    self.tcp_out += 1;
                } else {
                    self.udp_out += 1;
                }
                true
            }
            TunnResult::Err(e) => {
                // Не отдаём изменённый пакет в обход туннеля — дропаем.
                self.nat.remove(&nk);
                eprintln!("warp-tunnel: encapsulate: {:?}", e);
                true
            }
            _ => {
                self.nat.remove(&nk);
                true
            }
        }
    }

    /// Прочитать ответы WARP, расшифровать и вернуть входящие пакеты в стек.
    pub fn poll_inbound(&mut self, handle: &Handle) {
        if self.fail_open {
            return;
        }
        if let Some(m) = &self.masque {
            let now = Instant::now();
            let mut any = false;
            while let Some(mut inner) = m.try_recv() {
                any = true;
                self.ready = true;
                self.inbound_packets += 1;
                let proto = inner.get(9).copied().unwrap_or(0);
                if inject_inbound(&mut inner, handle, &mut self.nat, self.warp_ip) {
                    if proto == 6 {
                        self.tcp_in += 1;
                    } else {
                        self.udp_in += 1;
                    }
                } else {
                    self.in_dropped += 1;
                }
            }
            if any {
                self.last_rx = Some(now);
                self.no_reply_since = None;
            }
            if !m.is_alive() {
                self.fail_open = true;
                if !self.fail_logged {
                    self.fail_logged = true;
                    self.log(&format!(
                        "MASQUE closed ({}), fail-open",
                        m.close_reason().unwrap_or_else(|| "поток закрыт".into())
                    ));
                }
            }
            return;
        }
        loop {
            let n = match self.outer.recv_from(&mut self.udp_buf) {
                Ok((n, src)) => {
                    if src.ip() != self.endpoint_ip {
                        continue;
                    }
                    n
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            };
            let now = Instant::now();
            // Если сервер WARP тоже заполняет reserved-байты, приводим пакет
            // к стандартному виду, понятному boringtun (пересчёт MAC1 для response).
            wg_normalize_incoming(&mut self.udp_buf[..n], &self.own_public);
            // Cookie reply от WARP: расшифровываем сами, чтобы потом
            // подставлять MAC2 в пересчитанные handshake-init пакеты.
            if self.udp_buf[0] == 3 && n >= 64 {
                if let Some(m) = self.last_mac1 {
                    if let Some(c) = wg_decrypt_cookie_reply(&self.udp_buf[..n], &self.peer_public, &m) {
                        self.cookie = Some(c);
                        self.cookie_at = Some(now);
                    }
                }
            }
            let mut authenticated = false;
            let mut flush = false;
            match self
                .tunn
                .decapsulate(Some(self.endpoint_ip), &self.udp_buf[..n], &mut self.wg_buf)
            {
                TunnResult::WriteToNetwork(data) => {
                    if data.len() == 64 && data[0] == 3 {
                        // Cookie reply от собственного rate limiter'а boringtun —
                        // не признак завершённого handshake и не пакет для WARP.
                        continue;
                    }
                    self.ready = true;
                    self.first_tx = None;
                    authenticated = true;
                    let ck = self
                        .cookie
                        .as_ref()
                        .filter(|_| self.cookie_at.is_some_and(|t| t.elapsed() < Duration::from_secs(120)));
                    let mac1 = send_wg(&self.outer, self.endpoint, data, self.reserved, self.reserved_mode, &self.peer_public, ck);
                    if let Some(m) = mac1 {
                        self.last_mac1 = Some(m);
                    }
                    flush = true;
                }
                TunnResult::WriteToTunnelV4(inner, _) => {
                    self.ready = true;
                    self.first_tx = None;
                    authenticated = true;
                    self.inbound_packets += 1;
                    let proto = inner.get(9).copied().unwrap_or(0);
                    if inject_inbound(inner, handle, &mut self.nat, self.warp_ip) {
                        if proto == 6 {
                            self.tcp_in += 1;
                        } else {
                            self.udp_in += 1;
                        }
                    } else {
                        self.in_dropped += 1;
                    }
                }
                TunnResult::WriteToTunnelV6(_, _) => {
                    self.ready = true;
                    self.first_tx = None;
                    authenticated = true;
                }
                TunnResult::Done => {
                    self.ready = true;
                    self.first_tx = None;
                    authenticated = true;
                }
                TunnResult::Err(e) => {
                    if !matches!(e, WireGuardError::IncorrectPacketLength) {
                        eprintln!("warp-tunnel: decapsulate: {:?}", e);
                    }
                }
            }
            // last_rx обновляем только по аутентифицированному пакету, а не по
            // любому мусору с IP endpoint'а.
            if authenticated {
                self.last_rx = Some(now);
                self.no_reply_since = None;
            }
            if self.ready && !self.ready_logged {
                self.ready_logged = true;
                self.log(&format!(
                    "handshake ok, tunnel ready (tunneled={}, inbound={})",
                    self.tunneled_packets, self.inbound_packets
                ));
            }
            if flush {
                loop {
                    match self.tunn.decapsulate(None, &[], &mut self.wg_buf) {
                        TunnResult::WriteToNetwork(data) => {
                            if data.len() == 64 && data[0] == 3 {
                                continue;
                            }
                            let ck = self
                                .cookie
                                .as_ref()
                                .filter(|_| self.cookie_at.is_some_and(|t| t.elapsed() < Duration::from_secs(120)));
                            let mac1 = send_wg(&self.outer, self.endpoint, data, self.reserved, self.reserved_mode, &self.peer_public, ck);
                            if let Some(m) = mac1 {
                                self.last_mac1 = Some(m);
                            }
                        }
                        TunnResult::WriteToTunnelV4(inner, _) => {
                            self.inbound_packets += 1;
                            let proto = inner.get(9).copied().unwrap_or(0);
                            if inject_inbound(inner, handle, &mut self.nat, self.warp_ip) {
                                if proto == 6 {
                                    self.tcp_in += 1;
                                } else {
                                    self.udp_in += 1;
                                }
                            } else {
                                self.in_dropped += 1;
                            }
                        }
                        TunnResult::Done | TunnResult::Err(_) => break,
                        TunnResult::WriteToTunnelV6(_, _) => {}
                    }
                }
            }
        }
    }

    /// Таймеры/keepalive/fail-open/сторож родителя. false — движку пора выйти.
    pub fn tick(&mut self) -> bool {
        let now = Instant::now();
        if !self.fail_open && self.masque.is_none() && self.last_timer.elapsed() >= Duration::from_millis(100) {
            self.last_timer = now;
            match self.tunn.update_timers(&mut self.wg_buf) {
                TunnResult::WriteToNetwork(data) => {
                    let ck = self
                        .cookie
                        .as_ref()
                        .filter(|_| self.cookie_at.is_some_and(|t| t.elapsed() < Duration::from_secs(120)));
                    let mac1 = send_wg(&self.outer, self.endpoint, data, self.reserved, self.reserved_mode, &self.peer_public, ck);
                    if let Some(m) = mac1 {
                        self.last_mac1 = Some(m);
                    }
                }
                TunnResult::Err(WireGuardError::ConnectionExpired) => {
                    // Сессия истекла (сон/долгий простой): переводим в режим
                    // переустановки handshake; следующий исходящий пакет
                    // инициирует новый handshake, а handshake_dead ограничит
                    // ожидание 8 секундами.
                    if self.ready {
                        self.ready = false;
                        self.ready_logged = false;
                        self.first_tx = None;
                        self.last_tx = None;
                        self.last_rx = None;
                        self.no_reply_since = None;
                        self.log("session expired, re-handshaking");
                    }
                }
                TunnResult::Err(_) => {}
                _ => {}
            }
        }
        if !self.fail_open {
            let handshake_dead = self
                .first_tx
                .map(|t| !self.ready && t.elapsed() >= HANDSHAKE_TIMEOUT)
                .unwrap_or(false);
            // Только при установленной сессии и непрерывной отправке пакетов,
            // ожидающих ответа, без аутентифицированных ответов (8 с для
            // WireGuard, 25 с для MASQUE). no_reply_since сбрасывается на
            // каждом входящем пакете, а чистые ACK его не взводят.
            let dead_timeout = if self.masque.is_some() {
                MASQUE_DEAD_TIMEOUT
            } else {
                DEAD_TIMEOUT
            };
            let link_dead = self.ready
                && self
                    .no_reply_since
                    .is_some_and(|t| t.elapsed() >= dead_timeout);
            if handshake_dead || link_dead {
                self.fail_open = true;
                if !self.fail_logged {
                    self.fail_logged = true;
                    self.log(&format!(
                        "WARP no response (tunneled={}, inbound={}, ready={}, handshake_dead={}, link_dead={}) -> fail-open",
                        self.tunneled_packets, self.inbound_packets, self.ready, handshake_dead, link_dead
                    ));
                }
            }
        }
        if self.last_stats.elapsed() >= Duration::from_secs(10) {
            self.last_stats = now;
            self.log(&format!(
                "stats out(tcp={},udp={}) in(tcp={},udp={}) in_drop={} tcp_reset={} ready={} fail_open={} nat={}",
                self.tcp_out,
                self.udp_out,
                self.tcp_in,
                self.udp_in,
                self.in_dropped,
                self.tcp_reset,
                self.ready,
                self.fail_open,
                self.nat.len()
            ));
        }
        if self.last_prune.elapsed() >= Duration::from_secs(30) {
            self.last_prune = now;
            self.nat.retain(|_, e| e.seen.elapsed() < Duration::from_secs(600));
            self.tcp_seen
                .retain(|_, t| now.duration_since(*t) < Duration::from_secs(600));
        }
        true
    }
}

/// Собрать входящий TCP RST для локального сокета по исходящему пакету
/// (src/dst меняются местами, seq = ack исходящего пакета — попадает в окно).
fn build_local_tcp_reset(pkt: &[u8], ihl: usize) -> Option<Vec<u8>> {
    if pkt.len() < ihl + 20 || ihl < 20 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
    if doff < 20 || pkt.len() < ihl + doff {
        return None;
    }
    let mut r = vec![0u8; 40];
    r[0] = 0x45;
    r[2..4].copy_from_slice(&40u16.to_be_bytes());
    r[8] = 64; // TTL
    r[9] = 6; // TCP
    // IPv4: src = удалённый, dst = локальный
    r[12..16].copy_from_slice(&pkt[16..20]);
    r[16..20].copy_from_slice(&pkt[12..16]);
    // TCP: sport = удалённый порт, dport = локальный порт
    r[20..22].copy_from_slice(&pkt[ihl + 2..ihl + 4]);
    r[22..24].copy_from_slice(&pkt[ihl..ihl + 2]);
    // seq = ack из исходящего пакета (следующий ожидаемый байт сервера)
    r[24..28].copy_from_slice(&pkt[ihl + 8..ihl + 12]);
    r[28..32].copy_from_slice(&0u32.to_be_bytes());
    r[32] = 0x50; // data offset 20 байт
    r[33] = 0x04; // RST
    recompute_checksums(&mut r)?;
    Some(r)
}

fn reset_local_tcp(
    pkt: &[u8],
    ihl: usize,
    handle: &Handle,
    if_idx: u32,
    sub_if_idx: u32,
) -> bool {
    let Some(rst) = build_local_tcp_reset(pkt, ihl) else {
        return false;
    };
    handle.send_inbound(&rst, if_idx, sub_if_idx).is_ok()
}

fn inject_inbound(
    inner: &mut [u8],
    handle: &Handle,
    nat: &mut HashMap<u32, NatEntry>,
    warp_ip: Ipv4Addr,
) -> bool {
    if inner.len() < 20 || (inner[0] >> 4) != 4 {
        return false;
    }
    let total = read_u16(inner, 2) as usize;
    if total < 20 || total > inner.len() {
        return false;
    }
    let pkt = &mut inner[..total];
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if dst_ip != warp_ip {
        return false;
    }
    let proto = pkt[9];
    if proto != 6 && proto != 17 {
        return false;
    }
    // Фрагменты не инжектим: у не-первого фрагмента нет L4-заголовка, и
    // пересчёт контрольной суммы по «портам» из данных испортил бы payload.
    if read_u16(pkt, 6) & 0x3fff != 0 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > total {
        return false;
    }
    let ports = if proto == 6 {
        tcp_ports(pkt, ihl)
    } else {
        udp_ports(pkt, ihl)
    };
    let Some((_remote_port, local_port)) = ports else {
        return false;
    };
    let Some(entry) = nat.get(&nat_key(proto, local_port)) else {
        return false;
    };
    let local_ip = entry.local_ip;
    let if_idx = entry.if_idx;
    let sub_if_idx = entry.sub_if_idx;
    pkt[16..20].copy_from_slice(&local_ip.octets());
    if proto == 6 && pkt.len() >= ihl + 20 {
        let flags = pkt[ihl + 13];
        if flags & 0x12 == 0x12 {
            clamp_tcp_mss(pkt, ihl, MSS_CLAMP);
        }
    }
    if recompute_checksums(pkt).is_some() {
        return handle.send_inbound(pkt, if_idx, sub_if_idx).is_ok();
    }
    false
}

/// Проверка WARP-соединения: загрузить (или зарегистрировать) конфиг и
/// выполнить реальный preflight-handshake с перебором endpoint'ов, не меняя
/// маршрутизацию и не открывая WinDivert. Возвращает описание подключения.
pub fn check_connection(data_dir: &Path) -> Result<String, String> {
    let cancel = Arc::new(AtomicBool::new(false));
    let (tunnel, _filter) = WarpTunnel::start_cancellable(data_dir, cancel)?;
    Ok(format!(
        "{} · endpoint {} · WARP IP {}",
        tunnel.proto_label,
        tunnel.endpoint(),
        tunnel.warp_ip()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(name: &str, path: Option<&str>) -> ProcInfo {
        ProcInfo {
            pid: 1,
            name: name.to_string(),
            path: path.map(|s| s.to_string()),
        }
    }

    #[test]
    fn endpoint_parsing_variants() {
        let peer = serde_json::json!({
            "endpoint": {"host": "engage.cloudflareclient.com:2408", "v4": "162.159.192.3:0", "ports": [2408, 500]}
        });
        assert_eq!(parse_endpoint(&peer), "engage.cloudflareclient.com:2408");
        let peer2 = serde_json::json!({
            "endpoint": {"v4": "162.159.192.3:0", "ports": [500]}
        });
        assert_eq!(parse_endpoint(&peer2), "162.159.192.3:500");
    }

    #[test]
    fn key_roundtrip() {
        let k = random_private_key().unwrap();
        assert_eq!(b64_decode(&b64_encode(&k)).unwrap(), k.to_vec());
    }

    #[test]
    fn target_processes_are_detected() {
        assert!(is_target_process(&proc("r5apex.exe", None)));
        assert!(is_target_process(&proc("r5apex_dx12.exe", None)));
        assert!(is_target_process(&proc(
            "EADesktop.exe",
            Some(r"C:\Program Files\Electronic Arts\EA Desktop\EADesktop.exe")
        )));
        assert!(is_target_process(&proc(
            "launcher.exe",
            Some(r"C:\Program Files\EA Games\Apex Legends\launcher.exe")
        )));
        assert!(!is_target_process(&proc(
            "chrome.exe",
            Some(r"C:\Program Files\Google\Chrome\chrome.exe")
        )));
        assert!(!is_target_process(&proc("telegram.exe", None)));
    }

    #[test]
    fn reserved_macs_match_boringtun_with_zero_reserved() {
        let c_priv = StaticSecret::from([7u8; 32]);
        let s_priv = StaticSecret::from([9u8; 32]);
        let s_pub = PublicKey::from(&s_priv);
        let s_bytes = *s_pub.as_bytes();
        let mut tunn = Tunn::new(c_priv, s_pub, None, Some(25), 777, None);
        let mut buf = vec![0u8; 65535];
        let TunnResult::WriteToNetwork(data) = tunn.format_handshake_initiation(&mut buf, false)
        else {
            panic!("no handshake init");
        };
        let orig = data.to_vec();
        // Standard: reserved нулевые, MAC1/MAC2 совпадают с boringtun байт-в-байт.
        let mut copy = orig.clone();
        let mac1 = wg_finalize_packet(&mut copy, [96, 45, 17], WgReservedMode::Standard, &s_bytes, None);
        assert!(mac1.is_some());
        assert_eq!(copy, orig, "standard reserved mode must match boringtun");
        // ReservedMac: reserved ненулевые и MAC1 пересчитан (отличается).
        let mut copy2 = orig.clone();
        let mac1b = wg_finalize_packet(&mut copy2, [96, 45, 17], WgReservedMode::ReservedMac, &s_bytes, None).unwrap();
        assert_ne!(mac1b, mac1.unwrap());
        assert_eq!(&copy2[1..4], &[96, 45, 17]);
        // ReservedPost: reserved ненулевые, но MAC1 остался как у standard.
        let mut copy3 = orig.clone();
        let mac1c = wg_finalize_packet(&mut copy3, [96, 45, 17], WgReservedMode::ReservedPost, &s_bytes, None).unwrap();
        assert_eq!(mac1c, mac1.unwrap());
        assert_eq!(&copy3[1..4], &[96, 45, 17]);
        assert_eq!(&copy3[116..132], &orig[116..132]);
        // Входящий response с reserved-байтами нормализуется для boringtun.
        let mut fake = vec![0u8; 92];
        fake[0] = 2;
        fake[1..4].copy_from_slice(&[96, 45, 17]);
        wg_normalize_incoming(&mut fake, &s_bytes);
        assert_eq!(&fake[1..4], &[0, 0, 0]);
    }

    #[test]
    fn selected_apps_match_by_exe() {
        let mut apps = std::collections::HashSet::new();
        apps.insert("chrome.exe".to_string());
        apps.insert("telegram.exe".to_string());
        assert!(is_selected_app(&proc("chrome.exe", None), &apps));
        assert!(is_selected_app(&proc("Telegram.exe", None), &apps));
        assert!(!is_selected_app(&proc("firefox.exe", None), &apps));
        assert!(!is_selected_app(&proc("r5apex.exe", None), &apps));
    }

    #[test]
    fn direct_dests_are_not_tunneled() {
        assert!(is_direct_dst(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_direct_dst(Ipv4Addr::new(192, 168, 0, 1)));
        assert!(is_direct_dst(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_direct_dst(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!is_direct_dst(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_direct_dst(Ipv4Addr::new(162, 159, 192, 1)));
    }

    #[test]
    fn tcp_mss_clamped() {
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
        pkt[9] = 6;
        let l4 = 20;
        pkt[l4 + 12] = 0x60; // doff=6 (24 bytes: 20 + MSS option 4)
        pkt[l4 + 13] = 0x02; // SYN
        pkt[l4 + 20] = 2;
        pkt[l4 + 21] = 4;
        pkt[l4 + 22..l4 + 24].copy_from_slice(&1460u16.to_be_bytes());
        clamp_tcp_mss(&mut pkt, l4, 1240);
        assert_eq!(read_u16(&pkt, l4 + 22), 1240);
    }

    #[test]
    fn local_tcp_reset_is_built_correctly() {
        // Исходящий ACK: 192.168.0.101:50000 -> 1.2.3.4:443, ack=1000
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 168, 0, 101]);
        pkt[16..20].copy_from_slice(&[1, 2, 3, 4]);
        let l4 = 20;
        pkt[l4..l4 + 2].copy_from_slice(&50000u16.to_be_bytes());
        pkt[l4 + 2..l4 + 4].copy_from_slice(&443u16.to_be_bytes());
        pkt[l4 + 8..l4 + 12].copy_from_slice(&1000u32.to_be_bytes());
        pkt[l4 + 12] = 0x50;
        pkt[l4 + 13] = 0x10; // ACK
        recompute_checksums(&mut pkt).unwrap();
        let rst = build_local_tcp_reset(&pkt, l4).unwrap();
        assert_eq!(rst[12..16], [1, 2, 3, 4]);
        assert_eq!(rst[16..20], [192, 168, 0, 101]);
        assert_eq!(read_u16(&rst, 20), 443);
        assert_eq!(read_u16(&rst, 22), 50000);
        assert_eq!(u32::from_be_bytes([rst[24], rst[25], rst[26], rst[27]]), 1000);
        assert_eq!(rst[33] & 0x04, 0x04);
        assert!(crate::desync::checksums_valid(&rst));
    }

    #[test]
    fn endpoint_candidates_include_alternates() {
        let cfg = WarpConfig {
            private_key: String::new(),
            peer_public_key: String::new(),
            endpoint: "162.159.192.7:2408".into(),
            address_v4: "172.16.0.2".into(),
            reserved: vec![0, 0, 0],
            client_id: String::new(),
            device_id: String::new(),
            token: String::new(),
            created: 0,
            alt_endpoints: vec!["162.159.192.7:500".into()],
            fail_count: 0,
            last_rotate: 0,
        };
        let c = endpoint_candidates(&cfg);
        assert_eq!(c[0], "162.159.192.7:2408");
        assert!(c.iter().any(|e| e == "162.159.192.7:500"));
        assert!(c.iter().any(|e| e == "162.159.192.7:1701"));
        assert!(c.iter().any(|e| e == "162.159.193.1:2408"));
        assert!(c.iter().any(|e| e == "162.159.192.1:4500"));
    }

    #[test]
    fn expects_reply_only_for_packets_that_get_answers() {
        let mut ack = vec![0u8; 40];
        ack[0] = 0x45;
        ack[9] = 6;
        ack[20 + 12] = 0x50;
        ack[20 + 13] = 0x10; // ACK без данных
        assert!(!expects_reply(6, &ack, 20));
        ack[20 + 13] = 0x18; // PSH+ACK без данных
        assert!(!expects_reply(6, &ack, 20));
        ack[20 + 13] = 0x02; // SYN
        assert!(expects_reply(6, &ack, 20));
        ack[20 + 13] = 0x11; // FIN+ACK
        assert!(expects_reply(6, &ack, 20));
        let mut data = vec![0u8; 41];
        data[0] = 0x45;
        data[9] = 6;
        data[20 + 12] = 0x50;
        data[20 + 13] = 0x18;
        assert!(expects_reply(6, &data, 20));
        assert!(expects_reply(17, &[0u8; 28], 20));
        assert!(!expects_reply(1, &[0u8; 28], 20));
    }

    #[test]
    fn discord_is_excluded_from_warp() {
        assert!(is_discord_process(&proc("Discord.exe", None)));
        assert!(is_discord_process(&proc("DiscordPTB.exe", None)));
        assert!(is_discord_process(&proc("DiscordCanary.exe", None)));
        assert!(!is_discord_process(&proc("chrome.exe", None)));
        assert!(is_discord_dst(Ipv4Addr::new(66, 22, 192, 10)));
        assert!(is_discord_dst(Ipv4Addr::new(162, 159, 135, 232)));
        assert!(!is_discord_dst(Ipv4Addr::new(162, 159, 1, 1)));
        assert!(!is_discord_dst(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn udp_probe_packet_is_valid() {
        let p = build_udp_probe(Ipv4Addr::new(172, 16, 0, 2));
        assert!(!p.is_empty());
        assert_eq!(p[9], 17);
        assert_eq!(&p[12..16], &[172, 16, 0, 2]);
        assert_eq!(&p[16..20], &[1, 1, 1, 1]);
        assert_eq!(read_u16(&p, 22), 53);
        assert!(crate::desync::checksums_valid(&p));
    }

    #[test]
    fn apex_launch_processes_are_detected() {
        assert!(is_apex_launch_process(&proc("r5apex.exe", None)));
        assert!(is_apex_launch_process(&proc(
            "start_protected_game.exe",
            Some(r"C:\Program Files\EA Games\Apex Legends\start_protected_game.exe")
        )));
        assert!(!is_apex_launch_process(&proc(
            "steam.exe",
            Some(r"C:\Program Files (x86)\Steam\steam.exe")
        )));
        assert!(is_target_process(&proc(
            "steamwebhelper.exe",
            Some(r"C:\Program Files (x86)\Steam\bin\cef\steamwebhelper.exe")
        )));
    }
}
