//! Встроенный DoH (DNS over HTTPS):
//!  * резолвер A-записей через JSON API (doh.sb → NextDNS → dns.google →
//!    cloudflare-dns.com) с кэшем; используется проверкой сервисов и CLI;
//!  * настройка системного DNS-over-HTTPS Windows 10/11 (doh.sb 45.11.45.11 +
//!    NextDNS 217.146.2.63) с резервной копией исходных DNS-серверов и откатом.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

struct CacheEntry {
    ips: Vec<Ipv4Addr>,
    expires: Instant,
}

static CACHE: OnceLock<Mutex<HashMap<String, CacheEntry>>> = OnceLock::new();

fn cache() -> &'static Mutex<HashMap<String, CacheEntry>> {
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Резолв A-записей через встроенный DoH с TTL-кэшем (60..3600 с).
/// Сбросить in-memory кэш DoH-ответов (при включении/выключении DoH).
pub fn clear_cache() {
    if let Ok(mut c) = cache().lock() {
        c.clear();
    }
}

pub fn resolve_a(host: &str) -> Result<Vec<Ipv4Addr>, String> {
    let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if key.is_empty() {
        return Err("пустой домен".into());
    }
    if let Ok(c) = cache().lock() {
        if let Some(e) = c.get(&key) {
            if Instant::now() < e.expires {
                return Ok(e.ips.clone());
            }
        }
    }
    let (ips, ttl) = resolve_a_uncached(&key)?;
    if let Ok(mut c) = cache().lock() {
        if c.len() > 4096 {
            c.clear();
        }
        c.insert(
            key,
            CacheEntry {
                ips: ips.clone(),
                expires: Instant::now() + Duration::from_secs(ttl),
            },
        );
    }
    Ok(ips)
}

/// Резолвер DoH-хостов по зашитым IP: системный DNS указывает на локальный
/// прокси 127.0.0.1:53, поэтому резолв имени DoH-сервера через системный DNS
/// замыкается сам на себя (первый запрос после перезапуска зависает навсегда).
/// Имена нужны для SNI/проверки сертификата, а IP берём из статической таблицы;
/// для остальных хостов — обычный системный резолвер.
pub struct DohResolver;

impl ureq::Resolver for DohResolver {
    fn resolve(&self, netloc: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
        let (host, port) = match netloc.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (
                h.trim_start_matches('[').trim_end_matches(']'),
                p.parse::<u16>().unwrap_or(443),
            ),
            _ => (netloc, 443u16),
        };
        let ips: &[&str] = match host.to_ascii_lowercase().as_str() {
            "doh.sb" => &["45.11.45.11", "185.222.222.222"],
            "dns.nextdns.io" => &["217.146.2.63", "135.181.102.167"],
            "dns.google" => &["8.8.8.8", "8.8.4.4"],
            "cloudflare-dns.com" => &["1.1.1.1", "1.0.0.1"],
            _ => &[],
        };
        if !ips.is_empty() {
            return Ok(ips
                .iter()
                .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
                .map(|ip| std::net::SocketAddr::new(ip, port))
                .collect());
        }
        use std::net::ToSocketAddrs;
        netloc.to_socket_addrs().map(|it| it.collect())
    }
}

/// Общий HTTP-агент с keep-alive: TLS-рукопожатие до doh.sb (~0.7 с) делается
/// один раз на соединение, а повторные запросы идут ~0.3 с. Резолвер — по
/// зашитым IP DoH-серверов (см. `DohResolver`), чтобы не зависеть от
/// локального DNS, который сам пересылает запросы в этот агент.
fn doh_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .resolver(DohResolver)
            .timeout(Duration::from_millis(2500))
            .user_agent(concat!("Prosvet/", env!("CARGO_PKG_VERSION")))
            .build()
    })
}

/// (Адреса A, TTL, canonical-имя): canonical — последняя CNAME-цель из ответа
/// (например, `mmx-ds.cdn.whatsapp.net` для всех поддоменов WhatsApp) или сам
/// хост, если CNAME нет. По canonical-цели общий пул edge-IP.
fn fetch_ips(host: &str, url: &str) -> Result<(Vec<Ipv4Addr>, u64, String), String> {
    let resp = doh_agent()
        .get(url)
        .set("Accept", "application/dns-json")
        .call()
        .map_err(|e| format!("{}: {}", host, e))?;
    let text = resp.into_string().map_err(|e| e.to_string())?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let status = v.get("Status").and_then(|s| s.as_u64()).unwrap_or(0);
    if status != 0 {
        return Err(format!("DoH status {} для {}", status, host));
    }
    let mut ips: Vec<Ipv4Addr> = Vec::new();
    let mut ttl: u64 = 300;
    let mut canonical = String::new();
    if let Some(ans) = v.get("Answer").and_then(|a| a.as_array()) {
        for a in ans {
            match a.get("type").and_then(|t| t.as_u64()) {
                Some(1) => {
                    if let Some(ip) = a
                        .get("data")
                        .and_then(|d| d.as_str())
                        .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
                    {
                        if let Some(t) = a.get("TTL").and_then(|t| t.as_u64()) {
                            ttl = ttl.min(t);
                        }
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                Some(5) => {
                    if let Some(d) = a.get("data").and_then(|d| d.as_str()) {
                        let c = d.trim().trim_end_matches('.').to_ascii_lowercase();
                        if !c.is_empty() {
                            canonical = c;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if ips.is_empty() {
        return Err(format!("нет A-записей для {}", host));
    }
    if canonical.is_empty() {
        canonical = norm_host(host);
    }
    Ok((ips, ttl.clamp(60, 3600), canonical))
}

/// Домены Meta (WhatsApp / Facebook / Instagram / Threads): их A-записи
/// ротируются в пуле между доступными у провайдера адресами (например,
/// 57.144.x) и заблокированными (31.13.x, 157.240.x — TCP timeout). Если
/// отдать клиенту «плохой» IP, сервис «то работает, то нет» — поэтому такие
/// ответы проверяем на TCP-доступность и выбираем рабочий адрес.
pub fn is_meta_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    const SUFFIXES: &[&str] = &[
        "whatsapp.com",
        "whatsapp.net",
        "facebook.com",
        "facebook.net",
        "fbcdn.net",
        "fb.com",
        "fbsbx.com",
        "instagram.com",
        "cdninstagram.com",
        "threads.net",
        "threads.com",
        "messenger.com",
        "meta.com",
    ];
    SUFFIXES.iter().any(|s| {
        h == *s
            || (h.len() > s.len()
                && h.ends_with(*s)
                && h.as_bytes()[h.len() - s.len() - 1] == b'.')
    })
}

/// Приоритет кандидатов Meta: рабочие 57.144.x проверяем/выбираем первыми,
/// затем прочие диапазоны, в конце заведомо проблемные 31.13.x / 157.240.x.
pub fn meta_ip_priority(ip: Ipv4Addr) -> u8 {
    let o = ip.octets();
    if o[0] == 57 && o[1] == 144 {
        0
    } else if (o[0] == 31 && o[1] == 13) || (o[0] == 157 && o[1] == 240) {
        2
    } else {
        1
    }
}

/// Верификатор сертификата для пробы доступности: нам нужен только сам факт
/// завершения TLS-рукопожатия (ServerHello/Finished), а не проверка цепочки.
/// SChannel/native-tls для этого не подходит: на этом ПК он тратит секунды на
/// проверку отзыва сертификатов и не укладывается в короткий таймаут.
#[derive(Debug)]
struct AcceptAnyServerCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[allow(deprecated)]
fn tls_probe_config() -> &'static Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let provider = rustls::crypto::ring::default_provider();
        let verifier = Arc::new(AcceptAnyServerCert(Arc::new(provider.clone())));
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("rustls default protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Arc::new(cfg)
    })
}

/// Полная проверка доступности: TCP до IP:443 + TLS-рукопожатие (rustls) с
/// указанным SNI. Одного TCP-connect недостаточно: часть заблокированных IP
/// (например, 31.13.82.36) принимает SYN, но режет ClientHello — браузер потом
/// висит до таймаута. Рабочие edge-IP Meta проходят рукопожатие за ~0.2–0.8 с.
/// TLS-проверка с валидацией сертификата (системные корни, native-tls) —
/// используется для проб Cloudflare/Telegram, чтобы MITM-сертификат не считался
/// рабочим транспортом.
pub fn tls_verified_reachable(host: &str, ip: Ipv4Addr, timeout_ms: u64) -> bool {
    let timeout = Duration::from_millis(timeout_ms.max(150));
    let addr = SocketAddr::new(IpAddr::V4(ip), 443);
    let Ok(stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let host = host.trim().trim_end_matches('.');
    let Ok(connector) = native_tls::TlsConnector::builder().build() else {
        return false;
    };
    connector.connect(host, stream).is_ok()
}

pub fn tls_reachable(host: &str, ip: Ipv4Addr, timeout_ms: u64) -> bool {
    let timeout = Duration::from_millis(timeout_ms.max(150));
    let deadline = Instant::now() + timeout;
    let addr = SocketAddr::new(IpAddr::V4(ip), 443);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let host = host.trim().trim_end_matches('.');
    let Ok(server_name) = rustls::pki_types::ServerName::try_from(host.to_string()) else {
        return false;
    };
    let Ok(mut conn) =
        rustls::ClientConnection::new(Arc::clone(tls_probe_config()), server_name)
    else {
        return false;
    };
    while conn.is_handshaking() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        let _ = stream.set_write_timeout(Some(remaining));
        match conn.complete_io(&mut stream) {
            Ok((0, 0)) => return false,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    true
}

/// Оставить только IPv4, прошедшие TLS-рукопожатие с SNI `host` (порядок
/// сохраняется; проверки идут параллельно — батч стоит один таймаут).
pub fn filter_tls_reachable_parallel(host: &str, ips: &[Ipv4Addr], timeout_ms: u64) -> Vec<Ipv4Addr> {
    if ips.is_empty() {
        return Vec::new();
    }
    let ok: Vec<bool> = std::thread::scope(|s| {
        let hs: Vec<_> = ips
            .iter()
            .map(|ip| {
                let host = host.to_string();
                s.spawn(move || tls_reachable(&host, *ip, timeout_ms))
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap_or(false)).collect()
    });
    ips.iter()
        .zip(ok)
        .filter(|(_, ok)| *ok)
        .map(|(ip, _)| *ip)
        .collect()
}

/// Кэш DNS-ответа Meta (JSON-резолвер и локальный DNS-прокси). Короче, чем
/// раньше (было 10 минут): edge-IP Meta периодически перестают отвечать, и
/// короткий TTL позволяет быстро заметить это и перевыбрать рабочий IP.
pub const META_TTL_SECS: u64 = 60;
/// Сколько времени проверенный edge-IP считается свежим (без перепроверки TLS).
/// Было 15 минут — из-за этого мёртвый edge мог отдаваться до ~25 минут
/// (свежесть edge + кэш DNS-прокси). Теперь при каждом истечении DNS-кэша
/// (60 с) доступность edge перепроверяется TLS-рукопожатием.
const EDGE_FRESH_SECS: u64 = 30;
/// Максимальный возраст сохранённого на диске edge-IP, который ещё пробуем.
const EDGE_MAX_AGE_SECS: u64 = 24 * 3600;

#[derive(Clone, Copy)]
struct MetaEdge {
    ip: Ipv4Addr,
    at: Instant,
    unix: u64,
}

#[derive(Default)]
struct MetaCache {
    /// host (lowercase) → canonical CNAME-цель (например, mmx-ds.cdn.whatsapp.net)
    canon: HashMap<String, String>,
    /// canonical → проверенный edge-IP
    edges: HashMap<String, MetaEdge>,
    /// каталог для meta_edges.json (None — без сохранения на диск)
    dir: Option<PathBuf>,
}

fn meta_cache_state() -> &'static Mutex<MetaCache> {
    static META: OnceLock<Mutex<MetaCache>> = OnceLock::new();
    META.get_or_init(|| Mutex::new(MetaCache::default()))
}

fn norm_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Serialize, Deserialize, Default)]
struct PersistMeta {
    canon: BTreeMap<String, String>,
    edges: BTreeMap<String, PersistEdge>,
}

#[derive(Serialize, Deserialize)]
struct PersistEdge {
    ip: String,
    unix: u64,
}

fn persist_path(dir: &Path) -> PathBuf {
    dir.join("meta_edges.json")
}

fn meta_profile_path(dir: &Path) -> PathBuf {
    dir.join("meta_profile.txt")
}

/// Выбранный рабочий TLS-профиль для Meta (номер из `planner::META_TLS_PROFILES`).
pub fn current_meta_profile(dir: &Path) -> usize {
    std::fs::read_to_string(meta_profile_path(dir))
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|i| i % crate::planner::META_TLS_PROFILES)
        .unwrap_or(0)
}

/// Сохранить рабочий TLS-профиль Meta: native-движок читает файл и применяет
/// этот профиль ко всем соединениям Meta, пока не найдётся лучший.
pub fn set_meta_profile(dir: &Path, idx: usize) {
    let _ = std::fs::create_dir_all(dir);
    let tmp = dir.join(format!("meta_profile.txt.tmp.{}", std::process::id()));
    if std::fs::write(&tmp, (idx % crate::planner::META_TLS_PROFILES).to_string()).is_ok()
        && std::fs::rename(&tmp, meta_profile_path(dir)).is_err()
    {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn load_meta_persist(dir: &Path, g: &mut MetaCache) {
    let Ok(text) = std::fs::read_to_string(persist_path(dir)) else {
        return;
    };
    let Ok(p) = serde_json::from_str::<PersistMeta>(text.trim_start_matches('\u{feff}')) else {
        return;
    };
    for (k, v) in p.canon {
        if !k.is_empty() && !v.is_empty() {
            g.canon.insert(k, v);
        }
    }
    let now = crate::util::now_unix();
    for (k, v) in p.edges {
        let Ok(ip) = v.ip.parse::<Ipv4Addr>() else {
            continue;
        };
        let age = now.saturating_sub(v.unix);
        if age > EDGE_MAX_AGE_SECS {
            continue;
        }
        // Если uptime меньше возраста записи (после перезагрузки), checked_sub
        // вернёт None — считаем запись устаревшей, а не «свежей» (Instant::now).
        let Some(at) = Instant::now().checked_sub(Duration::from_secs(age)) else {
            continue;
        };
        g.edges.insert(k, MetaEdge { ip, at, unix: v.unix });
    }
}

/// Журнал Meta-резолвера (`<data_dir>\logs\meta.log`): какие edge-IP выбраны,
/// когда проверка перестала проходить и какой TLS-профиль сработал. Помогает
/// разбирать жалобы «Meta то работает, то нет» без перезапуска с логами.
fn meta_log(dir: &Path, msg: &str) {
    use std::io::Write;
    let log_dir = dir.join("logs");
    let _ = std::fs::create_dir_all(&log_dir);
    let path = log_dir.join("meta.log");
    if let Ok(md) = std::fs::metadata(&path) {
        if md.len() > 512 * 1024 {
            let _ = std::fs::remove_file(log_dir.join("meta.log.1"));
            let _ = std::fs::rename(&path, log_dir.join("meta.log.1"));
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{} {}", chrono::Local::now().format("%H:%M:%S"), msg);
    }
}

fn save_meta_locked(g: &MetaCache) {
    let Some(dir) = g.dir.as_ref() else {
        return;
    };
    let mut p = PersistMeta::default();
    p.canon = g
        .canon
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, e) in &g.edges {
        p.edges.insert(
            k.clone(),
            PersistEdge {
                ip: e.ip.to_string(),
                unix: e.unix,
            },
        );
    }
    let Ok(data) = serde_json::to_string_pretty(&p) else {
        return;
    };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let tmp = dir.join(format!("meta_edges.json.tmp.{}", std::process::id()));
    if std::fs::write(&tmp, data).is_ok() && std::fs::rename(&tmp, persist_path(dir)).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Задать каталог для сохранения проверенных edge-IP Meta между запусками
/// (`%APPDATA%\Prosvet\meta_edges.json`) и загрузить кэш с диска.
pub fn init_meta_cache(data_dir: &Path) {
    if let Ok(mut g) = meta_cache_state().lock() {
        if g.dir.as_deref() == Some(data_dir) {
            return;
        }
        g.canon.clear();
        g.edges.clear();
        g.dir = Some(data_dir.to_path_buf());
        load_meta_persist(data_dir, &mut g);
    }
}

/// Canonical-цель хоста (CNAME) или сам хост, если ещё не известно.
pub fn canonical_for(host: &str) -> String {
    let key = norm_host(host);
    meta_cache_state()
        .lock()
        .ok()
        .and_then(|g| g.canon.get(&key).cloned())
        .unwrap_or(key)
}

/// Известна ли canonical-цель для хоста (можно отвечать из кэша без DoH).
pub fn canonical_known(host: &str) -> bool {
    let key = norm_host(host);
    meta_cache_state()
        .lock()
        .ok()
        .map(|g| g.canon.contains_key(&key))
        .unwrap_or(false)
}

/// Запомнить CNAME-цель: все поддомены WhatsApp (`web.whatsapp.com`,
/// `static.whatsapp.net`, `mmg.whatsapp.net`, ...) указывают на
/// `mmx-ds.cdn.whatsapp.net` и делят один проверенный edge-IP.
pub fn remember_meta_canon(host: &str, canonical: &str) {
    let key = norm_host(host);
    let canon = norm_host(canonical);
    if key.is_empty() || canon.is_empty() || key == canon {
        return;
    }
    if let Ok(mut g) = meta_cache_state().lock() {
        if g.canon.get(&key).map(String::as_str) == Some(canon.as_str()) {
            return;
        }
        if g.canon.len() > 4096 {
            g.canon.clear();
        }
        g.canon.insert(key, canon);
        save_meta_locked(&g);
    }
}

/// Последний рабочий edge-IP для домена Meta (по canonical-цели). Свежий
/// (<15 мин) возвращается без сетевых проверок; более старый перепроверяется
/// TLS-рукопожатием; недоступный/старше суток — удаляется.
/// Сетевую проверку выполняем БЕЗ удержания глобального мьютекса кэша,
/// чтобы не блокировать остальные DNS-потоки на время TLS-рукопожатия.
pub fn cached_meta_edge(host: &str) -> Option<Ipv4Addr> {
    let key = norm_host(host);
    let (canon, edge) = {
        let g = meta_cache_state().lock().ok()?;
        let canon = g.canon.get(&key).cloned().unwrap_or_else(|| key.clone());
        let Some(edge) = g.edges.get(&canon).copied() else {
            return None;
        };
        (canon, edge)
    };
    let age = edge.at.elapsed();
    if age <= Duration::from_secs(EDGE_FRESH_SECS) {
        return Some(edge.ip);
    }
    if age <= Duration::from_secs(EDGE_MAX_AGE_SECS) && tls_reachable(host, edge.ip, 1200) {
        if let Ok(mut g) = meta_cache_state().lock() {
            // Освежаем только ту запись, которую реально проверяли: если другой
            // поток уже заменил edge, не помечаем новый IP «свежим» без проверки.
            if let Some(e) = g.edges.get_mut(&canon) {
                if e.ip == edge.ip {
                    e.at = Instant::now();
                    e.unix = crate::util::now_unix();
                    save_meta_locked(&g);
                }
            }
        }
        return Some(edge.ip);
    }
    let dir = {
        let mut g = match meta_cache_state().lock() {
            Ok(g) => g,
            Err(_) => return None,
        };
        if g.edges.get(&canon).map(|e| e.ip) == Some(edge.ip) {
            g.edges.remove(&canon);
            save_meta_locked(&g);
        } else {
            // Запись уже заменена другим потоком — её не трогаем.
            return g.edges.get(&canon).map(|e| e.ip);
        }
        g.dir.clone()
    };
    if let Some(d) = dir {
        meta_log(
            &d,
            &format!(
                "edge {} for {} ({}) failed TLS check after {}s — re-resolving",
                edge.ip,
                host,
                canon,
                age.as_secs()
            ),
        );
    }
    None
}

/// Запомнить рабочий edge-IP для домена Meta (под canonical-целью хоста).
pub fn remember_meta_edge(host: &str, ip: Ipv4Addr) {
    let key = norm_host(host);
    let (canon, dir) = {
        let mut g = match meta_cache_state().lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        let canon = g.canon.get(&key).cloned().unwrap_or_else(|| key.clone());
        if g.edges.len() > 512 {
            g.edges.clear();
        }
        g.edges.insert(
            canon.clone(),
            MetaEdge {
                ip,
                at: Instant::now(),
                unix: crate::util::now_unix(),
            },
        );
        save_meta_locked(&g);
        (canon, g.dir.clone())
    };
    if let Some(d) = dir {
        let prof = current_meta_profile(&d);
        meta_log(
            &d,
            &format!("edge ok: {} for {} ({}) profile={}", ip, host, canon, prof),
        );
    }
}

/// Прогрев при старте локального DNS-прокси: заранее подбираем рабочие edge-IP
/// для частых Meta-хостов (в фоне, по 2 хоста за раз) и прогреваем keep-alive
/// соединения с doh.sb, чтобы первые запросы браузера отвечали быстро.
/// Уже проверенные (в т.ч. сохранённые на диске) edge-IP пропускаются.
pub fn warm_meta_edges() {
    static WARM_RUNNING: AtomicBool = AtomicBool::new(false);
    struct WarmGuard;
    impl Drop for WarmGuard {
        fn drop(&mut self) {
            WARM_RUNNING.store(false, Ordering::SeqCst);
        }
    }
    if WARM_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let _guard = WarmGuard;
    const HOSTS: &[&str] = &[
        "web.whatsapp.com",
        "static.whatsapp.net",
        "mmg.whatsapp.net",
        "scontent.whatsapp.net",
        "www.whatsapp.com",
        "www.instagram.com",
        "www.facebook.com",
    ];
    for chunk in HOSTS.chunks(2) {
        std::thread::scope(|s| {
            for h in chunk {
                s.spawn(move || {
                    if cached_meta_edge(h).is_none() {
                        // без JSON-кэша: неудачная попытка (обход ещё не запущен)
                        // не должна блокировать повторный прогрев на 60 с
                        let _ = resolve_a_uncached(h);
                    }
                });
            }
        });
    }
}

/// Запрос без кэша. Порядок провайдеров важен: doh.sb и NextDNS чаще отдают
/// рабочие IP для Meta (Instagram/WhatsApp/Facebook), тогда как dns.google и
/// Cloudflare на этом провайдере отдают IP из заблокированного диапазона
/// (31.13.x / 157.240.x — TCP timeout). Fallback — NextDNS, dns.google, Cloudflare.
///
/// Для доменов Meta: общий по canonical-цели edge-IP (15 мин свежий), иначе
/// перебор ответов doh.sb (пул A-записей ротируется) с TLS-проверкой.
pub fn resolve_a_uncached(host: &str) -> Result<(Vec<Ipv4Addr>, u64), String> {
    let urls = [
        format!("https://doh.sb/dns-query?name={}&type=A", host),
        format!("https://dns.nextdns.io/dns-query?name={}&type=A", host),
        format!("https://dns.google/resolve?name={}&type=A", host),
        format!("https://cloudflare-dns.com/dns-query?name={}&type=A", host),
    ];
    if is_meta_host(host) {
        // Уже знаем рабочий edge (по canonical-цели) — не перебираем пул заново.
        if let Some(ip) = cached_meta_edge(host) {
            return Ok((vec![ip], META_TTL_SECS));
        }
        let mut last_err = String::new();
        // 4 батча по 8 параллельных запросов (5 к doh.sb + по 1 к остальным
        // резолверам): пул Meta ротируется, рабочий 57.144.x появляется лишь
        // в части ответов; 20 выборок из doh.sb дают высокую вероятность его
        // найти даже на другом провайдере.
        let mut candidates: Vec<Ipv4Addr> = Vec::new();
        for _batch in 0..3 {
            let fetched: Vec<(Vec<Ipv4Addr>, u64, String)> = std::thread::scope(|s| {
                let hs: Vec<_> = (0..8)
                    .map(|i| {
                        let url = if i < 5 { &urls[0] } else { &urls[i - 4] };
                        s.spawn(move || fetch_ips(host, url))
                    })
                    .collect();
                hs.into_iter()
                    .filter_map(|h| h.join().ok().and_then(|r| r.ok()))
                    .collect()
            });
            if fetched.is_empty() {
                last_err = "DoH недоступен".into();
                break;
            }
            for (ips, _ttl, canonical) in &fetched {
                remember_meta_canon(host, canonical);
                for ip in ips {
                    if !candidates.contains(ip) {
                        candidates.push(*ip);
                    }
                }
            }
            // общий edge пула (например, mmx-ds.cdn.whatsapp.net), уже
            // проверенный другим хостом WhatsApp
            if let Some(ip) = cached_meta_edge(host) {
                return Ok((vec![ip], META_TTL_SECS));
            }
        }
        // Перебираем TLS-профили Meta: на разных провайдерах DPI пропускает
        // разные профили Flowseal (ALT13, ALT, ALT10, ALT11, ALT14). Рабочий
        // номер сохраняем в meta_profile.txt — native-движок применяет его ко
        // всем соединениям Meta (включая браузер), а не только к пробе.
        if !candidates.is_empty() {
            // Перебор профилей сериализуем между хостами: файл профиля общий
            // для native-движка, нельзя двум потокам перезаписывать его разными
            // номерами и оставить браузер с нерабочим профилем.
            static PROFILE_TRIAL: Mutex<()> = Mutex::new(());
            let _trial = PROFILE_TRIAL.lock();
            candidates.sort_by_key(|ip| meta_ip_priority(*ip));
            let dir = meta_cache_state().lock().ok().and_then(|g| g.dir.clone());
            let start = dir.as_deref().map(current_meta_profile).unwrap_or(0);
            for off in 0..crate::planner::META_TLS_PROFILES {
                let idx = (start + off) % crate::planner::META_TLS_PROFILES;
                if let Some(d) = &dir {
                    set_meta_profile(d, idx);
                }
                // даём native-движку (отдельный процесс) перечитать профиль
                std::thread::sleep(Duration::from_millis(350));
                let ok = filter_tls_reachable_parallel(host, &candidates, 1200);
                if let Some(ip) = ok.first().copied() {
                    remember_meta_edge(host, ip);
                    return Ok((vec![ip], META_TTL_SECS));
                }
            }
            // Ни один профиль не сработал — возвращаем прежний профиль, чтобы
            // не оставить native-движок с заведомо нерабочим номером.
            if let Some(d) = &dir {
                set_meta_profile(d, start);
            }
        }
        // Достижимый IP найти не удалось (или doh.sb недоступен) — отдаём
        // обычный ответ fallback-резолверов с коротким кэшем (15–60 с).
        if let Some(d) = meta_cache_state().lock().ok().and_then(|g| g.dir.clone()) {
            meta_log(
                &d,
                &format!(
                    "no reachable edge for {} (candidates={}), fallback resolver",
                    host,
                    candidates.len()
                ),
            );
        }
        let mut errs = 0u32;
        for url in &urls[1..] {
            match fetch_ips(host, url) {
                Ok((ips, ttl, canonical)) => {
                    remember_meta_canon(host, &canonical);
                    return Ok((ips, ttl.min(60)));
                }
                Err(e) => {
                    last_err = e;
                    errs += 1;
                    if errs >= 2 {
                        break;
                    }
                }
            }
        }
        return Err(if last_err.is_empty() {
            "DoH недоступен".into()
        } else {
            last_err
        });
    }
    let mut last = String::new();
    for url in &urls {
        match fetch_ips(host, url) {
            Ok((ips, ttl, _canonical)) => return Ok((ips, ttl)),
            Err(e) => last = e,
        }
    }
    Err(if last.is_empty() {
        "DoH недоступен".into()
    } else {
        last
    })
}

/// Путь к резервной копии исходных DNS-настроек интерфейсов.
pub fn backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join("doh_backup.json")
}

/// Запустить PowerShell-скрипт (через временный .ps1 с UTF-8 BOM) скрыто и
/// вернуть stdout. Скрипт печатает "OK" при успехе или "ERR <причина>".
fn run_ps(_data_dir: &Path, script: &str) -> Result<String, String> {
    // Скрипт передаём через -EncodedCommand (UTF-16LE base64), а не файлом в
    // %APPDATA%: файл в пользовательском каталоге можно подменить между
    // записью и запуском, а приложение работает с повышенными правами.
    use base64::Engine as _;
    let mut utf16 = Vec::with_capacity(script.len() * 2);
    for u in script.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(&utf16);
    let ps_exe = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let ps_exe = if ps_exe.exists() {
        ps_exe
    } else {
        crate::util::powershell_exe()
    };
    let out = Command::new(ps_exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ])
        .creation_flags(crate::util::CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if let Some(rest) = stdout.lines().find_map(|l| l.trim().strip_prefix("ERR ")) {
        return Err(rest.trim().to_string());
    }
    if out.status.success() && stdout.contains("OK") {
        Ok(stdout)
    } else {
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        Err(format!("PowerShell: {}", crate::util::truncate_chars(&msg, 200)))
    }
}

/// Включить системный DoH: настроить шаблоны doh.sb/NextDNS и переключить
/// активные интерфейсы с DNS на 45.11.45.11 + 217.146.2.63 (AutoUpgrade → DoH).
/// Исходные DNS-серверы и DHCP-состояние сохраняются в `doh_backup.json`.
pub fn apply_system(data_dir: &Path) -> Result<String, String> {
    if !crate::procs::is_elevated() {
        return Err("нужны права администратора — запустите Просвет от имени администратора".into());
    }
    let backup = backup_path(data_dir).display().to_string().replace('\'', "''");
    let ps = format!(
        r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
try {{
  $backup = '{backup}'
  $netsh = Join-Path $env:SystemRoot 'System32\\netsh.exe'
  $ourIps = @('45.11.45.11','217.146.2.63')
  $entries = @()
  if (Test-Path $backup) {{ try {{ $entries = @(Get-Content $backup -Raw | ConvertFrom-Json) }} catch {{ $entries = @() }} }}
  $map = @{{}}
  foreach ($e in $entries) {{ $map[[int]$e.index] = $e }}
  $active = @(Get-NetIPInterface -AddressFamily IPv4 | Where-Object {{ $_.ConnectionState -eq 'Connected' }})
  foreach ($i in $active) {{
    $idx = [int]$i.InterfaceIndex
    $d = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if (-not ($d -and $d.ServerAddresses -and $d.ServerAddresses.Count -gt 0)) {{ continue }}
    if (-not $map.ContainsKey($idx)) {{
      $srv = @($d.ServerAddresses)
      $isOurs = $false
      foreach ($s in $srv) {{ if ($ourIps -contains $s) {{ $isOurs = $true }} }}
      if (-not $isOurs) {{
        $ne = [pscustomobject]@{{ index = $idx; alias = [string]$i.InterfaceAlias; dhcp = ($i.Dhcp -eq 'Enabled'); servers = $srv }}
        $map[$idx] = $ne
        $entries += $ne
      }}
    }}
  }}
  if ($entries.Count -eq 0) {{ throw 'не найдено активных интерфейсов с DNS' }}
  $entries | ConvertTo-Json -Depth 4 | Set-Content -Path $backup -Encoding UTF8
  foreach ($s in @(
    @{{ip='45.11.45.11'; tpl='https://doh.sb/dns-query'}},
    @{{ip='217.146.2.63'; tpl='https://dns.nextdns.io/dns-query'}}
  )) {{
    & $netsh dns add encryption ("server=" + $s.ip) ("dohtemplate=" + $s.tpl) autoupgrade=yes udpfallback=no 2>&1 | Out-Null
    & $netsh dns set encryption ("server=" + $s.ip) ("dohtemplate=" + $s.tpl) autoupgrade=yes udpfallback=no 2>&1 | Out-Null
  }}
  & $netsh dns set global doh=yes 2>&1 | Out-Null
  $failed = 0
  foreach ($i in $active) {{
    $idx = [int]$i.InterfaceIndex
    $d = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if (-not ($d -and $d.ServerAddresses -and $d.ServerAddresses.Count -gt 0)) {{ continue }}
    try {{
      & $netsh dns set interface ("name=" + $idx) ddr=yes ddrfallback=no 2>&1 | Out-Null
      Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @('45.11.45.11','217.146.2.63') -ErrorAction Stop | Out-Null
    }} catch {{ $failed++ }}
  }}
  if ($failed -gt 0) {{ throw ('не удалось настроить интерфейсов: ' + $failed) }}
  Clear-DnsClientCache -ErrorAction SilentlyContinue
  Write-Output 'OK'
}} catch {{
  Write-Output ('ERR ' + $_.Exception.Message)
}}
"#,
        backup = backup
    );
    let out = run_ps(data_dir, &ps)?;
    let _ = out;
    clear_cache();
    Ok("Системный DNS переключён на DoH (doh.sb / NextDNS)".into())
}

/// Включить локальный DoH-прокси как системный DNS: активные интерфейсы
/// переключаются на 127.0.0.1 (обычный DNS до локального прокси `dns_proxy`,
/// который сам ходит в интернет по HTTPS). Бэкап/откат — тот же `doh_backup.json`.
pub fn apply_system_local(data_dir: &Path) -> Result<String, String> {
    if !crate::procs::is_elevated() {
        return Err("нужны права администратора — запустите Просвет от имени администратора".into());
    }
    let backup = backup_path(data_dir).display().to_string().replace('\'', "''");
    let set_v6 = if crate::dns_proxy::ipv6_running() { "$true" } else { "$false" };
    let ps = format!(
        r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
try {{
  $backup = '{backup}'
  $setV6 = {set_v6}
  $netsh = Join-Path $env:SystemRoot 'System32\\netsh.exe'
  $entries = @()
  if (Test-Path $backup) {{ try {{ $entries = @(Get-Content $backup -Raw | ConvertFrom-Json) }} catch {{ $entries = @() }} }}
  $map = @{{}}
  foreach ($e in $entries) {{ $map[[int]$e.index] = $e }}
  $active = @(Get-NetIPInterface -AddressFamily IPv4 | Where-Object {{ $_.ConnectionState -eq 'Connected' }})
  foreach ($i in $active) {{
    $idx = [int]$i.InterfaceIndex
    $d = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if (-not ($d -and $d.ServerAddresses -and $d.ServerAddresses.Count -gt 0)) {{ continue }}
    if ($map.ContainsKey($idx)) {{
      $old = $map[$idx]
      if (-not ($old.PSObject.Properties.Name -contains 'v6')) {{
        $d6 = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv6 -ErrorAction SilentlyContinue
        $s6 = @()
        if ($d6 -and $d6.ServerAddresses) {{ $s6 = @($d6.ServerAddresses) }}
        $old | Add-Member -NotePropertyName servers6 -NotePropertyValue $s6 -Force
        $old | Add-Member -NotePropertyName v6 -NotePropertyValue $setV6 -Force
      }}
    }} elseif (-not $map.ContainsKey($idx)) {{
      $srv = @($d.ServerAddresses)
      if (-not ($srv -contains '127.0.0.1')) {{
        $d6 = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv6 -ErrorAction SilentlyContinue
        $s6 = @()
        if ($d6 -and $d6.ServerAddresses) {{ $s6 = @($d6.ServerAddresses) }}
        $ne = [pscustomobject]@{{ index = $idx; alias = [string]$i.InterfaceAlias; dhcp = ($i.Dhcp -eq 'Enabled'); servers = $srv; servers6 = $s6; v6 = $setV6 }}
        $map[$idx] = $ne
        $entries += $ne
      }}
    }}
  }}
  if ($entries.Count -eq 0) {{ throw 'не найдено активных интерфейсов с DNS' }}
  $entries | ConvertTo-Json -Depth 4 | Set-Content -Path $backup -Encoding UTF8
  $failed = 0
  foreach ($i in $active) {{
    $idx = [int]$i.InterfaceIndex
    $d = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if (-not ($d -and $d.ServerAddresses -and $d.ServerAddresses.Count -gt 0)) {{ continue }}
    try {{
      & $netsh dns set interface ("name=" + $idx) ddr=no ddrfallback=no 2>&1 | Out-Null
      Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @('127.0.0.1') -ErrorAction Stop | Out-Null
      if ($setV6) {{
        try {{ Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @('::1') -ErrorAction SilentlyContinue | Out-Null }} catch {{ }}
      }}
    }} catch {{ $failed++ }}
  }}
  if ($failed -gt 0) {{ throw ('не удалось настроить интерфейсов: ' + $failed) }}
  Clear-DnsClientCache -ErrorAction SilentlyContinue
  Write-Output 'OK'
}} catch {{
  Write-Output ('ERR ' + $_.Exception.Message)
}}
"#,
        backup = backup,
        set_v6 = set_v6
    );
    // Сторож запускается ДО изменения DNS: если скрипт упадёт на середине,
    // уже переключённые интерфейсы не останутся на мёртвом 127.0.0.1.
    spawn_dns_watchdog();
    let out = match run_ps(data_dir, &ps) {
        Ok(o) => o,
        Err(e) => {
            let _ = revert_system(data_dir);
            return Err(e);
        }
    };
    let _ = out;
    clear_cache();
    Ok("Системный DNS переключён на локальный DoH-прокси 127.0.0.1".into())
}

/// Ждать завершения процесса `pid` (для сторожа системного DNS).
fn wait_pid_exit(pid: u32) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, INFINITE, PROCESS_ACCESS_RIGHTS,
    };
    const SYNCHRONIZE: u32 = 0x0010_0000;
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_ACCESS_RIGHTS(SYNCHRONIZE), false, pid) else {
            return false;
        };
        let _ = WaitForSingleObject(h, INFINITE);
        let _ = CloseHandle(h);
        true
    }
}

/// Запустить фоновый сторож системного DNS (тот же exe с `--dns-watchdog <pid>`).
/// Наследует права родителя (запущенный от администратора сторож тоже сможет
/// менять системный DNS).
pub fn spawn_dns_watchdog() {
    // Один сторож на запущенный экземпляр приложения: именованный мьютекс
    // живёт, пока жив родитель (его handle хранится в OnceLock до выхода).
    // Иначе каждый клик DoH/прокси плодил новый --dns-watchdog, и после
    // выхода сторожа видели друг друга как «перезапущенный Просвет».
    static WATCHDOG_MUTEX: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    if WATCHDOG_MUTEX.get().is_some() {
        return;
    }
    unsafe {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
        use windows::Win32::System::Threading::CreateMutexW;
        let name: Vec<u16> = "Local\\ProsvetDnsWatchdog\0".encode_utf16().collect();
        match CreateMutexW(None, false, PCWSTR(name.as_ptr())) {
            Ok(h) => {
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    let _ = CloseHandle(h);
                    return;
                }
                let _ = WATCHDOG_MUTEX.set(h.0 as usize);
            }
            Err(_) => return,
        }
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let pid = std::process::id().to_string();
    let _ = Command::new(exe)
        .args(["--dns-watchdog", &pid])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(crate::util::CREATE_NO_WINDOW)
        .spawn();
}

/// Запущен ли основной экземпляр Просвета (по его single-instance мьютексу
/// `Local\ProsvetSingleton`), в отличие от процессов-сторожей.
fn main_instance_running() -> bool {
    unsafe {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
        use windows::Win32::System::Threading::{
            OpenMutexW, SYNCHRONIZATION_ACCESS_RIGHTS,
        };
        let name: Vec<u16> = "Local\\ProsvetSingleton\0".encode_utf16().collect();
        match OpenMutexW(
            SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000),
            false,
            PCWSTR(name.as_ptr()),
        ) {
            Ok(h) => {
                let _ = CloseHandle(h);
                true
            }
            Err(_) => GetLastError() == ERROR_ACCESS_DENIED,
        }
    }
}

/// Тело сторожа: ждёт выхода Prosvet и возвращает системный DNS в рабочее
/// состояние — удалённые DoH-серверы (doh.sb/NextDNS), если DoH включён в
/// конфиге, иначе исходные DNS из бэкапа. Если Просвет уже перезапущен —
/// ничего не делает (новый экземпляр сам управляет DNS).
pub fn watchdog_run(parent_pid: u32) {
    if parent_pid != 0 {
        // Если родитель уже завершился (OpenProcess не удался) — тоже
        // восстанавливаем DNS, а не выходим молча.
        let _ = wait_pid_exit(parent_pid);
    }
    // Даём возможному новому экземпляру приложения время подняться.
    std::thread::sleep(Duration::from_secs(2));
    if main_instance_running() {
        return;
    }
    // Восстанавливает DNS только один сторож (остальные выходят).
    let restore_guard = unsafe {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
        use windows::Win32::System::Threading::CreateMutexW;
        let name: Vec<u16> = "Local\\ProsvetDnsWatchdogRestore\0".encode_utf16().collect();
        match CreateMutexW(None, false, PCWSTR(name.as_ptr())) {
            Ok(h) => {
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    let _ = CloseHandle(h);
                    return;
                }
                Some(h)
            }
            Err(_) => return,
        }
    };
    if main_instance_running() {
        return;
    }
    let data_dir = std::env::var_os("PROSVET_DATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_default()
                .join("Prosvet")
        });
    let cfg = crate::config::load(&data_dir);
    if cfg.doh_enabled {
        if apply_system(&data_dir).is_err() {
            // Не смогли вернуть DoH — возвращаем исходные DNS, чтобы не
            // оставить систему без разрешения имён.
            let _ = revert_system(&data_dir);
        }
    } else {
        let _ = revert_system(&data_dir);
    }
    if let Some(h) = restore_guard {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(h);
        }
    }
}

/// Вернуть исходные DNS-серверы из `doh_backup.json` (DHCP → Reset, статические →
/// прежние адреса), выключить AutoUpgrade у настроенных DoH-серверов, сбросить кэш DNS.
pub fn revert_system(data_dir: &Path) -> Result<String, String> {
    if !crate::procs::is_elevated() {
        return Err("нужны права администратора — запустите Просвет от имени администратора".into());
    }
    let backup = backup_path(data_dir).display().to_string().replace('\'', "''");
    let ps = format!(
        r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
try {{
  $backup = '{backup}'
  $netsh = Join-Path $env:SystemRoot 'System32\\netsh.exe'
  $failed = 0
  if (Test-Path $backup) {{
    $entries = @()
    try {{ $entries = @(Get-Content $backup -Raw | ConvertFrom-Json) }} catch {{ $entries = @() }}
    foreach ($e in $entries) {{
      $idx = [int]$e.index
      if (-not (Get-NetIPInterface -InterfaceIndex $idx -ErrorAction SilentlyContinue)) {{ continue }}
      try {{
        if ($e.dhcp) {{ Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction Stop | Out-Null }}
        else {{ Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @($e.servers) -ErrorAction Stop | Out-Null }}
        & $netsh dns set interface ("name=" + $idx) ddr=no ddrfallback=no 2>&1 | Out-Null
        try {{
          $s6 = @()
          if ($e.PSObject.Properties.Name -contains 'servers6' -and $e.servers6) {{ $s6 = @($e.servers6) }}
          $wasv6 = ($e.PSObject.Properties.Name -contains 'v6' -and $e.v6)
          if ($s6.Count -gt 0) {{ Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $s6 -ErrorAction SilentlyContinue | Out-Null }}
          elseif ($wasv6) {{
            if ($e.dhcp) {{ Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction SilentlyContinue | Out-Null }}
            else {{ Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @($e.servers) -ErrorAction SilentlyContinue | Out-Null }}
          }}
        }} catch {{ }}
      }} catch {{ $failed++ }}
    }}
  }} else {{
    // Без бэкапа трогаем только явно наши DoH-серверы; 127.0.0.1 может быть
    // чужим локальным резолвером (Pi-hole/AdGuard и т.п.) — его не сбрасываем.
    foreach ($i in Get-NetIPInterface -AddressFamily IPv4) {{
      if ($i.ConnectionState -ne 'Connected') {{ continue }}
      $d = Get-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
      if ($d -and ($d.ServerAddresses -contains '45.11.45.11' -or $d.ServerAddresses -contains '217.146.2.63')) {{
        try {{ Set-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -ResetServerAddresses -ErrorAction Stop | Out-Null }} catch {{ $failed++ }}
      }}
    }}
  }}
  foreach ($ip in @('45.11.45.11','217.146.2.63')) {{
    & $netsh dns set encryption ("server=" + $ip) autoupgrade=no udpfallback=no 2>&1 | Out-Null
  }}
  if ($failed -eq 0 -and (Test-Path $backup)) {{ Remove-Item $backup -Force -ErrorAction SilentlyContinue }}
  Clear-DnsClientCache -ErrorAction SilentlyContinue
  if ($failed -gt 0) {{ Write-Output ('ERR не удалось восстановить интерфейсов: ' + $failed) }} else {{ Write-Output 'OK' }}
}} catch {{
  Write-Output ('ERR ' + $_.Exception.Message)
}}
"#,
        backup = backup
    );
    let out = run_ps(data_dir, &ps)?;
    let _ = out;
    clear_cache();
    Ok("DNS-серверы восстановлены".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_path_is_in_data_dir() {
        let p = backup_path(Path::new("C:/data"));
        assert!(p.ends_with("doh_backup.json"));
    }

    #[test]
    fn meta_hosts_are_detected() {
        assert!(is_meta_host("web.whatsapp.com"));
        assert!(is_meta_host("WHATSAPP.NET."));
        assert!(is_meta_host("mmx-ds.cdn.whatsapp.net"));
        assert!(is_meta_host("www.facebook.com"));
        assert!(is_meta_host("scontent.cdninstagram.com"));
        assert!(is_meta_host("static.xx.fbcdn.net"));
        assert!(is_meta_host("www.threads.net"));
        assert!(is_meta_host("whatsapp.com"));
        assert!(!is_meta_host("notwhatsapp.com"));
        assert!(!is_meta_host("whatsapp.com.evil.example"));
        assert!(!is_meta_host("discord.com"));
        assert!(!is_meta_host(""));
    }

    #[test]
    fn meta_edges_share_canonical_and_persist() {
        let dir = std::env::temp_dir().join(format!("prosvet-meta-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        init_meta_cache(&dir);
        remember_meta_canon("web.whatsapp.com", "mmx-ds.cdn.whatsapp.net");
        remember_meta_canon("static.whatsapp.net", "mmx-ds.cdn.whatsapp.net");
        let ip = Ipv4Addr::new(57, 144, 187, 32);
        remember_meta_edge("web.whatsapp.com", ip);
        assert_eq!(cached_meta_edge("web.whatsapp.com"), Some(ip));
        // все поддомены WhatsApp с тем же canonical делят один edge-IP
        assert_eq!(cached_meta_edge("static.whatsapp.net"), Some(ip));
        assert!(canonical_known("static.whatsapp.net"));
        assert_eq!(
            canonical_for("static.whatsapp.net"),
            "mmx-ds.cdn.whatsapp.net"
        );
        let text = std::fs::read_to_string(persist_path(&dir)).unwrap();
        assert!(text.contains("mmx-ds.cdn.whatsapp.net"));
        assert!(text.contains("57.144.187.32"));
        // повторная загрузка с диска
        {
            let mut g = meta_cache_state().lock().unwrap();
            g.canon.clear();
            g.edges.clear();
            g.dir = None;
        }
        init_meta_cache(&dir);
        assert_eq!(cached_meta_edge("static.whatsapp.net"), Some(ip));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn doh_resolver_maps_upstream_hosts_without_system_dns() {
        let addrs = <DohResolver as ureq::Resolver>::resolve(&DohResolver, "doh.sb:443").unwrap();
        assert_eq!(addrs[0], "45.11.45.11:443".parse().unwrap());
        let addrs = <DohResolver as ureq::Resolver>::resolve(&DohResolver, "dns.nextdns.io:443").unwrap();
        assert_eq!(addrs[0], "217.146.2.63:443".parse().unwrap());
        let addrs = <DohResolver as ureq::Resolver>::resolve(&DohResolver, "dns.google:443").unwrap();
        assert!(addrs.iter().any(|a| a.ip() == std::net::IpAddr::from([8, 8, 8, 8])));
        let addrs = <DohResolver as ureq::Resolver>::resolve(&DohResolver, "cloudflare-dns.com:443").unwrap();
        assert!(addrs.iter().any(|a| a.ip() == std::net::IpAddr::from([1, 1, 1, 1])));
    }
}
