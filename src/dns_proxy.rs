//! Локальный DNS-over-HTTPS прокси (127.0.0.1:53, UDP+TCP).
//! Принимает обычные DNS-запросы от приложений (включая те, что не умеют DoH и
//! не используют системный DNS-клиент Windows) и пересылает их по HTTPS
//! (RFC 8484 wire-format) на doh.sb → NextDNS → dns.google → cloudflare с
//! коротким кэшем. Системный DNS при этом указывает на 127.0.0.1.
//!
//! Включается опцией `config.doh_proxy` вместе с `doh_enabled`; без неё
//! используется штатная системная настройка DoH (`doh::apply_system`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const PROXY_ADDR: &str = "127.0.0.1:53";
pub const PROXY_ADDR_V6: &str = "[::1]:53";
static IPV6_RUNNING: AtomicBool = AtomicBool::new(false);

/// Слушает ли локальный DNS-прокси также [::1]:53.
pub fn ipv6_running() -> bool {
    IPV6_RUNNING.load(Ordering::Relaxed)
}
const UPSTREAMS: &[&str] = &[
    "https://doh.sb/dns-query",
    "https://dns.nextdns.io/dns-query",
    "https://dns.google/dns-query",
    "https://cloudflare-dns.com/dns-query",
];

type Cache = Arc<Mutex<HashMap<Vec<u8>, (Vec<u8>, Instant)>>>;

struct Inner {
    stop: Arc<AtomicBool>,
    #[allow(dead_code)]
    cache: Cache,
    joins: Vec<std::thread::JoinHandle<()>>,
    tcp_streams: Arc<Mutex<Vec<(u64, TcpStream)>>>,
}

static PROXY: OnceLock<Mutex<Option<Inner>>> = OnceLock::new();
/// Максимум одновременно обрабатываемых DNS-запросов (защита от лавины
/// потоков при медленном/недоступном DoH).
static INFLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
const MAX_INFLIGHT: usize = 64;

fn slot() -> &'static Mutex<Option<Inner>> {
    PROXY.get_or_init(|| Mutex::new(None))
}

/// Запущен ли локальный DNS-прокси.
pub fn is_running() -> bool {
    slot().lock().map(|g| g.is_some()).unwrap_or(false)
}

/// Запустить UDP+TCP сервер на 127.0.0.1:53 (идемпотентно).
pub fn start() -> Result<(), String> {
    let mut g = slot().lock().map_err(|_| "dns_proxy lock poisoned".to_string())?;
    if g.is_some() {
        return Ok(());
    }
    // После stop() сокеты старого прокси освобождаются в его потоках — даём
    // им до ~1 с, чтобы быстрое выключение/включение не падало с «порт занят».
    let mut udp = None;
    let mut last_err = String::new();
    for _ in 0..20 {
        match UdpSocket::bind(PROXY_ADDR) {
            Ok(s) => {
                udp = Some(s);
                break;
            }
            Err(e) => {
                last_err = format!("локальный DNS {} (UDP): {}", PROXY_ADDR, e);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    let udp = udp.ok_or(last_err)?;
    let tcp = TcpListener::bind(PROXY_ADDR)
        .map_err(|e| format!("локальный DNS {} (TCP): {}", PROXY_ADDR, e))?;
    make_non_inheritable(&udp);
    make_non_inheritable(&tcp);
    let stop = Arc::new(AtomicBool::new(false));
    let cache: Cache = Arc::new(Mutex::new(HashMap::new()));
    let tcp_streams: Arc<Mutex<Vec<(u64, TcpStream)>>> = Arc::new(Mutex::new(Vec::new()));
    let mut joins: Vec<std::thread::JoinHandle<()>> = Vec::new();
    joins.push(spawn_udp_listener(udp, stop.clone(), cache.clone()));
    joins.push(spawn_tcp_listener(tcp, stop.clone(), cache.clone(), tcp_streams.clone()));

    // IPv6 loopback [::1]:53 (best-effort): нужен для IPv6 DNS на ::1.
    let mut v6_ok = false;
    let mut udp6 = None;
    for _ in 0..5 {
        if let Ok(s) = UdpSocket::bind(PROXY_ADDR_V6) {
            udp6 = Some(s);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if let Some(u6) = udp6 {
        if let Ok(t6) = TcpListener::bind(PROXY_ADDR_V6) {
            make_non_inheritable(&u6);
            make_non_inheritable(&t6);
            joins.push(spawn_udp_listener(u6, stop.clone(), cache.clone()));
            joins.push(spawn_tcp_listener(t6, stop.clone(), cache.clone(), tcp_streams.clone()));
            v6_ok = true;
        }
    }
    IPV6_RUNNING.store(v6_ok, Ordering::Relaxed);

    *g = Some(Inner {
        stop,
        cache,
        joins,
        tcp_streams,
    });

    // Прогрев в фоне: заранее находим рабочие edge-IP для частых Meta-хостов
    // и открываем keep-alive соединения с doh.sb, чтобы первые DNS-запросы
    // браузера (WhatsApp Web и т.п.) отвечали быстро, а не через 1–2 с.
    std::thread::spawn(|| {
        let wire = std::thread::spawn(warm_wire_agent);
        crate::doh::warm_meta_edges();
        let _ = wire.join();
        // Обход (WinDivert) поднимается чуть позже DNS-прокси: повторяем прогрев
        // через 8 и 20 с, чтобы Meta-хосты получили рабочий edge, как только
        // обход заработал.
        std::thread::sleep(Duration::from_secs(8));
        crate::doh::warm_meta_edges();
        std::thread::sleep(Duration::from_secs(12));
        crate::doh::warm_meta_edges();
    });
    Ok(())
}

fn spawn_udp_listener(
    udp: UdpSocket,
    stop: Arc<AtomicBool>,
    cache: Cache,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let _ = udp.set_read_timeout(Some(Duration::from_millis(10)));
        let mut buf = [0u8; 4096];
        let (resp_tx, resp_rx) = std::sync::mpsc::channel::<(Vec<u8>, std::net::SocketAddr)>();
        while !stop.load(Ordering::Relaxed) {
            match udp.recv_from(&mut buf) {
                Ok((n, peer)) => {
                    if n < 12 {
                        continue;
                    }
                    let cur = INFLIGHT.load(Ordering::Relaxed);
                    if cur >= MAX_INFLIGHT {
                        continue;
                    }
                    INFLIGHT.fetch_add(1, Ordering::Relaxed);
                    let q = buf[..n].to_vec();
                    let cache = cache.clone();
                    let tx = resp_tx.clone();
                    let _ = std::thread::Builder::new().spawn(move || {
                        let resp = resolve_query(&q, &cache);
                        INFLIGHT.fetch_sub(1, Ordering::Relaxed);
                        let _ = tx.send((resp, peer));
                    });
                }
                Err(_) => {}
            }
            while let Ok((resp, peer)) = resp_rx.try_recv() {
                let _ = udp.send_to(&resp, peer);
            }
        }
    })
}

fn spawn_tcp_listener(
    tcp: TcpListener,
    stop: Arc<AtomicBool>,
    cache: Cache,
    streams: Arc<Mutex<Vec<(u64, TcpStream)>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let _ = tcp.set_nonblocking(true);
        let mut next_id: u64 = 1;
        while !stop.load(Ordering::Relaxed) {
            match tcp.accept() {
                Ok((stream, _)) => {
                    let cur = INFLIGHT.load(Ordering::Relaxed);
                    if cur >= MAX_INFLIGHT {
                        continue;
                    }
                    let cache = cache.clone();
                    let streams = streams.clone();
                    let stop2 = stop.clone();
                    let id = next_id;
                    next_id += 1;
                    if let Ok(clone) = stream.try_clone() {
                        if let Ok(mut v) = streams.lock() {
                            v.push((id, clone));
                        }
                    }
                    INFLIGHT.fetch_add(1, Ordering::Relaxed);
                    let _ = std::thread::Builder::new().spawn(move || {
                        let _ = handle_tcp(stream, &cache, &stop2);
                        INFLIGHT.fetch_sub(1, Ordering::Relaxed);
                        if let Ok(mut v) = streams.lock() {
                            v.retain(|(i, _)| *i != id);
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(40));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(40)),
            }
        }
    })
}

/// Сокет DNS-прокси не должен наследоваться дочерними процессами
/// (Prosvet-cli.exe движка и т.п.): иначе после падения/убийства основного
/// процесса осиротевший движок держит порт 53, и новый экземпляр Просвета не
/// может поднять локальный DNS.
#[cfg(windows)]
fn make_non_inheritable<S: std::os::windows::io::AsRawSocket>(s: &S) {
    use windows::Win32::Foundation::{
        SetHandleInformation, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT,
    };
    let raw = s.as_raw_socket() as usize;
    unsafe {
        let _ = SetHandleInformation(
            HANDLE(raw as *mut core::ffi::c_void),
            HANDLE_FLAG_INHERIT.0,
            HANDLE_FLAGS(0),
        );
    }
}

/// Остановить прокси: дождаться выхода потоков-слушателей и закрыть активные
/// TCP-соединения, чтобы порт 53 освободился до возврата из stop().
pub fn stop() {
    let inner = slot()
        .lock()
        .ok()
        .and_then(|mut g| g.take());
    IPV6_RUNNING.store(false, Ordering::Relaxed);
    if let Some(inner) = inner {
        inner.stop.store(true, Ordering::Relaxed);
        if let Ok(mut v) = inner.tcp_streams.lock() {
            for (_, s) in v.iter() {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            v.clear();
        }
        for j in inner.joins {
            let _ = j.join();
        }
    }
}

fn cache_key(q: &[u8]) -> Vec<u8> {
    if q.len() > 2 {
        q[2..].to_vec()
    } else {
        q.to_vec()
    }
}

/// Ответить на DNS-запрос: кэш → DoH wire-format → SERVFAIL.
/// Для доменов Meta (WhatsApp/Facebook/Instagram) A-ответы фильтруются по
/// TLS-доступности IP (и проверенный edge-IP пула кэшируется по canonical
/// CNAME-цели: один прогрев на все поддомены WhatsApp, ответ из кэша — 0 мс).
pub fn resolve_query(q: &[u8], cache: &Cache) -> Vec<u8> {
    if q.len() < 12 {
        return servfail(q);
    }
    let key = cache_key(q);
    let hit = cache
        .lock()
        .ok()
        .and_then(|g| g.get(&key).cloned());
    if let Some((mut resp, until)) = hit {
        if Instant::now() < until && resp.len() >= 12 {
            resp[0] = q[0];
            resp[1] = q[1];
            return resp;
        }
    }
    let question = parse_question(q);
    let is_meta = question.as_ref().is_some_and(|(host, _qt, qclass)| {
        *qclass == 1 && crate::doh::is_meta_host(host)
    });
    let meta_a = is_meta && question.as_ref().is_some_and(|(_, qt, _)| *qt == 1);
    if is_meta && !meta_a {
        // AAAA / HTTPS / SVCB / ANY для Meta: не отдаём непроверенные IPv6 и
        // ipv4hint/ipv6hint в обход выбранного рабочего edge — пустой NOERROR,
        // чтобы клиент использовал A-запись (IPv4).
        if let Some(resp) = build_empty_noerror(q) {
            return resp;
        }
        return servfail(q);
    }
    let (resp, ttl) = if meta_a {
        let host = question.as_ref().map(|x| x.0.as_str()).unwrap_or("");
        match resolve_meta_a(q, host) {
            Some(r) => r,
            None => return servfail(q),
        }
    } else {
        match forward_wire(q) {
            Ok(resp) if resp.len() >= 12 => {
                let secs = min_answer_ttl(&resp).unwrap_or(60).clamp(5, 60);
                (resp, Duration::from_secs(secs as u64))
            }
            _ => return servfail(q),
        }
    };
    if let Ok(mut g) = cache.lock() {
        if g.len() > 1024 {
            g.clear();
        }
        g.insert(key, (resp.clone(), Instant::now() + ttl));
    }
    resp
}

/// A-запрос для домена Meta. Приоритет:
/// 0) canonical хоста известен и есть проверенный edge-IP пула → синтетический
///    A-ответ из кэша без запроса в doh.sb (0 мс);
/// 1) первый ответ doh.sb (заодно учим canonical — CNAME-цель пула);
/// 2) если для canonical-цели уже есть рабочий edge (например,
///    `mmx-ds.cdn.whatsapp.net` от другого поддомена WhatsApp) — переписываем
///    ответ на него;
/// 3) иначе TLS-проверка IP из ответа; затем один батч из 4 параллельных
///    запросов к doh.sb (пул IP ротируется).
/// Кэш ответа 10 минут; если достижимого нет — исходный ответ на 15 с.
fn resolve_meta_a(q: &[u8], host: &str) -> Option<(Vec<u8>, Duration)> {
    let ttl = Duration::from_secs(crate::doh::META_TTL_SECS);
    const META_A_TTL: u32 = crate::doh::META_TTL_SECS as u32;
    if crate::doh::canonical_known(host) {
        if let Some(ip) = crate::doh::cached_meta_edge(host) {
            if let Some(resp) = build_a_response(q, ip, META_A_TTL) {
                return Some((resp, ttl));
            }
        }
    }
    // Если edge ещё не найден (или устарел) — запускаем общий поиск с
    // перебором TLS-профилей Meta и синтетическим A-ответом на рабочий IP.
    if crate::doh::cached_meta_edge(host).is_none() {
        if let Ok((ips, short_ttl)) = crate::doh::resolve_a_uncached(host) {
            if let Some(ip) = crate::doh::cached_meta_edge(host) {
                if let Some(resp) = build_a_response(q, ip, META_A_TTL) {
                    return Some((resp, ttl));
                }
            }
            // Рабочий edge не найден (DPI/обход сейчас не пускают): отдаём
            // fallback-IP с коротким TTL, чтобы клиент повторил запрос после
            // восстановления, а не ждал снова 10 минут.
            if let Some(ip) = ips.first().copied() {
                let a_ttl = (short_ttl as u32).clamp(5, 30);
                if let Some(resp) = build_a_response(q, ip, a_ttl) {
                    return Some((resp, Duration::from_secs(a_ttl as u64)));
                }
            }
        }
    }
    let mut last_resp: Option<Vec<u8>> = None;
    // 1) первый ответ doh.sb (нужен для CNAME-цепочки и canonical)
    if let Ok(resp) = forward_wire_one(q, UPSTREAMS[0], Duration::from_secs(3)) {
        if resp.len() >= 12 {
            if let Some(canon) = find_cname_target(&resp) {
                crate::doh::remember_meta_canon(host, &canon);
            }
            // 2) уже знаем рабочий edge пула (кэш/прогрев/другой поддомен)
            if let Some(ip) = crate::doh::cached_meta_edge(host) {
                let mut r = resp;
                rewrite_a_records(&mut r, ip, META_A_TTL);
                return Some((r, ttl));
            }
            // 3) быстрый путь: IP из ответа проходит TLS-рукопожатие
            let ips: Vec<Ipv4Addr> = find_a_records(&resp).into_iter().map(|x| x.2).collect();
            let ok = crate::doh::filter_tls_reachable_parallel(host, &ips, 1200);
            if let Some(ip) = ok.first().copied() {
                let mut r = resp;
                rewrite_a_records(&mut r, ip, META_A_TTL);
                crate::doh::remember_meta_edge(host, ip);
                return Some((r, ttl));
            }
            last_resp = Some(resp);
        }
    }
    // 4) до 4 батчей по 7 параллельных запросов (4 к doh.sb + по 1 к
    //    NextDNS/dns.google/cloudflare): пул A-записей Meta ротируется, и
    //    рабочий 57.144.x может не попасть в первые несколько ответов.
    //    Вместе с первым запросом это до 29 выборок.
    for _batch in 0..4 {
        let responses: Vec<Vec<u8>> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..7)
                .map(|i| {
                    let url = if i < 4 { UPSTREAMS[0] } else { UPSTREAMS[i - 3] };
                    s.spawn(move || forward_wire_one(q, url, Duration::from_secs(3)))
                })
                .collect();
            hs.into_iter()
                .filter_map(|h| h.join().ok().and_then(|r| r.ok()))
                .collect()
        });
        if responses.is_empty() {
            break;
        }
        for resp in &responses {
            if let Some(canon) = find_cname_target(resp) {
                crate::doh::remember_meta_canon(host, &canon);
                break;
            }
        }
        if let Some(ip) = crate::doh::cached_meta_edge(host) {
            let mut resp = responses
                .iter()
                .find(|r| find_a_records(r).iter().any(|x| x.2 == ip))
                .cloned()
                .unwrap_or_else(|| responses[0].clone());
            rewrite_a_records(&mut resp, ip, META_A_TTL);
            return Some((resp, ttl));
        }
        let mut ips: Vec<Ipv4Addr> = Vec::new();
        for resp in &responses {
            for (_, _, ip) in find_a_records(resp) {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        ips.sort_by_key(|ip| crate::doh::meta_ip_priority(*ip));
        let ok = crate::doh::filter_tls_reachable_parallel(host, &ips, 1200);
        if let Some(ip) = ok.first().copied() {
            let mut resp = responses
                .iter()
                .find(|r| find_a_records(r).iter().any(|x| x.2 == ip))
                .cloned()
                .unwrap_or_else(|| responses[0].clone());
            rewrite_a_records(&mut resp, ip, META_A_TTL);
            crate::doh::remember_meta_edge(host, ip);
            return Some((resp, ttl));
        }
        if last_resp.is_none() {
            last_resp = Some(responses.into_iter().next().unwrap_or_default());
        }
    }
    if last_resp.is_none() {
        // doh.sb не ответил — пробуем обычную цепочку резолверов
        if let Ok(resp) = forward_wire(q) {
            if resp.len() >= 12 {
                if let Some(canon) = find_cname_target(&resp) {
                    crate::doh::remember_meta_canon(host, &canon);
                }
                last_resp = Some(resp);
            }
        }
    }
    last_resp.map(|r| (r, Duration::from_secs(15)))
}

/// Открыть keep-alive соединение с doh.sb (один запрос web.whatsapp.com A).
fn warm_wire_agent() {
    let mut q = vec![0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in ["web", "whatsapp", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    let _ = forward_wire_one(&q, UPSTREAMS[0], Duration::from_secs(3));
}

fn forward_wire(query: &[u8]) -> Result<Vec<u8>, String> {
    let mut last = "все DoH-резолверы недоступны".to_string();
    for url in UPSTREAMS {
        match forward_wire_one(query, url, Duration::from_secs(5)) {
            Ok(data) if data.len() >= 12 => return Ok(data),
            Ok(_) => {}
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Общий HTTP-агент с keep-alive до DoH-резолверов (иначе каждый запрос
/// платит ~1 с за TLS-рукопожатие к doh.sb).
fn wire_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .resolver(crate::doh::DohResolver)
            .redirects(0)
            .timeout(Duration::from_secs(5))
            .user_agent(concat!("Prosvet/", env!("CARGO_PKG_VERSION")))
            .build()
    })
}

fn forward_wire_one(query: &[u8], url: &str, timeout: Duration) -> Result<Vec<u8>, String> {
    let res = wire_agent()
        .post(url)
        .timeout(timeout)
        .set("Content-Type", "application/dns-message")
        .set("Accept", "application/dns-message")
        .send_bytes(query)
        .map_err(|e| e.to_string())?;
    let mut data = Vec::new();
    res.into_reader()
        .take(65535)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() < 12 {
        return Err("короткий DNS-ответ".into());
    }
    // Валидация заголовка/вопроса: SERVFAIL/REFUSED/FORMERR и чужие ответы
    // считаем ошибкой, чтобы forward_wire перешёл к следующему резолверу.
    if data[2] & 0x80 == 0 {
        return Err("DNS-ответ без QR=1".into());
    }
    if query.len() >= 2 && data[0..2] != query[0..2] {
        return Err("DNS-ответ с чужим ID".into());
    }
    let rcode = data[3] & 0x0f;
    if rcode != 0 && rcode != 3 {
        return Err(format!("DNS RCODE {}", rcode));
    }
    let qe = question_end(query).ok_or_else(|| "битый вопрос DNS".to_string())?;
    if qe > data.len() || data[12..qe] != query[12..qe] {
        return Err("DNS-ответ не совпадает с вопросом".into());
    }
    Ok(data)
}

/// Разобрать вопрос DNS-сообщения: (имя в нижнем регистре, qtype, qclass).
fn parse_question(q: &[u8]) -> Option<(String, u16, u16)> {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut name = String::new();
    loop {
        let b = *q.get(pos)?;
        pos += 1;
        if b == 0 {
            break;
        }
        if b & 0xC0 != 0 {
            return None;
        }
        let len = b as usize;
        let label = q.get(pos..pos + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += len;
        if name.len() > 253 {
            return None;
        }
    }
    let qtype = u16::from_be_bytes([*q.get(pos)?, *q.get(pos + 1)?]);
    let qclass = u16::from_be_bytes([*q.get(pos + 2)?, *q.get(pos + 3)?]);
    Some((name, qtype, qclass))
}

/// Конец секции вопроса (QNAME + qtype + qclass) в DNS-сообщении.
fn question_end(q: &[u8]) -> Option<usize> {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) == 0 {
        return None;
    }
    let mut pos = 12usize;
    loop {
        let b = *q.get(pos)?;
        pos += 1;
        if b == 0 {
            break;
        }
        if b & 0xC0 != 0 {
            return None;
        }
        pos = pos.checked_add(b as usize)?;
        if pos > q.len() {
            return None;
        }
    }
    pos.checked_add(4).filter(|p| *p <= q.len())
}

/// Пустой NOERROR-ответ (NODATA) на вопрос из запроса — без секций ответа.
fn build_empty_noerror(q: &[u8]) -> Option<Vec<u8>> {
    let qend = question_end(q)?;
    let mut r = Vec::with_capacity(qend);
    r.push(q[0]);
    r.push(q[1]);
    r.push(0x80 | (q[2] & 0x01));
    r.push(0x80); // RA=1, RCODE=0
    r.extend_from_slice(&1u16.to_be_bytes());
    r.extend_from_slice(&0u16.to_be_bytes());
    r.extend_from_slice(&0u16.to_be_bytes());
    r.extend_from_slice(&0u16.to_be_bytes());
    r.extend_from_slice(&q[12..qend]);
    Some(r)
}

/// Синтетический DNS-ответ: заголовок + вопрос из запроса + одна A-запись.
/// Используется для мгновенного ответа из кэша проверенного edge-IP Meta.
fn build_a_response(q: &[u8], ip: Ipv4Addr, ttl: u32) -> Option<Vec<u8>> {
    let qend = question_end(q)?;
    let mut r = Vec::with_capacity(qend + 16);
    r.push(q[0]);
    r.push(q[1]);
    r.push(0x80 | (q[2] & 0x01)); // QR=1, opcode=0, RD как в запросе
    r.push(0x80); // RA=1, RCODE=0
    r.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    r.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    r.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    r.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    r.extend_from_slice(&q[12..qend]);
    r.extend_from_slice(&[0xC0, 0x0C]); // указатель на QNAME
    r.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    r.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    r.extend_from_slice(&ttl.to_be_bytes());
    r.extend_from_slice(&4u16.to_be_bytes());
    r.extend_from_slice(&ip.octets());
    Some(r)
}

/// Декодировать DNS-имя (с поддержкой указателей сжатия).
fn decode_dns_name(msg: &[u8], mut pos: usize) -> Option<String> {
    let mut out = String::new();
    let mut jumps = 0u32;
    loop {
        let b = *msg.get(pos)?;
        if b == 0 {
            break;
        }
        if b & 0xC0 == 0xC0 {
            let next = *msg.get(pos + 1)? as usize;
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            pos = ((b as usize & 0x3F) << 8) | next;
            continue;
        }
        if b & 0xC0 != 0 {
            return None;
        }
        let len = b as usize;
        let label = msg.get(pos + 1..pos + 1 + len)?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + len;
        if out.len() > 253 {
            return None;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Последняя CNAME-цель в секции Answer (например, mmx-ds.cdn.whatsapp.net).
fn find_cname_target(resp: &[u8]) -> Option<String> {
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_dns_name(resp, pos)?;
        pos = pos.checked_add(4)?;
        if pos > resp.len() {
            return None;
        }
    }
    let mut target: Option<String> = None;
    for _ in 0..an {
        pos = skip_dns_name(resp, pos)?;
        if pos + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        let rdata = pos + 10;
        if rdata + rdlen > resp.len() {
            break;
        }
        if rtype == 5 && rclass == 1 {
            if let Some(name) = decode_dns_name(resp, rdata) {
                target = Some(name);
            }
        }
        pos = rdata + rdlen;
    }
    target
}

/// Пропустить DNS-имя (метки или указатель сжатия), вернуть позицию после него.
fn skip_dns_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..128 {
        let b = *msg.get(pos)?;
        if b == 0 {
            return Some(pos + 1);
        }
        if b & 0xC0 == 0xC0 {
            msg.get(pos + 1)?;
            return Some(pos + 2);
        }
        if b & 0xC0 != 0 {
            return None;
        }
        pos += 1 + b as usize;
        if pos > msg.len() {
            return None;
        }
    }
    None
}

/// Минимальный TTL в секции Answer (для кэша не дольше записи).
fn min_answer_ttl(resp: &[u8]) -> Option<u32> {
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_dns_name(resp, pos)?;
        pos = pos.checked_add(4)?;
        if pos > resp.len() {
            return None;
        }
    }
    let mut min: Option<u32> = None;
    for _ in 0..an {
        pos = skip_dns_name(resp, pos)?;
        if pos + 10 > resp.len() {
            break;
        }
        let ttl = u32::from_be_bytes([resp[pos + 4], resp[pos + 5], resp[pos + 6], resp[pos + 7]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        let rdata = pos + 10;
        if rdata + rdlen > resp.len() {
            break;
        }
        min = Some(min.map_or(ttl, |m| m.min(ttl)));
        pos = rdata + rdlen;
    }
    min
}

/// Найти A-записи (type=1, class=1, rdlength=4) в секции Answer:
/// (смещение TTL, смещение RDATA, IPv4).
fn find_a_records(resp: &[u8]) -> Vec<(usize, usize, Ipv4Addr)> {
    let mut out = Vec::new();
    if resp.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = match skip_dns_name(resp, pos) {
            Some(p) => p,
            None => return out,
        };
        pos = match pos.checked_add(4) {
            Some(p) if p <= resp.len() => p,
            _ => return out,
        };
    }
    for _ in 0..an {
        pos = match skip_dns_name(resp, pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        let rdata = pos + 10;
        if rdata + rdlen > resp.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(resp[rdata], resp[rdata + 1], resp[rdata + 2], resp[rdata + 3]);
            out.push((pos + 4, rdata, ip));
        }
        pos = rdata + rdlen;
    }
    out
}

/// Заменить все A-записи ответа на выбранный IP и выставить TTL.
fn rewrite_a_records(resp: &mut [u8], ip: Ipv4Addr, ttl: u32) {
    let recs = find_a_records(resp);
    let octets = ip.octets();
    let ttl_bytes = ttl.to_be_bytes();
    for (ttl_off, rdata_off, _) in recs {
        if ttl_off + 4 <= resp.len() && rdata_off + 4 <= resp.len() {
            resp[ttl_off..ttl_off + 4].copy_from_slice(&ttl_bytes);
            resp[rdata_off..rdata_off + 4].copy_from_slice(&octets);
        }
    }
}

/// SERVFAIL (RCODE=2, QR=1), ID/SRD от исходного запроса; вопрос (если он
/// корректно разбирается) сохраняется, лишние секции отбрасываются.
fn servfail(q: &[u8]) -> Vec<u8> {
    if q.len() < 12 {
        return vec![0, 0, 0x80, 0x82, 0, 0, 0, 0, 0, 0, 0, 0];
    }
    let qd = u16::from_be_bytes([q[4], q[5]]);
    let q_end = if qd >= 1 {
        skip_dns_name(q, 12).and_then(|p| p.checked_add(4)).filter(|p| *p <= q.len())
    } else {
        Some(12)
    };
    let mut r = Vec::with_capacity(q_end.unwrap_or(12));
    r.extend_from_slice(&q[..12]);
    r[2] = (r[2] & 0x01) | 0x80; // QR=1, сохраняем RD
    r[3] = (r[3] & 0xF0) | 0x02; // RCODE=SERVFAIL
    let (qd_out, qbytes) = match q_end {
        Some(end) => (1u16, &q[12..end]),
        None => (0u16, &q[12..12]),
    };
    r[4..6].copy_from_slice(&qd_out.to_be_bytes());
    r[6..12].copy_from_slice(&[0u8; 6]);
    r.extend_from_slice(qbytes);
    r
}

fn handle_tcp(mut s: TcpStream, cache: &Cache, stop: &AtomicBool) -> std::io::Result<()> {
    // RFC 7766: клиент может держать TCP-соединение с паузами между запросами.
    s.set_read_timeout(Some(Duration::from_secs(15)))?;
    s.set_write_timeout(Some(Duration::from_secs(3)))?;
    // Несколько последовательных запросов в одном TCP-соединении (RFC 7766).
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut len_buf = [0u8; 2];
        match s.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::UnexpectedEof
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::ConnectionReset
                    || e.kind() == std::io::ErrorKind::BrokenPipe =>
            {
                return Ok(());
            }
            Err(e) => return Err(e),
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 {
            return Ok(());
        }
        let mut q = vec![0u8; len];
        s.read_exact(&mut q)?;
        let resp = resolve_query(&q, cache);
        let rl = resp.len().min(65535) as u16;
        s.write_all(&rl.to_be_bytes())?;
        s.write_all(&resp[..rl as usize])?;
        s.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servfail_sets_qr_and_rcode() {
        let q = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
        let r = servfail(&q);
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(r[3] & 0x0f, 0x02);
        assert_eq!(&r[4..12], &[0; 8]);
    }

    #[test]
    fn cache_hit_restores_transaction_id() {
        let cache: Cache = Arc::new(Mutex::new(HashMap::new()));
        let q1 = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let mut ans = vec![0x56, 0x78, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        ans.extend_from_slice(b"payload");
        cache.lock().unwrap().insert(
            cache_key(&q1),
            (ans.clone(), Instant::now() + Duration::from_secs(60)),
        );
        let q2 = [0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let r = resolve_query(&q2, &cache);
        assert_eq!(r.len(), ans.len());
        assert_eq!(&r[0..2], &[0xAB, 0xCD]);
        assert_eq!(&r[2..], &ans[2..]);
    }

    #[test]
    fn cache_key_ignores_transaction_id() {
        let a = [1u8, 2, 3, 4, 5];
        let b = [9u8, 8, 3, 4, 5];
        assert_eq!(cache_key(&a), cache_key(&b));
    }

    /// Собрать DNS-запрос: заголовок + вопрос web.whatsapp.com A IN.
    fn sample_query(qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in ["web", "whatsapp", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    /// Собрать DNS-ответ: вопрос + CNAME web.whatsapp.com -> mmx... + A-запись.
    fn sample_response(ip: Ipv4Addr) -> Vec<u8> {
        let q = sample_query(1);
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[6] = 0;
        r[7] = 2; // ANCOUNT = 2
        // CNAME: имя — указатель на вопрос (0xC00C), rdata — имя цели
        r.extend_from_slice(&[0xC0, 0x0C]);
        r.extend_from_slice(&5u16.to_be_bytes()); // TYPE CNAME
        r.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        r.extend_from_slice(&65u32.to_be_bytes()); // TTL
        let mut target = Vec::new();
        for l in ["mmx-ds", "cdn", "whatsapp", "net"] {
            target.push(l.len() as u8);
            target.extend_from_slice(l.as_bytes());
        }
        target.push(0);
        r.extend_from_slice(&(target.len() as u16).to_be_bytes());
        let cname_rd_off = r.len();
        r.extend_from_slice(&target);
        // A: имя — указатель на rdata CNAME (сжатие на цель)
        let ptr = 0xC000u16 | (cname_rd_off as u16);
        r.extend_from_slice(&ptr.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        r.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        r.extend_from_slice(&22u32.to_be_bytes()); // TTL
        r.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        r.extend_from_slice(&ip.octets());
        r
    }

    #[test]
    fn parses_question_name_and_type() {
        let q = sample_query(1);
        let (name, qtype, qclass) = parse_question(&q).unwrap();
        assert_eq!(name, "web.whatsapp.com");
        assert_eq!(qtype, 1);
        assert_eq!(qclass, 1);
        assert!(parse_question(&q[..8]).is_none());
    }

    #[test]
    fn finds_cname_target_in_chain() {
        let r = sample_response(Ipv4Addr::new(157, 240, 15, 60));
        assert_eq!(
            find_cname_target(&r).as_deref(),
            Some("mmx-ds.cdn.whatsapp.net")
        );
    }

    #[test]
    fn builds_synthetic_a_response_from_query() {
        let q = sample_query(1);
        let ip = Ipv4Addr::new(57, 144, 187, 32);
        let r = build_a_response(&q, ip, 300).unwrap();
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(u16::from_be_bytes([r[4], r[5]]), 1);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1);
        assert_eq!(&r[12..34], &q[12..34]);
        let recs = find_a_records(&r);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].2, ip);
        assert_eq!(
            u32::from_be_bytes([r[recs[0].0], r[recs[0].0 + 1], r[recs[0].0 + 2], r[recs[0].0 + 3]]),
            300
        );
    }

    #[test]
    fn finds_and_rewrites_a_record_in_cname_chain() {
        let old = Ipv4Addr::new(157, 240, 15, 60);
        let mut r = sample_response(old);
        let recs = find_a_records(&r);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].2, old);
        let new_ip = Ipv4Addr::new(57, 144, 243, 32);
        rewrite_a_records(&mut r, new_ip, 300);
        let recs = find_a_records(&r);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].2, new_ip);
        let ttl = u32::from_be_bytes([
            r[recs[0].0],
            r[recs[0].0 + 1],
            r[recs[0].0 + 2],
            r[recs[0].0 + 3],
        ]);
        assert_eq!(ttl, 300);
        // CNAME и его TTL (65) не тронуты: вопрос = 34 байта, TTL CNAME на 40..44
        assert_eq!(u32::from_be_bytes([r[40], r[41], r[42], r[43]]), 65);
    }
}
