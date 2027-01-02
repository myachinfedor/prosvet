//! Встроенный Telegram MTProto → WebSocket прокси (tg-ws-proxy-rs, MIT).
//!
//! Локальный MTProto-прокси на `127.0.0.1:<port>` принимает подключение от
//! Telegram Desktop и туннелирует MTProto через WebSocket/TLS к Cloudflare
//! (`kws{N}.<домен>` / Worker) либо напрямую к DC Telegram. Это обходит
//! блокировку Telegram по IP: для провайдера трафик выглядит как TLS к
//! Cloudflare, а не как MTProto к адресам Telegram.
//!
//! Ядро (`vendor/tg-ws-proxy-rs`, MIT, https://github.com/valnesfjord/tg-ws-proxy-rs,
//! порт Flowseal/tg-ws-proxy) встраивается в бинарник Просвета и запускается
//! в отдельном потоке с собственным Tokio-рантаймом. Управление — тумблером
//! в конфиге (`tg_proxy`), прокси не зависит от DPI-двигателя и работает,
//! даже когда обход выключен.

use crate::config::{Config, Paths};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tg_ws_proxy_rs::config::Config as ProxyConfig;
use tg_ws_proxy_rs::server;

/// Порт локального MTProto-прокси по умолчанию. 1443 часто занят отдельным
/// приложением «TG WS Proxy», поэтому Просвет использует 1444 (а если занят —
/// следующий свободный).
pub const DEFAULT_PORT: u16 = 1444;
/// Сколько следующих портов перебрать, если выбранный занят.
const PORT_SCAN: u16 = 40;

/// Статус встроенного Telegram-прокси для UI (Snapshot).
#[derive(Clone, Debug, PartialEq)]
pub struct Info {
    /// функция включена в настройках (`cfg.tg_proxy`)
    pub enabled: bool,
    /// сокет уже слушает и прокси готов принимать Telegram
    pub running: bool,
    /// поток запущен, ждём привязки порта / списка доменов
    pub starting: bool,
    pub port: u16,
    /// `tg://proxy?server=127.0.0.1&port=...&secret=dd...`
    pub link: String,
    pub error: Option<String>,
    /// Выбранный транспорт для UI: `auto → tls`, `manual → plain-http` и т.п.
    pub transport: String,
}

impl Default for Info {
    fn default() -> Self {
        Info {
            enabled: false,
            running: false,
            starting: false,
            port: DEFAULT_PORT,
            link: String::new(),
            error: None,
            transport: String::new(),
        }
    }
}

#[derive(Default)]
struct Shared {
    starting: bool,
    running: bool,
    port: u16,
    link: String,
    error: Option<String>,
    transport: String,
}

struct RunHandle {
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<std::thread::JoinHandle<()>>,
}

/// Контроллер встроенного прокси. Живёт в потоке backend-контроллера.
#[derive(Default)]
pub struct TgProxy {
    shared: Arc<Mutex<Shared>>,
    run: Option<RunHandle>,
    /// отпечаток конфигурации, для которой прокси запущен (или упал с ошибкой)
    key: String,
    /// выбранный транспорт текущего запуска
    transport: Option<CfTransport>,
    /// фоновый автоподбор транспорта (результат приходит в поток контроллера)
    probe_rx: Option<std::sync::mpsc::Receiver<(CfTransport, bool)>>,
    /// повторный автоподбор, если первый ничего не подтвердил
    reprobe_at: Option<Instant>,
    /// время последней пробы транспорта (для периодической перепроверки)
    last_probe: Option<Instant>,
    /// backoff перед перезапуском после неожиданного завершения потока
    restart_at: Option<Instant>,
}

impl TgProxy {
    pub fn new() -> TgProxy {
        TgProxy::default()
    }

    /// Периодический вызов из цикла контроллера: применяет изменения
    /// конфигурации, перезапускает прокси после смены сети и публикует статус
    /// в Snapshot.
    pub fn tick(
        &mut self,
        paths: &Paths,
        cfg_arc: &Arc<Mutex<Config>>,
        snap: &Arc<Mutex<crate::backend::Snapshot>>,
    ) {
        let mut cfg = cfg_arc.lock().map(|c| c.clone()).unwrap_or_default();
        let enabled = cfg.tg_proxy;
        if enabled {
            // Backoff после неожиданного падения потока прокси.
            if let Some(t) = self.restart_at {
                if Instant::now() < t {
                    let info = self.info(enabled);
                    if let Ok(mut s) = snap.lock() {
                        if s.tg_proxy != info {
                            s.tg_proxy = info;
                        }
                    }
                    return;
                }
                self.restart_at = None;
            }
            // Секрет генерируем один раз и сохраняем в конфиг, чтобы ссылка
            // подключения Telegram оставалась стабильной между запусками.
            if !valid_secret(&cfg.tg_proxy_secret) {
                cfg.tg_proxy_secret = generate_secret();
                if let Ok(mut c) = cfg_arc.lock() {
                    c.tg_proxy_secret = cfg.tg_proxy_secret.clone();
                    let _ = crate::config::save(&paths.data_dir, &c);
                }
            }
            let key = fingerprint(&cfg);
            if self.key != key {
                self.stop();
                self.key = key.clone();
                self.probe_rx = None;
                self.reprobe_at = None;
                let auto = cfg.tg_proxy_auto_transport;
                let initial = if auto {
                    match fresh_cached_transport(&cfg) {
                        Some(t) => t,
                        None => {
                            // Не блокируем контроллер/старт движка: запускаем
                            // прокси с TLS+фолбэком, а подбор идёт в фоне.
                            self.start_probe(&paths, &cfg);
                            CfTransport::TlsFallback
                        }
                    }
                } else if cfg.tg_proxy_cf_plain {
                    CfTransport::PlainOnly
                } else {
                    CfTransport::TlsFallback
                };
                self.transport = Some(initial);
                self.last_probe = Some(Instant::now());
                self.spawn(paths, &cfg, initial);
            } else {
                // Периодическая перепроверка транспорта (раз в 5 минут), чтобы
                // выбранный однажды TLS/plain не «залипал» навсегда.
                if cfg.tg_proxy_auto_transport
                    && self.probe_rx.is_none()
                    && self.reprobe_at.is_none()
                    && self
                        .last_probe
                        .map(|t| t.elapsed() >= Duration::from_secs(300))
                        .unwrap_or(true)
                {
                    self.last_probe = Some(Instant::now());
                    self.start_probe(&paths, &cfg);
                }
                if cfg.tg_proxy_auto_transport {
                    let done = self
                        .probe_rx
                        .as_ref()
                        .map(|rx| {
                            rx.try_recv()
                                .map(|(t, certain)| (true, Some((t, certain)), false))
                                .unwrap_or_else(|e| match e {
                                    std::sync::mpsc::TryRecvError::Empty => (false, None, false),
                                    std::sync::mpsc::TryRecvError::Disconnected => {
                                        (true, None, true)
                                    }
                                })
                        });
                    if let Some((got, choice, disc)) = done {
                        if got {
                            self.probe_rx = None;
                            if disc {
                                // поток не смог — остаёмся на текущем транспорте
                            } else if let Some((t, certain)) = choice {
                                if self.transport != Some(t) {
                                    self.stop();
                                    self.transport = Some(t);
                                    self.spawn(paths, &cfg, t);
                                }
                                if !certain {
                                    // Ничего не подтвердилось (например, движок ещё
                                    // не запустился) — попробуем ещё раз чуть позже.
                                    self.reprobe_at = Some(Instant::now() + Duration::from_secs(6));
                                } else {
                                    self.reprobe_at = None;
                                }
                            }
                        }
                    }
                    if self.probe_rx.is_none() {
                        if let Some(at) = self.reprobe_at {
                            if Instant::now() >= at {
                                self.reprobe_at = None;
                                self.start_probe(&paths, &cfg);
                            }
                        }
                    }
                }
                if self
                .run
                .as_ref()
                .and_then(|h| h.join.as_ref())
                .is_some_and(|j| j.is_finished())
            {
                // Поток завершился сам (ошибка старта/фатал) — забираем результат
                // и ошибку из shared, чтобы показать её в UI.
                if let Some(mut h) = self.run.take() {
                    if let Some(j) = h.join.take() {
                        let _ = j.join();
                    }
                }
                let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                sh.starting = false;
                sh.running = false;
                if sh.error.is_none() {
                    sh.error = Some("прокси неожиданно остановился".into());
                }
                drop(sh);
                // Автоперезапуск с backoff: сбрасываем key, чтобы следующий
                // tick после паузы заново поднял прокси.
                self.key.clear();
                self.probe_rx = None;
                self.restart_at = Some(Instant::now() + Duration::from_secs(30));
            }
            }
        } else {
            if self.run.is_some() || !self.key.is_empty() {
                self.stop();
            }
            self.key.clear();
            self.transport = None;
            self.probe_rx = None;
            self.reprobe_at = None;
            let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            if sh.starting || sh.running || sh.error.is_some() || sh.port != 0 {
                *sh = Shared::default();
            }
        }
        let info = self.info(enabled);
        if let Ok(mut s) = snap.lock() {
            if s.tg_proxy != info {
                s.tg_proxy = info;
            }
        }
    }

    /// Принудительный перезапуск (смена сети, выход из сна, «Повторить подбор»).
    pub fn force_restart(&mut self) {
        self.stop();
        self.key.clear();
        self.transport = None;
        self.probe_rx = None;
        self.reprobe_at = None;
        self.last_probe = None;
        self.restart_at = None;
        invalidate_transport_cache();
        let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        *sh = Shared::default();
    }

    /// Запустить автоподбор транспорта в фоне (не блокирует контроллер).
    fn start_probe(&mut self, paths: &Paths, cfg: &Config) {
        let (tx, rx) = std::sync::mpsc::channel();
        let cfg2 = cfg.clone();
        let log_path = paths.logs().join("tg_proxy.log");
        let _ = std::thread::Builder::new()
            .name("tg-transport-probe".into())
            .spawn(move || {
                let (t, certain) = detect_cf_transport(&cfg2, Some(&log_path));
                let _ = tx.send((t, certain));
            });
        self.probe_rx = Some(rx);
    }

    pub fn stop(&mut self) {
        if let Some(mut h) = self.run.take() {
            if let Some(tx) = h.shutdown.take() {
                let _ = tx.send(());
            }
            if let Some(j) = h.join.take() {
                let _ = j.join();
            }
        }
        let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        sh.starting = false;
        sh.running = false;
    }

    fn info(&self, enabled: bool) -> Info {
        let sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        Info {
            enabled,
            running: sh.running,
            starting: sh.starting,
            port: if sh.port != 0 { sh.port } else { DEFAULT_PORT },
            link: sh.link.clone(),
            error: sh.error.clone(),
            transport: sh.transport.clone(),
        }
    }

    fn spawn(&mut self, paths: &Paths, cfg: &Config, transport: CfTransport) {
        let preferred = if cfg.tg_proxy_port == 0 {
            DEFAULT_PORT
        } else {
            cfg.tg_proxy_port
        };
        let port = pick_port(preferred);
        let mode = if cfg.tg_proxy_auto_transport { "auto" } else { "manual" };
        {
            let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            *sh = Shared {
                starting: true,
                running: false,
                port,
                link: String::new(),
                error: None,
                transport: format!("{} → {}", mode, transport.label()),
            };
        }
        let args = build_args(cfg, port, &cfg.tg_proxy_secret, transport);
        // Встроенный прокси не должен наследовать пользовательские TG_* из
        // окружения (TG_SKIP_TLS_VERIFY, TG_SOCKS_ENABLED, TG_CF_DISABLE_TLS и т.п.).
        let tg_vars: Vec<String> = std::env::vars()
            .map(|(k, _)| k)
            .filter(|k| k.starts_with("TG_"))
            .collect();
        for k in tg_vars {
            std::env::remove_var(k);
        }
        let pc = match ProxyConfig::try_from_cli_line(&args) {
            Ok(p) => p,
            Err(e) => {
                let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                sh.starting = false;
                sh.error = Some(format!("настройки прокси: {}", e));
                return;
            }
        };
        init_log(&paths.logs().join("tg_proxy.log"));
        append_transport_log(&paths.logs().join("tg_proxy.log"), cfg, transport);
        let shared = Arc::clone(&self.shared);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let spawned = std::thread::Builder::new()
            .name("tg-ws-proxy".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        set_error(&shared, format!("tokio: {}", e));
                        return;
                    }
                };
                let shutdown = async move {
                    let _ = rx.await;
                };
                let on_shared = Arc::clone(&shared);
                let res = rt.block_on(async move {
                    server::run_with_listen(pc, shutdown, move |info| {
                        if let Ok(mut sh) = on_shared.lock() {
                            sh.starting = false;
                            sh.running = true;
                            sh.port = info.addr.port();
                            sh.link = info.tg_link;
                            sh.error = None;
                        }
                    })
                    .await
                });
                match res {
                    Ok(()) => {
                        let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
                        sh.starting = false;
                        sh.running = false;
                    }
                    Err(e) => set_error(&shared, format!("{}", e)),
                }
                // Не ждём активные MTProto-сессии: после остановки прокси они
                // должны закрыться сразу.
                rt.shutdown_timeout(Duration::from_millis(300));
            });
        match spawned {
            Ok(join) => {
                self.run = Some(RunHandle {
                    shutdown: Some(tx),
                    join: Some(join),
                });
            }
            Err(e) => {
                let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                sh.starting = false;
                sh.error = Some(format!("поток прокси: {}", e));
            }
        }
    }
}

impl Drop for TgProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Открыть `tg://proxy?...` в Telegram Desktop (через обработчик URL Windows).
pub fn open_link(link: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    std::process::Command::new(crate::util::sys32("rundll32.exe"))
        .args(["url.dll,FileProtocolHandler", link])
        .creation_flags(crate::util::CREATE_NO_WINDOW)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn set_error(shared: &Arc<Mutex<Shared>>, msg: String) {
    let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
    sh.starting = false;
    sh.running = false;
    sh.error = Some(crate::util::truncate_chars(&msg, 200));
}

/// Первый свободный порт на 127.0.0.1, начиная с `preferred`.
fn pick_port(preferred: u16) -> u16 {
    let start = if preferred == 0 { DEFAULT_PORT } else { preferred };
    for off in 0..PORT_SCAN {
        let Some(p) = start.checked_add(off) else { break };
        if p == 0 {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
    start
}

fn split_list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c == ';' || c.is_whitespace() || c == '|')
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .map(|x| x.to_string())
        .collect()
}

fn fingerprint(cfg: &Config) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        cfg.tg_proxy_port,
        cfg.tg_proxy_secret.trim().to_ascii_lowercase(),
        split_list(&cfg.tg_proxy_cf_domains).join(","),
        split_list(&cfg.tg_proxy_worker_domains).join(","),
        cfg.tg_proxy_default_domains,
        cfg.tg_proxy_h2,
        cfg.tg_proxy_cf_plain,
        cfg.tg_proxy_auto_transport
    )
}

/// Транспорт до Cloudflare-доменов Telegram-прокси.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CfTransport {
    /// WSS на 443; при таймауте ядро само повторяет через plaintext ws://:80.
    TlsFallback,
    /// Только WSS на 443 (plaintext с порта 80 недоступен — не тратим время на ретрай).
    TlsOnly,
    /// Только plaintext ws:// на 80 (когда TLS к CF-доменам недоступен).
    PlainOnly,
}

impl CfTransport {
    fn label(self) -> &'static str {
        match self {
            CfTransport::TlsFallback => "tls+http-fallback",
            CfTransport::TlsOnly => "tls",
            CfTransport::PlainOnly => "plain-http",
        }
    }
}

fn append_transport_log(path: &Path, cfg: &Config, transport: CfTransport) {
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let mode = if cfg.tg_proxy_auto_transport {
            "auto"
        } else {
            "manual"
        };
        let _ = writeln!(
            f,
            "{} tg-proxy transport: {} -> {} (auto_transport={})",
            chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f"),
            mode,
            transport.label(),
            cfg.tg_proxy_auto_transport
        );
    }
}

/// Проверка plaintext WebSocket (порт 80): именно апгрейд `/apiws` до
/// `101 Switching Protocols`, как ходит ядро tg-ws-proxy-rs. Простого ответа
/// на HEAD/GET недостаточно — DPI-заглушка может вернуть HTTP-страницу, а
/// настоящий WebSocket не поднимется.
fn plain_ws_upgrade_works(host: &str, ip: IpAddr) -> bool {
    let addr = SocketAddr::new(ip, 80);
    let timeout = Duration::from_millis(900);
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let req = format!(
        "GET /apiws HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\nUser-Agent: Prosvet/{}\r\n\r\n",
        host,
        env!("CARGO_PKG_VERSION")
    );
    if s.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    let mut got = 0usize;
    while got < buf.len() {
        match s.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => {
                got += n;
                if buf[..got].windows(4).any(|w| w == b"\r\n\r\n") || got >= 12 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let head = String::from_utf8_lossy(&buf[..got]);
    let first = head.lines().next().unwrap_or("").to_ascii_uppercase();
    (first.starts_with("HTTP/1.1 101") || first.starts_with("HTTP/1.0 101"))
        && head.to_ascii_lowercase().contains("upgrade: websocket")
}

/// Проверить один домен: (TLS/443 работает, plain WS/80 работает).
fn probe_cf_host(host: String) -> (bool, bool) {
    let addrs: Vec<IpAddr> = (host.as_str(), 0u16)
        .to_socket_addrs()
        .map(|it| it.map(|a| a.ip()).filter(|ip| ip.is_ipv4()).collect())
        .unwrap_or_default();
    let mut tls_ok = false;
    for ip in addrs.iter().take(2) {
        if let IpAddr::V4(v4) = ip {
            if crate::doh::tls_verified_reachable(&host, *v4, 1500) {
                tls_ok = true;
                break;
            }
        }
    }
    let mut plain_ok = false;
    for ip in addrs.iter().take(2) {
        if plain_ws_upgrade_works(&host, *ip) {
            plain_ok = true;
            break;
        }
    }
    (tls_ok, plain_ok)
}

/// Кандидаты-домены для автоподбора: свои cf-домены или типовые базовые
/// домены публичного пула Flowseal/tg-ws-proxy (kws2.<base>).
fn transport_probe_hosts(cfg: &Config) -> Vec<String> {
    let mut bases = split_list(&cfg.tg_proxy_cf_domains);
    // Worker-домены — первый tier ядра: их тоже нужно проверять.
    for w in split_list(&cfg.tg_proxy_worker_domains) {
        if !w.trim().is_empty() && !bases.iter().any(|b| b.eq_ignore_ascii_case(&w)) {
            bases.push(w);
        }
    }
    if bases.is_empty() {
        // Тот же список доменов, что использует ядро: при default_domains
        // пробуем загрузить актуальный список с GitHub (с таймаутом), иначе —
        // встроенный fallback ядра.
        if cfg.tg_proxy_default_domains {
            let fetched = std::thread::scope(|s| {
                s.spawn(|| -> Option<Vec<String>> {
                    let line = build_args(cfg, 1444, &cfg.tg_proxy_secret, CfTransport::TlsFallback);
                    let pc = ProxyConfig::try_from_cli_line(&line).ok()?;
                    let outbound = pc.outbound_connector().ok()?;
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .ok()?;
                    rt.block_on(async {
                        tokio::time::timeout(
                            Duration::from_secs(8),
                            tg_ws_proxy_rs::default_domains::try_fetch_default_domains(&outbound),
                        )
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                    })
                })
                .join()
                .ok()
                .flatten()
            });
            if let Some(list) = fetched {
                for d in list {
                    if !d.trim().is_empty() && !bases.iter().any(|b| b.eq_ignore_ascii_case(&d)) {
                        bases.push(d);
                    }
                }
            }
        }
        if bases.is_empty() {
            bases = tg_ws_proxy_rs::default_domains::fallback_domains();
        }
    }
    bases
        .into_iter()
        .filter(|b| !b.trim().is_empty())
        .take(6)
        .map(|b| {
            let b = b.trim().trim_start_matches('.');
            if b.starts_with("kws") {
                b.to_string()
            } else {
                format!("kws2.{}", b)
            }
        })
        .collect()
}

type TransportCache = Mutex<Option<(String, Instant, CfTransport, bool)>>;
static TRANSPORT_CACHE: std::sync::OnceLock<TransportCache> = std::sync::OnceLock::new();

/// Сбросить кэш автоподбора (ручной «Повторить подбор»).
pub fn invalidate_transport_cache() {
    let cache = TRANSPORT_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = cache.lock() {
        *g = None;
    }
}

fn transport_cache_key(cfg: &Config) -> String {
    format!(
        "{}|{}|{}",
        crate::util::net_fingerprint(),
        cfg.tg_proxy_cf_domains,
        cfg.tg_proxy_default_domains
    )
}

/// Свежий результат прошлого автоподбора (если есть).
fn fresh_cached_transport(cfg: &Config) -> Option<CfTransport> {
    let cache = TRANSPORT_CACHE.get_or_init(|| Mutex::new(None));
    let key = transport_cache_key(cfg);
    let g = cache.lock().ok()?;
    let (k, at, t, certain) = g.as_ref()?;
    let ttl = if *certain { 300 } else { 5 };
    if *k == key && at.elapsed() < Duration::from_secs(ttl) {
        Some(*t)
    } else {
        None
    }
}

/// Автоподбор транспорта: сначала проверяем TLS (443) на пуле CF-доменов;
/// если TLS недоступен, проверяем plaintext WebSocket (80, апгрейд /apiws).
/// Результат кэшируется (300 с; 8 с если ничего не подтвердилось).
fn detect_cf_transport(cfg: &Config, log_path: Option<&Path>) -> (CfTransport, bool) {
    let cache = TRANSPORT_CACHE.get_or_init(|| Mutex::new(None));
    let key = transport_cache_key(cfg);
    if let Ok(g) = cache.lock() {
        if let Some((k, at, t, certain)) = g.as_ref() {
            let ttl = if *certain { 300 } else { 5 };
            if *k == key && at.elapsed() < Duration::from_secs(ttl) {
                return (*t, *certain);
            }
        }
    }
    let hosts = transport_probe_hosts(cfg);
    let mut tls_hits: Vec<String> = Vec::new();
    let mut plain_hits: Vec<String> = Vec::new();
    std::thread::scope(|s| {
        let hs: Vec<_> = hosts
            .into_iter()
            .map(|h| {
                let h2 = h.clone();
                (h, s.spawn(move || probe_cf_host(h2)))
            })
            .collect();
        for (host, h) in hs {
            if let Ok((t, p)) = h.join() {
                if t {
                    tls_hits.push(host.clone());
                }
                if p {
                    plain_hits.push(host);
                }
            }
        }
    });
    let certain = !tls_hits.is_empty() || !plain_hits.is_empty();
    let choice = if !tls_hits.is_empty() && !plain_hits.is_empty() {
        CfTransport::TlsFallback
    } else if !tls_hits.is_empty() {
        CfTransport::TlsOnly
    } else if !plain_hits.is_empty() {
        CfTransport::PlainOnly
    } else {
        // Ничего не подтвердилось — TLS как основной путь, ядро само сделает
        // plaintext-фолбэк при таймауте.
        CfTransport::TlsFallback
    };
    if let Some(path) = log_path {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(
                f,
                "{} tg-proxy probe: tls_ok={:?} plain_ok={:?} -> {}",
                chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f"),
                tls_hits,
                plain_hits,
                choice.label()
            );
        }
    }
    if let Ok(mut g) = cache.lock() {
        *g = Some((key, Instant::now(), choice, certain));
    }
    (choice, certain)
}

/// Аргументы для встроенного ядра (тот же CLI, что у tg-ws-proxy-rs).
fn build_args(cfg: &Config, port: u16, secret: &str, transport: CfTransport) -> String {
    let mut args: Vec<String> = vec![
        "--host".into(),
        "127.0.0.1".into(),
        "--link-ip".into(),
        "127.0.0.1".into(),
        "--port".into(),
        port.to_string(),
        "--secret".into(),
        secret.trim().to_ascii_lowercase(),
        "--pool-size".into(),
        "4".into(),
        "--pool-auto-renew".into(),
    ];
    let cf = split_list(&cfg.tg_proxy_cf_domains);
    if !cf.is_empty() {
        args.push("--cf-domain".into());
        args.push(cf.join(","));
    }
    let workers = split_list(&cfg.tg_proxy_worker_domains);
    if !workers.is_empty() {
        args.push("--cf-worker-domain".into());
        args.push(workers.join(","));
    }
    if cfg.tg_proxy_default_domains {
        args.push("--default-domains".into());
    }
    if !cfg.tg_proxy_h2 {
        args.push("--no-h2".into());
    }
    match transport {
        CfTransport::PlainOnly => args.push("--cf-disable-tls".into()),
        // Авто-фолбэк ядра: WSS на 443, при таймауте — plaintext ws:// на 80.
        CfTransport::TlsFallback => args.push("--cf-http-fallback".into()),
        CfTransport::TlsOnly => {}
    }
    if cf.len() > 1 || workers.len() > 1 {
        args.push("--cf-balance".into());
    }
    args.iter()
        .map(|a| {
            if a.contains(' ') || a.contains('"') {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn valid_secret(s: &str) -> bool {
    let s = s.trim();
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn generate_secret() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 16];
    let rng = SystemRandom::new();
    if rng.fill(&mut b).is_err() {
        // Практически недостижимо: SystemRandom на Windows использует BCryptGenRandom.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        b = (t as u128).to_le_bytes();
    }
    let mut out = String::with_capacity(32);
    for x in b {
        out.push_str(&format!("{:02x}", x));
    }
    out
}

#[derive(Clone)]
struct FileAppender(Arc<Mutex<std::fs::File>>);
struct FileSink(Arc<Mutex<std::fs::File>>);

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for FileAppender {
    type Writer = FileSink;
    fn make_writer(&'a self) -> Self::Writer {
        FileSink(Arc::clone(&self.0))
    }
}

impl Write for FileSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.0.lock() {
            Ok(mut f) => f.write(buf),
            Err(_) => Ok(buf.len()),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self.0.lock() {
            Ok(mut f) => f.flush(),
            Err(_) => Ok(()),
        }
    }
}

/// Файловый лог ядра `%APPDATA%\Prosvet\logs\tg_proxy.log` (INFO). Логгер
/// глобальный, поэтому инициализируется один раз за процесс.
fn init_log(path: &Path) {
    static ONCE: AtomicBool = AtomicBool::new(false);
    if ONCE.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(md) = std::fs::metadata(path) {
        if md.len() > 2 * 1024 * 1024 {
            let _ = std::fs::rename(path, path.with_extension("log.1"));
        }
    }
    let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    else {
        return;
    };
    let appender = FileAppender(Arc::new(Mutex::new(file)));
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing_subscriber::filter::LevelFilter::INFO)
        .with_writer(appender)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_is_32_hex_and_valid() {
        let s = generate_secret();
        assert_eq!(s.len(), 32);
        assert!(valid_secret(&s));
        assert!(!valid_secret(""));
        assert!(!valid_secret("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));
        assert_ne!(generate_secret(), generate_secret());
    }

    #[test]
    fn args_use_cf_only_settings() {
        let mut cfg = Config::default();
        cfg.tg_proxy_secret = generate_secret();
        cfg.tg_proxy_cf_domains = "my.example.com, backup.example.com".into();
        cfg.tg_proxy_worker_domains = "w.workers.dev".into();
        let line = build_args(&cfg, 1444, &cfg.tg_proxy_secret, CfTransport::PlainOnly);
        assert!(line.contains("--host 127.0.0.1"));
        assert!(line.contains("--link-ip 127.0.0.1"));
        assert!(line.contains("--port 1444"));
        assert!(line.contains("--default-domains"));
        assert!(line.contains("--cf-domain my.example.com,backup.example.com"));
        assert!(line.contains("--cf-worker-domain w.workers.dev"));
        assert!(line.contains("--cf-balance"));
        assert!(line.contains("--cf-disable-tls"));
        assert!(!line.contains("--cf-http-fallback"));
        assert!(!line.contains("--no-h2"));
        // Ядро должно принять сгенерированную строку без ошибок.
        let parsed = ProxyConfig::try_from_cli_line(&line).expect("proxy config parses");
        assert_eq!(parsed.port, 1444);
        assert_eq!(parsed.primary_secret(), cfg.tg_proxy_secret);
        assert_eq!(parsed.cf_domains.len(), 2);
        assert_eq!(parsed.cf_worker_domains(), ["w.workers.dev".to_string()]);
        assert!(parsed.default_domains);
        assert!(parsed.cf_disable_tls);

        // Авто-режим: TLS + plaintext-фолбэк ядра (флаги взаимоисключающие).
        let auto = build_args(&cfg, 1444, &cfg.tg_proxy_secret, CfTransport::TlsFallback);
        assert!(auto.contains("--cf-http-fallback"));
        assert!(!auto.contains("--cf-disable-tls"));
        let parsed_auto = ProxyConfig::try_from_cli_line(&auto).expect("proxy config parses");
        assert!(parsed_auto.cf_http_fallback);
        assert!(!parsed_auto.cf_disable_tls);
    }

    #[test]
    fn args_no_h2_and_no_defaults() {
        let mut cfg = Config::default();
        cfg.tg_proxy_secret = generate_secret();
        cfg.tg_proxy_default_domains = false;
        cfg.tg_proxy_h2 = false;
        cfg.tg_proxy_cf_plain = false;
        let line = build_args(&cfg, 1500, &cfg.tg_proxy_secret, CfTransport::TlsFallback);
        assert!(line.contains("--no-h2"));
        assert!(!line.contains("--default-domains"));
        assert!(!line.contains("--cf-disable-tls"));
        let parsed = ProxyConfig::try_from_cli_line(&line).expect("proxy config parses");
        assert!(parsed.no_h2);
        assert!(!parsed.default_domains);
        assert!(!parsed.cf_disable_tls);
        assert!(parsed.cf_http_fallback);
        let tls_only = build_args(&cfg, 1500, &cfg.tg_proxy_secret, CfTransport::TlsOnly);
        assert!(!tls_only.contains("--cf-disable-tls"));
        assert!(!tls_only.contains("--cf-http-fallback"));
    }

    #[test]
    fn auto_transport_is_default() {
        let cfg = Config::default();
        assert!(cfg.tg_proxy_auto_transport);
    }
}
