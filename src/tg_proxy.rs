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
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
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
                self.key = key;
                self.spawn(paths, &cfg);
            } else if self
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
            }
        } else {
            if self.run.is_some() || !self.key.is_empty() {
                self.stop();
            }
            self.key.clear();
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

    /// Принудительный перезапуск (смена сети, выход из сна).
    pub fn force_restart(&mut self) {
        self.stop();
        self.key.clear();
        let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        *sh = Shared::default();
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
        }
    }

    fn spawn(&mut self, paths: &Paths, cfg: &Config) {
        let preferred = if cfg.tg_proxy_port == 0 {
            DEFAULT_PORT
        } else {
            cfg.tg_proxy_port
        };
        let port = pick_port(preferred);
        {
            let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            *sh = Shared {
                starting: true,
                running: false,
                port,
                link: String::new(),
                error: None,
            };
        }
        let args = build_args(cfg, port, &cfg.tg_proxy_secret);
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
    std::process::Command::new("rundll32.exe")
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
        "{}|{}|{}|{}|{}|{}|{}",
        cfg.tg_proxy_port,
        cfg.tg_proxy_secret.trim().to_ascii_lowercase(),
        split_list(&cfg.tg_proxy_cf_domains).join(","),
        split_list(&cfg.tg_proxy_worker_domains).join(","),
        cfg.tg_proxy_default_domains,
        cfg.tg_proxy_h2,
        cfg.tg_proxy_cf_plain
    )
}

/// Аргументы для встроенного ядра (тот же CLI, что у tg-ws-proxy-rs).
fn build_args(cfg: &Config, port: u16, secret: &str) -> String {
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
    if cfg.tg_proxy_cf_plain {
        args.push("--cf-disable-tls".into());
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
        let line = build_args(&cfg, 1444, &cfg.tg_proxy_secret);
        assert!(line.contains("--host 127.0.0.1"));
        assert!(line.contains("--link-ip 127.0.0.1"));
        assert!(line.contains("--port 1444"));
        assert!(line.contains("--default-domains"));
        assert!(line.contains("--cf-domain my.example.com,backup.example.com"));
        assert!(line.contains("--cf-worker-domain w.workers.dev"));
        assert!(line.contains("--cf-balance"));
        assert!(line.contains("--cf-disable-tls"));
        assert!(!line.contains("--no-h2"));
        // Ядро должно принять сгенерированную строку без ошибок.
        let parsed = ProxyConfig::try_from_cli_line(&line).expect("proxy config parses");
        assert_eq!(parsed.port, 1444);
        assert_eq!(parsed.primary_secret(), cfg.tg_proxy_secret);
        assert_eq!(parsed.cf_domains.len(), 2);
        assert_eq!(parsed.cf_worker_domains(), ["w.workers.dev".to_string()]);
        assert!(parsed.default_domains);
        assert!(parsed.cf_disable_tls);
    }

    #[test]
    fn args_no_h2_and_no_defaults() {
        let mut cfg = Config::default();
        cfg.tg_proxy_secret = generate_secret();
        cfg.tg_proxy_default_domains = false;
        cfg.tg_proxy_h2 = false;
        cfg.tg_proxy_cf_plain = false;
        let line = build_args(&cfg, 1500, &cfg.tg_proxy_secret);
        assert!(line.contains("--no-h2"));
        assert!(!line.contains("--default-domains"));
        assert!(!line.contains("--cf-disable-tls"));
        let parsed = ProxyConfig::try_from_cli_line(&line).expect("proxy config parses");
        assert!(parsed.no_h2);
        assert!(!parsed.default_domains);
        assert!(!parsed.cf_disable_tls);
    }
}
