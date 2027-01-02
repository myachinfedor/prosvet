use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Config {
    /// file stem of the selected strategy in runtime/strategies
    pub strategy: String,
    /// мультистратегия compat: группа сервиса ("google" | "discord" | "general" |
    /// "games") → имя стратегии; пусто/нет = как основная strategy
    pub service_strategies: BTreeMap<String, String>,
    pub autopilot: bool,
    pub auto_switch: bool,
    pub shield_enabled: bool,
    pub auto_pause: bool,
    pub game_filter: bool,
    /// "compat" (winws2) | "native" (Rust-движок: split ClientHello через WinDivert)
    pub engine_mode: String,
    /// Пресет native-движка (см. `planner::NATIVE_PRESETS`: "alt13", "alt13-ttl5", ...)
    pub native_preset: String,
    /// Автопилот уже запускался автоматически при первом повышении прав
    pub autopilot_initialized: bool,
    /// встроенный DoH: системный DNS через HTTPS (doh.sb / NextDNS)
    pub doh_enabled: bool,
    /// локальный DNS-прокси 127.0.0.1:53 (DoH-шлюз для всех приложений, включая свой DNS-стек)
    pub doh_proxy: bool,
    /// однократная миграция: старым конфигам с включённым DoH включаем local-proxy
    pub doh_proxy_migrated: bool,
    /// встроенный Telegram MTProto → WebSocket прокси (tg-ws-proxy-rs):
    /// локальный прокси для Telegram Desktop в обход IP-блокировки
    pub tg_proxy: bool,
    /// порт локального MTProto-прокси (0 = авто; если занят — следующий свободный)
    pub tg_proxy_port: u16,
    /// hex-секрет MTProto (32 hex-символа; пусто = сгенерировать при первом запуске)
    pub tg_proxy_secret: String,
    /// свои домены Cloudflare-прокси (kws1..kws5.<домен>), через запятую
    pub tg_proxy_cf_domains: String,
    /// домены Cloudflare Worker (…workers.dev или свой), через запятую
    pub tg_proxy_worker_domains: String,
    /// брать публичный пул CF-доменов из Flowseal/tg-ws-proxy (GitHub)
    pub tg_proxy_default_domains: bool,
    /// HTTP/2-мультиплексирование медиа через Cloudflare /api
    pub tg_proxy_h2: bool,
    /// Cloudflare-туннель через обычный ws:// (порт 80) без TLS — аналог
    /// `no_secure` в Flowseal/tg-ws-proxy. Используется только при
    /// `tg_proxy_auto_transport = false`.
    pub tg_proxy_cf_plain: bool,
    /// Автоподбор транспорта Telegram-прокси: проверить доступность
    /// Cloudflare-доменов по TLS (443) и plain HTTP (80) и выбрать рабочий
    /// транспорт; TLS используется с авто-фолбэком на порт 80 при таймауте.
    pub tg_proxy_auto_transport: bool,
    /// "ru" | "en" — язык интерфейса
    pub lang: String,
    /// "dark" | "light" | "system"
    pub theme: String,
    pub compact: bool,
    /// Масштаб интерфейса, %: 100 | 125 | 150
    pub ui_scale: u32,
    /// Mica-фон окна (Windows 11; на Windows 10 игнорируется)
    pub mica: bool,
    /// Закрытие окна (X) сворачивает приложение в трей, не выключая обход
    pub close_to_tray: bool,
    /// Устаревшие поля (для миграции старых конфигов): WARP только для Apex /
    /// весь IPv4 на время Apex. Заменены на `warp_mode`.
    pub apex_warp: bool,
    pub apex_warp_all: bool,
    /// Режим встроенного WARP: "off" | "apex" | "apps" | "all".
    /// None — старый конфиг без поля, мигрируется из apex_warp/apex_warp_all.
    pub warp_mode: Option<String>,
    /// Для режима "apex": туннелировать весь IPv4, пока запущен Apex Legends
    /// (автоматически включается при старте игры и выключается после выхода).
    /// Нужно, если туннелирование только процессов Apex/EA не помогает.
    pub warp_apex_all: bool,
    /// Приложения (exe в нижнем регистре) для режима "apps".
    pub warp_apps: Vec<String>,
    pub autostart: bool,
    pub start_minimized: bool,
    pub lists_auto_update: bool,
    /// user-added protected executables (lowercase, with .exe)
    pub protected_apps: Vec<String>,
    pub last_update: Option<u64>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            strategy: String::new(),
            service_strategies: BTreeMap::new(),
            autopilot: true,
            auto_switch: true,
            shield_enabled: true,
            auto_pause: true,
            game_filter: false,
            // native — основной движок (IPv4/IPv6, ALT13 + IP TLS/Telegram/DoT,
            // автопилот пресетов, авто-откат в compat при ошибке/не-UAC).
            engine_mode: "native".into(),
            native_preset: "alt13".into(),
            autopilot_initialized: false,
            doh_enabled: false,
            // локальный DoH-шлюз 127.0.0.1:53 по умолчанию: он фильтрует
            // ротируемые A-записи Meta (WhatsApp/Instagram/Facebook), отдавая
            // только достижимые IP (иначе сервисы работают через раз)
            doh_proxy: true,
            doh_proxy_migrated: false,
            // Встроенный Telegram-прокси включён по умолчанию: локальный
            // слушатель 127.0.0.1:1444 никому не мешает, а Telegram получает
            // рабочий путь в обход IP-блока одной кнопкой.
            tg_proxy: true,
            tg_proxy_port: crate::tg_proxy::DEFAULT_PORT,
            tg_proxy_secret: String::new(),
            tg_proxy_cf_domains: String::new(),
            tg_proxy_worker_domains: String::new(),
            tg_proxy_default_domains: true,
            tg_proxy_h2: true,
            tg_proxy_cf_plain: true,
            tg_proxy_auto_transport: true,
            lang: "ru".into(),
            theme: "dark".into(),
            compact: false,
            ui_scale: 100,
            mica: true,
            close_to_tray: true,
            apex_warp: false,
            apex_warp_all: false,
            warp_mode: None,
            warp_apex_all: false,
            warp_apps: Vec::new(),
            autostart: false,
            start_minimized: false,
            lists_auto_update: true,
            protected_apps: Vec::new(),
            last_update: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Paths {
    pub exe_dir: PathBuf,
    pub runtime: PathBuf,
    pub data_dir: PathBuf,
}

impl Config {
    /// Однократная миграция старого конфига: если DoH уже был включён, а
    /// локальный DNS-прокси (фильтр Meta, иначе WhatsApp/Instagram/Facebook
    /// «то работают, то нет») ещё выключен — включаем его. После миграции
    /// пользователь может снова выключить тумблер, и это сохранится.
    /// Возвращает true, если конфиг изменился и его надо сохранить.
    pub fn migrate(&mut self) -> bool {
        let mut changed = false;
        if !self.doh_proxy_migrated {
            self.doh_proxy_migrated = true;
            if self.doh_enabled && !self.doh_proxy {
                self.doh_proxy = true;
            }
            changed = true;
        }
        // Старый конфиг: apex_warp -> режим "apex", а apex_warp_all ->
        // «весь IPv4 при запуске Apex» (прежняя семантика: только пока игра идёт).
        if self.warp_mode.is_none() {
            self.warp_mode = Some(if self.apex_warp { "apex" } else { "off" }.to_string());
            if self.apex_warp {
                self.warp_apex_all = self.apex_warp_all;
            }
            changed = true;
        }
        changed
    }

    /// Нормализованный режим встроенного WARP: "off" | "apex" | "apps" | "all".
    pub fn warp_mode(&self) -> &str {
        match self.warp_mode.as_deref() {
            Some(m @ ("off" | "apex" | "apps" | "all")) => m,
            _ => {
                if self.apex_warp {
                    if self.apex_warp_all { "all" } else { "apex" }
                } else {
                    "off"
                }
            }
        }
    }
}

impl Paths {
    pub fn discover() -> Paths {
        let exe = std::env::current_exe().unwrap_or_default();
        let exe_dir = exe
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        // Переменные PROSVET_RUNTIME/PROSVET_DATA — инструмент разработки и
        // тестов. Elevated-процесс не должен доверять окружению пользователя:
        // иначе обычный пользователь через setx подменяет runtime (WinDivert.dll,
        // winws2.exe) и получает выполнение кода от администратора.
        let allow_env = !crate::procs::is_elevated();
        let runtime = if allow_env {
            std::env::var_os("PROSVET_RUNTIME").map(PathBuf::from)
        } else {
            None
        }
        .unwrap_or_else(|| exe_dir.join("runtime"));
        let data_dir = if allow_env {
            std::env::var_os("PROSVET_DATA").map(PathBuf::from)
        } else {
            None
        }
        .unwrap_or_else(|| {
            std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::var_os("LOCALAPPDATA")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| exe_dir.clone())
                })
                .join("Prosvet")
        });
        Paths {
            exe_dir,
            runtime,
            data_dir,
        }
    }

    pub fn bin(&self) -> PathBuf {
        self.runtime.join("bin")
    }
    pub fn lua(&self) -> PathBuf {
        self.runtime.join("lua")
    }
    pub fn lists(&self) -> PathBuf {
        self.runtime.join("lists")
    }
    pub fn strategies(&self) -> PathBuf {
        self.runtime.join("strategies")
    }
    pub fn logs(&self) -> PathBuf {
        self.data_dir.join("logs")
    }
    pub fn config_file(&self) -> PathBuf {
        self.data_dir.join("config.json")
    }

    pub fn ensure_dirs(&self) {
        let _ = std::fs::create_dir_all(&self.data_dir);
        let _ = std::fs::create_dir_all(self.logs());
    }

    pub fn runtime_ok(&self) -> Result<(), String> {
        let needed = [
            self.bin().join("winws2.exe"),
            self.bin().join("WinDivert.dll"),
            self.bin().join("WinDivert64.sys"),
            self.bin().join("cygwin1.dll"),
            self.lua().join("blobs.lua"),
            self.lua().join("zapret-lib.lua"),
            self.lua().join("zapret-antidpi.lua"),
        ];
        let missing: Vec<String> = needed
            .iter()
            .filter(|p| !p.exists())
            .map(|p| p.display().to_string())
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(format!("нет файлов: {}", missing.join(", ")))
        }
    }
}

fn parse_config_file(path: &Path) -> Option<Config> {
    let bytes = std::fs::read(path).ok()?;
    // UTF-8 BOM (PowerShell) и возможные не-UTF-8 байты не должны приводить к
    // молчаливой потере конфига: декодируем lossy (JSON-структура ASCII-байтами
    // сохраняется) и снимаем BOM.
    let text = String::from_utf8_lossy(&bytes);
    let text = text.trim_start_matches('\u{feff}');
    serde_json::from_str(text).ok()
}

pub fn load(data_dir: &Path) -> Config {
    let file = data_dir.join("config.json");
    let backup = data_dir.join("config.json.bak");
    if let Some(c) = parse_config_file(&file) {
        return c;
    }
    if file.exists() {
        // Битый конфиг: сохраняем копию для ручного восстановления, затем
        // пробуем резервную копию.
        let bad = data_dir.join("config.json.bad");
        let _ = std::fs::copy(&file, &bad);
    }
    parse_config_file(&backup).unwrap_or_default()
}

pub fn save(data_dir: &Path, cfg: &Config) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let file = data_dir.join("config.json");
    let backup = data_dir.join("config.json.bak");
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = data_dir.join(format!("config.json.tmp.{}.{}", std::process::id(), n));
    let data = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    if file.exists() && parse_config_file(&file).is_some() {
        let _ = std::fs::copy(&file, &backup);
    }
    if let Err(e) = std::fs::rename(&tmp, &file) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_config_with_utf8_bom() {
        let dir = std::env::temp_dir().join(format!("prosvet-cfg-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        raw.extend_from_slice(
            br#"{"strategy":"ALT13","engine_mode":"compat","shield_enabled":false,"protected_apps":["curl.exe"]}"#,
        );
        std::fs::write(dir.join("config.json"), raw).unwrap();
        let c = load(&dir);
        assert_eq!(c.strategy, "ALT13");
        assert!(!c.shield_enabled);
        assert_eq!(c.protected_apps, vec!["curl.exe".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_config_gets_telegram_proxy_defaults() {
        let dir = std::env::temp_dir().join(format!("prosvet-cfg-tg-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(
            dir.join("config.json"),
            br#"{"strategy":"ALT13","engine_mode":"native"}"#,
        )
        .unwrap();
        let c = load(&dir);
        assert!(c.tg_proxy);
        assert_eq!(c.tg_proxy_port, crate::tg_proxy::DEFAULT_PORT);
        assert!(c.tg_proxy_secret.is_empty());
        assert!(c.tg_proxy_default_domains);
        assert!(c.tg_proxy_h2);
        assert!(c.tg_proxy_cf_plain);
        assert!(c.tg_proxy_auto_transport);
        assert_eq!(c.ui_scale, 100);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_warp_settings_migrate_to_modes() {
        // Старый apex_warp=true, без apex_warp_all -> режим "apex".
        let mut c = Config::default();
        c.doh_proxy_migrated = true;
        c.apex_warp = true;
        c.apex_warp_all = false;
        c.warp_mode = None;
        assert!(c.migrate());
        assert_eq!(c.warp_mode(), "apex");
        // Старый apex_warp=true + apex_warp_all -> режим "apex" + весь IPv4 при запуске Apex.
        let mut c = Config::default();
        c.doh_proxy_migrated = true;
        c.apex_warp = true;
        c.apex_warp_all = true;
        c.warp_mode = None;
        assert!(c.migrate());
        assert_eq!(c.warp_mode(), "apex");
        assert!(c.warp_apex_all);
        // Старый apex_warp=false -> "off".
        let mut c = Config::default();
        c.doh_proxy_migrated = true;
        c.apex_warp = false;
        c.warp_mode = None;
        assert!(c.migrate());
        assert_eq!(c.warp_mode(), "off");
        // Явный режим "apps" не перетирается миграцией.
        let mut c = Config::default();
        c.doh_proxy_migrated = true;
        c.apex_warp = true;
        c.warp_mode = Some("apps".into());
        assert!(!c.migrate());
        assert_eq!(c.warp_mode(), "apps");
    }

    #[test]
    fn legacy_config_migrates_doh_proxy_once() {
        let dir = std::env::temp_dir().join(format!("prosvet-cfg-mig-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        // Старый конфиг: DoH включён, локальный DNS-прокси явно выключен.
        std::fs::write(
            dir.join("config.json"),
            br#"{"doh_enabled":true,"doh_proxy":false}"#,
        )
        .unwrap();
        let mut c = load(&dir);
        assert!(c.migrate());
        assert!(c.doh_proxy);
        assert!(c.doh_proxy_migrated);
        assert!(!c.migrate());
        // Пользователь выключил после миграции — повторно не включаем.
        c.doh_proxy = false;
        assert!(!c.migrate());
        assert!(!c.doh_proxy);
        // Без DoH миграция ничего не включает, но помечает флаг.
        let mut c2 = Config::default();
        c2.doh_enabled = false;
        c2.doh_proxy = false;
        c2.doh_proxy_migrated = false;
        assert!(c2.migrate());
        assert!(!c2.doh_proxy);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_config_falls_back_to_backup_and_preserves_bad_copy() {
        let dir = std::env::temp_dir().join(format!("prosvet-cfg-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut good = Config::default();
        good.strategy = "ALT9".into();
        good.protected_apps = vec!["game.exe".into()];
        save(&dir, &good).unwrap();
        // вторая запись создаёт .bak с предыдущей версией
        good.strategy = "ALT13".into();
        save(&dir, &good).unwrap();
        // портим основной файл
        std::fs::write(dir.join("config.json"), b"{not json").unwrap();
        let loaded = load(&dir);
        assert_eq!(loaded.strategy, "ALT9"); // из .bak (предыдущая сохранённая версия)
        assert_eq!(loaded.protected_apps, vec!["game.exe".to_string()]);
        assert!(dir.join("config.json.bad").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_utf8_config_is_read_lossy() {
        let dir = std::env::temp_dir().join(format!("prosvet-cfg-enc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut raw = b"{\"strategy\":\"ALT13\",\"protected_apps\":[\"".to_vec();
        raw.push(0xC0); // не-UTF-8 байт (CP1251 'А')
        raw.extend_from_slice(b".exe\"]}");
        std::fs::write(dir.join("config.json"), raw).unwrap();
        let c = load(&dir);
        assert_eq!(c.strategy, "ALT13");
        assert_eq!(c.protected_apps.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
