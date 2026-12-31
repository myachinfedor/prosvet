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
    /// `no_secure` в Flowseal/tg-ws-proxy. Нужен, когда провайдер режет TLS
    /// к CF-доменам (kws*.co.uk) по SNI; MTProto при этом остаётся зашифрован.
    pub tg_proxy_cf_plain: bool,
    /// URL JSON-манифеста автообновления (пусто = не настроено)
    pub update_url: String,
    /// "ru" | "en" — язык интерфейса
    pub lang: String,
    /// "dark" | "light" | "system"
    pub theme: String,
    pub compact: bool,
    /// Mica-фон окна (Windows 11; на Windows 10 игнорируется)
    pub mica: bool,
    /// Закрытие окна (X) сворачивает приложение в трей, не выключая обход
    pub close_to_tray: bool,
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
            update_url: crate::update::DEFAULT_UPDATE_URL.into(),
            lang: "ru".into(),
            theme: "dark".into(),
            compact: false,
            mica: true,
            close_to_tray: true,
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
    /// URL манифеста обновлений: из конфига, либо вшитый по умолчанию.
    pub fn update_url_or_default(&self) -> String {
        let u = self.update_url.trim();
        if u.is_empty() {
            crate::update::DEFAULT_UPDATE_URL.to_string()
        } else {
            u.to_string()
        }
    }

    /// Однократная миграция старого конфига: если DoH уже был включён, а
    /// локальный DNS-прокси (фильтр Meta, иначе WhatsApp/Instagram/Facebook
    /// «то работают, то нет») ещё выключен — включаем его. После миграции
    /// пользователь может снова выключить тумблер, и это сохранится.
    /// Возвращает true, если конфиг изменился и его надо сохранить.
    pub fn migrate(&mut self) -> bool {
        if self.doh_proxy_migrated {
            return false;
        }
        self.doh_proxy_migrated = true;
        if self.doh_enabled && !self.doh_proxy {
            self.doh_proxy = true;
        }
        true
    }
}

impl Paths {
    pub fn discover() -> Paths {
        let exe = std::env::current_exe().unwrap_or_default();
        let exe_dir = exe
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let runtime = std::env::var_os("PROSVET_RUNTIME")
            .map(PathBuf::from)
            .unwrap_or_else(|| exe_dir.join("runtime"));
        let data_dir = std::env::var_os("PROSVET_DATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| exe_dir.clone())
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

pub fn load(data_dir: &Path) -> Config {
    let file = data_dir.join("config.json");
    match std::fs::read_to_string(&file) {
        // UTF-8 BOM (например, после записи из PowerShell) ломает serde_json —
        // без снятия BOM конфиг молча сбрасывался в Default.
        Ok(s) => serde_json::from_str(s.trim_start_matches('\u{feff}')).unwrap_or_default(),
        Err(_) => Config::default(),
    }
}

pub fn save(data_dir: &Path, cfg: &Config) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let file = data_dir.join("config.json");
    let tmp = data_dir.join("config.json.tmp");
    let data = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &file).map_err(|e| e.to_string())?;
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
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_url_defaults_to_embedded_manifest() {
        let mut c = Config::default();
        assert_eq!(c.update_url, crate::update::DEFAULT_UPDATE_URL);
        assert!(c.update_url.contains("myachinfedor/prosvet"));
        c.update_url = "  ".into();
        assert_eq!(c.update_url_or_default(), crate::update::DEFAULT_UPDATE_URL);
        c.update_url = "https://example.com/latest.json".into();
        assert_eq!(c.update_url_or_default(), "https://example.com/latest.json");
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
}
