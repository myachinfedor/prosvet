//! Контроллер обхода: фоновый поток управляет winws2.exe, щитом, проверками,
//! автопилотом и обновлением списков. UI общается через Backend.

use crate::config::{self, Config, Paths};
use crate::lists::{self, ListStats};
use crate::probe::{self, ProbeResult};
use crate::procs;
use crate::shield::{self, ProtectedHit};
use crate::strategies::{self, Strategy};
use crate::util;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub enum Status {
    Stopped,
    Running { pid: u32, strategy: String },
    PausedByShield { strategy: String, apps: Vec<String> },
    Error { message: String },
}

impl Status {
    pub fn is_active(&self) -> bool {
        matches!(self, Status::Running { .. } | Status::PausedByShield { .. })
    }
    pub fn short(&self) -> String {
        match self {
            Status::Stopped => "Обход выключен".into(),
            Status::Running { pid, .. } => format!("Обход активен · pid {}", pid),
            Status::PausedByShield { apps, .. } => {
                format!("Пауза: {}", apps.join(", "))
            }
            Status::Error { message } => format!("Ошибка: {}", util::truncate_chars(message, 80)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Event {
    pub kind: u8, // 0 bolt, 1 layers, 2 check, 3 shield/warn
    pub title: String,
    pub detail: String,
    pub time: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckItem {
    pub ok: bool,
    pub warn: bool,
    pub title: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogLine {
    pub time: String,
    pub level: u8, // 0 dim, 1 ok, 2 strong, 3 red
    pub text: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CheckReport {
    pub when: String,
    pub via_bypass: bool,
    pub results: Vec<ProbeResult>,
    pub checks: Vec<CheckItem>,
    pub log: Vec<LogLine>,
    pub ok_count: usize,
}

#[derive(Clone, Debug, Default)]
pub struct TestRow {
    pub strategy: String,
    pub ok: usize,
    pub total: usize,
    pub avg_ms: u64,
    pub score: i64,
    pub note: String,
    /// Успехи по группам сервисов для мультистратегии:
    /// (группа "google"|"discord"|"general", ok, total, суммарное время ok, мс)
    pub groups: Vec<(String, usize, usize, u64)>,
}

#[derive(Clone, Debug, Default)]
pub struct TestReport {
    pub rows: Vec<TestRow>,
    pub best: Option<String>,
    pub done: bool,
}

/// Результат проверки здоровья (health-check): доступность через текущий обход.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub when: String,
    pub ok: usize,
    pub total: usize,
    pub avg_ms: u64,
    pub failed: Vec<String>,
    /// true — деградация подтверждена повторной проверкой
    pub confirmed: bool,
}

/// Запись истории переключений стратегий/профилей (persist в switch_history.json).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryEntry {
    pub time: String,
    pub from: String,
    pub to: String,
    pub reason: String,
}

fn history_file(paths: &Paths) -> PathBuf {
    paths.data_dir.join("switch_history.json")
}

fn load_history(paths: &Paths) -> Vec<HistoryEntry> {
    std::fs::read_to_string(history_file(paths))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<HistoryEntry>>(s.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default()
}

/// Кэш последних проверок сервисов (полные отчёты, до 5 штук).
fn check_history_file(paths: &Paths) -> PathBuf {
    paths.data_dir.join("check_history.json")
}

/// Убрать Twitch из старых кэшированных отчётов (он не заблокирован в РФ и
/// исключён из проверок): пересчитываем итог и чистим строки журнала.
fn strip_twitch_from_report(rep: &mut CheckReport) {
    rep.results
        .retain(|r| !r.host.eq_ignore_ascii_case("www.twitch.tv") && !r.name.eq_ignore_ascii_case("Twitch"));
    rep.ok_count = rep.results.iter().filter(|r| r.ok).count();
    rep.log.retain(|l| {
        let t = l.text.to_ascii_lowercase();
        !t.contains("twitch")
    });
}

fn load_check_history(paths: &Paths) -> Vec<CheckReport> {
    let mut h: Vec<CheckReport> = std::fs::read_to_string(check_history_file(paths))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<CheckReport>>(s.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default();
    for rep in h.iter_mut() {
        strip_twitch_from_report(rep);
    }
    h.truncate(5);
    h
}

fn save_check_history(paths: &Paths, history: &[CheckReport]) {
    if let Ok(data) = serde_json::to_string(history) {
        let path = check_history_file(paths);
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, data).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

/// Последний health-check (кэш между запусками).
fn health_file(paths: &Paths) -> PathBuf {
    paths.data_dir.join("last_health.json")
}

fn load_last_health(paths: &Paths) -> Option<HealthReport> {
    let mut h: HealthReport = std::fs::read_to_string(health_file(paths))
        .ok()
        .and_then(|s| serde_json::from_str::<HealthReport>(s.trim_start_matches('\u{feff}')).ok())?;
    // Старый кэш health включал Twitch (6 целей) — приводим к 5 целям.
    h.failed.retain(|f| !f.eq_ignore_ascii_case("Twitch"));
    if h.total > 5 {
        h.total = 5;
    }
    if h.ok > h.total {
        h.ok = h.total;
    }
    Some(h)
}

fn save_last_health(paths: &Paths, report: &HealthReport) {
    if let Ok(data) = serde_json::to_string(report) {
        let _ = std::fs::write(health_file(paths), data);
    }
}

/// Режим WARP → запрос движку: (desired, нужен ли туннель по режиму).
/// `desired` пишется в `apex_tunnel.request`: "off" | "target" | "apps" | "all".
pub(crate) fn warp_desired(
    cfg: &Config,
    apex_running: bool,
    selected_running: bool,
    active: bool,
    native: bool,
) -> (&'static str, bool) {
    let mode = cfg.warp_mode();
    let need = match mode {
        "apex" => apex_running,
        "apps" => !cfg.warp_apps.is_empty() && selected_running,
        "all" => true,
        _ => false,
    };
    let want = need && active && native;
    let desired = if want {
        match mode {
            "apex" => {
                if cfg.warp_apex_all {
                    "all"
                } else {
                    "target"
                }
            }
            "apps" => "apps",
            "all" => "all",
            _ => "off",
        }
    } else {
        "off"
    };
    (desired, need)
}

/// Запрос на повторный подбор WARP (кнопка «Повторить подбор» в уведомлении).
static WARP_RETRY: AtomicBool = AtomicBool::new(false);
/// Ошибка WARP, которую пользователь попросил больше не показывать.
static WARP_DISMISSED: Mutex<Option<String>> = Mutex::new(None);

/// Единая сводка по проверке сервисов: (ok, total, средняя задержка успешных, мс).
pub fn report_summary(rep: &CheckReport) -> (usize, usize, u64) {
    let total = rep.results.len();
    let ok_ms: Vec<u64> = rep.results.iter().filter(|r| r.ok).map(|r| r.ms).collect();
    let avg = if ok_ms.is_empty() {
        0
    } else {
        ok_ms.iter().sum::<u64>() / ok_ms.len() as u64
    };
    (rep.ok_count, total, avg)
}

fn record_history(
    paths: &Paths,
    snap: &Arc<Mutex<Snapshot>>,
    from: &str,
    to: &str,
    reason: &str,
) {
    let entry = HistoryEntry {
        time: util::now_hm(),
        from: from.to_string(),
        to: to.to_string(),
        reason: util::truncate_chars(reason, 120),
    };
    let list = upd_snap_ret(snap, |s| {
        s.history.insert(0, entry.clone());
        while s.history.len() > 20 {
            s.history.pop();
        }
        s.history.clone()
    });
    if let Ok(data) = serde_json::to_string_pretty(&list) {
        let _ = std::fs::write(history_file(paths), data);
    }
}

/// Обновить снапшот и вернуть значение (копию) для сохранения.
fn upd_snap_ret<T>(snap: &Arc<Mutex<Snapshot>>, f: impl FnOnce(&mut Snapshot) -> T) -> T
where
    T: Default,
{
    match snap.lock() {
        Ok(mut s) => f(&mut s),
        Err(_) => T::default(),
    }
}

/// Живая статистика native-движка (из строки `progress:` в engine.log).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NativeStats {
    pub packets: u64,
    pub bypassed: u64,
    pub passed: u64,
    pub errors: u64,
    pub desync_packets: u64,
    pub skip_shield: u64,
    pub autottl: u64,
    pub ttl: u64,
    pub tls: u64,
    pub googlevideo: u64,
    pub youtube: u64,
    pub domain_quic: u64,
    pub ip_quic: u64,
    pub discord: u64,
    pub ip_tls: u64,
    pub telegram: u64,
    pub dot: u64,
}

/// Разобрать строку прогресса CLI native-движка:
/// `progress: packets=10 bypassed=2 ... [tls=1 ... ip_tls=0 telegram=0 dot=0]`.
pub fn parse_native_progress(line: &str) -> Option<NativeStats> {
    let idx = line.find("progress:")?;
    let rest = &line[idx + "progress:".len()..];
    let mut st = NativeStats::default();
    let mut any = false;
    for tok in rest.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        let key = k.trim_start_matches('[');
        let Ok(n) = v.trim_end_matches(']').parse::<u64>() else {
            continue;
        };
        match key {
            "packets" => st.packets = n,
            "bypassed" => st.bypassed = n,
            "passed" => st.passed = n,
            "errors" => st.errors = n,
            "desync_packets" => st.desync_packets = n,
            "skip_shield" => st.skip_shield = n,
            "autottl" => st.autottl = n,
            "ttl" => st.ttl = n,
            "tls" => st.tls = n,
            "googlevideo" => st.googlevideo = n,
            "youtube" => st.youtube = n,
            "domain_quic" => st.domain_quic = n,
            "ip_quic" => st.ip_quic = n,
            "discord" => st.discord = n,
            "ip_tls" => st.ip_tls = n,
            "telegram" => st.telegram = n,
            "dot" => st.dot = n,
            _ => continue,
        }
        any = true;
    }
    if any {
        Some(st)
    } else {
        None
    }
}

fn parse_native_tail(tail: &str) -> Option<NativeStats> {
    tail.lines().rev().find_map(parse_native_progress)
}

#[derive(Clone)]
pub struct Snapshot {
    pub status: Status,
    pub started_at: Option<Instant>,
    pub strategy: String,
    pub runs: u32,
    pub pauses: u32,
    pub checks_done: u32,
    pub shield_running: Vec<ProtectedHit>,
    pub report: Option<CheckReport>,
    /// История последних проверок сервисов (новые сверху, до 5) — из кэша на диске.
    pub check_history: Vec<CheckReport>,
    pub test: Option<TestReport>,
    pub test_progress: Option<(usize, usize, String)>,
    /// Живые счётчики native-движка (пакеты/профили/ошибки), пока он запущен.
    pub native_stats: Option<NativeStats>,
    /// Последний результат health-check (ok/total/avg/failed).
    pub health: Option<HealthReport>,
    /// История переключений стратегий/профилей (новые сверху, до 20).
    pub history: Vec<HistoryEntry>,
    pub busy: Option<String>,
    /// Временная пауза (трей «Пауза на 1 час»): до какого момента обход выключен
    pub paused_until: Option<Instant>,
    pub events: VecDeque<Event>,
    pub lists: ListStats,
    pub lists_updating: bool,
    pub lists_message: Option<String>,
    pub elevated: bool,
    pub library: Vec<Strategy>,
    pub library_errors: Vec<String>,
    pub last_config_error: Option<String>,
    /// служба `zapret` из Flowseal (service.bat) запущена и может конфликтовать
    pub legacy_zapret: bool,
    /// Встроенный Telegram MTProto → WebSocket прокси (tg-ws-proxy-rs)
    pub tg_proxy: crate::tg_proxy::Info,
    /// идёт end-to-end проверка встроенного Telegram-прокси
    pub tg_check_busy: bool,
    /// результат проверки прокси: (ok, детали ошибки)
    pub tg_check: Option<(bool, String)>,
    /// идёт сбор диагностики
    pub diag_busy: bool,
    /// результат сбора диагностики: (ok, путь к zip или текст ошибки)
    pub diag_result: Option<(bool, String)>,
    /// последняя ошибка применения DoH при старте (для кнопки «Повторить»)
    pub doh_start_error: Option<String>,
    /// последняя ошибка встроенного WARP для Apex (для кнопок «Повторить»/«Пропустить»)
    pub warp_error: Option<String>,
}

enum Cmd {
    Start,
    Stop,
    PauseHour,
    ConfigChanged,
    ShieldUpdate(Vec<ProtectedHit>),
    RunCheck,
    CheckDone { via_bypass: bool, results: Vec<ProbeResult> },
    HealthDone { ok: usize, total: usize, avg_ms: u64, failed: Vec<String>, manual: bool },
    /// Подтверждение деградации повторной проверкой (защита от транзиентного сбоя).
    HealthRecheck { ok: usize, total: usize, avg_ms: u64, failed: Vec<String> },
    /// Ручная кнопка «Продиагностировать сейчас».
    RunHealth,
    /// End-to-end проверка встроенного Telegram-прокси (Prosvet-cli tg-check).
    RunTgCheck,
    TgCheckDone { ok: bool, detail: String },
    /// Повторить автоподбор транспорта Telegram-прокси (сброс кэша + перезапуск).
    TgReprobe,
    /// Повторить подбор WARP / скрыть уведомление о его недоступности.
    WarpRetry,
    WarpDismiss,
    /// Результат применения DoH при старте: Some(ошибка) | None (успех/сброс).
    DohStartResult(Option<String>),
    CollectDiagnostics,
    DiagDone { ok: bool, path: String },
    RunAutopilot,
    UpdateLists,
    ListsDone(Result<ListStats, String>),
    ReloadLists,
    PushEvent(u8, String, String),

    Shutdown,
}

/// Спека `PROSVET_GROUP_STRATEGIES` для native-режима: группы ("google",
/// "discord", "general") → файл Flowseal-стратегии из service_strategies.
fn native_group_strategies_env(library: &[Strategy], cfg: &Config) -> String {
    let mut parts: Vec<String> = Vec::new();
    for g in ["google", "discord", "general", "telegram", "dot", "voice"] {
        if let Some(name) = cfg.service_strategies.get(g) {
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            if let Some(st) = library.iter().find(|s| s.name == name) {
                parts.push(format!("{}={}", g, st.file));
            }
        }
    }
    parts.join(";")
}

fn spawn_native(
    paths: &Paths,
    log_path: &Path,
    preset: &crate::planner::NativePreset,
    group_profiles: &str,
    strategy_file: Option<&str>,
    group_strategies: &str,
    allow_tunnel: bool,
) -> Result<Child, String> {
    let exe = paths.exe_dir.join("Prosvet-cli.exe");
    if !exe.exists() {
        return Err(crate::i18n::fmt_t(
            "native-режим: не найден {}",
            &[exe.display().to_string()],
        ));
    }
    let out = open_engine_log(log_path)
        .map_err(|e| crate::i18n::fmt_t("лог: {}", &[e.to_string()]))?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    use std::os::windows::process::CommandExt;
    let rt = paths.runtime.to_string_lossy().to_string();
    let mut cmd = Command::new(&exe);
    cmd.args(["intercept", &rt])
        .env("PROSVET_TLS_PROFILE", preset.tls_profile)
        .env(
            "PROSVET_META_PROFILE_FILE",
            paths.data_dir.join("meta_profile.txt"),
        )
        .env("PROSVET_DATA", &paths.data_dir)
        .env("PROSVET_PARENT_PID", std::process::id().to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(out))
        .stderr(std::process::Stdio::from(err))
        .creation_flags(util::CREATE_NO_WINDOW);
    match preset.autottl {
        Some(a) => cmd.env("PROSVET_AUTOTTOL", a),
        None => cmd.env_remove("PROSVET_AUTOTTOL"),
    };
    match preset.fake_ttl {
        Some(t) => cmd.env("PROSVET_FAKE_TTL", t.to_string()),
        None => cmd.env_remove("PROSVET_FAKE_TTL"),
    };
    if group_profiles.trim().is_empty() {
        cmd.env_remove("PROSVET_GROUP_PROFILES");
    } else {
        cmd.env("PROSVET_GROUP_PROFILES", group_profiles);
    }
    match strategy_file {
        Some(f) if !f.trim().is_empty() => {
            cmd.env("PROSVET_NATIVE_STRATEGY", f);
        }
        _ => {
            cmd.env_remove("PROSVET_NATIVE_STRATEGY");
        }
    };
    if group_strategies.trim().is_empty() {
        cmd.env_remove("PROSVET_GROUP_STRATEGIES");
    } else {
        cmd.env("PROSVET_GROUP_STRATEGIES", group_strategies);
    }
    if allow_tunnel {
        cmd.env_remove("PROSVET_APEX_TUNNEL");
    } else {
        // Тестовые/автопилотные движки не должны читать запрос туннеля.
        cmd.env("PROSVET_APEX_TUNNEL", "0");
    }
    cmd.env_remove("PROSVET_APEX_TUNNEL_ALL");
    cmd.spawn()
        .map_err(|e| crate::i18n::fmt_t("native-режим: {}", &[e.to_string()]))
}

struct EngineCtl {
    child: Option<Child>,
    strategy: String,
    game_filter: bool,
    native: bool,
    native_preset: String,
    service_key: String,
    started: Option<Instant>,
    paused_apps: Vec<String>,
    log_path: PathBuf,
}

/// Лог движка дописывается между перезапусками (чтобы диагностика видела
/// и сессию со встроенным WARP после возврата в обычный режим). При росте
/// больше ~2 МБ старый лог удаляется.
fn open_engine_log(log_path: &Path) -> std::io::Result<File> {
    if let Some(parent) = log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(md) = std::fs::metadata(log_path) {
        if md.len() > 2_000_000 {
            let _ = std::fs::remove_file(log_path);
        }
    }
    OpenOptions::new().create(true).append(true).open(log_path)
}

fn service_key(m: &std::collections::BTreeMap<String, String>) -> String {
    m.iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{}={};", k, v))
        .collect()
}

fn log_tail(path: &Path, max_chars: usize) -> String {
    let Ok(mut f) = File::open(path) else {
        return String::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub((max_chars * 3) as u64);
    let _ = f.seek(SeekFrom::Start(start));
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    let s = String::from_utf8_lossy(&buf);
    // strip cygwin/ansi noise
    let clean: String = s
        .chars()
        .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
        .collect();
    // Берём ПОСЛЕДНИЕ max_chars символов (свежие строки), а не начало окна.
    let trimmed = clean.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        trimmed.to_string()
    } else {
        let skip = count - max_chars;
        trimmed.chars().skip(skip).collect()
    }
}

fn best_error_line(tail: &str) -> String {
    let lines: Vec<&str> = tail.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
    let picked = lines
        .iter()
        .rev()
        .find(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("error")
                || low.contains("failed")
                || low.contains("windivert")
                || low.contains("fatal")
                || low.contains("cannot")
                || low.contains("denied")
        })
        .or_else(|| lines.last());
    util::truncate_chars(picked.copied().unwrap_or(""), 170)
}

fn spawn_engine(
    paths: &Paths,
    strat: &Strategy,
    game_filter: bool,
    log_path: &Path,
    service_overrides: &std::collections::BTreeMap<String, String>,
) -> Result<Child, String> {
    let args = strategies::hybrid_args(paths, strat, service_overrides, game_filter)?;
    let mut cmd = strategies::winws2_command_args(paths, &args)?;
    let out = open_engine_log(log_path)
        .map_err(|e| crate::i18n::fmt_t("лог: {}", &[e.to_string()]))?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    use std::os::windows::process::CommandExt;
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(out))
        .stderr(std::process::Stdio::from(err))
        .creation_flags(util::CREATE_NO_WINDOW);
    cmd.spawn().map_err(|e| {
        crate::i18n::fmt_t("не удалось запустить winws2.exe: {}", &[e.to_string()])
    })
}

fn stop_child(ctl: &mut EngineCtl) {
    if let Some(mut ch) = ctl.child.take() {
        let _ = ch.kill();
        let _ = ch.wait();
    }
    ctl.started = None;
}

fn lock_cfg(cfg: &Arc<Mutex<Config>>) -> Config {
    cfg.lock().map(|g| g.clone()).unwrap_or_default()
}

/// Изменить конфиг в памяти и сохранить на диск под тем же мьютексом.
/// Раньше автопилот мутировал клон из `lock_cfg` и писал только файл —
/// память/UI/движок оставались со старыми настройками, а следующее
/// сохранение из UI затирало результат автопилота.
fn update_config<F: FnOnce(&mut Config) -> bool>(
    cfg: &Arc<Mutex<Config>>,
    data_dir: &Path,
    f: F,
) {
    let mut guard = match cfg.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    if f(&mut guard) {
        let _ = config::save(data_dir, &guard);
    }
}

/// Флаг отмены длительного автопилота (выход из трея/Stop/Shutdown не должны
/// ждать его завершения по 5-секундному таймауту, оставляя движок сиротой).
static AUTOPILOT_CANCEL: AtomicBool = AtomicBool::new(false);

fn autopilot_cancelled() -> bool {
    AUTOPILOT_CANCEL.load(Ordering::Relaxed)
}

/// Сон с проверкой отмены автопилота (шагами по 100 мс).
fn sleep_cancellable(ms: u64) -> bool {
    let mut left = ms;
    while left > 0 {
        if autopilot_cancelled() {
            return false;
        }
        let step = left.min(100);
        std::thread::sleep(Duration::from_millis(step));
        left -= step;
    }
    !autopilot_cancelled()
}

fn upd_snap<F: FnOnce(&mut Snapshot)>(snap: &Arc<Mutex<Snapshot>>, f: F) {
    if let Ok(mut s) = snap.lock() {
        f(&mut s);
    }
}

fn push_event(snap: &Arc<Mutex<Snapshot>>, kind: u8, title: &'static str, detail: &str) {
    push_event_raw(snap, kind, crate::i18n::t(title), detail);
}

fn push_event_raw(snap: &Arc<Mutex<Snapshot>>, kind: u8, title: &str, detail: &str) {
    upd_snap(snap, |s| {
        s.events.push_front(Event {
            kind,
            title: title.to_string(),
            detail: util::truncate_chars(detail, 140),
            time: util::now_hm(),
        });
        while s.events.len() > 14 {
            s.events.pop_back();
        }
    });
}

/// Авто-откат native → compat: сохраняем в конфиг `engine_mode = "compat"`,
/// чтобы UI и следующие запуски использовали рабочий движок, и пишем событие.
fn fallback_native_to_compat(
    paths: &Paths,
    cfg: &Arc<Mutex<Config>>,
    snap: &Arc<Mutex<Snapshot>>,
    reason: &str,
) {
    if let Ok(mut c) = cfg.lock() {
        c.engine_mode = "compat".into();
        let _ = config::save(&paths.data_dir, &c);
    }
    record_history(
        paths,
        snap,
        "native",
        "compat",
        &crate::i18n::fmt_t("авто-откат: {}", &[reason.to_string()]),
    );
    push_event(
        snap,
        3,
        "Native недоступен — переключено на compat",
        &format!(
            "{}: {}",
            reason,
            crate::i18n::t("обход продолжит работать на winws2.exe")
        ),
    );
}

fn do_start(
    ctl: &mut EngineCtl,
    paths: &Paths,
    cfg_arc: &Arc<Mutex<Config>>,
    snap: &Arc<Mutex<Snapshot>>,
    library: &[Strategy],
) {
    if ctl.child.is_some() {
        return;
    }
    upd_snap(snap, |s| s.paused_until = None);
    let cfg = lock_cfg(cfg_arc);
    let strat = library
        .iter()
        .find(|s| s.name == cfg.strategy)
        .or_else(|| library.first())
        .cloned();
    let Some(strat) = strat else {
        let msg = crate::i18n::t(
            "библиотека стратегий пуста — проверьте папку runtime/strategies",
        )
        .to_string();
        upd_snap(snap, |s| s.status = Status::Error { message: msg.clone() });
        push_event(snap, 3, "Не удалось включить обход", &msg);
        return;
    };
    // Старый сервис Flowseal (`sc create zapret`) держит свой winws2 — два движка
    // одновременно конфликтуют, поэтому останавливаем его перед запуском.
    if util::stop_legacy_zapret() {
        upd_snap(snap, |s| s.legacy_zapret = false);
        push_event(
            snap,
            3,
            "Служба zapret остановлена",
            crate::i18n::t("Старый сервис Flowseal остановлен, чтобы не конфликтовать с Просветом"),
        );
    }
    // осиротевшие winws2 от прошлых запусков/сбоев тоже убираем
    util::kill_winws2_processes();
    let mut native = cfg.engine_mode == "native";
    let preset = crate::planner::find_native_preset(&cfg.native_preset);
    let group_strat_env = native_group_strategies_env(library, &cfg);
    let mut spawned = if native {
        spawn_native(
            paths,
            &ctl.log_path,
            preset,
            "",
            Some(&strat.file),
            &group_strat_env,
            true,
        )
    } else {
        spawn_engine(
            paths,
            &strat,
            cfg.game_filter,
            &ctl.log_path,
            &cfg.service_strategies,
        )
    };
    // native не запустился (нет Prosvet-cli.exe и т.п.) — сразу откатываемся на compat
    if native && spawned.is_err() {
        let err = spawned.as_ref().err().cloned().unwrap_or_default();
        fallback_native_to_compat(paths, cfg_arc, snap, &err);
        native = false;
        spawned = spawn_engine(
            paths,
            &strat,
            cfg.game_filter,
            &ctl.log_path,
            &cfg.service_strategies,
        );
    }
    match spawned {
        Ok(child) => {
            let pid = child.id();
            ctl.child = Some(child);
            ctl.strategy = strat.name.clone();
            ctl.game_filter = cfg.game_filter;
            ctl.native = native;
            ctl.native_preset = preset.id.to_string();
            ctl.service_key = service_key(&cfg.service_strategies);
            ctl.started = Some(Instant::now());
            ctl.paused_apps.clear();
            let now = Instant::now();
            upd_snap(snap, |s| {
                s.status = Status::Running {
                    pid,
                    strategy: strat.name.clone(),
                };
                s.started_at = Some(now);
                s.strategy = strat.name.clone();
                s.runs += 1;
                s.native_stats = None;
            });
            push_event(
                snap,
                0,
                "Обход включён",
                &format!(
                    "{} · {} · {}",
                    if native {
                        format!("native ({})", crate::i18n::t(preset.label))
                    } else {
                        "compat".to_string()
                    },
                    strat.name,
                    strat.summary
                ),
            );
        }
        Err(e) => {
            upd_snap(snap, |s| s.status = Status::Error { message: e.clone() });
            push_event(snap, 3, "Не удалось включить обход", &e);
        }
    }
}

fn do_stop(ctl: &mut EngineCtl, snap: &Arc<Mutex<Snapshot>>, announce: bool) {
    stop_child(ctl);
    ctl.paused_apps.clear();
    let legacy = util::zapret_service_running();
    upd_snap(snap, |s| {
        s.status = Status::Stopped;
        s.started_at = None;
        s.legacy_zapret = legacy;
        s.native_stats = None;
    });
    if announce {
        push_event(
            snap,
            2,
            "Обход выключен",
            crate::i18n::t("Весь трафик снова идёт напрямую"),
        );
    }
}

fn tick_engine(
    ctl: &mut EngineCtl,
    paths: &Paths,
    cfg: &Arc<Mutex<Config>>,
    snap: &Arc<Mutex<Snapshot>>,
) {
    let exited = match ctl.child.as_mut() {
        Some(ch) => match ch.try_wait() {
            Ok(Some(st)) => Some(st),
            _ => None,
        },
        None => None,
    };
    if let Some(st) = exited {
        let code = st.code().map(|c| c.to_string()).unwrap_or_else(|| "?".into());
        let tail = log_tail(&ctl.log_path, 1500);
        let line = best_error_line(&tail);
        let was_native = ctl.native;
        ctl.child = None;
        ctl.started = None;
        ctl.paused_apps.clear();
        let msg = crate::i18n::fmt_t(
            "движок завершился (код {}): {}",
            &[
                code,
                if line.is_empty() {
                    crate::i18n::t("нет вывода").to_string()
                } else {
                    line
                },
            ],
        );
        if was_native {
            // авто-откат native → compat: продолжаем работу на winws2.exe
            fallback_native_to_compat(paths, cfg, snap, &msg);
            let library = snap.lock().map(|s| s.library.clone()).unwrap_or_default();
            do_start(ctl, paths, cfg, snap, &library);
            return;
        }
        upd_snap(snap, |s| {
            s.status = Status::Error { message: msg.clone() };
            s.started_at = None;
            s.native_stats = None;
        });
        push_event(snap, 3, "Движок остановился", &msg);
    }
}

/// Прямая проверка Telegram при IP-блокировке падает в TCP timeout, но
/// встроенный WS-прокси делает Telegram доступным: помечаем такой результат
/// как ok + `via_proxy`, чтобы проверка не писала ложную ошибку.
fn apply_tg_proxy_override(results: &mut [ProbeResult], running: bool) -> bool {
    let mut touched = false;
    if running {
        for r in results.iter_mut() {
            if r.host == "telegram.org" && !r.ok {
                r.ok = true;
                r.via_proxy = true;
                r.ms = 0;
                r.error.clear();
                touched = true;
            }
        }
    }
    touched
}

fn build_check_report(
    paths: &Paths,
    snap: &Snapshot,
    c: &Config,
    via_bypass: bool,
    mut results: Vec<ProbeResult>,
) -> CheckReport {
    use crate::i18n::{fmt_t, t};
    let mut checks: Vec<CheckItem> = Vec::new();
    let mut log: Vec<LogLine> = Vec::new();
    let t0 = util::now_hms();

    let rt = paths.runtime_ok();
    checks.push(CheckItem {
        ok: rt.is_ok(),
        warn: false,
        title: t("Файлы движка (winws2, WinDivert, cygwin)").into(),
        value: if rt.is_ok() {
            t("на месте").into()
        } else {
            t("отсутствуют").into()
        },
    });
    log.push(LogLine {
        time: t0.clone(),
        level: if rt.is_ok() { 1 } else { 3 },
        text: fmt_t(
            "файлы движка             {}",
            &[if rt.is_ok() {
                "ok".to_string()
            } else {
                t("отсутствуют").to_string()
            }],
        ),
    });
    if let Err(e) = &rt {
        log.push(LogLine {
            time: t0.clone(),
            level: 3,
            text: format!("                         {}", e),
        });
    }

    checks.push(CheckItem {
        ok: snap.elevated,
        warn: !snap.elevated,
        title: t("Права администратора").into(),
        value: if snap.elevated {
            t("есть").into()
        } else {
            t("нет — движок не запустится").into()
        },
    });
    log.push(LogLine {
        time: t0.clone(),
        level: if snap.elevated { 1 } else { 3 },
        text: fmt_t(
            "права администратора     {}",
            &[if snap.elevated {
                t("есть").to_string()
            } else {
                t("нет").to_string()
            }],
        ),
    });

    let (eng_ok, eng_val, eng_log) = match &snap.status {
        Status::Stopped => (
            true,
            t("выключен").to_string(),
            t("выключен").to_string(),
        ),
        Status::Running { pid, strategy } => (
            true,
            fmt_t(
                "запущен · pid {} · {}",
                &[format!("{}", pid), strategy.clone()],
            ),
            t("запущен").to_string(),
        ),
        Status::PausedByShield { .. } => (
            true,
            t("пауза из-за игры").to_string(),
            t("пауза из-за игры").to_string(),
        ),
        Status::Error { message } => (
            false,
            fmt_t("ошибка: {}", &[util::truncate_chars(message, 70)]),
            t("ошибка").to_string(),
        ),
    };
    checks.push(CheckItem {
        ok: eng_ok,
        warn: matches!(snap.status, Status::Stopped),
        title: t("Движок обхода").into(),
        value: eng_val,
    });
    log.push(LogLine {
        time: t0.clone(),
        level: if eng_ok { 1 } else { 3 },
        text: fmt_t("движок                   {}", &[eng_log]),
    });

    let s_ok = snap.library.iter().any(|s| s.name == c.strategy);
    checks.push(CheckItem {
        ok: s_ok,
        warn: !s_ok,
        title: t("Стратегия").into(),
        value: fmt_t(
            "{} · проверка {}",
            &[
                if c.strategy.is_empty() {
                    t("не выбрана").to_string()
                } else {
                    c.strategy.clone()
                },
                if via_bypass {
                    t("через обход").to_string()
                } else {
                    t("напрямую").to_string()
                },
            ],
        ),
    });
    log.push(LogLine {
        time: t0.clone(),
        level: 2,
        text: fmt_t("стратегия                {}", &[c.strategy.clone()]),
    });

    checks.push(CheckItem {
        ok: c.doh_enabled,
        warn: !c.doh_enabled,
        title: t("DNS через HTTPS (DoH)").into(),
        value: if c.doh_enabled {
            if c.doh_proxy {
                t("включён · локальный DoH-прокси 127.0.0.1 (фильтр Meta)").into()
            } else {
                t("включён · системный DNS → doh.sb / NextDNS").into()
            }
        } else {
            t("выключен — DNS-блокировки не обходятся").into()
        },
    });
    log.push(LogLine {
        time: t0.clone(),
        level: if c.doh_enabled { 1 } else { 0 },
        text: fmt_t(
            "DNS через HTTPS (DoH)    {}{}",
            &[
                if c.doh_enabled {
                    t("включён").to_string()
                } else {
                    t("выключен").to_string()
                },
                if c.doh_enabled && c.doh_proxy {
                    t(" · локальный прокси 127.0.0.1 (фильтр Meta)").to_string()
                } else {
                    String::new()
                },
            ],
        ),
    });

    let shield_on = c.shield_enabled;
    checks.push(CheckItem {
        ok: shield_on,
        warn: !shield_on,
        title: t("Щит совместимости").into(),
        value: if shield_on {
            fmt_t(
                "включён · {} приложений · запущено {}",
                &[
                    format!("{}", shield::protected_total(c)),
                    format!("{}", snap.shield_running.len()),
                ],
            )
        } else {
            t("выключен").into()
        },
    });
    log.push(LogLine {
        time: t0.clone(),
        level: if shield_on { 1 } else { 0 },
        text: fmt_t(
            "щит совместимости        {} · защищено приложений: {}",
            &[
                if shield_on {
                    t("включён").to_string()
                } else {
                    t("выключен").to_string()
                },
                format!("{}", shield::protected_total(c)),
            ],
        ),
    });
    log.push(LogLine {
        time: t0.clone(),
        level: if c.auto_pause { 1 } else { 0 },
        text: fmt_t(
            "автопауза в играх        {}",
            &[if c.auto_pause {
                t("включена").to_string()
            } else {
                t("выключена").to_string()
            }],
        ),
    });
    if !snap.shield_running.is_empty() {
        let names: Vec<String> = snap
            .shield_running
            .iter()
            .map(|h| h.title.clone())
            .collect();
        log.push(LogLine {
            time: t0.clone(),
            level: 1,
            text: fmt_t("защищённые процессы      {}", &[names.join(", ")]),
        });
    }

    let st = &snap.lists;
    checks.push(CheckItem {
        ok: st.conflicts == 0,
        warn: st.conflicts > 0,
        title: t("Списки доменов и IP").into(),
        value: fmt_t(
            "{} доменов · {} IP · конфликтов: {}",
            &[
                format!("{}", st.domains),
                format!("{}", st.ips),
                format!("{}", st.conflicts),
            ],
        ),
    });
    log.push(LogLine {
        time: t0.clone(),
        level: if st.conflicts == 0 { 1 } else { 0 },
        text: fmt_t(
            "списки                   {} доменов · {} IP · конфликтов {}",
            &[
                format!("{}", st.domains),
                format!("{}", st.ips),
                format!("{}", st.conflicts),
            ],
        ),
    });

    checks.push(CheckItem {
        ok: true,
        warn: c.game_filter,
        title: "Game Filter".into(),
        value: if c.game_filter {
            t("включён (порты 1024-65535)").into()
        } else {
            t("выключен").into()
        },
    });
    log.push(LogLine {
        time: t0.clone(),
        level: 1,
        text: fmt_t(
            "game filter              {}",
            &[if c.game_filter {
                t("включён").to_string()
            } else {
                t("выключен").to_string()
            }],
        ),
    });

    // Telegram при IP-блокировке не проходит прямую TLS-проверку (TCP timeout),
    // но работает через встроенный MTProto→WebSocket прокси: засчитываем его
    // как доступный и показываем «через встроенный прокси» вместо ошибки.
    let tg = snap.tg_proxy.clone();
    apply_tg_proxy_override(&mut results, tg.running);
    let tg_running = if tg.running {
        Some(fmt_t(
            "работает · 127.0.0.1:{}",
            &[format!("{}", tg.port)],
        ))
    } else {
        None
    };
    let tg_value = if let Some(v) = &tg_running {
        v.clone()
    } else if c.tg_proxy {
        match tg.error.as_ref() {
            Some(e) => fmt_t("ошибка: {}", &[util::truncate_chars(e, 50)]),
            None => t("запуск…").into(),
        }
    } else {
        t("выключен").into()
    };
    checks.push(CheckItem {
        ok: tg.running,
        warn: !tg.running && c.tg_proxy,
        title: t("Telegram-прокси (встроенный)").into(),
        value: tg_value,
    });
    log.push(LogLine {
        time: t0.clone(),
        level: if tg.running { 1 } else { 0 },
        text: fmt_t(
            "telegram proxy           {}",
            &[if let Some(v) = &tg_running {
                v.clone()
            } else if c.tg_proxy {
                t("запуск / ошибка").to_string()
            } else {
                t("выключен").to_string()
            }],
        ),
    });

    let mut ok_count = 0usize;
    for r in &results {
        if r.ok && r.via_proxy {
            ok_count += 1;
            log.push(LogLine {
                time: t0.clone(),
                level: 1,
                text: fmt_t(
                    "[ok] {} через встроенный прокси (127.0.0.1:{})",
                    &[format!("{:<22}", r.host), format!("{}", tg.port)],
                ),
            });
        } else if r.ok {
            ok_count += 1;
            log.push(LogLine {
                time: t0.clone(),
                level: 1,
                text: fmt_t(
                    "[ok] {} {} мс",
                    &[format!("{:<22}", r.host), format!("{}", r.ms)],
                ),
            });
        } else {
            log.push(LogLine {
                time: t0.clone(),
                level: 3,
                text: fmt_t(
                    "[!!] {} {}",
                    &[
                        format!("{:<22}", r.host),
                        util::truncate_chars(&r.error, 60),
                    ],
                ),
            });
        }
    }
    log.push(LogLine {
        time: util::now_hms(),
        level: 2,
        text: fmt_t(
            "Итог: {}/{} доступны · {}",
            &[
                format!("{}", ok_count),
                format!("{}", results.len()),
                if via_bypass {
                    t("проверка через обход").to_string()
                } else {
                    t("проверка напрямую (обход выключен)").to_string()
                },
            ],
        ),
    });

    CheckReport {
        when: chrono::Local::now().format("%d.%m.%Y, %H:%M:%S").to_string(),
        via_bypass,
        ok_count,
        results,
        checks,
        log,
    }
}

fn handle_shield(
    hits: Vec<ProtectedHit>,
    ctl: &mut EngineCtl,
    paths: &Paths,
    cfg: &Arc<Mutex<Config>>,
    snap: &Arc<Mutex<Snapshot>>,
    library: &[Strategy],
) {
    upd_snap(snap, |s| s.shield_running = hits.clone());
    let c = lock_cfg(cfg);
    let shield_active = c.shield_enabled && c.auto_pause;
    // лаунчеры в трее (Steam, Epic…) не повод останавливать обход — только игры
    let pause_hits: Vec<ProtectedHit> = hits.iter().filter(|h| h.pause).cloned().collect();

    if shield_active {
        if !pause_hits.is_empty() {
            let names: Vec<String> = pause_hits.iter().map(|h| h.title.clone()).collect();
            if ctl.child.is_some() {
                stop_child(ctl);
                ctl.paused_apps = names.clone();
                let strat = c.strategy.clone();
                upd_snap(snap, |s| {
                    s.status = Status::PausedByShield {
                        strategy: strat,
                        apps: names.clone(),
                    };
                    s.started_at = None;
                    s.pauses += 1;
                });
                push_event(
                    snap,
                    3,
                    "Пауза из-за игры",
                    &crate::i18n::fmt_t(
                        "{} — обход приостановлен, чтобы не мешать приложению",
                        &[names.join(", ")],
                    ),
                );
            } else if !ctl.paused_apps.is_empty() && ctl.paused_apps != names {
                ctl.paused_apps = names.clone();
                let strat = c.strategy.clone();
                upd_snap(snap, |s| {
                    s.status = Status::PausedByShield {
                        strategy: strat,
                        apps: names.clone(),
                    };
                });
            }
        } else if !ctl.paused_apps.is_empty() {
            ctl.paused_apps.clear();
            do_start(ctl, paths, cfg, snap, library);
            push_event(
                snap,
                0,
                "Обход возобновлён",
                &crate::i18n::fmt_t(
                    "Игра завершена · стратегия {}",
                    &[c.strategy.clone()],
                ),
            );
        }
    } else if !ctl.paused_apps.is_empty() {
        ctl.paused_apps.clear();
        do_start(ctl, paths, cfg, snap, library);
    }
}

fn probe_group(host: &str) -> &'static str {
    match host {
        "www.youtube.com" => "google",
        "discord.com" => "discord",
        "telegram.org" => "telegram",
        _ => "general",
    }
}

/// Автопилот «сервис × стратегия»: для каждой группы (google/discord/general)
/// ищем стратегию, которая проходит БОЛЬШЕ целей этой группы, чем глобальный
/// лидер. Возвращает только реальные улучшения (иначе группа остаётся на основной).
pub fn choose_service_overrides(
    rows: &[TestRow],
    global_best: Option<&str>,
) -> std::collections::BTreeMap<String, String> {
    choose_service_overrides_for(rows, global_best, &["google", "discord", "general"])
}

/// То же с произвольным списком групп (native-матрица: + telegram).
pub fn choose_service_overrides_for(
    rows: &[TestRow],
    global_best: Option<&str>,
    groups: &[&str],
) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    let Some(best) = global_best else {
        return out;
    };
    let group_stat = |row: &TestRow, g: &str| -> Option<(usize, usize, u64)> {
        row.groups
            .iter()
            .find(|(gg, _, _, _)| gg == g)
            .map(|(_, ok, total, ms)| (*ok, *total, *ms))
    };
    let Some(best_row) = rows.iter().find(|r| r.strategy == best && r.note.is_empty()) else {
        return out;
    };
    for g in groups {
        let Some((bok, _btot, _bms)) = group_stat(best_row, g) else {
            continue;
        };
        let mut cand: Option<(&TestRow, usize, u64)> = None;
        for r in rows.iter() {
            if r.strategy == best || !r.note.is_empty() {
                continue;
            }
            let Some((ok, _total, ms)) = group_stat(r, g) else {
                continue;
            };
            if ok == 0 || ok <= bok {
                continue;
            }
            let better = match &cand {
                None => true,
                Some((_, cok, cms)) => ok > *cok || (ok == *cok && ms < *cms),
            };
            if better {
                cand = Some((r, ok, ms));
            }
        }
        if let Some((r, _, _)) = cand {
            out.insert(g.to_string(), r.strategy.clone());
        }
    }
    out
}

/// Один прогон health-probe (6 core-целей): (ok, total, avg_ms, failed names).
fn probe_health_now(use_doh: bool) -> (usize, usize, u64, Vec<String>) {
    let res = probe::probe_health(2500, use_doh);
    let ok = res.iter().filter(|r| r.ok).count();
    let total = res.len();
    let oks: Vec<u64> = res.iter().filter(|r| r.ok).map(|r| r.ms).collect();
    let avg = if oks.is_empty() {
        0
    } else {
        oks.iter().sum::<u64>() / oks.len() as u64
    };
    let failed: Vec<String> = res.iter().filter(|r| !r.ok).map(|r| r.name.clone()).collect();
    (ok, total, avg, failed)
}

/// Строка результата теста стратегии/профиля по списку целей автопилота.
fn make_test_row(name: &str, res: &[ProbeResult]) -> TestRow {
    let ok = res.iter().filter(|r| r.ok).count();
    let oks: Vec<u64> = res.iter().filter(|r| r.ok).map(|r| r.ms).collect();
    let avg = if oks.is_empty() {
        0
    } else {
        oks.iter().sum::<u64>() / oks.len() as u64
    };
    let mut gstats: std::collections::BTreeMap<String, (usize, usize, u64)> =
        std::collections::BTreeMap::new();
    for r in res {
        let e = gstats.entry(probe_group(&r.host).to_string()).or_default();
        e.1 += 1;
        if r.ok {
            e.0 += 1;
            e.2 += r.ms;
        }
    }
    let groups: Vec<(String, usize, usize, u64)> = gstats
        .into_iter()
        .map(|(g, (o, t, ms))| (g, o, t, ms))
        .collect();
    TestRow {
        strategy: name.to_string(),
        ok,
        total: res.len(),
        avg_ms: avg,
        score: ok as i64 * 1000 - avg as i64,
        note: String::new(),
        groups,
    }
}

/// Лучшая строка: приоритет — >= 4 успешных целей, иначе хотя бы одна.
fn pick_best(rows: &[TestRow]) -> Option<String> {
    rows.iter()
        .filter(|r| r.ok >= 4)
        .max_by_key(|r| r.score)
        .map(|r| r.strategy.clone())
        .or_else(|| {
            rows.iter()
                .filter(|r| r.ok > 0)
                .max_by_key(|r| r.score)
                .map(|r| r.strategy.clone())
        })
}

fn run_autopilot(
    ctl: &mut EngineCtl,
    paths: &Paths,
    cfg: &Arc<Mutex<Config>>,
    snap: &Arc<Mutex<Snapshot>>,
    library: &[Strategy],
) {
    let c0 = lock_cfg(cfg);
    let elevated = snap.lock().map(|s| s.elevated).unwrap_or(false);
    if !elevated {
        push_event(
            snap,
            3,
            "Автопилот недоступен",
            crate::i18n::t("Нужны права администратора — перезапустите приложение от имени администратора"),
        );
        return;
    }
    // В native-режиме автопилот перебирает native-пресеты (TLS-профиль + TTL/autottl),
    // а не compat-стратегии.
    if c0.engine_mode == "native" {
        run_native_autopilot(ctl, paths, cfg, snap, &c0, library);
        return;
    }
    if library.is_empty() {
        push_event(snap, 3, "Автопилот", crate::i18n::t("Библиотека стратегий пуста"));
        return;
    }
    let was_on = ctl.child.is_some() || !ctl.paused_apps.is_empty();
    stop_child(ctl);
    ctl.paused_apps.clear();
    // чтобы тесты не искажались чужим запущенным winws2
    if util::stop_legacy_zapret() {
        upd_snap(snap, |s| s.legacy_zapret = false);
        push_event(
            snap,
            3,
            "Служба zapret остановлена",
            crate::i18n::t("Старый сервис Flowseal остановлен на время тестирования стратегий"),
        );
    }
    util::kill_winws2_processes();
    upd_snap(snap, |s| {
        s.busy = Some(crate::i18n::t("Автопилот: подготовка…").into());
        s.test = Some(TestReport::default());
        s.test_progress = Some((0, library.len(), String::new()));
    });

    if autopilot_cancelled() {
        upd_snap(snap, |s| s.busy = None);
        return;
    }
    let total = library.len();
    let mut rows: Vec<TestRow> = Vec::new();
    for (i, strat) in library.iter().enumerate() {
        if autopilot_cancelled() {
            break;
        }
        upd_snap(snap, |s| {
            s.test_progress = Some((i + 1, total, strat.name.clone()));
            s.busy = Some(crate::i18n::fmt_t(
                "Автопилот: {}/{} · {}",
                &[format!("{}", i + 1), format!("{}", total), strat.name.clone()],
            ));
        });
        let row = match spawn_engine(
            paths,
            strat,
            c0.game_filter,
            &ctl.log_path,
            &std::collections::BTreeMap::new(),
        ) {
            Ok(mut child) => {
                if !sleep_cancellable(550) {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                let exited = child.try_wait().ok().flatten().is_some();
                let row = if exited {
                    let tail = log_tail(&ctl.log_path, 1200);
                    TestRow {
                        strategy: strat.name.clone(),
                        ok: 0,
                        total: crate::probe::AUTOPILOT_TARGETS.len(),
                        avg_ms: 0,
                        score: -100_000,
                        note: crate::i18n::fmt_t("движок не запустился: {}", &[best_error_line(&tail)]),
                        groups: Vec::new(),
                    }
                } else {
                    let res = probe::probe_autopilot_ex(1400, c0.doh_enabled);
                    make_test_row(&strat.name, &res)
                };
                let _ = child.kill();
                let _ = child.wait();
                row
            }
            Err(e) => TestRow {
                strategy: strat.name.clone(),
                ok: 0,
                total: crate::probe::AUTOPILOT_TARGETS.len(),
                avg_ms: 0,
                score: -100_000,
                note: e,
                groups: Vec::new(),
            },
        };
        rows.push(row);
        upd_snap(snap, |s| {
            s.test = Some(TestReport {
                rows: rows.clone(),
                best: None,
                done: false,
            });
        });
    }
    if autopilot_cancelled() {
        upd_snap(snap, |s| {
            s.busy = None;
            s.test_progress = None;
        });
        return;
    }

    let best = pick_best(&rows);

    // Автопилот «сервис × стратегия»: группы, где другая стратегия проходит
    // больше целей, чем глобальный лидер, получают собственный профиль.
    let overrides = choose_service_overrides(&rows, best.as_deref());
    let old_strategy = lock_cfg(cfg).strategy.clone();
    if let Some(b) = &best {
        let b2 = b.clone();
        update_config(cfg, &paths.data_dir, |c| {
            if !c.autopilot {
                return false;
            }
            c.strategy = b2;
            for g in ["google", "discord", "general"] {
                c.service_strategies.remove(g);
            }
            for (g, s) in &overrides {
                c.service_strategies.insert(g.clone(), s.clone());
            }
            true
        });
    }
    if let Some(b) = &best {
        if *b != old_strategy {
            let detail = rows
                .iter()
                .find(|r| &r.strategy == b)
                .map(|r| {
                    crate::i18n::fmt_t(
                        "{}/{} целей · {} мс",
                        &[
                            format!("{}", r.ok),
                            format!("{}", r.total),
                            format!("{}", r.avg_ms),
                        ],
                    )
                })
                .unwrap_or_default();
            record_history(
                paths,
                snap,
                &old_strategy,
                b,
                &crate::i18n::fmt_t("автопилот: {}", &[detail.clone()]),
            );
        }
    }
    upd_snap(snap, |s| {
        s.test_progress = None;
        s.busy = None;
        if let Some(t) = s.test.as_mut() {
            t.done = true;
            t.best = best.clone();
            t.rows = rows.clone();
        }
        if let Some(b) = &best {
            s.strategy = b.clone();
        }
    });
    match &best {
        Some(b) => {
            let detail = rows
                .iter()
                .find(|r| &r.strategy == b)
                .map(|r| {
                    crate::i18n::fmt_t(
                        "{} · {}/{} целей · {} мс",
                        &[
                            b.clone(),
                            format!("{}", r.ok),
                            format!("{}", r.total),
                            format!("{}", r.avg_ms),
                        ],
                    )
                })
                .unwrap_or_else(|| b.clone());
            push_event(snap, 0, "Автопилот выбрал стратегию", &detail);
            if !overrides.is_empty() {
                let ovs: Vec<String> = overrides
                    .iter()
                    .map(|(g, s)| format!("{}={}", g, s))
                    .collect();
                push_event(
                    snap,
                    0,
                    "Автопилот: профили по сервисам",
                    &ovs.join(" · "),
                );
            }
        }
        None => push_event(
            snap,
            3,
            "Автопилот не нашёл рабочую стратегию",
            crate::i18n::t("Проверьте права администратора, списки и доступность сети"),
        ),
    }

    let c = lock_cfg(cfg);
    if was_on {
        let hits = snap
            .lock()
            .map(|s| s.shield_running.clone())
            .unwrap_or_default();
        let pause_hits: Vec<ProtectedHit> = hits.into_iter().filter(|h| h.pause).collect();
        if c.shield_enabled && c.auto_pause && !pause_hits.is_empty() {
            let apps: Vec<String> = pause_hits.iter().map(|h| h.title.clone()).collect();
            ctl.paused_apps = apps.clone();
            let strat = c.strategy.clone();
            upd_snap(snap, |s| {
                s.status = Status::PausedByShield {
                    strategy: strat,
                    apps,
                };
                s.started_at = None;
            });
        } else {
            do_start(ctl, paths, cfg, snap, library);
        }
    } else {
        upd_snap(snap, |s| {
            if matches!(s.status, Status::Error { .. }) {
                s.status = Status::Stopped;
            }
        });
    }
}

/// Прогон compat-стратегий (winws2) для fallback из native-автопилота.
fn probe_compat_library(
    ctl: &mut EngineCtl,
    paths: &Paths,
    snap: &Arc<Mutex<Snapshot>>,
    library: &[Strategy],
    c0: &Config,
    label: &str,
) -> Vec<TestRow> {
    let total = library.len();
    let mut rows: Vec<TestRow> = Vec::new();
    for (i, strat) in library.iter().enumerate() {
        upd_snap(snap, |s| {
            s.test_progress = Some((i + 1, total, strat.name.clone()));
            s.busy = Some(format!("{}: {}/{} · {}", label, i + 1, total, strat.name));
        });
        let row = match spawn_engine(
            paths,
            strat,
            c0.game_filter,
            &ctl.log_path,
            &std::collections::BTreeMap::new(),
        ) {
            Ok(mut child) => {
                if !sleep_cancellable(550) {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                let exited = child.try_wait().ok().flatten().is_some();
                let row = if exited {
                    let tail = log_tail(&ctl.log_path, 1200);
                    TestRow {
                        strategy: strat.name.clone(),
                        ok: 0,
                        total: crate::probe::AUTOPILOT_TARGETS.len(),
                        avg_ms: 0,
                        score: -100_000,
                        note: crate::i18n::fmt_t("движок не запустился: {}", &[best_error_line(&tail)]),
                        groups: Vec::new(),
                    }
                } else {
                    let res = probe::probe_autopilot_ex(1400, c0.doh_enabled);
                    make_test_row(&strat.name, &res)
                };
                let _ = child.kill();
                let _ = child.wait();
                row
            }
            Err(e) => TestRow {
                strategy: strat.name.clone(),
                ok: 0,
                total: crate::probe::AUTOPILOT_TARGETS.len(),
                avg_ms: 0,
                score: -100_000,
                note: e,
                groups: Vec::new(),
            },
        };
        rows.push(row);
        upd_snap(snap, |s| {
            s.test = Some(TestReport {
                rows: rows.clone(),
                best: None,
                done: false,
            });
        });
    }
    rows
}

/// Автопилот native-режима: перебирает Flowseal-стратегии (`library`) в
/// native-движке (разобранные `native_strategy`), прогоняя реальный intercept +
/// probe. Если лучший native-результат слабый (<4/5 целей) — прогоняет compat-
/// стратегии (winws2); если compat лучше, переключает `engine_mode` на compat.
fn run_native_autopilot(
    ctl: &mut EngineCtl,
    paths: &Paths,
    cfg: &Arc<Mutex<Config>>,
    snap: &Arc<Mutex<Snapshot>>,
    c0: &Config,
    library: &[Strategy],
) {
    if library.is_empty() {
        push_event(snap, 3, "Автопилот", crate::i18n::t("Библиотека стратегий пуста"));
        return;
    }
    let was_on = ctl.child.is_some() || !ctl.paused_apps.is_empty();
    stop_child(ctl);
    ctl.paused_apps.clear();
    if util::stop_legacy_zapret() {
        upd_snap(snap, |s| s.legacy_zapret = false);
        push_event(
            snap,
            3,
            "Служба zapret остановлена",
            crate::i18n::t("Старый сервис Flowseal остановлен на время тестирования профилей"),
        );
    }
    util::kill_winws2_processes();
    let preset = crate::planner::find_native_preset(&c0.native_preset);
    let total = library.len();
    upd_snap(snap, |s| {
        s.busy = Some(crate::i18n::t("Автопилот native: подготовка…").into());
        s.test = Some(TestReport::default());
        s.test_progress = Some((0, total, String::new()));
        s.native_stats = None;
    });

    if autopilot_cancelled() {
        upd_snap(snap, |s| s.busy = None);
        return;
    }
    let mut rows: Vec<TestRow> = Vec::new();
    for (i, strat) in library.iter().enumerate() {
        if autopilot_cancelled() {
            break;
        }
        upd_snap(snap, |s| {
            s.test_progress = Some((i + 1, total, strat.name.clone()));
            s.busy = Some(crate::i18n::fmt_t(
                "Автопилот native: {}/{} · {}",
                &[format!("{}", i + 1), format!("{}", total), strat.name.clone()],
            ));
        });
        let row = match spawn_native(
            paths,
            &ctl.log_path,
            preset,
            "",
            Some(&strat.file),
            "",
            false,
        ) {
            Ok(mut child) => {
                if !sleep_cancellable(800) {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                let exited = child.try_wait().ok().flatten().is_some();
                let row = if exited {
                    let tail = log_tail(&ctl.log_path, 1200);
                    TestRow {
                        strategy: strat.name.clone(),
                        ok: 0,
                        total: crate::probe::AUTOPILOT_TARGETS.len(),
                        avg_ms: 0,
                        score: -100_000,
                        note: crate::i18n::fmt_t("движок не запустился: {}", &[best_error_line(&tail)]),
                        groups: Vec::new(),
                    }
                } else {
                    let res = probe::probe_autopilot_ex(1400, c0.doh_enabled);
                    make_test_row(&strat.name, &res)
                };
                let _ = child.kill();
                let _ = child.wait();
                row
            }
            Err(e) => TestRow {
                strategy: strat.name.clone(),
                ok: 0,
                total: crate::probe::AUTOPILOT_TARGETS.len(),
                avg_ms: 0,
                score: -100_000,
                note: e,
                groups: Vec::new(),
            },
        };
        rows.push(row);
        upd_snap(snap, |s| {
            s.test = Some(TestReport {
                rows: rows.clone(),
                best: None,
                done: false,
            });
        });
    }
    if autopilot_cancelled() {
        upd_snap(snap, |s| {
            s.busy = None;
            s.test_progress = None;
        });
        return;
    }

    let native_best = pick_best(&rows);
    let native_best_ok = native_best
        .as_deref()
        .and_then(|b| rows.iter().find(|r| r.strategy == b))
        .map(|r| r.ok)
        .unwrap_or(0);

    // Пункт 1: если native-стратегии дали слабый результат (<4/5 целей),
    // прогоняем compat-стратегии (winws2); если compat лучше — переключаемся.
    let mut switched_to_compat = false;
    let mut final_rows = rows.clone();
    let mut final_best = native_best.clone();
    if native_best_ok < 4 && !library.is_empty() {
        push_event(
            snap,
            3,
            "Native-стратегии слабы — пробую compat",
            &crate::i18n::fmt_t(
                "Лучший native-результат: {}/5 — запускаю compat-автопилот",
                &[native_best_ok.to_string()],
            ),
        );
        let compat_rows = probe_compat_library(
            ctl,
            paths,
            snap,
            library,
            c0,
            crate::i18n::t("Compat-автопилот (fallback)"),
        );
        let compat_best = pick_best(&compat_rows);
        let compat_ok = compat_best
            .as_deref()
            .and_then(|b| compat_rows.iter().find(|r| r.strategy == b))
            .map(|r| r.ok)
            .unwrap_or(0);
        if compat_ok > native_best_ok {
            switched_to_compat = true;
            final_rows = compat_rows;
            final_best = compat_best;
        }
    }
    let ov_groups: &[&str] = if switched_to_compat {
        &["google", "discord", "general"]
    } else {
        // telegram не входит в цели автопилота (работает через встроенный
        // прокси), поэтому его ручной профиль автопилот не трогает
        &["google", "discord", "general"]
    };
    let overrides = choose_service_overrides_for(&final_rows, final_best.as_deref(), ov_groups);
    let old_cfg = lock_cfg(cfg);
    if let Some(b) = &final_best {
        let b2 = b.clone();
        update_config(cfg, &paths.data_dir, |c| {
            if !c.autopilot {
                return false;
            }
            c.strategy = b2;
            if switched_to_compat {
                c.engine_mode = "compat".into();
            }
            for g in ov_groups {
                c.service_strategies.remove(*g);
            }
            for (g, s) in &overrides {
                c.service_strategies.insert(g.clone(), s.clone());
            }
            true
        });
    }
    if let Some(b) = &final_best {
        let detail = final_rows
            .iter()
            .find(|r| &r.strategy == b)
            .map(|r| {
                crate::i18n::fmt_t(
                    "{}/{} целей · {} мс",
                    &[
                        format!("{}", r.ok),
                        format!("{}", r.total),
                        format!("{}", r.avg_ms),
                    ],
                )
            })
            .unwrap_or_default();
        if switched_to_compat {
            push_event(
                snap,
                0,
                "Native не дал результата — переключено на compat",
                &format!("{} · {}", b, detail),
            );
            record_history(
                paths,
                snap,
                "native",
                &format!("compat: {}", b),
                &crate::i18n::fmt_t("native fallback: {}", &[detail.clone()]),
            );
        } else if *b != old_cfg.strategy {
            record_history(
                paths,
                snap,
                &old_cfg.strategy,
                b,
                &crate::i18n::fmt_t("автопилот native: {}", &[detail.clone()]),
            );
        }
    }
    upd_snap(snap, |s| {
        s.test_progress = None;
        s.busy = None;
        if let Some(b) = &final_best {
            s.strategy = b.clone();
        }
        if let Some(t) = s.test.as_mut() {
            t.done = true;
            t.best = final_best.clone();
            t.rows = final_rows.clone();
        }
    });
    match &final_best {
        Some(b) => {
            let detail = final_rows
                .iter()
                .find(|r| &r.strategy == b)
                .map(|r| {
                    crate::i18n::fmt_t(
                        "{} · {}/{} целей · {} мс",
                        &[
                            b.clone(),
                            format!("{}", r.ok),
                            format!("{}", r.total),
                            format!("{}", r.avg_ms),
                        ],
                    )
                })
                .unwrap_or_else(|| b.clone());
            if switched_to_compat {
                push_event(snap, 0, "Автопилот compat выбрал стратегию", &detail);
            } else {
                push_event(snap, 0, "Автопилот native выбрал стратегию", &detail);
            }
            if !overrides.is_empty() {
                let ovs: Vec<String> = overrides
                    .iter()
                    .map(|(g, s)| format!("{}={}", g, s))
                    .collect();
                push_event(snap, 0, "Автопилот: профили по сервисам", &ovs.join(" · "));
            }
        }
        None => push_event(
            snap,
            3,
            "Автопилот native не нашёл рабочий профиль",
            crate::i18n::t("Проверьте права администратора, WinDivert и доступность сети"),
        ),
    }

    let c = lock_cfg(cfg);
    if was_on {
        let hits = snap
            .lock()
            .map(|s| s.shield_running.clone())
            .unwrap_or_default();
        let pause_hits: Vec<ProtectedHit> = hits.into_iter().filter(|h| h.pause).collect();
        if c.shield_enabled && c.auto_pause && !pause_hits.is_empty() {
            let apps: Vec<String> = pause_hits.iter().map(|h| h.title.clone()).collect();
            ctl.paused_apps = apps.clone();
            let strat = c.strategy.clone();
            upd_snap(snap, |s| {
                s.status = Status::PausedByShield { strategy: strat, apps };
                s.started_at = None;
            });
        } else {
            let library = snap.lock().map(|s| s.library.clone()).unwrap_or_default();
            do_start(ctl, paths, cfg, snap, &library);
        }
    } else {
        upd_snap(snap, |s| {
            if matches!(s.status, Status::Error { .. }) {
                s.status = Status::Stopped;
            }
        });
    }
}

fn controller_loop(
    paths: Paths,
    cfg: Arc<Mutex<Config>>,
    snap: Arc<Mutex<Snapshot>>,
    rx: Receiver<Cmd>,
    tx: Sender<Cmd>,
    shutdown_done: Arc<AtomicBool>,
) {
    let log_path = paths.logs().join("engine.log");
    let mut ctl = EngineCtl {
        child: None,
        strategy: String::new(),
        game_filter: false,
        native: false,
        native_preset: String::new(),
        service_key: String::new(),
        started: None,
        paused_apps: Vec::new(),
        log_path,
    };

    let health_secs: u64 = std::env::var("PROSVET_HEALTH_SEC")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|v: &u64| *v >= 5)
        .unwrap_or(600);
    let switch_cooldown_secs: u64 = std::env::var("PROSVET_SWITCH_COOLDOWN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1800);
    let mut last_health = Instant::now();
    let mut health_busy = false;
    let mut health_recheck_busy = false;
    let mut last_auto_switch: Option<Instant> = None;
    let mut last_stats_poll = Instant::now();
    let mut auto_init_checked = false;
    let mut last_tick = Instant::now();
    let mut last_net_fp = util::net_fingerprint();
    let mut last_net_check = Instant::now();
    let mut force_health = false;
    let mut resume_at: Option<Instant> = None;
    let mut tg = crate::tg_proxy::TgProxy::new();
    let mut last_tg = crate::tg_proxy::Info::default();

    'outer: loop {
        tick_engine(&mut ctl, &paths, &cfg, &snap);

        // Встроенный Telegram-прокси (tg-ws-proxy-rs): применяет изменения
        // конфига, перезапускается после смены сети и публикует статус.
        tg.tick(&paths, &cfg, &snap);
        let cur_tg = snap
            .lock()
            .map(|s| s.tg_proxy.clone())
            .unwrap_or_default();
        if cur_tg.running != last_tg.running || cur_tg.port != last_tg.port {
            upd_snap(&snap, |s| {
                s.tg_check_busy = false;
                s.tg_check = None;
            });
        }
        if cur_tg.running && !last_tg.running {
            let detail = crate::i18n::fmt_t(
                "127.0.0.1:{} · в Telegram нажмите «Подключить Telegram»",
                &[format!("{}", cur_tg.port)],
            );
            push_event(&snap, 0, "Telegram-прокси запущен", &detail);
        }
        if let Some(err) = cur_tg.error.as_ref() {
            if cur_tg.error != last_tg.error {
                push_event(&snap, 3, "Telegram-прокси не запустился", err);
            }
        }
        last_tg = cur_tg;

        // Живая статистика native-движка из engine.log (строки `progress:`).
        if ctl.child.is_some() && ctl.native {
            if last_stats_poll.elapsed() >= Duration::from_millis(700) {
                last_stats_poll = Instant::now();
                let tail = log_tail(&ctl.log_path, 6000);
                let ns = parse_native_tail(&tail);
                upd_snap(&snap, |s| {
                    if s.native_stats != ns {
                        s.native_stats = ns;
                    }
                });
            }
        } else if snap.lock().map(|s| s.native_stats.is_some()).unwrap_or(false) {
            upd_snap(&snap, |s| s.native_stats = None);
        }

        // Выход из сна/гибернации (большой разрыв между тиками) и смена сети:
        // форсируем health-check, чтобы вовремя перезапустить/переключить движок.
        let now_tick = Instant::now();
        let loop_gap = now_tick.duration_since(last_tick);
        last_tick = now_tick;
        if loop_gap >= Duration::from_secs(15) {
            force_health = true;
            last_health = Instant::now() - Duration::from_secs(health_secs);
            last_net_fp = util::net_fingerprint();
            last_net_check = Instant::now();
            tg.force_restart();
            push_event(
                &snap,
                1,
                "Выход из сна",
                crate::i18n::t("Проверяю доступность сервисов после пробуждения"),
            );
        } else if last_net_check.elapsed() >= Duration::from_secs(2) {
            last_net_check = Instant::now();
            let fp = util::net_fingerprint();
            if fp != 0 && last_net_fp != 0 && fp != last_net_fp {
                last_net_fp = fp;
                force_health = true;
                tg.force_restart();
                push_event(
                    &snap,
                    1,
                    "Сеть изменилась",
                    crate::i18n::t("Обнаружена смена сети — проверяю доступность сервисов"),
                );
            } else if last_net_fp == 0 {
                last_net_fp = fp;
            }
        }

        // «Пауза на 1 час»: по истечении срока вернуть обход
        if let Some(t) = resume_at {
            if Instant::now() >= t {
                resume_at = None;
                upd_snap(&snap, |s| s.paused_until = None);
                if ctl.child.is_none() && ctl.paused_apps.is_empty() {
                    let c = lock_cfg(&cfg);
                    let library = snap.lock().map(|s| s.library.clone()).unwrap_or_default();
                    let pause_hit = snap
                        .lock()
                        .map(|s| s.shield_running.iter().any(|h| h.pause))
                        .unwrap_or(false);
                    if c.shield_enabled && c.auto_pause && pause_hit {
                        let apps: Vec<String> = snap
                            .lock()
                            .map(|s| {
                                s.shield_running
                                    .iter()
                                    .filter(|h| h.pause)
                                    .map(|h| h.title.clone())
                                    .collect()
                            })
                            .unwrap_or_default();
                        ctl.paused_apps = apps.clone();
                        let strat = c.strategy.clone();
                        upd_snap(&snap, |s| {
                            s.status = Status::PausedByShield {
                                strategy: strat,
                                apps,
                            };
                        });
                    } else {
                        do_start(&mut ctl, &paths, &cfg, &snap, &library);
                        push_event(&snap, 0, "Пауза окончена", crate::i18n::t("Обход снова включён"));
                    }
                }
            }
        }

        // Health-check: периодическая проверка доступности через обход (и
        // принудительная после сна/смены сети). auto_switch решает, запускать ли
        // автопилот при подтверждённой деградации.
        if !health_busy {
            let c = lock_cfg(&cfg);
            let since_start = ctl.started.map(|t| t.elapsed()).unwrap_or_default();
            let due = force_health
                || (since_start >= Duration::from_secs(health_secs)
                    && last_health.elapsed() >= Duration::from_secs(health_secs));
            if ctl.child.is_some() && due {
                let busy = snap.lock().map(|s| s.busy.is_some()).unwrap_or(false);
                if !busy && !health_recheck_busy {
                    health_busy = true;
                    force_health = false;
                    last_health = Instant::now();
                    let tx2 = tx.clone();
                    let use_doh = c.doh_enabled;
                    std::thread::spawn(move || {
                        let (ok, total, avg_ms, failed) = probe_health_now(use_doh);
                        let _ = tx2.send(Cmd::HealthDone {
                            ok,
                            total,
                            avg_ms,
                            failed,
                            manual: false,
                        });
                    });
                }
            }
        }

        // Первый запуск после получения прав администратора: один раз
        // автоматически подбираем стратегию (если автопилот включён).
        if !auto_init_checked {
            let c = lock_cfg(&cfg);
            let elevated = snap.lock().map(|s| s.elevated).unwrap_or(false);
            if elevated {
                if c.autopilot && !c.autopilot_initialized {
                    auto_init_checked = true;
                    let mut c2 = lock_cfg(&cfg);
                    c2.autopilot_initialized = true;
                    let _ = config::save(&paths.data_dir, &c2);
                    if let Ok(mut cc) = cfg.lock() {
                        cc.autopilot_initialized = true;
                    }
                    let busy = snap.lock().map(|s| s.busy.is_some()).unwrap_or(false);
                    if !busy && !health_busy && !health_recheck_busy {
                        push_event(
                            &snap,
                            1,
                            "Первый запуск: подбор стратегии",
                            crate::i18n::t("Автопилот подбирает лучшую стратегию под вашу сеть…"),
                        );
                        let lib = snap.lock().map(|s| s.library.clone()).unwrap_or_default();
                        run_autopilot(&mut ctl, &paths, &cfg, &snap, &lib);
                        last_health = Instant::now();
                    }
                } else {
                    auto_init_checked = true;
                }
            }
        }

        let mut got: Option<Cmd> = None;
        match rx.recv_timeout(Duration::from_millis(120)) {
            Ok(c) => got = Some(c),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        while let Some(cmd) = got.take().or_else(|| rx.try_recv().ok()) {
            let library = snap.lock().map(|s| s.library.clone()).unwrap_or_default();
            match cmd {
                Cmd::Start => {
                    resume_at = None;
                    upd_snap(&snap, |s| s.paused_until = None);
                    let c = lock_cfg(&cfg);
                    if ctl.child.is_some() || !ctl.paused_apps.is_empty() {
                        // already active
                    } else if c.shield_enabled
                        && c.auto_pause
                        && snap
                            .lock()
                            .map(|s| s.shield_running.iter().any(|h| h.pause))
                            .unwrap_or(false)
                    {
                        let apps: Vec<String> = snap
                            .lock()
                            .map(|s| {
                                s.shield_running
                                    .iter()
                                    .filter(|h| h.pause)
                                    .map(|h| h.title.clone())
                                    .collect()
                            })
                            .unwrap_or_default();
                        ctl.paused_apps = apps.clone();
                        let strat = c.strategy.clone();
                        upd_snap(&snap, |s| {
                            s.status = Status::PausedByShield {
                                strategy: strat,
                                apps,
                            };
                        });
                    } else {
                        ctl.paused_apps.clear();
                        do_start(&mut ctl, &paths, &cfg, &snap, &library);
                    }
                }
                Cmd::Stop => {
                    resume_at = None;
                    upd_snap(&snap, |s| s.paused_until = None);
                    do_stop(&mut ctl, &snap, true);
                }
                Cmd::PauseHour => {
                    // Пауза имеет смысл только для работающего обхода: иначе
                    // через час таймер сам включит обход, который был выключен.
                    if ctl.child.is_some() {
                        do_stop(&mut ctl, &snap, false);
                        ctl.paused_apps.clear();
                        let until = Instant::now() + Duration::from_secs(3600);
                        resume_at = Some(until);
                        upd_snap(&snap, |s| s.paused_until = Some(until));
                        push_event(
                            &snap,
                            2,
                            "Пауза на 1 час",
                            crate::i18n::t("Обход выключен; автоматически включится через час (или кнопкой питания / Ctrl+Alt+P)"),
                        );
                    }
                }
                Cmd::ConfigChanged => {
                    let c = lock_cfg(&cfg);
                    upd_snap(&snap, |s| s.strategy = c.strategy.clone());
                    if ctl.child.is_some()
                        && (ctl.strategy != c.strategy
                            || ctl.game_filter != c.game_filter
                            || ctl.service_key != service_key(&c.service_strategies)
                            || ctl.native != (c.engine_mode == "native")
                            || (c.engine_mode == "native"
                                && ctl.native_preset
                                    != crate::planner::find_native_preset(&c.native_preset).id))
                    {
                        stop_child(&mut ctl);
                        ctl.paused_apps.clear();
                        do_start(&mut ctl, &paths, &cfg, &snap, &library);
                    } else if !ctl.paused_apps.is_empty() {
                        if !(c.shield_enabled && c.auto_pause) {
                            ctl.paused_apps.clear();
                            do_start(&mut ctl, &paths, &cfg, &snap, &library);
                        } else {
                            let strat = c.strategy.clone();
                            let apps = ctl.paused_apps.clone();
                            upd_snap(&snap, |s| {
                                s.status = Status::PausedByShield {
                                    strategy: strat,
                                    apps,
                                };
                            });
                        }
                    }
                }
                Cmd::ShieldUpdate(hits) => {
                    handle_shield(hits, &mut ctl, &paths, &cfg, &snap, &library);
                }
                Cmd::RunCheck => {
                    let busy = snap.lock().map(|s| s.busy.is_some()).unwrap_or(false);
                    if !busy {
                        let via_bypass = ctl.child.is_some();
                        let use_doh = lock_cfg(&cfg).doh_enabled;
                        upd_snap(&snap, |s| s.busy = Some(crate::i18n::t("Проверка сервисов…").into()));
                        let tx2 = tx.clone();
                        std::thread::spawn(move || {
                            let timeout_ms = if use_doh { 4000 } else { 2500 };
                            let results = probe::probe_all_ex(timeout_ms, use_doh);
                            let _ = tx2.send(Cmd::CheckDone {
                                via_bypass,
                                results,
                            });
                        });
                    }
                }
                Cmd::CheckDone {
                    via_bypass,
                    results,
                } => {
                    let c = lock_cfg(&cfg);
                    let report = {
                        let s = snap.lock().unwrap();
                        build_check_report(&paths, &s, &c, via_bypass, results)
                    };
                    let ok = report.ok_count;
                    let total = report.results.len();
                    let mut hist = {
                        let s = snap.lock().unwrap();
                        s.check_history.clone()
                    };
                    hist.insert(0, report.clone());
                    hist.truncate(5);
                    save_check_history(&paths, &hist);
                    upd_snap(&snap, |s| {
                        s.busy = None;
                        s.checks_done += 1;
                        s.report = Some(report.clone());
                        s.check_history = hist;
                    });
                    push_event(
                        &snap,
                        if ok == total { 2 } else { 3 },
                        "Проверка выполнена",
                        &crate::i18n::fmt_t(
                            "{}/{} сервисов доступны · {}",
                            &[
                                format!("{}", ok),
                                format!("{}", total),
                                crate::i18n::t(if via_bypass { "через обход" } else { "напрямую" }).to_string(),
                            ],
                        ),
                    );
                }
                Cmd::HealthDone {
                    ok,
                    total,
                    avg_ms,
                    failed,
                    manual,
                } => {
                    health_busy = false;
                    last_health = Instant::now();
                    let c = lock_cfg(&cfg);
                    let hr = HealthReport {
                        when: util::now_hm(),
                        ok,
                        total,
                        avg_ms,
                        failed: failed.clone(),
                        confirmed: false,
                    };
                    save_last_health(&paths, &hr);
                    upd_snap(&snap, |s| {
                        s.health = Some(hr);
                        if manual {
                            s.busy = None;
                        }
                    });
                    if manual {
                        push_event(
                            &snap,
                            if ok == total { 1 } else { 3 },
                            "Диагностика доступности",
                            &{
                                let tail = if failed.is_empty() {
                                    String::new()
                                } else {
                                    crate::i18n::fmt_t(
                                        " · недоступны: {}",
                                        &[failed.join(", ")],
                                    )
                                };
                                crate::i18n::fmt_t(
                                    "{}/{} целей · {} мс{}",
                                    &[
                                        format!("{}", ok),
                                        format!("{}", total),
                                        format!("{}", avg_ms),
                                        tail,
                                    ],
                                )
                            },
                        );
                    }
                    // Деградация: не проходит хотя бы один из core-сервисов.
                    // Не переключаемся сразу — подтверждаем повторной проверкой.
                    if !manual && total > 0 && ok < total && c.auto_switch && c.autopilot && ctl.child.is_some() {
                        let busy = snap.lock().map(|s| s.busy.is_some()).unwrap_or(false);
                        let cooldown_ok = last_auto_switch
                            .map(|t| t.elapsed() >= Duration::from_secs(switch_cooldown_secs))
                            .unwrap_or(true);
                        if !busy && !health_recheck_busy && cooldown_ok {
                            health_recheck_busy = true;
                            let tx2 = tx.clone();
                            let use_doh = c.doh_enabled;
                            std::thread::spawn(move || {
                                std::thread::sleep(Duration::from_millis(1500));
                                let (ok2, total2, avg2, failed2) = probe_health_now(use_doh);
                                let _ = tx2.send(Cmd::HealthRecheck {
                                    ok: ok2,
                                    total: total2,
                                    avg_ms: avg2,
                                    failed: failed2,
                                });
                            });
                        }
                    }
                }
                Cmd::HealthRecheck {
                    ok,
                    total,
                    avg_ms,
                    failed,
                } => {
                    health_recheck_busy = false;
                    last_health = Instant::now();
                    let c = lock_cfg(&cfg);
                    let still_degraded = total > 0 && ok < total;
                    let hr = HealthReport {
                        when: util::now_hm(),
                        ok,
                        total,
                        avg_ms,
                        failed: failed.clone(),
                        confirmed: still_degraded,
                    };
                    save_last_health(&paths, &hr);
                    upd_snap(&snap, |s| {
                        s.health = Some(hr);
                    });
                    if still_degraded
                        && c.auto_switch
                        && c.autopilot
                        && ctl.child.is_some()
                        && ctl.paused_apps.is_empty()
                    {
                        let busy = snap.lock().map(|s| s.busy.is_some()).unwrap_or(false);
                        let can_autopilot = ctl.native || !library.is_empty();
                        if !busy && can_autopilot {
                            AUTOPILOT_CANCEL.store(false, Ordering::Relaxed);
                            last_auto_switch = Some(Instant::now());
                            push_event(
                                &snap,
                                3,
                                "Автопереключение стратегии",
                                &crate::i18n::fmt_t(
                                    "Через обход доступно {}/{} целей ({}), деградация подтверждена — запускаю автопилот ({})",
                                    &[
                                        format!("{}", ok),
                                        format!("{}", total),
                                        failed.join(", "),
                                        if ctl.native {
                                            format!("native: {}", crate::i18n::t(crate::planner::find_native_preset(&c.native_preset).label))
                                        } else {
                                            format!("compat: {}", c.strategy)
                                        },
                                    ],
                                ),
                            );
                            run_autopilot(&mut ctl, &paths, &cfg, &snap, &library);
                        }
                    } else if ok == total {
                        push_event(
                            &snap,
                            1,
                            "Проверка доступности",
                            crate::i18n::t("Кратковременный сбой не подтвердился — текущая стратегия оставлена"),
                        );
                    }
                }
                Cmd::RunHealth => {
                    let busy = snap.lock().map(|s| s.busy.is_some()).unwrap_or(false);
                    if !busy && !health_busy && !health_recheck_busy {
                        let c = lock_cfg(&cfg);
                        upd_snap(&snap, |s| s.busy = Some(crate::i18n::t("Диагностика доступности…").into()));
                        let tx2 = tx.clone();
                        let use_doh = c.doh_enabled;
                        std::thread::spawn(move || {
                            let (ok, total, avg_ms, failed) = probe_health_now(use_doh);
                            let _ = tx2.send(Cmd::HealthDone {
                                ok,
                                total,
                                avg_ms,
                                failed,
                                manual: true,
                            });
                        });
                    }
                }
                Cmd::RunTgCheck => {
                    let (running, busy, port) = {
                        let s = snap.lock().unwrap();
                        (s.tg_proxy.running, s.tg_check_busy, s.tg_proxy.port)
                    };
                    if running && !busy {
                        let secret = lock_cfg(&cfg).tg_proxy_secret.clone();
                        upd_snap(&snap, |s| {
                            s.tg_check_busy = true;
                            s.tg_check = None;
                        });
                        let tx2 = tx.clone();
                        let exe = paths.exe_dir.join("Prosvet-cli.exe");
                        std::thread::spawn(move || {
                            let res: Result<(), String> = if !exe.exists() {
                                Err("Prosvet-cli.exe".into())
                            } else {
                                use std::os::windows::process::CommandExt;
                                let addr = format!("127.0.0.1:{}", port);
                                Command::new(&exe)
                                    .args(vec!["tg-check".to_string(), addr])
                                    .env("PROSVET_TG_SECRET", &secret)
                                    .stdin(std::process::Stdio::null())
                                    .stdout(std::process::Stdio::piped())
                                    .stderr(std::process::Stdio::piped())
                                    .creation_flags(util::CREATE_NO_WINDOW)
                                    .output()
                                    .map_err(|e| e.to_string())
                                    .and_then(|o| {
                                        let out = String::from_utf8_lossy(&o.stdout);
                                        if o.status.success() && out.contains("TGCHECK_OK") {
                                            Ok(())
                                        } else {
                                            let line = out
                                                .lines()
                                                .rev()
                                                .find(|l| !l.trim().is_empty())
                                                .unwrap_or("")
                                                .trim()
                                                .to_string();
                                            Err(util::truncate_chars(&line, 80))
                                        }
                                    })
                            };
                            match res {
                                Ok(()) => {
                                    let _ = tx2.send(Cmd::TgCheckDone {
                                        ok: true,
                                        detail: String::new(),
                                    });
                                }
                                Err(detail) => {
                                    let _ = tx2.send(Cmd::TgCheckDone { ok: false, detail });
                                }
                            }
                        });
                    }
                }
                Cmd::TgCheckDone { ok, detail } => {
                    upd_snap(&snap, |s| {
                        s.tg_check_busy = false;
                        s.tg_check = Some((ok, detail.clone()));
                    });
                    if ok {
                        push_event(
                            &snap,
                            0,
                            "Telegram-прокси работает",
                            crate::i18n::t("Прокси отвечает: Telegram доступен через Cloudflare"),
                        );
                    } else {
                        let d = crate::i18n::fmt_t(
                            "Прокси не ответил: {}",
                            &[detail.clone()],
                        );
                        push_event(&snap, 3, "Telegram-прокси не отвечает", &d);
                    }
                }
                Cmd::TgReprobe => {
                    tg.force_restart();
                    push_event(
                        &snap,
                        0,
                        "Telegram-прокси: повторный подбор транспорта",
                        crate::i18n::t("Проверяю TLS (443) и plain WebSocket (80) заново"),
                    );
                }
                Cmd::WarpRetry => {
                    WARP_RETRY.store(true, Ordering::SeqCst);
                    if let Ok(mut d) = WARP_DISMISSED.lock() {
                        *d = None;
                    }
                    upd_snap(&snap, |s| s.warp_error = None);
                }
                Cmd::WarpDismiss => {
                    let err = snap.lock().ok().and_then(|s| s.warp_error.clone());
                    if let Ok(mut d) = WARP_DISMISSED.lock() {
                        *d = err;
                    }
                    upd_snap(&snap, |s| s.warp_error = None);
                }
                Cmd::DohStartResult(err) => {
                    upd_snap(&snap, |s| s.doh_start_error = err);
                }
                Cmd::CollectDiagnostics => {
                    let busy = snap.lock().map(|s| s.diag_busy).unwrap_or(false);
                    if !busy {
                        upd_snap(&snap, |s| {
                            s.diag_busy = true;
                            s.diag_result = None;
                        });
                        let c = lock_cfg(&cfg);
                        let (report, history, events, status, tg, elevated, health) = {
                            let s = snap.lock().unwrap();
                            (
                                s.report.clone(),
                                s.history.clone(),
                                s.events
                                    .iter()
                                    .map(|e| {
                                        format!(
                                            "{} [{}] {} — {}",
                                            e.time, e.kind, e.title, e.detail
                                        )
                                    })
                                    .collect::<Vec<_>>(),
                                s.status.clone(),
                                s.tg_proxy.clone(),
                                s.elevated,
                                s.health.clone(),
                            )
                        };
                        let summary = format!(
                            "version={}\nelevated={}\nstatus={}\nengine_mode={}\nstrategy={}\nnative_preset={}\nservice_strategies={:?}\ntg_proxy: enabled={} running={} starting={} port={} error={:?}\ntg_check={:?}\nhealth={:?}\n",
                            crate::VERSION,
                            elevated,
                            status.short(),
                            c.engine_mode,
                            c.strategy,
                            c.native_preset,
                            c.service_strategies,
                            tg.enabled,
                            tg.running,
                            tg.starting,
                            tg.port,
                            tg.error,
                            snap.lock().ok().and_then(|s| s.tg_check.clone()),
                            health,
                        );
                        let p = paths.clone();
                        let tx2 = tx.clone();
                        std::thread::spawn(move || {
                            let input = crate::diag::DiagInput {
                                cfg: &c,
                                report: report.as_ref(),
                                history: &history,
                                summary,
                                events,
                            };
                            match crate::diag::collect(&p, &input) {
                                Ok(path) => {
                                    let _ = tx2.send(Cmd::DiagDone { ok: true, path });
                                }
                                Err(e) => {
                                    let _ = tx2.send(Cmd::DiagDone { ok: false, path: e });
                                }
                            }
                        });
                    }
                }
                Cmd::DiagDone { ok, path } => {
                    upd_snap(&snap, |s| {
                        s.diag_busy = false;
                        s.diag_result = Some((ok, path.clone()));
                    });
                    if ok {
                        push_event(&snap, 1, "Диагностика собрана", &path);
                    } else {
                        push_event(&snap, 3, "Не удалось собрать диагностику", &path);
                    }
                }
                Cmd::RunAutopilot => {
                    let busy = snap.lock().map(|s| s.busy.is_some()).unwrap_or(false);
                    if !busy {
                        // Сброс отмены — здесь, до блокирующих операций воркера,
                        // чтобы Stop/Pause/Quit во время подготовки не терялись.
                        AUTOPILOT_CANCEL.store(false, Ordering::Relaxed);
                        run_autopilot(&mut ctl, &paths, &cfg, &snap, &library);
                    }
                }
                Cmd::UpdateLists => {
                    let updating = snap.lock().map(|s| s.lists_updating).unwrap_or(false);
                    if !updating {
                        upd_snap(&snap, |s| {
                            s.lists_updating = true;
                            s.lists_message = None;
                        });
                        let tx2 = tx.clone();
                        let p = paths.clone();
                        std::thread::spawn(move || {
                            let res = lists::update_lists(&p);
                            let _ = tx2.send(Cmd::ListsDone(res));
                        });
                    }
                }
                Cmd::ListsDone(res) => match res {
                    Ok(stats) => {
                        let now = util::now_unix();
                        update_config(&cfg, &paths.data_dir, |c| {
                            c.last_update = Some(now);
                            true
                        });
                        let d = crate::i18n::fmt_t(
                            "{} доменов · {} IP · конфликтов {}",
                            &[
                                format!("{}", stats.domains),
                                format!("{}", stats.ips),
                                format!("{}", stats.conflicts),
                            ],
                        );
                        upd_snap(&snap, |s| {
                            s.lists = stats.clone();
                            s.lists_updating = false;
                            s.lists_message = Some(crate::i18n::fmt_t("Обновлено: {}", &[d.clone()]));
                        });
                        push_event(&snap, 1, "Списки обновлены", &d);
                        // Применить новые списки к работающему движку (он читает
                        // их только при старте).
                        if ctl.child.is_some() {
                            stop_child(&mut ctl);
                            ctl.paused_apps.clear();
                            let lib = snap.lock().map(|s| s.library.clone()).unwrap_or_default();
                            do_start(&mut ctl, &paths, &cfg, &snap, &lib);
                        }
                    }
                    Err(e) => {
                        let short = util::truncate_chars(&e, 90);
                        let msg = crate::i18n::fmt_t("Ошибка: {}", &[short.clone()]);
                        upd_snap(&snap, |s| {
                            s.lists_updating = false;
                            s.lists_message = Some(msg);
                        });
                        push_event(&snap, 3, "Не удалось обновить списки", &short);
                    }
                },
                Cmd::ReloadLists => {
                    let st = lists::compute_stats(&paths);
                    upd_snap(&snap, |s| s.lists = st);
                }
                Cmd::PushEvent(kind, title, detail) => {
                    push_event_raw(&snap, kind, &title, &detail);
                }
                Cmd::Shutdown => break 'outer,
            }
        }
    }
    tg.stop();
    stop_child(&mut ctl);
    shutdown_done.store(true, Ordering::SeqCst);
}

/// Потокобезопасный пульт управления backend для фонового обработчика трея
/// (меню трея должно работать, даже когда окно свёрнуто/скрыто и egui не
/// перерисовывается).
#[derive(Clone)]
pub struct BackendControl {
    snap: Arc<Mutex<Snapshot>>,
    tx: Sender<Cmd>,
    shutdown_done: Arc<AtomicBool>,
}

impl BackendControl {
    pub fn is_elevated(&self) -> bool {
        self.snap.lock().map(|s| s.elevated).unwrap_or(false)
    }
    pub fn is_active(&self) -> bool {
        self.snap
            .lock()
            .map(|s| s.status.is_active())
            .unwrap_or(false)
    }
    pub fn start(&self) {
        let _ = self.tx.send(Cmd::Start);
    }
    pub fn stop(&self) {
        AUTOPILOT_CANCEL.store(true, Ordering::Relaxed);
        let _ = self.tx.send(Cmd::Stop);
    }
    pub fn pause_hour(&self) {
        AUTOPILOT_CANCEL.store(true, Ordering::Relaxed);
        let _ = self.tx.send(Cmd::PauseHour);
    }
    pub fn push_event(&self, kind: u8, title: &str, detail: &str) {
        let _ = self
            .tx
            .send(Cmd::PushEvent(kind, title.to_string(), detail.to_string()));
    }
    pub fn tg_reprobe(&self) {
        let _ = self.tx.send(Cmd::TgReprobe);
    }
    pub fn set_doh_start_error(&self, err: Option<String>) {
        let _ = self.tx.send(Cmd::DohStartResult(err));
    }
    /// Остановить движок/Telegram-прокси и дождаться завершения контроллера.
    pub fn shutdown_and_wait(&self, timeout: Duration) {
        AUTOPILOT_CANCEL.store(true, Ordering::Relaxed);
        let _ = self.tx.send(Cmd::Stop);
        let _ = self.tx.send(Cmd::Shutdown);
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline && !self.shutdown_done.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

pub struct Backend {
    pub paths: Paths,
    cfg: Arc<Mutex<Config>>,
    snap: Arc<Mutex<Snapshot>>,
    tx: Sender<Cmd>,
    ctrl: Option<JoinHandle<()>>,
    shutdown_done: Arc<AtomicBool>,
}

impl Backend {
    pub fn new(paths: Paths) -> Backend {
        paths.ensure_dirs();
        crate::doh::init_meta_cache(&paths.data_dir);
        lists::ensure_user_files(&paths);
        let mut cfg = config::load(&paths.data_dir);
        if cfg.migrate() {
            let _ = config::save(&paths.data_dir, &cfg);
        }
        let (library, library_errors) = strategies::load_library(&paths, cfg.game_filter);
        if cfg.strategy.is_empty() || !library.iter().any(|s| s.name == cfg.strategy) {
            cfg.strategy = ["ALT13", "FAKE TLS AUTO ALT3"]
                .iter()
                .find_map(|pref| library.iter().find(|s| s.name == *pref))
                .or_else(|| library.first())
                .map(|s| s.name.clone())
                .unwrap_or_default();
            let _ = config::save(&paths.data_dir, &cfg);
        }
        let actual_autostart = util::autostart_enabled();
        if cfg.autostart != actual_autostart {
            cfg.autostart = actual_autostart;
            let _ = config::save(&paths.data_dir, &cfg);
        }
        let stats = lists::compute_stats(&paths);
        if let Some(u) = stats.updated {
            if cfg.last_update.map(|x| u > x).unwrap_or(true) {
                cfg.last_update = Some(u);
                let _ = config::save(&paths.data_dir, &cfg);
            }
        }
        let elevated = procs::is_elevated();
        let check_history = load_check_history(&paths);
        let report = check_history.first().cloned();
        let health = load_last_health(&paths);
        let initial = Snapshot {
            status: Status::Stopped,
            started_at: None,
            strategy: cfg.strategy.clone(),
            runs: 0,
            pauses: 0,
            checks_done: 0,
            shield_running: Vec::new(),
            report,
            check_history,
            test: None,
            test_progress: None,
            native_stats: None,
            health,
            history: load_history(&paths),
            busy: None,
            paused_until: None,
            events: VecDeque::new(),
            lists: stats.clone(),
            lists_updating: false,
            lists_message: None,
            elevated,
            library,
            library_errors,
            last_config_error: None,
            legacy_zapret: util::zapret_service_running(),
            tg_proxy: crate::tg_proxy::Info::default(),
            tg_check_busy: false,
            tg_check: None,
            diag_busy: false,
            diag_result: None,
            doh_start_error: None,
            warp_error: None,
        };
        let cfg = Arc::new(Mutex::new(cfg));
        let snap = Arc::new(Mutex::new(initial));
        let (tx, rx) = mpsc::channel();
        let tx_work = tx.clone();
        let shutdown_done = Arc::new(AtomicBool::new(false));
        let shutdown_done_work = shutdown_done.clone();
        let ctrl = {
            let (p, c, s) = (paths.clone(), cfg.clone(), snap.clone());
            std::thread::spawn(move || controller_loop(p, c, s, rx, tx_work, shutdown_done_work))
        };
        // process monitor + встроенный WARP для Apex Legends: движок читает
        // запрос из apex_tunnel.request ("off" | "target" | "all") и сам
        // поднимает WireGuard-туннель без перезапуска; статус — в
        // apex_tunnel.status ("off" | "starting" | "on" | "failed: ...").
        {
            let (tx2, c2, s2) = (tx.clone(), cfg.clone(), snap.clone());
            let data_dir = paths.data_dir.clone();
            let req_path = data_dir.join("apex_tunnel.request");
            let status_path = data_dir.join("apex_tunnel.status");
            let apps_path = data_dir.join("warp_apps.txt");
            let _ = std::fs::write(&req_path, "off");
            let _ = std::fs::remove_file(&status_path);
            std::thread::spawn(move || {
                let _ = std::fs::remove_file(data_dir.join("warp_auto.flag"));
                let mut written = String::from("off");
                let mut last_status = String::new();
                let mut fail_reported = String::new();
                let mut non_native_notified = false;
                let mut was_active = false;
                let mut last_apps_key = String::new();
                let mut last_dbg = String::new();
                loop {
                    let c = c2.lock().map(|g| g.clone()).unwrap_or_default();
                    let procs = procs::enumerate_processes();
                    let hits = shield::running_protected(&procs, &c);
                    if tx2.send(Cmd::ShieldUpdate(hits)).is_err() {
                        break;
                    }
                    let mode = c.warp_mode().to_string();
                    let apps: Vec<String> = c
                        .warp_apps
                        .iter()
                        .map(|a| {
                            let mut s = a.trim().to_ascii_lowercase();
                            if !s.is_empty() && !s.ends_with(".exe") {
                                s.push_str(".exe");
                            }
                            s
                        })
                        .filter(|a| !a.is_empty())
                        .collect();
                    let apps_key = apps.join(",");
                    if apps_key != last_apps_key {
                        let tmp = apps_path.with_extension("txt.tmp");
                        let cont = apps.join("\n");
                        let ok = (std::fs::write(&tmp, &cont).is_ok()
                            && std::fs::rename(&tmp, &apps_path).is_ok())
                            || std::fs::write(&apps_path, &cont).is_ok();
                        if ok {
                            last_apps_key = apps_key;
                        }
                    }
                    let apex = procs
                        .iter()
                        .any(crate::warp_tunnel::is_apex_launch_process);
                    let any_selected = procs
                        .iter()
                        .any(|p| apps.contains(&p.exe_lower()));
                    let active = s2
                        .lock()
                        .map(|s| s.status.is_active())
                        .unwrap_or(false);
                    let native_mode = c.engine_mode == "native";
                    let (desired, need) = warp_desired(&c, apex, any_selected, active, native_mode);
                    let want = need && active && native_mode;
                    let dbg = format!(
                        "monitor mode={} apex={} selected={} active={} native={} desired={}",
                        mode, apex, any_selected, active, native_mode, desired
                    );
                    if dbg != last_dbg {
                        last_dbg = dbg.clone();
                        crate::warp_tunnel::append_log(&data_dir, &dbg);
                    }
                    if desired != written {
                        // Только атомарная запись через tmp+rename: прямая запись
                        // в request-файл могла совпасть с чтением движком и дать
                        // ложный "off" (мигание туннеля).
                        let tmp = req_path.with_extension("request.tmp");
                        let ok = std::fs::write(&tmp, desired).is_ok()
                            && std::fs::rename(&tmp, &req_path).is_ok();
                        if ok {
                            written = desired.to_string();
                        }
                    }
                    // Кнопка «Повторить подбор» в уведомлении о недоступности WARP:
                    // пишем токен в apex_tunnel.retry — движок сбрасывает next_try и
                    // запускает preflight немедленно.
                    if WARP_RETRY.swap(false, Ordering::SeqCst) {
                        fail_reported.clear();
                        let retry_path = data_dir.join("apex_tunnel.retry");
                        let token = format!("{}", crate::util::now_unix());
                        let rtmp = retry_path.with_extension("retry.tmp");
                        if std::fs::write(&rtmp, &token).is_ok() {
                            let _ = std::fs::rename(&rtmp, &retry_path);
                        }
                        written.clear();
                        if let Ok(mut s) = s2.lock() {
                            s.warp_error = None;
                        }
                    }
                    // Статус из движка: off | starting | on | failed: ...
                    let status = std::fs::read_to_string(&status_path)
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    if status != last_status {
                        last_status = status.clone();
                        if status == "on" {
                            let detail = match mode.as_str() {
                                "apex" if written == "all" => {
                                    crate::i18n::t("Весь IPv4 идёт через Cloudflare WARP (WireGuard)")
                                }
                                "apex" => crate::i18n::t("Трафик Apex Legends идёт через Cloudflare WARP (WireGuard)"),
                                "apps" => crate::i18n::t("Выбранные приложения идут через Cloudflare WARP (WireGuard)"),
                                "all" => crate::i18n::t("Весь IPv4 идёт через Cloudflare WARP (WireGuard)"),
                                _ => crate::i18n::t("Трафик идёт через Cloudflare WARP (WireGuard)"),
                            };
                            let _ = tx2.send(Cmd::PushEvent(
                                1,
                                crate::i18n::t("Встроенный WARP активен").into(),
                                detail.into(),
                            ));
                            was_active = true;
                            fail_reported.clear();
                            if let Ok(mut s) = s2.lock() {
                                s.warp_error = None;
                            }
                            if let Ok(mut d) = WARP_DISMISSED.lock() {
                                *d = None;
                            }
                        } else if let Some(err) = status.strip_prefix("failed:") {
                            let err = err.trim();
                            if want && !err.is_empty() {
                                let dismissed = WARP_DISMISSED
                                    .lock()
                                    .ok()
                                    .and_then(|d| d.clone())
                                    .is_some_and(|d| d == err);
                                if !dismissed {
                                    if let Ok(mut s) = s2.lock() {
                                        s.warp_error = Some(err.to_string());
                                    }
                                }
                                if fail_reported != err {
                                    fail_reported = err.to_string();
                                    let _ = tx2.send(Cmd::PushEvent(
                                        3,
                                        crate::i18n::t("Встроенный WARP недоступен — трафик идёт напрямую").into(),
                                        err.to_string(),
                                    ));
                                }
                            }
                        } else if status == "starting" || status == "off" {
                            if let Ok(mut s) = s2.lock() {
                                s.warp_error = None;
                            }
                        }
                    }
                    if !want {
                        fail_reported.clear();
                        if let Ok(mut s) = s2.lock() {
                            s.warp_error = None;
                        }
                        if let Ok(mut d) = WARP_DISMISSED.lock() {
                            *d = None;
                        }
                        if was_active {
                            was_active = false;
                            let _ = tx2.send(Cmd::PushEvent(
                                1,
                                crate::i18n::t("Встроенный WARP выключен").into(),
                                crate::i18n::t("Туннель остановлен; трафик снова идёт через обычный обход").into(),
                            ));
                        }
                    }
                    if need && active && !native_mode && mode != "off" {
                        if !non_native_notified {
                            let _ = tx2.send(Cmd::PushEvent(
                                2,
                                crate::i18n::t("Встроенный WARP доступен только в native-режиме").into(),
                                crate::i18n::t("Переключите движок на native в настройках, чтобы включить встроенный WARP").into(),
                            ));
                            non_native_notified = true;
                        }
                    } else {
                        non_native_notified = false;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            });
        }
        // lists auto-update at startup when stale (> 6h)
        let due = {
            let c = cfg.lock().unwrap_or_else(|e| e.into_inner());
            c.lists_auto_update
                && c.last_update
                    .map(|t| util::now_unix().saturating_sub(t) > 6 * 3600)
                    .unwrap_or(true)
        };
        if due && paths.runtime_ok().is_ok() {
            let _ = tx.send(Cmd::UpdateLists);
        }
        let _ = stats.domains; // silence unused warning for cloned stats
        Backend {
            paths,
            cfg,
            snap,
            tx,
            ctrl: Some(ctrl),
            shutdown_done,
        }
    }

    /// Пульт для фонового меню трея.
    pub fn control(&self) -> BackendControl {
        BackendControl {
            snap: self.snap.clone(),
            tx: self.tx.clone(),
            shutdown_done: self.shutdown_done.clone(),
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        self.snap
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn config(&self) -> Config {
        self.cfg
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn start(&self) {
        let _ = self.tx.send(Cmd::Start);
    }
    pub fn stop(&self) {
        AUTOPILOT_CANCEL.store(true, Ordering::Relaxed);
        let _ = self.tx.send(Cmd::Stop);
    }
    pub fn pause_hour(&self) {
        AUTOPILOT_CANCEL.store(true, Ordering::Relaxed);
        let _ = self.tx.send(Cmd::PauseHour);
    }
    pub fn toggle(&self) {
        let active = self
            .snap
            .lock()
            .map(|s| s.status.is_active())
            .unwrap_or(false);
        if active {
            self.stop();
        } else {
            self.start();
        }
    }

    /// Mutate + persist config and notify the controller.
    pub fn set_config(&self, f: impl FnOnce(&mut Config)) -> Result<(), String> {
        let res = {
            let mut c = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
            // Мутируем копию: при ошибке сохранения in-memory конфиг не должен
            // расходиться с файлом.
            let mut next = c.clone();
            f(&mut next);
            match config::save(&self.paths.data_dir, &next) {
                Ok(()) => {
                    *c = next;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        };
        if let Err(e) = &res {
            let mut s = self.snap.lock().unwrap_or_else(|e| e.into_inner());
            s.last_config_error = Some(e.clone());
        } else if let Ok(mut s) = self.snap.lock() {
            s.last_config_error = None;
        }
        if res.is_ok() {
            let _ = self.tx.send(Cmd::ConfigChanged);
        }
        res
    }

    pub fn run_check(&self) {
        let _ = self.tx.send(Cmd::RunCheck);
    }
    /// Ручная диагностика доступности (кнопка «Продиагностировать сейчас»).
    pub fn run_health(&self) {
        let _ = self.tx.send(Cmd::RunHealth);
    }
    /// End-to-end проверка встроенного Telegram-прокси (кнопка «Проверить прокси»).
    pub fn run_tg_check(&self) {
        let _ = self.tx.send(Cmd::RunTgCheck);
    }
    /// Собрать диагностику (zip в %APPDATA%\Prosvet\diagnostics).
    pub fn collect_diagnostics(&self) {
        let _ = self.tx.send(Cmd::CollectDiagnostics);
    }
    pub fn run_autopilot(&self) {
        let _ = self.tx.send(Cmd::RunAutopilot);
    }
    pub fn update_lists(&self) {
        let _ = self.tx.send(Cmd::UpdateLists);
    }
    pub fn reload_lists(&self) {
        let _ = self.tx.send(Cmd::ReloadLists);
    }
    pub fn push_event(&self, kind: u8, title: &str, detail: &str) {
        let _ = self
            .tx
            .send(Cmd::PushEvent(kind, title.to_string(), detail.to_string()));
    }
    pub fn tg_reprobe(&self) {
        let _ = self.tx.send(Cmd::TgReprobe);
    }
    pub fn retry_warp(&self) {
        let _ = self.tx.send(Cmd::WarpRetry);
    }
    pub fn dismiss_warp(&self) {
        let _ = self.tx.send(Cmd::WarpDismiss);
    }
    pub fn set_doh_start_error(&self, err: Option<String>) {
        let _ = self.tx.send(Cmd::DohStartResult(err));
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        let _ = self.tx.send(Cmd::Stop);
        let _ = self.tx.send(Cmd::Shutdown);
        if let Some(h) = self.ctrl.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warp_modes_map_to_engine_requests() {
        let mut c = Config::default();
        c.warp_mode = Some("off".into());
        assert_eq!(warp_desired(&c, true, true, true, true), ("off", false));
        // Только Apex: target лишь при запущенном Apex и активном native-обходе.
        c.warp_mode = Some("apex".into());
        assert_eq!(warp_desired(&c, true, false, true, true), ("target", true));
        assert_eq!(warp_desired(&c, false, false, true, true), ("off", false));
        assert_eq!(warp_desired(&c, true, false, true, false), ("off", true));
        // Apex + «весь IPv4 при запуске Apex»: all только пока Apex запущен.
        c.warp_apex_all = true;
        assert_eq!(warp_desired(&c, true, false, true, true), ("all", true));
        assert_eq!(warp_desired(&c, false, false, true, true), ("off", false));
        c.warp_apex_all = false;
        // Выбранные приложения: нужен непустой список и запущенное приложение.
        c.warp_mode = Some("apps".into());
        c.warp_apps = vec!["chrome.exe".into()];
        assert_eq!(warp_desired(&c, false, true, true, true), ("apps", true));
        assert_eq!(warp_desired(&c, false, false, true, true), ("off", false));
        c.warp_apps.clear();
        assert_eq!(warp_desired(&c, false, true, true, true), ("off", false));
        // Весь IPv4: всегда при активном обходе; при выключенном обходе/не native — off.
        c.warp_mode = Some("all".into());
        assert_eq!(warp_desired(&c, false, false, true, true), ("all", true));
        assert_eq!(warp_desired(&c, false, false, false, true), ("off", true));
        assert_eq!(warp_desired(&c, false, false, true, false), ("off", true));
    }

    #[test]
    fn telegram_timeout_is_ok_via_proxy_only_when_proxy_runs() {
        let mk = || {
            vec![
                ProbeResult {
                    name: "Telegram".into(),
                    host: "telegram.org".into(),
                    ok: false,
                    ms: 0,
                    error: "TCP: connection timed out".into(),
                    via_proxy: false,
                },
                ProbeResult {
                    name: "Discord".into(),
                    host: "discord.com".into(),
                    ok: false,
                    ms: 0,
                    error: "TCP: connection timed out".into(),
                    via_proxy: false,
                },
            ]
        };
        // Прокси выключен — ошибка Telegram остаётся как есть.
        let mut off = mk();
        assert!(!apply_tg_proxy_override(&mut off, false));
        assert!(!off[0].ok && !off[0].via_proxy);
        // Прокси работает — Telegram засчитан через прокси, остальные не тронуты.
        let mut on = mk();
        assert!(apply_tg_proxy_override(&mut on, true));
        assert!(on[0].ok && on[0].via_proxy && on[0].error.is_empty());
        assert!(!on[1].ok && !on[1].via_proxy);
        // Успешная прямая проверка Telegram не переписывается на «через прокси».
        let mut direct = mk();
        direct[0].ok = true;
        direct[0].error.clear();
        assert!(!apply_tg_proxy_override(&mut direct, true));
        assert!(direct[0].ok && !direct[0].via_proxy);
    }

    fn row(name: &str, groups: &[(&str, usize, usize, u64)]) -> TestRow {
        TestRow {
            strategy: name.to_string(),
            groups: groups
                .iter()
                .map(|(g, o, t, m)| (g.to_string(), *o, *t, *m))
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn autopilot_overrides_only_groups_with_better_strategy() {
        let rows = vec![
            row(
                "Main",
                &[("google", 0, 1, 0), ("discord", 1, 1, 100), ("general", 3, 4, 300)],
            ),
            row(
                "Alt",
                &[("google", 1, 1, 150), ("discord", 0, 1, 0), ("general", 2, 4, 500)],
            ),
            row(
                "Third",
                &[("google", 1, 1, 220), ("discord", 0, 1, 0), ("general", 2, 4, 100)],
            ),
        ];
        let ov = choose_service_overrides(&rows, Some("Main"));
        assert_eq!(ov.len(), 1);
        assert_eq!(ov.get("google").map(|s| s.as_str()), Some("Alt")); // 150 мс < 220 мс
        assert!(!ov.contains_key("discord"));
        assert!(!ov.contains_key("general"));
        // если глобальный лидер сам лучший во всех группах — overrides пуст
        let rows2 = vec![
            row("Main", &[("google", 1, 1, 100), ("discord", 1, 1, 100), ("general", 4, 4, 100)]),
            row("Alt", &[("google", 0, 1, 0), ("discord", 0, 1, 0), ("general", 1, 4, 100)]),
        ];
        assert!(choose_service_overrides(&rows2, Some("Main")).is_empty());
        assert!(choose_service_overrides(&rows2, None).is_empty());
    }

    #[test]
    fn native_progress_line_parses() {
        let line = "progress: packets=120 bypassed=7 passed=113 errors=0 desync_packets=42 skip_shield=2 autottl=5 ttl=4 [tls=3 googlevideo=1 youtube=2 domain_quic=1 ip_quic=4 discord=1 ip_tls=5 telegram=6 dot=7]";
        let st = parse_native_progress(line).expect("parsed");
        assert_eq!(st.packets, 120);
        assert_eq!(st.bypassed, 7);
        assert_eq!(st.passed, 113);
        assert_eq!(st.errors, 0);
        assert_eq!(st.desync_packets, 42);
        assert_eq!(st.skip_shield, 2);
        assert_eq!(st.autottl, 5);
        assert_eq!(st.ttl, 4);
        assert_eq!(st.tls, 3);
        assert_eq!(st.googlevideo, 1);
        assert_eq!(st.youtube, 2);
        assert_eq!(st.domain_quic, 1);
        assert_eq!(st.ip_quic, 4);
        assert_eq!(st.discord, 1);
        assert_eq!(st.ip_tls, 5);
        assert_eq!(st.telegram, 6);
        assert_eq!(st.dot, 7);
        // строки без progress не парсятся
        assert!(parse_native_progress("intercept: elevated=true ttl=5").is_none());
        assert!(parse_native_progress("progress: garbage").is_none());
        // берётся последняя строка progress из хвоста лога
        let tail = "intercept: ok\nprogress: packets=1 bypassed=0 passed=1 errors=0\nprogress: packets=9 bypassed=3 passed=6 errors=1\n";
        let last = parse_native_tail(tail).unwrap();
        assert_eq!(last.packets, 9);
        assert_eq!(last.bypassed, 3);
    }

    #[test]
    fn native_presets_unique_and_valid() {
        use std::collections::HashSet;
        let mut ids = HashSet::new();
        for p in crate::planner::NATIVE_PRESETS {
            assert!(ids.insert(p.id), "duplicate preset id {}", p.id);
            assert_eq!(crate::planner::find_native_preset(p.id).id, p.id);
            let tp = crate::planner::TlsProfile::parse(p.tls_profile);
            assert_eq!(tp.id(), p.tls_profile, "preset {} tls profile", p.id);
            if let Some(a) = p.autottl {
                if a != "0" {
                    assert!(crate::native::parse_autottl(a).is_some(), "preset {} bad autottl {}", p.id, a);
                }
            }
        }
        assert!(crate::planner::NATIVE_PRESETS.len() >= 4);
        assert_eq!(crate::planner::find_native_preset("").id, "alt13");
        assert_eq!(crate::planner::find_native_preset("unknown").id, "alt13");
    }

    #[test]
    fn pick_best_prefers_full_coverage_then_latency() {
        let mut a = TestRow { strategy: "A".into(), ok: 3, total: crate::probe::AUTOPILOT_TARGETS.len(), avg_ms: 100, score: 2900, ..Default::default() };
        let mut b = TestRow { strategy: "B".into(), ok: 5, total: crate::probe::AUTOPILOT_TARGETS.len(), avg_ms: 200, score: 4800, ..Default::default() };
        let c = TestRow { strategy: "C".into(), ok: 5, total: crate::probe::AUTOPILOT_TARGETS.len(), avg_ms: 120, score: 4880, ..Default::default() };
        a.note.clear();
        b.note.clear();
        assert_eq!(pick_best(&[a.clone(), b.clone(), c.clone()]), Some("C".into()));
        // без >=4 успехов берётся лучший с ok>0
        let d = TestRow { strategy: "D".into(), ok: 2, total: crate::probe::AUTOPILOT_TARGETS.len(), avg_ms: 50, score: 1950, ..Default::default() };
        assert_eq!(pick_best(&[a.clone(), d]), Some("A".into()));
        assert_eq!(pick_best(&[]), None);
    }

    #[test]
    fn native_group_profiles_env_maps_presets() {
        let mut cfg = Config::default();
        assert_eq!(cfg.engine_mode, "native", "native is the default engine now");
        let rt = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/Prosvet/runtime");
        let paths = Paths {
            exe_dir: rt.clone(),
            runtime: rt,
            data_dir: std::env::temp_dir().join("prosvet-test-data"),
        };
        let (lib, _) = strategies::load_library(&paths, false);
        cfg.service_strategies.insert("google".into(), "ALT".into());
        cfg.service_strategies.insert("general".into(), "SIMPLE FAKE".into());
        cfg.service_strategies.insert("telegram".into(), "ALT13".into());
        cfg.service_strategies.insert("voice".into(), "Default (general)".into());
        cfg.service_strategies.insert("dot".into(), "".into());
        let spec = native_group_strategies_env(&lib, &cfg);
        // порядок групп: google, discord, general, telegram, dot, voice
        assert_eq!(
            spec,
            "google=general (ALT).bat;general=general (SIMPLE FAKE).bat;telegram=general (ALT13).bat;voice=general.bat"
        );
    }

    #[test]
    fn choose_overrides_for_includes_telegram_group() {
        let rows = vec![
            TestRow {
                strategy: "a".into(),
                groups: vec![
                    ("google".into(), 1, 1, 100),
                    ("discord".into(), 1, 1, 100),
                    ("telegram".into(), 0, 1, 0),
                    ("general".into(), 4, 4, 100),
                ],
                ..Default::default()
            },
            TestRow {
                strategy: "b".into(),
                groups: vec![
                    ("google".into(), 0, 1, 0),
                    ("discord".into(), 0, 1, 0),
                    ("telegram".into(), 1, 1, 80),
                    ("general".into(), 2, 4, 200),
                ],
                ..Default::default()
            },
        ];
        let ov = choose_service_overrides_for(
            &rows,
            Some("a"),
            &["google", "discord", "telegram", "general"],
        );
        assert_eq!(ov.get("telegram").map(String::as_str), Some("b"));
        assert_eq!(ov.len(), 1);
        // compat-версия группу telegram не включает
        assert!(choose_service_overrides(&rows, Some("a")).is_empty());
    }

    #[test]
    fn history_entry_serde_roundtrip() {
        let h = HistoryEntry {
            time: "12:34".into(),
            from: "alt13".into(),
            to: "split".into(),
            reason: "автопилот native: 5/6 целей".into(),
        };
        let json = serde_json::to_string(&vec![h.clone()]).unwrap();
        let back: Vec<HistoryEntry> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0], h);
    }
}
