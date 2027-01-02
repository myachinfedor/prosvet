pub mod screens;
pub mod tray;
pub mod widgets;

use crate::backend::{Backend, Snapshot, Status};
use crate::config::{Config, Paths};
use crate::procs::{self, ProcInfo};
use crate::theme::Palette;
use crate::util;
use crate::VERSION;
use eframe::egui::{self, Align, Align2, Color32, FontFamily, FontId, Layout, Margin, Pos2, Rect, Rounding, ScrollArea, Sense, Stroke, Ui, Vec2};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use widgets::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    Services,
    Compat,
    Strategies,
    Check,
    Lists,
    Settings,
}

impl Tab {
    pub fn key(&self) -> &'static str {
        match self {
            Tab::Dashboard => "dashboard",
            Tab::Services => "services",
            Tab::Compat => "compat",
            Tab::Strategies => "strategies",
            Tab::Check => "check",
            Tab::Lists => "lists",
            Tab::Settings => "settings",
        }
    }
    pub fn from_key(s: &str) -> Option<Tab> {
        Some(match s {
            "dashboard" => Tab::Dashboard,
            "services" => Tab::Services,
            "compat" => Tab::Compat,
            "strategies" => Tab::Strategies,
            "check" => Tab::Check,
            "lists" => Tab::Lists,
            "settings" => Tab::Settings,
            _ => return None,
        })
    }
    pub fn title(&self) -> &'static str {
        match self {
            Tab::Dashboard => crate::i18n::t("Обзор"),
            Tab::Services => crate::i18n::t("Сервисы"),
            Tab::Compat => crate::i18n::t("Совместимость"),
            Tab::Strategies => crate::i18n::t("Стратегии"),
            Tab::Check => crate::i18n::t("Проверка"),
            Tab::Lists => crate::i18n::t("Списки и IP"),
            Tab::Settings => crate::i18n::t("Настройки"),
        }
    }
}

pub enum Modal {
    ProtectApp,
    WarpApps,
    AddDomain,
}

fn normalize_exe_name(s: &str) -> String {
    let mut v = s.trim().to_ascii_lowercase();
    if !v.is_empty() && !v.ends_with(".exe") {
        v.push_str(".exe");
    }
    v
}

pub struct LaunchOpts {
    pub start: bool,
    pub minimized: bool,
}

fn default_settings_open() -> [bool; 4] {
    [true, false, false, false]
}

/// Сохраняемое состояние интерфейса (ui_state.json в папке данных).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct UiState {
    pub tab: String,
    /// Аккордеоны настроек: базовое, сеть, игры и WARP, обновление/диагностика.
    pub settings_open: [bool; 4],
    /// «Прокси и домены (расширенное)» на вкладке «Сервисы».
    pub tg_advanced_open: bool,
    /// «Профили по сервисам» и «Технические детали» на вкладке «Стратегии».
    pub profiles_open: bool,
    pub tech_open: bool,
    /// Фильтр ленты активности: 0 всё, 1 ошибки, 2 важное.
    pub activity_filter: u8,
    /// Фильтр библиотеки стратегий: 0 все, 1 проверенные.
    pub strat_filter: u8,
    /// Журнал проверки: true — компактная таблица, false — сырой лог.
    pub check_compact: bool,
}
impl Default for UiState {
    fn default() -> Self {
        UiState {
            tab: "dashboard".into(),
            settings_open: default_settings_open(),
            tg_advanced_open: false,
            profiles_open: false,
            tech_open: false,
            activity_filter: 0,
            strat_filter: 0,
            check_compact: true,
        }
    }
}
impl UiState {
    fn path(data_dir: &std::path::Path) -> std::path::PathBuf {
        data_dir.join("ui_state.json")
    }
    fn load(data_dir: &std::path::Path) -> UiState {
        std::fs::read_to_string(Self::path(data_dir))
            .ok()
            .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
            .unwrap_or_default()
    }
    fn save(&self, data_dir: &std::path::Path) -> bool {
        let Ok(data) = serde_json::to_string_pretty(self) else {
            return false;
        };
        std::fs::write(Self::path(data_dir), data).is_ok()
    }
}

pub struct App {
    pub backend: Backend,
    pub tab: Tab,
    pub cfg: Config,
    pub snap: Snapshot,
    pub p: Palette,
    pub light: bool,
    pub compact: bool,
    pub theme_pref_used: String,
    pub svc_search: String,
    pub proc_search: String,
    pub protect_exe_input: String,
    pub modal: Option<Modal>,
    /// локальные буферы полей Telegram-прокси (сохраняются при потере фокуса)
    pub tg_cf_edit: String,
    pub tg_worker_edit: String,
    pub modal_procs: Vec<ProcInfo>,
    pub add_domain: String,
    pub add_domain_msg: Option<String>,
    pub toast: Option<(String, Instant)>,
    pub last_seen_check: u32,
    pub test_select_note: Option<String>,
    pub closing: bool,
    pub tray: Option<tray::Tray>,
    pub hidden_to_tray: bool,
    /// Фирменный знак (icon-64.png) для бейджа в сайдбаре — как иконка приложения.
    brand_tex: Option<egui::TextureHandle>,
    mica_dark: Option<bool>,
    /// Mica реально применена (Win11); иначе палитра остаётся непрозрачной.
    mica_ok: bool,
    lang_used: String,
    tray_retry_at: Option<Instant>,
    /// Фоновое скачивание обновления: (скачано?, версия, сообщение) или ошибка.
    pub update_rx: Option<std::sync::mpsc::Receiver<Result<(bool, String, String), String>>>,
    /// Колбэки завершения фоновых задач (DoH/PowerShell и т.п.), выполняются в UI-потоке.
    pub bg_rx: Vec<std::sync::mpsc::Receiver<Box<dyn FnOnce(&mut App) + Send>>>,
    /// Сохраняемое состояние интерфейса (вкладка, аккордеоны, фильтр ленты).
    pub ui_state: UiState,
    ui_state_saved: String,
    /// Раскрытые группы в ленте активности.
    pub expanded_events: HashSet<String>,
    pub compat_search: String,
    pub compat_expanded: HashSet<String>,
    ui_scale_used: u32,
    tray_tg_error: bool,
    doh_retry_busy: bool,
    /// Проверка WARP-соединения (preflight-handshake) из настроек.
    pub warp_check_busy: bool,
    pub warp_check_result: Option<Result<String, String>>,
}

/// Допустимые масштабы интерфейса; всё остальное из config.json сводится к
/// ближайшему допустимому, чтобы не получить нерабочий zoom (0%, 300%).
pub fn normalize_scale(s: u32) -> u32 {
    if s < 112 {
        100
    } else if s < 137 {
        125
    } else {
        150
    }
}

pub fn resolve_light(pref: &str) -> bool {
    match pref {
        "light" => true,
        "system" => util::system_prefers_light(),
        _ => false,
    }
}

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let load = |fonts: &mut egui::FontDefinitions, key: &str, file: &str| -> bool {
        let p = format!("C:\\Windows\\Fonts\\{}", file);
        if let Ok(data) = std::fs::read(&p) {
            fonts.font_data.insert(key.to_string(), egui::FontData::from_owned(data).into());
            true
        } else {
            false
        }
    };
    let have_reg = load(&mut fonts, "segoe", "segoeui.ttf");
    let have_sb = load(&mut fonts, "seguisb", "seguisb.ttf");
    let have_bold = load(&mut fonts, "segoeuib", "segoeuib.ttf");
    let have_mono = load(&mut fonts, "consola", "consola.ttf");
    if have_reg {
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe".into());
    }
    if have_mono {
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "consola".into());
    }
    let mut sb_list: Vec<String> = Vec::new();
    if have_sb {
        sb_list.push("seguisb".into());
    } else if have_bold {
        sb_list.push("segoeuib".into());
    }
    if have_reg {
        sb_list.push("segoe".into());
    }
    sb_list.push("Ubuntu-Light".into());
    fonts.families.insert(FontFamily::Name("sb".into()), sb_list.clone());
    let mut b_list: Vec<String> = Vec::new();
    if have_bold {
        b_list.push("segoeuib".into());
    } else if have_sb {
        b_list.push("seguisb".into());
    }
    if have_reg {
        b_list.push("segoe".into());
    }
    b_list.push("Ubuntu-Light".into());
    fonts.families.insert(FontFamily::Name("bold".into()), b_list);
    ctx.set_fonts(fonts);
}

fn main_window_hwnd(cc: &eframe::CreationContext<'_>) -> isize {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match cc.window_handle().map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(w)) => w.hwnd.get() as isize,
        _ => 0,
    }
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, opts: LaunchOpts) -> App {
        setup_fonts(&cc.egui_ctx);
        egui_extras::install_image_loaders(&cc.egui_ctx);
        let paths = Paths::discover();
        let backend = Backend::new(paths);
        let cfg = backend.config();
        crate::i18n::set_english(cfg.lang == "en");
        cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::Title(
            crate::i18n::t("Просвет").to_string(),
        ));
        let snap = backend.snapshot();
        let light = resolve_light(&cfg.theme);
        let p = Palette::for_mode(light);
        p.apply(&cc.egui_ctx);
        cc.egui_ctx.set_zoom_factor(normalize_scale(cfg.ui_scale) as f32 / 100.0);
        let ui_scale_used = cfg.ui_scale;
        let compact = cfg.compact;
        let theme_pref_used = cfg.theme.clone();
        let lang_used = cfg.lang.clone();
        let tg_cf_edit = cfg.tg_proxy_cf_domains.clone();
        let tg_worker_edit = cfg.tg_proxy_worker_domains.clone();
        let ui_state = UiState::load(&backend.paths.data_dir);
        let ui_state_saved = serde_json::to_string(&ui_state).unwrap_or_default();
        let start_tab = Tab::from_key(&ui_state.tab).unwrap_or(Tab::Dashboard);
        let mut app = App {
            backend,
            tab: start_tab,
            cfg,
            snap,
            p,
            light,
            compact,
            theme_pref_used,
            svc_search: String::new(),
            proc_search: String::new(),
            protect_exe_input: String::new(),
            modal: None,
            tg_cf_edit,
            tg_worker_edit,
            modal_procs: Vec::new(),
            add_domain: String::new(),
            add_domain_msg: None,
            toast: None,
            last_seen_check: 0,
            test_select_note: None,
            closing: false,
            tray: None,
            hidden_to_tray: false,
            brand_tex: {
                image::load_from_memory(include_bytes!("../../assets/icon-64.png"))
                    .ok()
                    .map(|img| {
                        let rgba = img.to_rgba8();
                        let size = [rgba.width() as usize, rgba.height() as usize];
                        let ci = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                        cc.egui_ctx.load_texture("prosvet_brand", ci, egui::TextureOptions::LINEAR)
                    })
            },
            mica_dark: None,
            mica_ok: false,
            lang_used,
            tray_retry_at: None,
            update_rx: None,
            bg_rx: Vec::new(),
            ui_state,
            ui_state_saved,
            expanded_events: HashSet::new(),
            compat_search: String::new(),
            compat_expanded: HashSet::new(),
            ui_scale_used,
            tray_tg_error: false,
            doh_retry_busy: false,
            warp_check_busy: false,
            warp_check_result: None,
        };
        let hwnd = main_window_hwnd(cc);
        tray::init_service(
            app.backend.control(),
            cc.egui_ctx.clone(),
            hwnd,
            app.backend.paths.data_dir.clone(),
        );
        tray::install_close_handler(hwnd);
        app.tray = tray::Tray::new();
        if let Ok(t) = std::env::var("PROSVET_TAB") {
            app.tab = match t.as_str() {
                "services" => Tab::Services,
                "compat" => Tab::Compat,
                "strategies" => Tab::Strategies,
                "check" => Tab::Check,
                "lists" => Tab::Lists,
                "settings" => Tab::Settings,
                _ => Tab::Dashboard,
            };
        }
        if let Ok(t) = std::env::var("PROSVET_THEME") {
            if ["dark", "light", "system"].contains(&t.as_str()) {
                app.set_cfg(|c| c.theme = t);
            }
        }
        if let Ok(auto) = std::env::var("PROSVET_AUTO") {
            if auto.contains("check") {
                app.backend.run_check();
            }
            if auto.contains("update") && app.snap.lists.updated.map(|u| util::now_unix().saturating_sub(u) > 60).unwrap_or(true) {
                app.backend.update_lists();
            }
            if auto.contains("autopilot") {
                app.backend.run_autopilot();
            }
        }
        // Если DoH уже включён в конфиге (прошлый запуск/перезагрузка/смена сети),
        // переприменяем системные настройки при старте и чистим DNS-кэш: иначе
        // Windows может держать старые DNS/ответы и Instagram не откроется, пока
        // не переключить тумблер DoH вручную.
        let mut dns_proxy_err: Option<String> = None;
        if app.cfg.doh_enabled && app.cfg.doh_proxy {
            if let Err(e) = crate::dns_proxy::start() {
                dns_proxy_err = Some(e);
            }
        }
        if app.cfg.doh_enabled && app.snap.elevated {
            // PowerShell/netsh применяем в фоне: окно появляется сразу, а не
            // после 1–5 секунд ожидания синхронного запуска PowerShell.
            let data_dir = app.backend.paths.data_dir.clone();
            let proxy = app.cfg.doh_proxy;
            let ctrl = app.backend.control();
            let ctx = cc.egui_ctx.clone();
            std::thread::spawn(move || {
                let res = if proxy {
                    match dns_proxy_err {
                        Some(e) => Err(crate::i18n::fmt_t(
                            "Локальный DNS-прокси не запущен: {} (порт 53 занят другим приложением?)",
                            &[e],
                        )),
                        None => crate::doh::apply_system_local(&data_dir),
                    }
                } else {
                    crate::doh::apply_system(&data_dir)
                };
                match res {
                    Ok(msg) => {
                        ctrl.set_doh_start_error(None);
                        ctrl.push_event(1, crate::i18n::t("DoH применён при старте"), &msg);
                    }
                    Err(e) => {
                        let m = crate::i18n::fmt_t("DoH не применён при старте: {}", &[format!("{}", e)]);
                        ctrl.set_doh_start_error(Some(m.clone()));
                        ctrl.push_event(3, crate::i18n::t("DoH не применён при старте"), &m);
                    }
                }
                ctx.request_repaint();
            });
        } else if app.cfg.doh_enabled && app.cfg.doh_proxy {
            // Запуск без прав администратора: локальный DNS-прокси работает, но
            // системный DNS переключится только после повышения прав (кнопка питания).
            let msg = match dns_proxy_err {
                Some(e) => crate::i18n::fmt_t(
                    "Локальный DNS-прокси не запущен: {} (порт 53 занят другим приложением?)",
                    &[e],
                ),
                None => crate::i18n::t(
                    "Локальный DNS-фильтр применится после получения прав администратора (кнопка питания)",
                )
                .to_string(),
            };
            app.backend.push_event(
                1,
                crate::i18n::t("Локальный DNS-прокси"),
                &msg,
            );
            app.toast(Some(util::truncate_chars(&msg, 140)));
        }
        if opts.start && app.snap.elevated {
            app.backend.start();
        }
        if opts.minimized {
            cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        app
    }

    pub fn set_cfg(&mut self, f: impl FnOnce(&mut Config)) {
        let res = self.backend.set_config(f);
        self.cfg = self.backend.config();
        if let Err(e) = res {
            self.toast(Some(crate::i18n::fmt_t("Не удалось сохранить настройки: {}", &[format!("{}", e)])));
        }
    }

    pub fn toast(&mut self, msg: Option<String>) {
        self.toast = msg.map(|m| (m, Instant::now()));
    }

    /// Выполнить тяжёлую операцию (PowerShell/сеть) в фоне и вернуть результат
    /// в UI-поток через колбэк `Box<dyn FnOnce(&mut App)>`.
    pub fn spawn_bg<F>(&mut self, ctx: &egui::Context, f: F)
    where
        F: FnOnce() -> Box<dyn FnOnce(&mut App) + Send> + Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        self.bg_rx.push(rx);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let cb = f();
            let _ = tx.send(cb);
            ctx.request_repaint();
        });
    }

    pub fn show_main_window(&mut self, ctx: &egui::Context) {
        self.hidden_to_tray = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    pub fn power_clicked(&mut self) {
        if self.snap.status.is_active() {
            self.backend.stop();
            return;
        }
        if self.snap.elevated {
            self.backend.start();
        } else {
            // без прав администратора движок не запустить — перезапускаем приложение с UAC
            match procs::relaunch_elevated(&procs::elevated_relaunch_args()) {
                Ok(()) => std::process::exit(0),
                Err(e) => self.toast(Some(crate::i18n::fmt_t("Нужны права администратора: {}", &[format!("{}", e)]))),
            }
        }
    }

    pub fn open_protect_modal(&mut self) {
        let all = procs::enumerate_processes();
        self.modal_procs = procs::user_facing_processes(&all);
        self.proc_search.clear();
        self.protect_exe_input.clear();
        self.modal = Some(Modal::ProtectApp);
    }

    pub fn open_warp_apps_modal(&mut self) {
        let all = procs::enumerate_processes();
        self.modal_procs = procs::user_facing_processes(&all);
        self.proc_search.clear();
        self.protect_exe_input.clear();
        self.modal = Some(Modal::WarpApps);
    }

    /// Добавить/убрать приложение в списке WARP (режим «Выбранные приложения»).
    pub fn warp_app_toggle(&mut self, exe: &str) {
        let e = normalize_exe_name(exe);
        if e.is_empty() {
            return;
        }
        self.protect_exe_input.clear();
        self.set_cfg(|c| {
            if let Some(pos) = c.warp_apps.iter().position(|x| x.eq_ignore_ascii_case(&e)) {
                c.warp_apps.remove(pos);
            } else {
                c.warp_apps.push(e.clone());
            }
        });
    }

    pub fn protect_exe(&mut self, exe: &str, title: &str) {
        let mut exe_l = exe.trim().to_ascii_lowercase();
        if !exe_l.is_empty() && !exe_l.ends_with(".exe") {
            exe_l.push_str(".exe");
        }
        if exe_l.is_empty() {
            return;
        }
        self.protect_exe_input.clear();
        self.set_cfg(|c| {
            if !c.protected_apps.iter().any(|x| x.eq_ignore_ascii_case(&exe_l)) {
                c.protected_apps.push(exe_l.clone());
            }
        });
        self.backend.push_event(
            3,
            crate::i18n::t("Приложение добавлено в щит"),
            &crate::i18n::fmt_t("{} — трафик исключён из обхода, пока приложение запущено", &[format!("{}", title)]),
        );
        self.toast(Some(crate::i18n::fmt_t("«{}» под защитой щита", &[format!("{}", title)])));
        self.modal = None;
    }

    pub fn unprotect_exe(&mut self, exe: &str) {
        let exe_l = exe.to_ascii_lowercase();
        self.set_cfg(|c| c.protected_apps.retain(|x| !x.eq_ignore_ascii_case(&exe_l)));
        self.toast(Some(crate::i18n::fmt_t("«{}» убран из ручного списка", &[format!("{}", exe)])));
    }

    /// Повторить применение DoH из уведомления об ошибке (кнопка «Повторить»).
    pub fn retry_doh(&mut self, ctx: &egui::Context) {
        if self.doh_retry_busy {
            return;
        }
        self.doh_retry_busy = true;
        let data_dir = self.backend.paths.data_dir.clone();
        let proxy = self.cfg.doh_proxy;
        let ctx = ctx.clone();
        self.spawn_bg(&ctx, move || {
            let res = if proxy {
                match crate::dns_proxy::start() {
                    Ok(()) => crate::doh::apply_system_local(&data_dir),
                    Err(e) => Err(crate::i18n::fmt_t(
                        "Локальный DNS-прокси не запущен: {} (порт 53 занят другим приложением?)",
                        &[e],
                    )),
                }
            } else {
                crate::doh::apply_system(&data_dir)
            };
            Box::new(move |app: &mut App| {
                app.doh_retry_busy = false;
                match res {
                    Ok(msg) => {
                        app.set_cfg(|c| c.doh_enabled = true);
                        app.backend.set_doh_start_error(None);
                        app.backend.push_event(1, crate::i18n::t("DoH включён"), &msg);
                        app.toast(Some(msg));
                    }
                    Err(e) => {
                        let m = crate::i18n::fmt_t("DoH не применён при старте: {}", &[format!("{}", e)]);
                        app.backend.set_doh_start_error(Some(m.clone()));
                        app.backend.push_event(3, crate::i18n::t("DoH не применён при старте"), &m);
                        app.toast(Some(util::truncate_chars(&m, 140)));
                    }
                }
            })
        });
    }

    fn render(&mut self, ctx: &egui::Context) {
        let p = self.p;
        let compact = self.compact;

        egui::SidePanel::left("side")
            .resizable(false)
            .exact_width(if compact { 208.0 } else { 226.0 })
            .frame(egui::Frame::none().fill(p.side))
            .show(ctx, |ui| {
                self.sidebar(ui);
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(p.bg))
            .show(ctx, |ui| {
                egui::TopBottomPanel::top("topbar")
                    .frame(egui::Frame::none().fill(p.bg))
                    .exact_height(if compact { 52.0 } else { 60.0 })
                    .show_inside(ui, |ui| {
                        self.topbar(ui);
                    });
                egui::CentralPanel::default()
                    .frame(egui::Frame::none().fill(p.bg))
                    .show_inside(ui, |ui| {
                        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                            ui.add_space(if compact { 10.0 } else { 16.0 });
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                ui.add_space(if compact { 16.0 } else { 22.0 });
                                ui.vertical(|ui| {
                                    let w = (ui.available_width() - 6.0).max(200.0);
                                    ui.set_width(w);
                                    let pad = if compact { 14.0 } else { 18.0 };
                                    self.screen(ui, pad);
                                });
                            });
                            ui.add_space(26.0);
                        });
                    });
            });

        self.show_modals(ctx);
        self.show_toast(ctx);
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        let p = self.p;
        let compact = self.compact;
        let m = if compact { 10 } else { 14 };
        egui::Frame::none()
            .inner_margin(Margin {
                left: m as f32,
                right: m as f32,
                top: 16.0,
                bottom: 14.0,
            })
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                // brand
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 11.0;
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                    match &self.brand_tex {
                        Some(tex) => {
                            ui.painter().image(
                                tex.id(),
                                rect,
                                Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                                Color32::WHITE,
                            );
                        }
                        None => {
                            ui.painter().rect_filled(rect, Rounding::same(11.0_f32), p.accent);
                            draw_icon(
                                ui.painter(),
                                Rect::from_center_size(rect.center(), Vec2::splat(20.0)),
                                IconKind::Bolt,
                                Color32::from_rgb(7, 17, 26),
                                0.0,
                            );
                        }
                    }
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.add_space(1.0);
                        bold(ui, crate::i18n::t("Просвет"), 16.5, p.text);
                        ui.add_space(1.0);
                        sb(ui, "DPI BYPASS", 9.5, p.dim);
                    });
                });
                ui.add_space(if compact { 12.0 } else { 18.0 });

                let items: [(Tab, IconKind, &str, Option<String>); 7] = [
                    (Tab::Dashboard, IconKind::Dashboard, crate::i18n::t("Обзор"), None),
                    (Tab::Services, IconKind::Layers, crate::i18n::t("Сервисы"), Some(crate::probe::TARGETS.len().to_string())),
                    (Tab::Compat, IconKind::Gamepad, crate::i18n::t("Совместимость"), None),
                    (Tab::Strategies, IconKind::Bolt, crate::i18n::t("Стратегии"), None),
                    (Tab::Check, IconKind::Shield, crate::i18n::t("Проверка"), None),
                    (Tab::Lists, IconKind::Database, crate::i18n::t("Списки и IP"), None),
                    (Tab::Settings, IconKind::Sliders, crate::i18n::t("Настройки"), None),
                ];
                for (tab, icon, label, badge) in &items {
                    if nav_item(ui, &p, self.tab == *tab, *icon, label, badge.as_deref(), compact) {
                        self.tab = *tab;
                    }
                }

                // footer, pinned to the bottom of the sidebar
                let footer_h = 86.0;
                let free = ui.available_height() - footer_h;
                if free > 0.0 {
                    ui.add_space(free);
                } else {
                    ui.add_space(12.0);
                }
                egui::Frame::none()
                    .fill(p.w04)
                    .stroke(Stroke::new(1.0_f32, p.stroke))
                    .rounding(Rounding::same(14.0_f32))
                    .inner_margin(Margin::same(10.0_f32))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
                            ui.painter().rect_filled(r, Rounding::same(10.0_f32), p.tint_t);
                            draw_icon(
                                ui.painter(),
                                Rect::from_center_size(r.center(), Vec2::splat(17.0)),
                                IconKind::Wifi,
                                p.accent2,
                                1.9,
                            );
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                sb(ui, crate::i18n::t("Домашняя сеть"), 12.5, p.text);
                                dim_label(ui, util::hostname(), 11.0, p.muted);
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                dot(ui, if self.snap.status.is_active() { p.good } else { p.dim }, 7.0);
                            });
                        });
                    });
                ui.add_space(8.0);
                dim_label(ui, format!("v{} · Windows · Rust", VERSION), 11.0, p.dim);
            });
    }

    fn topbar(&mut self, ui: &mut Ui) {
        let p = self.p;
        let rect = ui.max_rect();
        ui.painter().line_segment(
            [Pos2::new(rect.left(), rect.bottom()), Pos2::new(rect.right(), rect.bottom())],
            Stroke::new(1.0_f32, p.stroke),
        );
        ui.horizontal_centered(|ui| {
            ui.add_space(24.0);
            bold(ui, self.tab.title(), 16.5, p.text);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(22.0);
                // status pill
                let pause_left = self
                    .snap
                    .paused_until
                    .map(|t| t.saturating_duration_since(Instant::now()).as_secs());
                let (label, bg, fg, dot_c, line) = if let Some(secs) = pause_left {
                    (
                        crate::i18n::fmt_t("Пауза · авто-вкл через {} мин", &[format!("{}", (secs + 59) / 60)]),
                        p.tint_w,
                        p.warn,
                        p.warn,
                        lerp(p.card, p.warn, 0.35),
                    )
                } else {
                    match &self.snap.status {
                    Status::Running { .. } => (
                        crate::i18n::t("Обход активен").to_string(),
                        p.tint_g,
                        p.green_txt,
                        p.good,
                        lerp(p.card, p.good, 0.35),
                    ),
                    Status::PausedByShield { apps, .. } => (
                        crate::i18n::fmt_t("Пауза: {}", &[format!("{}", util::truncate_chars(&apps.join(", "), 28))]),
                        p.tint_w,
                        p.warn,
                        p.warn,
                        lerp(p.card, p.warn, 0.35),
                    ),
                    Status::Stopped => (
                        crate::i18n::t("Обход выключен").to_string(),
                        p.w05,
                        p.muted,
                        p.dim,
                        p.stroke,
                    ),
                    Status::Error { .. } => (
                        crate::i18n::t("Ошибка движка").to_string(),
                        p.tint_r,
                        p.bad,
                        p.bad,
                        lerp(p.card, p.bad, 0.35),
                    ),
                    }
                };
                egui::Frame::none()
                    .fill(bg)
                    .stroke(Stroke::new(1.0_f32, line))
                    .rounding(Rounding::same(99.0_f32))
                    .inner_margin(Margin::symmetric(11.0_f32, 0.0_f32))
                    .show(ui, |ui| {
                        ui.set_height(34.0);
                        ui.horizontal_centered(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            dot(ui, dot_c, 7.0);
                            sb(ui, label, 12.0, fg);
                        });
                    });
                ui.add_space(8.0);
                let icon = if self.light { IconKind::Sun } else { IconKind::Moon };
                if icon_btn(ui, &p, icon, 34.0).clicked() {
                    let new_pref = if self.light { "dark" } else { "light" };
                    // theme_pref_used обновит update() при применении новой темы
                    // (если выставить его здесь, условие применения не сработает).
                    self.set_cfg(|c| c.theme = new_pref.to_string());
                }
            });
        });
    }

    fn show_toast(&mut self, ctx: &egui::Context) {
        let Some((msg, _)) = &self.toast else { return };
        let p = self.p;
        let msg = msg.clone();
        egui::Area::new(egui::Id::new("toast_area"))
            .anchor(Align2::RIGHT_BOTTOM, [-22.0, -20.0])
            .order(egui::Order::Foreground)
            .interactable(false)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(p.card)
                    .stroke(Stroke::new(1.0_f32, p.stroke2))
                    .rounding(Rounding::same(12.0_f32))
                    .inner_margin(Margin::symmetric(14.0_f32, 10.0_f32))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            dot(ui, p.accent2, 7.0);
                            sb(ui, msg, 12.5, p.text);
                        });
                    });
            });
    }

    fn show_modals(&mut self, ctx: &egui::Context) {
        let p = self.p;
        let Some(modal) = &self.modal else { return };
        match modal {
            Modal::ProtectApp => {
                let mut close = false;
                egui::Window::new(crate::i18n::t("Защитить приложение"))
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                    .default_width(540.0)
                    .show(ctx, |ui| {
                        ui.set_width(540.0);
                        dim_label(
                            ui,
                            crate::i18n::t("Выберите запущенное приложение или введите имя exe (например, mygame.exe) — его трафик будет исключён из обхода, а обход приостановится, пока оно работает (compat-режим)."),
                            12.0,
                            p.muted,
                        );
                        ui.add_space(4.0);
                        text_edit(ui, &p, &mut self.proc_search, crate::i18n::t("Поиск процесса…"), 520.0);
                        ui.add_space(4.0);
                        let q = self.proc_search.to_ascii_lowercase();
                        let list: Vec<ProcInfo> = self
                            .modal_procs
                            .iter()
                            .filter(|pr| q.is_empty() || pr.name.to_ascii_lowercase().contains(&q))
                            .take(80)
                            .cloned()
                            .collect();
                        let mut add: Option<(String, String)> = None;
                        // Ручное добавление по имени exe (игры, которых сейчас нет в списке процессов)
                        ui.add_space(2.0);
                        dim_label(
                            ui,
                            crate::i18n::t("Или добавьте игру/приложение по имени exe:"),
                            11.5,
                            p.muted,
                        );
                        ui.horizontal(|ui| {
                            text_edit(
                                ui,
                                &p,
                                &mut self.protect_exe_input,
                                crate::i18n::t("например, mygame.exe"),
                                360.0,
                            );
                            let val = self.protect_exe_input.trim().to_string();
                            if btn(ui, &p, crate::i18n::t("Добавить"), false, true, !val.is_empty()) {
                                let disp = val
                                    .trim_end_matches(".exe")
                                    .trim_end_matches(".EXE")
                                    .to_string();
                                add = Some((val, disp));
                            }
                        });
                        ui.add_space(4.0);
                        let (line_r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                        ui.painter().rect_filled(line_r, Rounding::ZERO, p.w08);
                        ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                            for pr in &list {
                                ui.horizontal(|ui| {
                                    ui.set_min_height(28.0);
                                    let display = pr.name.trim_end_matches(".exe");
                                    sb(ui, display, 13.0, p.text);
                                    dim_label(ui, format!("pid {}", pr.pid), 11.5, p.dim);
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let already = self
                                            .cfg
                                            .protected_apps
                                            .iter()
                                            .any(|x| x.eq_ignore_ascii_case(&pr.name));
                                        if already {
                                            pill(ui, &p, crate::i18n::t("уже в щите"), p.tint_g, p.green_txt);
                                        } else if btn(ui, &p, crate::i18n::t("Защитить"), false, true, true) {
                                            add = Some((pr.name.clone(), display.to_string()));
                                        }
                                    });
                                });
                                ui.separator();
                            }
                            if list.is_empty() {
                                dim_label(ui, crate::i18n::t("Ничего не найдено"), 12.5, p.muted);
                            }
                        });
                        if let Some((exe, title)) = add {
                            self.protect_exe(&exe, &title);
                        }
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if btn(ui, &p, crate::i18n::t("Закрыть"), false, false, true) {
                                close = true;
                            }
                            dim_label(ui, crate::i18n::t("Тот же список — в «Совместимость → Правила щита»."), 11.5, p.dim);
                        });
                    });
                if close {
                    self.modal = None;
                }
            }
            Modal::WarpApps => {
                let mut close = false;
                let mut toggle: Option<String> = None;
                egui::Window::new(crate::i18n::t("Приложения через WARP"))
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                    .default_width(560.0)
                    .show(ctx, |ui| {
                        ui.set_width(560.0);
                        dim_label(
                            ui,
                            crate::i18n::t("Отметьте приложения, чей трафик пойдёт через встроенный WARP, пока они запущены. Можно выбрать процесс из списка или ввести имя exe."),
                            12.0,
                            p.muted,
                        );
                        ui.add_space(4.0);
                        text_edit(ui, &p, &mut self.proc_search, crate::i18n::t("Поиск процесса…"), 540.0);
                        ui.add_space(4.0);
                        dim_label(ui, crate::i18n::t("Или добавьте приложение по имени exe:"), 12.0, p.muted);
                        ui.horizontal(|ui| {
                            text_edit(
                                ui,
                                &p,
                                &mut self.protect_exe_input,
                                crate::i18n::t("например, chrome.exe"),
                                360.0,
                            );
                            let val = normalize_exe_name(&self.protect_exe_input);
                            if btn(ui, &p, crate::i18n::t("Добавить"), false, true, !val.is_empty()) {
                                if !self.cfg.warp_apps.iter().any(|x| x.eq_ignore_ascii_case(&val)) {
                                    toggle = Some(val);
                                }
                                self.protect_exe_input.clear();
                            }
                        });
                        ui.add_space(4.0);
                        ui.separator();
                        let q = self.proc_search.trim().to_ascii_lowercase();
                        let list: Vec<ProcInfo> = self
                            .modal_procs
                            .iter()
                            .filter(|pr| q.is_empty() || pr.name.to_ascii_lowercase().contains(&q))
                            .take(80)
                            .cloned()
                            .collect();
                        ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                            for pr in &list {
                                let selected = self
                                    .cfg
                                    .warp_apps
                                    .iter()
                                    .any(|x| x.eq_ignore_ascii_case(&pr.name));
                                ui.horizontal(|ui| {
                                    ui.set_min_height(28.0);
                                    let display = pr.name.trim_end_matches(".exe");
                                    sb(ui, display, 13.0, p.text);
                                    dim_label(ui, &format!("pid {}", pr.pid), 12.0, p.dim);
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if selected {
                                            if btn(ui, &p, crate::i18n::t("Убрать"), false, true, true) {
                                                toggle = Some(pr.name.clone());
                                            }
                                            pill(ui, &p, crate::i18n::t("выбрано"), p.tint_g, p.green_txt);
                                        } else if btn(ui, &p, crate::i18n::t("Добавить"), false, true, true) {
                                            toggle = Some(pr.name.clone());
                                        }
                                    });
                                });
                                ui.separator();
                            }
                            if list.is_empty() {
                                dim_label(ui, crate::i18n::t("Ничего не найдено"), 12.5, p.muted);
                            }
                        });
                        if let Some(exe) = toggle {
                            self.warp_app_toggle(&exe);
                        }
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if btn(ui, &p, crate::i18n::t("Закрыть"), false, false, true) {
                                close = true;
                            }
                            dim_label(
                                ui,
                                crate::i18n::t("Список хранится в настройках (config.json) и применяется без перезапуска движка."),
                                12.0,
                                p.dim,
                            );
                        });
                    });
                if close {
                    self.modal = None;
                    self.proc_search.clear();
                    self.protect_exe_input.clear();
                }
            }
            Modal::AddDomain => {
                let mut close = false;
                egui::Window::new(crate::i18n::t("Добавить домен в обход"))
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                    .default_width(460.0)
                    .show(ctx, |ui| {
                        ui.set_width(460.0);
                        dim_label(
                            ui,
                            crate::i18n::t("Домен попадёт в list-general-user.txt и будет обрабатываться стратегиями из list-general. Если обход включён, он перезапустится."),
                            12.0,
                            p.muted,
                        );
                        ui.add_space(6.0);
                        let resp = text_edit(ui, &p, &mut self.add_domain, crate::i18n::t("например, example.com"), 440.0);
                        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if let Some(msg) = &self.add_domain_msg {
                            dim_label(ui, msg.clone(), 12.0, p.green_txt);
                        }
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            let go = btn(ui, &p, crate::i18n::t("Добавить"), true, false, true) || enter;
                            if go {
                                match crate::lists::add_user_domain(&self.backend.paths, &self.add_domain) {
                                    Ok(()) => {
                                        let d = self.add_domain.trim().to_ascii_lowercase();
                                        self.add_domain.clear();
                                        self.add_domain_msg = Some(crate::i18n::fmt_t("Добавлено: {}", &[format!("{}", d)]));
                                        let active = self.snap.status.is_active();
                                        if active {
                                            self.backend.stop();
                                            self.backend.start();
                                        }
                                        self.backend.push_event(
                                            1,
                                            crate::i18n::t("Добавлен свой домен"),
                                            &crate::i18n::fmt_t("{} — список list-general-user.txt", &[format!("{}", d)]),
                                        );
                                        self.backend.reload_lists();
                                    }
                                    Err(e) => self.add_domain_msg = Some(crate::i18n::fmt_t("Ошибка: {}", &[format!("{}", e)])),
                                }
                            }
                            if btn(ui, &p, crate::i18n::t("Закрыть"), false, false, true) {
                                close = true;
                            }
                        });
                    });
                if close {
                    self.modal = None;
                    self.add_domain_msg = None;
                }
            }
        }
    }
}

fn nav_item(ui: &mut Ui, p: &Palette, active: bool, icon: IconKind, label: &str, badge: Option<&str>, compact: bool) -> bool {
    let h = if compact { 36.0 } else { 40.0 };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::click());
    let painter = ui.painter();
    if active {
        painter.rect_filled(rect, Rounding::same(12.0_f32), p.tint_a2);
        let bar = Rect::from_min_size(Pos2::new(rect.left() - 10.0, rect.top() + 9.0), Vec2::new(3.0, rect.height() - 18.0));
        painter.rect_filled(bar, Rounding::same(2.0_f32), p.accent);
    } else if resp.hovered() {
        painter.rect_filled(rect, Rounding::same(12.0_f32), p.w04);
    }
    let ic = Rect::from_center_size(Pos2::new(rect.left() + 22.0, rect.center().y), Vec2::splat(18.0));
    draw_icon(painter, ic, icon, if active { p.strong } else { p.muted }, 1.8);
    painter.text(
        Pos2::new(rect.left() + 42.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::new(13.5, if active { fam_sb() } else { FontFamily::Proportional }),
        if active { p.strong } else { p.muted },
    );
    if let Some(b) = badge {
        let br = Rect::from_center_size(Pos2::new(rect.right() - 22.0, rect.center().y), Vec2::new(26.0, 18.0));
        painter.rect_filled(br, Rounding::same(9.0_f32), p.tint_a2);
        painter.text(br.center(), Align2::CENTER_CENTER, b, FontId::new(11.0, fam_sb()), p.blue_txt);
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

impl eframe::App for App {
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        if self.cfg.mica && self.mica_ok {
            // Прозрачный фон окна — видна DWM Mica-подложка.
            [0.0, 0.0, 0.0, 0.0]
        } else {
            visuals.panel_fill.to_normalized_gamma_f32()
        }
    }

    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.snap = self.backend.snapshot();
        self.cfg = self.backend.config();
        // Колбэки фоновых задач (DoH и т.п.).
        if !self.bg_rx.is_empty() {
            let mut callbacks: Vec<Box<dyn FnOnce(&mut App) + Send>> = Vec::new();
            let mut i = 0;
            while i < self.bg_rx.len() {
                let mut remove = false;
                match self.bg_rx[i].try_recv() {
                    Ok(cb) => {
                        callbacks.push(cb);
                        remove = true;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => remove = true,
                }
                if remove {
                    self.bg_rx.remove(i);
                } else {
                    i += 1;
                }
            }
            for cb in callbacks {
                cb(self);
            }
        }
        // Результат фоновой проверки/скачивания обновления.
        {
            let mut clear = false;
            let mut result = None;
            if let Some(rx) = self.update_rx.as_ref() {
                match rx.try_recv() {
                    Ok(r) => {
                        result = Some(r);
                        clear = true;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => clear = true,
                }
            }
            if clear {
                self.update_rx = None;
            }
            if let Some(res) = result {
                match res {
                    Ok((true, ver, msg)) => {
                        self.backend.push_event(
                            1,
                            crate::i18n::t("Обновление загружено"),
                            &crate::i18n::fmt_t(
                                "{} — установится при выходе из Просвета",
                                &[format!("{}", msg)],
                            ),
                        );
                        self.toast(Some(crate::i18n::fmt_t(
                            "Обновление {} загружено — установится при выходе",
                            &[ver],
                        )));
                    }
                    Ok((false, _, _)) => {
                        self.toast(Some(crate::i18n::fmt_t(
                            "Установлена последняя версия ({})",
                            &[format!("{}", crate::VERSION)],
                        )));
                    }
                    Err(e) => {
                        self.toast(Some(crate::util::truncate_chars(&e, 140)));
                    }
                }
            }
        }
        let tg_has_error = self.snap.tg_proxy.error.is_some();
        if self.cfg.lang != self.lang_used {
            self.lang_used = self.cfg.lang.clone();
            crate::i18n::set_english(self.cfg.lang == "en");
            self.tray = tray::Tray::new_with(tg_has_error);
            self.tray_tg_error = tg_has_error;
            if self.tray.is_some() {
                self.tray_retry_at = None;
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(
                crate::i18n::t("Просвет").to_string(),
            ));
        }
        // Ошибка Telegram-прокси → в меню трея появляется пункт «Повторить подбор».
        if self.tray.is_some() && tg_has_error != self.tray_tg_error {
            self.tray = tray::Tray::new_with(tg_has_error);
            self.tray_tg_error = tg_has_error;
        }
        // Если трей не создался при старте (например, Explorer ещё не готов
        // после входа в Windows) — периодически пробуем снова.
        if self.tray.is_none() {
            let due = self
                .tray_retry_at
                .map(|t| Instant::now() >= t)
                .unwrap_or(true);
            if due {
                self.tray = tray::Tray::new_with(tg_has_error);
                self.tray_tg_error = tg_has_error;
                if self.tray.is_some() {
                    self.tray_retry_at = None;
                } else {
                    self.tray_retry_at = Some(Instant::now() + Duration::from_secs(5));
                }
            }
        }
        tray::set_close_policy(self.cfg.close_to_tray && self.tray.is_some());

        // Трей: меню и двойной клик по иконке
        for act in tray::Tray::poll_actions() {
            match act {
                tray::TrayAction::Show => self.show_main_window(ctx),
                tray::TrayAction::Toggle => self.power_clicked(),
                tray::TrayAction::PauseHour => {
                    self.backend.pause_hour();
                    self.toast(Some(crate::i18n::t("Пауза на 1 час — обход выключен").into()));
                }
                tray::TrayAction::Check => {
                    self.show_main_window(ctx);
                    self.tab = Tab::Check;
                    self.backend.run_check();
                }
                tray::TrayAction::Autopilot => {
                    self.show_main_window(ctx);
                    self.tab = Tab::Strategies;
                    self.backend.run_autopilot();
                }
                tray::TrayAction::Compat => {
                    self.show_main_window(ctx);
                    self.tab = Tab::Compat;
                }
                tray::TrayAction::TgReprobe => {
                    // Сам запрос уже отправлен фоновым обработчиком меню трея.
                    self.toast(Some(crate::i18n::t("Повторяю подбор транспорта Telegram-прокси…").into()));
                }
                tray::TrayAction::Quit => {
                    self.closing = true;
                    self.backend.stop();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        if let Some(t) = self.tray.as_mut() {
            let st = if self.snap.paused_until.is_some() {
                crate::i18n::t("пауза (авто-включение через час)").to_string()
            } else {
                match &self.snap.status {
                    Status::Running { .. } => crate::i18n::t("обход активен").to_string(),
                    Status::PausedByShield { .. } => crate::i18n::t("пауза (щит)").to_string(),
                    Status::Error { .. } => crate::i18n::t("ошибка движка").to_string(),
                    Status::Stopped => crate::i18n::t("обход выключен").to_string(),
                }
            };
            let mut tip = crate::i18n::fmt_t("Просвет · {}", &[format!("{}", st)]);
            if let Status::Running { strategy, .. } = &self.snap.status {
                let em = if self.cfg.engine_mode == "native" { "native" } else { "compat" };
                tip.push_str(&format!(" · {} {}", em, strategy));
            }
            let tg = &self.snap.tg_proxy;
            if tg.error.is_some() {
                tip.push_str(&format!(" · {}", crate::i18n::t("Telegram-прокси: ошибка")));
            } else if tg.running {
                tip.push_str(&format!(
                    " · {} ({})",
                    crate::i18n::t("Telegram-прокси: работает"),
                    tg.transport
                ));
            } else if tg.enabled {
                tip.push_str(&format!(" · {}", crate::i18n::t("Telegram-прокси: запуск")));
            } else {
                tip.push_str(&format!(" · {}", crate::i18n::t("Telegram-прокси: выключен")));
            }
            t.set_tooltip(&tip);
        }
        if self.cfg.theme != self.theme_pref_used {
            self.theme_pref_used = self.cfg.theme.clone();
            let light = resolve_light(&self.cfg.theme);
            if light != self.light {
                self.light = light;
                self.p = Palette::for_mode(light);
                self.p.apply(ctx);
                self.p.set_mica_alpha(self.cfg.mica && self.mica_ok);
            }
        }
        if self.cfg.ui_scale != self.ui_scale_used {
            self.ui_scale_used = self.cfg.ui_scale;
            ctx.set_zoom_factor(normalize_scale(self.cfg.ui_scale) as f32 / 100.0);
        }
        self.compact = self.cfg.compact;

        // Mica (Windows 11; на Windows 10 apply_mica вернёт ошибку — остаёмся
        // с обычным непрозрачным фоном).
        let want_dark = !self.light;
        if self.cfg.mica {
            if self.mica_dark != Some(want_dark) {
                self.mica_ok = window_vibrancy::apply_mica(frame, Some(want_dark)).is_ok();
                self.mica_dark = Some(want_dark);
                self.p.set_mica_alpha(self.mica_ok);
            }
        } else if self.mica_dark.is_some() {
            let _ = window_vibrancy::clear_mica(frame);
            self.mica_dark = None;
            if self.mica_ok {
                self.mica_ok = false;
                self.p = Palette::for_mode(self.light);
            }
        }

        if self.toast.as_ref().map(|(_, t)| t.elapsed() > Duration::from_secs(5)).unwrap_or(false) {
            self.toast = None;
        }
        if self.snap.checks_done != self.last_seen_check {
            self.last_seen_check = self.snap.checks_done;
        }
        // Закрытие окна: по умолчанию прячемся в трей (обход продолжает работу),
        // выход — только через меню трея «Выход» (или если close_to_tray выкл.).
        if !self.closing && ctx.input(|i| i.viewport().close_requested()) {
            if self.cfg.close_to_tray && self.tray.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.hidden_to_tray = true;
            } else {
                self.closing = true;
                self.backend.stop();
            }
        }

        // Сохраняем состояние интерфейса (вкладка, аккордеоны, фильтр ленты)
        // при любом изменении — переживает перезапуск и обновление.
        self.ui_state.tab = self.tab.key().to_string();
        if let Ok(now) = serde_json::to_string(&self.ui_state) {
            if now != self.ui_state_saved {
                if self.ui_state.save(&self.backend.paths.data_dir) {
                    self.ui_state_saved = now;
                }
            }
        }

        self.render(ctx);
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // Если обновление скачано и проверено (кнопка «Проверить обновления»),
        // применяем его после завершения процесса и перезапускаем Просвет.
        if crate::update::read_staged(&self.backend.paths.data_dir).is_some() {
            let active = self.backend.snapshot().status.is_active();
            if crate::update::spawn_apply(
                &self.backend.paths.data_dir,
                std::process::id(),
                active,
            )
            .is_err()
            {
                crate::update::discard_staged(&self.backend.paths.data_dir);
            }
        }
        // Backend::drop останавливает движок и контроллер
    }
}
