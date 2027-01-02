//! Иконка в системном трее (tray-icon + muda): меню действий и всплывающая
//! подсказка со статусом. События меню и кликов опрашиваются из egui-update.

use crate::backend::BackendControl;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Duration;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TrayAction {
    Show,
    Toggle,
    PauseHour,
    Check,
    Autopilot,
    Compat,
    TgReprobe,
    Quit,
}

impl TrayAction {
    fn from_menu_id(id: &str) -> Option<TrayAction> {
        match id {
            "show" => Some(TrayAction::Show),
            "toggle" => Some(TrayAction::Toggle),
            "pause" => Some(TrayAction::PauseHour),
            "check" => Some(TrayAction::Check),
            "autopilot" => Some(TrayAction::Autopilot),
            "compat" => Some(TrayAction::Compat),
            "tg_reprobe" => Some(TrayAction::TgReprobe),
            "quit" => Some(TrayAction::Quit),
            _ => None,
        }
    }
}

/// Канал в фоновый обработчик меню трея (работает независимо от перерисовки egui).
static SERVICE_TX: OnceLock<Mutex<mpsc::Sender<TrayAction>>> = OnceLock::new();
/// Очередь действий, которым нужен контекст UI (вкладка/окно).
static UI_QUEUE: OnceLock<Mutex<Vec<TrayAction>>> = OnceLock::new();
/// Политика кнопки X: true — скрыть в трей, false — выйти из приложения.
static CLOSE_TO_TRAY: AtomicBool = AtomicBool::new(true);
static OLD_WNDPROC: AtomicIsize = AtomicIsize::new(0);
static INSTALLED_HWND: AtomicIsize = AtomicIsize::new(0);
/// Backend/каталог данных для корректного выхода по X (когда прятаться не нужно).
static QUIT_INFO: OnceLock<(BackendControl, PathBuf)> = OnceLock::new();

fn send_service(a: TrayAction) {
    if let Some(m) = SERVICE_TX.get() {
        if let Ok(tx) = m.lock() {
            let _ = tx.send(a);
        }
    }
}

fn queue_ui(a: TrayAction) {
    if let Some(q) = UI_QUEUE.get() {
        if let Ok(mut g) = q.lock() {
            g.push(a);
        }
    }
}

fn drain_ui() -> Vec<TrayAction> {
    UI_QUEUE
        .get()
        .and_then(|q| q.lock().ok().map(|mut g| std::mem::take(&mut *g)))
        .unwrap_or_default()
}

#[cfg(windows)]
mod w32 {
    #[link(name = "user32")]
    extern "system" {
        pub fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
        pub fn SetForegroundWindow(hwnd: isize) -> i32;
        pub fn IsIconic(hwnd: isize) -> i32;
        pub fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        pub fn SetWindowLongPtrW(hwnd: isize, index: i32, value: isize) -> isize;
        pub fn CallWindowProcW(
            prev: isize,
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize;
        pub fn RegisterHotKey(hwnd: isize, id: i32, modifiers: u32, vk: u32) -> i32;
    }
    pub const SW_HIDE: i32 = 0;
    pub const SW_SHOW: i32 = 5;
    pub const SW_RESTORE: i32 = 9;
    pub const GWLP_WNDPROC: i32 = -4;
    pub const WM_CLOSE: u32 = 0x0010;
    pub const WM_HOTKEY: u32 = 0x0312;
    pub const HOTKEY_ID: i32 = 0x5001;
    pub const MOD_ALT: u32 = 0x0001;
    pub const MOD_CONTROL: u32 = 0x0002;
    pub const MOD_NOREPEAT: u32 = 0x4000;
    pub const VK_P: u32 = 0x50;
}

/// Переключить обход по глобальной горячей клавише (Ctrl+Alt+P).
fn hotkey_toggle(ctrl: &BackendControl) {
    if ctrl.is_active() {
        ctrl.stop();
    } else if ctrl.is_elevated() {
        ctrl.start();
    } else {
        match crate::procs::relaunch_elevated(&crate::procs::elevated_relaunch_args()) {
            Ok(()) => {
                ctrl.shutdown_and_wait(Duration::from_secs(5));
                std::process::exit(0);
            }
            Err(e) => ctrl.push_event(
                3,
                crate::i18n::t("Нужны права администратора"),
                &format!("{}", e),
            ),
        }
    }
}

/// Обновлять политику закрытия окна (вызывается из App::update каждый кадр).
pub fn set_close_policy(close_to_tray: bool) {
    CLOSE_TO_TRAY.store(close_to_tray, Ordering::Relaxed);
}

#[cfg(windows)]
unsafe extern "system" fn close_subclass_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if msg == w32::WM_HOTKEY && wparam == w32::HOTKEY_ID as usize {
        // Горячая клавиша приходит сообщением (короткие нажатия не теряются,
        // в отличие от опроса GetAsyncKeyState раз в кадр).
        if let Some((ctrl, _)) = QUIT_INFO.get() {
            let ctrl = ctrl.clone();
            std::thread::spawn(move || hotkey_toggle(&ctrl));
        }
        return 0;
    }
    if msg == w32::WM_CLOSE {
        if CLOSE_TO_TRAY.load(Ordering::Relaxed) {
            // Прячем окно в трей напрямую, не полагаясь на egui close_requested.
            w32::ShowWindow(hwnd, w32::SW_HIDE);
            return 0;
        }
        // Выход из приложения: скрываем окно и завершаемся в фоне (как трей-«Выход»).
        w32::ShowWindow(hwnd, w32::SW_HIDE);
        if let Some((ctrl, dir)) = QUIT_INFO.get() {
            let ctrl = ctrl.clone();
            let dir = dir.clone();
            std::thread::spawn(move || quit_now(&ctrl, &dir));
        }
        return 0;
    }
    let old = OLD_WNDPROC.load(Ordering::Relaxed);
    if old != 0 {
        w32::CallWindowProcW(old, hwnd, msg, wparam, lparam)
    } else {
        0
    }
}

/// Подменить оконную процедуру главного окна, чтобы кнопка X (WM_CLOSE)
/// работала всегда, даже если цикл egui не обрабатывает close_requested.
pub fn install_close_handler(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    if INSTALLED_HWND.swap(hwnd, Ordering::SeqCst) == hwnd {
        return;
    }
    #[cfg(windows)]
    unsafe {
        let old = w32::GetWindowLongPtrW(hwnd, w32::GWLP_WNDPROC);
        if old == 0 {
            INSTALLED_HWND.store(0, Ordering::SeqCst);
            return;
        }
        OLD_WNDPROC.store(old, Ordering::SeqCst);
        let new_proc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize =
            close_subclass_proc;
        let prev = w32::SetWindowLongPtrW(hwnd, w32::GWLP_WNDPROC, new_proc as isize);
        if prev == 0 {
            OLD_WNDPROC.store(0, Ordering::SeqCst);
            INSTALLED_HWND.store(0, Ordering::SeqCst);
            return;
        }
        // Ctrl+Alt+P: глобальная горячая клавиша через WM_HOTKEY.
        let _ = w32::RegisterHotKey(
            hwnd,
            w32::HOTKEY_ID,
            w32::MOD_CONTROL | w32::MOD_ALT | w32::MOD_NOREPEAT,
            w32::VK_P,
        );
    }
}

/// Показать/восстановить главное окно напрямую через Win32: egui-команды
/// не доходят, пока свёрнутое/скрытое окно не перерисуется, а меню трея
/// должно работать сразу.
pub fn show_main_window(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    #[cfg(windows)]
    unsafe {
        if w32::IsIconic(hwnd) != 0 {
            w32::ShowWindow(hwnd, w32::SW_RESTORE);
        } else {
            w32::ShowWindow(hwnd, w32::SW_SHOW);
        }
        w32::SetForegroundWindow(hwnd);
    }
}

fn quit_now(ctrl: &BackendControl, data_dir: &Path) {
    // Повторный WM_CLOSE/Quit не должен запускать второй apply_update.
    static QUITTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if QUITTING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    // Скачанное обновление применяем ДО выхода: PowerShell ждёт завершения
    // нашего pid, заменяет exe и перезапускает Просвет.
    if crate::update::read_staged(data_dir).is_some() {
        if crate::update::spawn_apply(data_dir, std::process::id(), ctrl.is_active()).is_err() {
            crate::update::discard_staged(data_dir);
        }
    }
    ctrl.shutdown_and_wait(Duration::from_secs(5));
    std::process::exit(0);
}

/// Запустить фоновый обработчик меню/иконки трея. Вызывается один раз при
/// старте приложения. Обработчик не зависит от `App::update`: при свёрнутом
/// или скрытом окне egui может не перерисовываться, но события меню приходят
/// через оконный message loop, и действия должны срабатывать сразу.
pub fn init_service(ctrl: BackendControl, ctx: eframe::egui::Context, hwnd: isize, data_dir: PathBuf) {
    if SERVICE_TX.get().is_some() {
        return;
    }
    let (tx, rx) = mpsc::channel::<TrayAction>();
    if SERVICE_TX.set(Mutex::new(tx)).is_err() {
        return;
    }
    let _ = QUIT_INFO.set((ctrl.clone(), data_dir.clone()));
    std::thread::spawn(move || {
        while let Ok(act) = rx.recv() {
            match act {
                TrayAction::Show => {
                    show_main_window(hwnd);
                    queue_ui(TrayAction::Show);
                    ctx.request_repaint();
                }
                TrayAction::Toggle => {
                    if ctrl.is_active() {
                        ctrl.stop();
                    } else if ctrl.is_elevated() {
                        ctrl.start();
                    } else {
                        match crate::procs::relaunch_elevated(&crate::procs::elevated_relaunch_args()) {
                            Ok(()) => {
                                ctrl.shutdown_and_wait(Duration::from_secs(3));
                                std::process::exit(0);
                            }
                            Err(e) => ctrl.push_event(
                                3,
                                crate::i18n::t("Нужны права администратора"),
                                &format!("{}", e),
                            ),
                        }
                    }
                    ctx.request_repaint();
                }
                TrayAction::PauseHour => {
                    ctrl.pause_hour();
                    ctx.request_repaint();
                }
                TrayAction::Check => {
                    show_main_window(hwnd);
                    queue_ui(TrayAction::Check);
                    ctx.request_repaint();
                }
                TrayAction::Autopilot => {
                    show_main_window(hwnd);
                    queue_ui(TrayAction::Autopilot);
                    ctx.request_repaint();
                }
                TrayAction::Compat => {
                    show_main_window(hwnd);
                    queue_ui(TrayAction::Compat);
                    ctx.request_repaint();
                }
                TrayAction::TgReprobe => {
                    ctrl.tg_reprobe();
                    queue_ui(TrayAction::TgReprobe);
                    ctx.request_repaint();
                }
                TrayAction::Quit => quit_now(&ctrl, &data_dir),
            }
        }
    });
}

pub struct Tray {
    icon: TrayIcon,
    last_tooltip: String,
}

fn point_in_poly(x: f32, y: f32, poly: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let n = poly.len();
    let mut j = n - 1;
    for i in 0..n {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        if ((yi > y) != (yj > y)) && (x < (xj - xi) * (y - yi) / (yj - yi) + xi) {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Иконка 32×32: фирменный знак — скруглённый квадрат с градиентом
/// #6f8cff → #33d1bf и белой молнией (как у иконки приложения в панели задач).
fn make_icon() -> Option<Icon> {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    let bolt = [
        (18.6, 5.6),
        (11.0, 17.3),
        (15.3, 17.3),
        (12.7, 26.6),
        (21.2, 14.6),
        (16.8, 14.6),
    ];
    for y in 0..size {
        for x in 0..size {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;
            // rounded square half=13.2, radius=4.2 centered at 16 (~8% padding)
            let r = 4.2f32;
            let half = 13.2f32 - r;
            let qx = (px - 16.0).abs() - half;
            let qy = (py - 16.0).abs() - half;
            let outside = ((qx.max(0.0)).powi(2) + (qy.max(0.0)).powi(2)).sqrt();
            let sd = outside + qx.max(qy).min(0.0) - r;
            let cov = (0.5 - sd).clamp(0.0, 1.0);
            if cov <= 0.0 {
                continue;
            }
            let t = ((x + y) as f32 / 62.0).clamp(0.0, 1.0);
            let mut c = [
                (0x6f as f32 * (1.0 - t) + 0x33 as f32 * t) as u8,
                (0x8c as f32 * (1.0 - t) + 0xd1 as f32 * t) as u8,
                (0xff as f32 * (1.0 - t) + 0xbf as f32 * t) as u8,
            ];
            // мягкий верхний блик
            let hi = ((1.0 - py / 32.0) * 0.14).clamp(0.0, 1.0);
            for ch in c.iter_mut() {
                *ch = (*ch as f32 * (1.0 - hi) + 255.0 * hi).clamp(0.0, 255.0) as u8;
            }
            if point_in_poly(px, py, &bolt) {
                c = [255, 255, 255];
            }
            let idx = (y * size + x) * 4;
            rgba[idx] = c[0];
            rgba[idx + 1] = c[1];
            rgba[idx + 2] = c[2];
            rgba[idx + 3] = (cov * 255.0).round() as u8;
        }
    }
    Icon::from_rgba(rgba, size as u32, size as u32).ok()
}

impl Tray {
    pub fn new() -> Option<Tray> {
        Tray::new_with(false)
    }

    /// `tg_error = true` добавляет в меню пункт «Ошибка прокси — повторить подбор».
    pub fn new_with(tg_error: bool) -> Option<Tray> {
        let menu = Menu::new();
        let show = MenuItem::with_id("show", crate::i18n::t("Открыть Просвет"), true, None);
        let toggle = MenuItem::with_id("toggle", crate::i18n::t("Вкл / выкл обход"), true, None);
        let pause = MenuItem::with_id("pause", crate::i18n::t("Пауза на 1 час"), true, None);
        let check = MenuItem::with_id("check", crate::i18n::t("Проверить сервисы"), true, None);
        let autopilot = MenuItem::with_id("autopilot", crate::i18n::t("Автопилот стратегий"), true, None);
        let compat = MenuItem::with_id("compat", crate::i18n::t("Совместимость"), true, None);
        let tg_retry = MenuItem::with_id(
            "tg_reprobe",
            crate::i18n::t("Ошибка прокси — повторить подбор"),
            true,
            None,
        );
        let quit = MenuItem::with_id("quit", crate::i18n::t("Выход"), true, None);
        let sep1 = PredefinedMenuItem::separator();
        let sep2 = PredefinedMenuItem::separator();
        if tg_error {
            menu.append_items(&[
                &show, &sep1, &toggle, &pause, &check, &tg_retry, &autopilot, &compat, &sep2, &quit,
            ])
            .ok()?;
        } else {
            menu.append_items(&[
                &show, &sep1, &toggle, &pause, &check, &autopilot, &compat, &sep2, &quit,
            ])
            .ok()?;
        }
        let icon = make_icon()?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_icon(icon)
            .with_tooltip(crate::i18n::t("Просвет"))
            .with_menu_on_left_click(true)
            .build()
            .ok()?;
        // Обработчики вызываются из оконного message loop (muda/tray-icon),
        // а не из egui-update: меню работает и при свёрнутом/скрытом окне.
        MenuEvent::set_event_handler(Some(Arc::new(|ev: MenuEvent| {
            if let Some(a) = TrayAction::from_menu_id(ev.id.0.as_str()) {
                send_service(a);
            }
        })));
        TrayIconEvent::set_event_handler(Some(|ev: TrayIconEvent| {
            if let TrayIconEvent::DoubleClick { .. } = ev {
                send_service(TrayAction::Show);
            }
        }));
        Some(Tray {
            icon: tray,
            last_tooltip: crate::i18n::t("Просвет").into(),
        })
    }

    pub fn set_tooltip(&mut self, s: &str) {
        if self.last_tooltip != s {
            let _ = self.icon.set_tooltip(Some(s));
            self.last_tooltip = s.to_string();
        }
    }

    /// Действия трея, которым нужен UI-контекст (вкладка/окно).
    pub fn poll_actions() -> Vec<TrayAction> {
        drain_ui()
    }
}
