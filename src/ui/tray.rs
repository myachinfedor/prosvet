//! Иконка в системном трее (tray-icon + muda): меню действий и всплывающая
//! подсказка со статусом. События меню и кликов опрашиваются из egui-update.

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
    Quit,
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
        let menu = Menu::new();
        let show = MenuItem::with_id("show", crate::i18n::t("Открыть Просвет"), true, None);
        let toggle = MenuItem::with_id("toggle", crate::i18n::t("Вкл / выкл обход"), true, None);
        let pause = MenuItem::with_id("pause", crate::i18n::t("Пауза на 1 час"), true, None);
        let check = MenuItem::with_id("check", crate::i18n::t("Проверить сервисы"), true, None);
        let autopilot = MenuItem::with_id("autopilot", crate::i18n::t("Автопилот стратегий"), true, None);
        let compat = MenuItem::with_id("compat", crate::i18n::t("Совместимость"), true, None);
        let quit = MenuItem::with_id("quit", crate::i18n::t("Выход"), true, None);
        let sep1 = PredefinedMenuItem::separator();
        let sep2 = PredefinedMenuItem::separator();
        menu.append_items(&[
            &show, &sep1, &toggle, &pause, &check, &autopilot, &compat, &sep2, &quit,
        ])
        .ok()?;
        let icon = make_icon()?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_icon(icon)
            .with_tooltip(crate::i18n::t("Просвет"))
            .with_menu_on_left_click(true)
            .build()
            .ok()?;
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

    /// События меню и двойного клика по иконке (неблокирующе).
    pub fn poll_actions() -> Vec<TrayAction> {
        let mut out = Vec::new();
        while let Ok(ev) = MenuEvent::receiver().try_recv() {
            let a = match ev.id.0.as_str() {
                "show" => Some(TrayAction::Show),
                "toggle" => Some(TrayAction::Toggle),
                "pause" => Some(TrayAction::PauseHour),
                "check" => Some(TrayAction::Check),
                "autopilot" => Some(TrayAction::Autopilot),
                "compat" => Some(TrayAction::Compat),
                "quit" => Some(TrayAction::Quit),
                _ => None,
            };
            if let Some(a) = a {
                out.push(a);
            }
        }
        while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
            if let TrayIconEvent::DoubleClick { .. } = ev {
                out.push(TrayAction::Show);
            }
        }
        out
    }
}
