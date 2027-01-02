use eframe::egui::{self, Color32, Rounding, Stroke};

#[derive(Clone, Copy)]
pub struct Palette {
    pub light: bool,
    pub bg: Color32,
    pub side: Color32,
    pub card: Color32,
    pub card2: Color32,
    pub hero: Color32,
    pub hero_off: Color32,
    pub compat: Color32,
    pub stroke: Color32,
    pub stroke2: Color32,
    pub text: Color32,
    pub strong: Color32,
    pub muted: Color32,
    pub dim: Color32,
    pub good: Color32,
    pub green_txt: Color32,
    pub warn: Color32,
    pub bad: Color32,
    pub accent: Color32,
    pub accent2: Color32,
    pub link: Color32,
    pub blue_txt: Color32,
    pub sel_txt: Color32,
    pub w02: Color32,
    pub w04: Color32,
    pub w05: Color32,
    pub w06: Color32,
    pub w08: Color32,
    pub w10: Color32,
    pub w12: Color32,
    pub w16: Color32,
    pub tint_a: Color32,
    pub tint_a2: Color32,
    pub tint_t: Color32,
    pub tint_g: Color32,
    pub tint_w: Color32,
    pub tint_r: Color32,
    pub input_bg: Color32,
    pub log_bg: Color32,
}

fn c(hex: u32) -> Color32 {
    Color32::from_rgb(
        ((hex >> 16) & 0xFF) as u8,
        ((hex >> 8) & 0xFF) as u8,
        (hex & 0xFF) as u8,
    )
}

pub fn dark() -> Palette {
    Palette {
        light: false,
        // Тёмная тема: фон окна заметно темнее карточек, карточки и
        // интерактивные элементы — с тонкой обводкой и внятным ховером.
        bg: c(0x06080f),
        side: c(0x090c14),
        card: c(0x111725),
        card2: c(0x0d121d),
        hero: c(0x14213b),
        hero_off: c(0x0f141f),
        compat: c(0x0e2725),
        stroke: c(0x2b3447),
        stroke2: c(0x43506a),
        text: c(0xf2f5fc),
        strong: c(0xffffff),
        muted: c(0xa9b5ca),
        dim: c(0x8f9cb3),
        good: c(0x3ddc97),
        green_txt: c(0x93f2c9),
        warn: c(0xffb454),
        bad: c(0xff7373),
        accent: c(0x6f8cff),
        accent2: c(0x3ad6c3),
        link: c(0xa8b8ff),
        blue_txt: c(0xb4c2ff),
        sel_txt: c(0xd0d9ff),
        w02: c(0x161c29),
        w04: c(0x1a2130),
        w05: c(0x1d2535),
        w06: c(0x212a3c),
        w08: c(0x283347),
        w10: c(0x303d54),
        w12: c(0x384764),
        w16: c(0x44557a),
        tint_a: c(0x1e2b4c),
        tint_a2: c(0x2c3d6e),
        tint_t: c(0x103034),
        tint_g: c(0x113229),
        tint_w: c(0x33290f),
        tint_r: c(0x34171c),
        input_bg: c(0x0f1420),
        log_bg: c(0x090d15),
    }
}

pub fn light() -> Palette {
    Palette {
        light: true,
        // Светлая тема: чуть более плотный фон, насыщенные статусы и
        // контрастный вторичный текст.
        bg: c(0xe3e8f1),
        side: c(0xedf1f8),
        card: c(0xffffff),
        card2: c(0xf4f7fc),
        hero: c(0xe2ecff),
        hero_off: c(0xf0f4fa),
        compat: c(0xdcf3ec),
        stroke: c(0xc7d1e0),
        stroke2: c(0x9eacc2),
        text: c(0x0c1220),
        strong: c(0x070c16),
        muted: c(0x3e4a60),
        dim: c(0x5b677d),
        good: c(0x0e9f6e),
        green_txt: c(0x05724b),
        warn: c(0xb56400),
        bad: c(0xc9262f),
        accent: c(0x3b58ee),
        accent2: c(0x0a9485),
        link: c(0x2a45cd),
        blue_txt: c(0x2a45cd),
        sel_txt: c(0x2037b5),
        w02: c(0xf1f5fb),
        w04: c(0xeaf0f8),
        w05: c(0xe4ebf5),
        w06: c(0xdde5f1),
        w08: c(0xd3ddeb),
        w10: c(0xc8d4e5),
        w12: c(0xbccadf),
        w16: c(0xa6b7d0),
        tint_a: c(0xd8e2fc),
        tint_a2: c(0xc2d1fa),
        tint_t: c(0xc7ece5),
        tint_g: c(0xc2eddb),
        tint_w: c(0xffe2b3),
        tint_r: c(0xffd0d4),
        input_bg: c(0xedf2f9),
        log_bg: c(0xf0f4fa),
    }
}

impl Palette {
    /// Полупрозрачные фоны панелей для Mica (DWM-подложка видна сквозь окно).
    pub fn set_mica_alpha(&mut self, on: bool) {
        let f = |c: Color32, a: u8| -> Color32 {
            if on {
                Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
            } else {
                Color32::from_rgb(c.r(), c.g(), c.b())
            }
        };
        self.bg = f(self.bg, 175);
        self.side = f(self.side, 195);
        self.card = f(self.card, 220);
        self.card2 = f(self.card2, 210);
        self.hero = f(self.hero, 220);
        self.input_bg = f(self.input_bg, 215);
        self.log_bg = f(self.log_bg, 220);
    }

    pub fn for_mode(is_light: bool) -> Palette {
        if is_light {
            light()
        } else {
            dark()
        }
    }

    pub fn apply(&self, ctx: &egui::Context) {
        let mut v = if self.light {
            egui::Visuals::light()
        } else {
            egui::Visuals::dark()
        };
        v.panel_fill = self.bg;
        v.window_fill = self.card;
        v.window_stroke = Stroke::new(1.0_f32, self.stroke);
        v.window_rounding = Rounding::same(14.0_f32);
        v.extreme_bg_color = self.input_bg;
        v.faint_bg_color = self.w04;
        v.code_bg_color = self.input_bg;
        v.override_text_color = Some(self.text);
        v.selection.bg_fill = if self.light { self.tint_a2 } else { self.w16 };
        v.selection.stroke = Stroke::new(1.0_f32, self.accent);
        v.hyperlink_color = self.accent;
        v.window_shadow = egui::epaint::Shadow {
            offset: egui::vec2(0.0, 6.0),
            blur: 22.0,
            spread: 0.0,
            color: Color32::from_black_alpha(if self.light { 36 } else { 90 }),
        };
        v.popup_shadow = v.window_shadow;

        let w = &mut v.widgets;
        w.noninteractive.bg_fill = self.card;
        w.noninteractive.weak_bg_fill = self.card;
        w.noninteractive.bg_stroke = Stroke::new(1.0_f32, self.stroke);
        w.noninteractive.fg_stroke = Stroke::new(1.0_f32, self.text);
        w.noninteractive.rounding = Rounding::same(10.0_f32);
        w.inactive.bg_fill = self.input_bg;
        w.inactive.weak_bg_fill = self.input_bg;
        w.inactive.bg_stroke = Stroke::new(1.0_f32, self.stroke);
        w.inactive.fg_stroke = Stroke::new(1.0_f32, self.text);
        w.inactive.rounding = Rounding::same(10.0_f32);
        w.hovered.bg_fill = self.w06;
        w.hovered.weak_bg_fill = self.w06;
        w.hovered.bg_stroke = Stroke::new(1.0_f32, self.stroke2);
        w.hovered.fg_stroke = Stroke::new(1.0_f32, self.strong);
        w.hovered.rounding = Rounding::same(10.0_f32);
        w.active.bg_fill = self.w10;
        w.active.weak_bg_fill = self.w10;
        w.active.bg_stroke = Stroke::new(1.0_f32, self.stroke2);
        w.active.fg_stroke = Stroke::new(1.0_f32, self.strong);
        w.active.rounding = Rounding::same(10.0_f32);
        w.open.bg_fill = self.card;
        w.open.weak_bg_fill = self.card;
        w.open.bg_stroke = Stroke::new(1.0_f32, self.stroke2);
        w.open.fg_stroke = Stroke::new(1.0_f32, self.text);
        w.open.rounding = Rounding::same(10.0_f32);
        let mut style = (*ctx.style()).clone();
        style.visuals = v;
        style.spacing.scroll = egui::style::ScrollStyle::thin();
        style.spacing.scroll.bar_width = 7.0;
        style.spacing.scroll.floating = false;
        // egui 0.29 хранит отдельные стили для тёмной/светлой темы и следует
        // системной теме — задаём наш стиль обеим и фиксируем тему приложения,
        // иначе стандартные виджеты (ComboBox, поля, меню) остаются системными.
        ctx.set_style_of(egui::Theme::Dark, style.clone());
        ctx.set_style_of(egui::Theme::Light, style);
        ctx.set_theme(if self.light {
            egui::ThemePreference::Light
        } else {
            egui::ThemePreference::Dark
        });
    }
}
