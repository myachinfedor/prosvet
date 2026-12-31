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
        bg: c(0x0b0e16),
        side: c(0x0d1018),
        card: c(0x12161f),
        card2: c(0x0f131b),
        hero: c(0x141c2e),
        hero_off: c(0x121620),
        compat: c(0x102322),
        stroke: c(0x242834),
        stroke2: c(0x353b4a),
        text: c(0xeef1f8),
        strong: c(0xffffff),
        muted: c(0x8791a8),
        dim: c(0x606a80),
        good: c(0x3ddc97),
        green_txt: c(0x8ceec2),
        warn: c(0xffb454),
        bad: c(0xff6b6b),
        accent: c(0x6f8cff),
        accent2: c(0x3ad6c3),
        link: c(0x9db0ff),
        blue_txt: c(0xaab9ff),
        sel_txt: c(0xc3ceff),
        w02: c(0x151922),
        w04: c(0x181d27),
        w05: c(0x1a1f29),
        w06: c(0x1c212c),
        w08: c(0x20252f),
        w10: c(0x242a35),
        w12: c(0x282e3a),
        w16: c(0x313845),
        tint_a: c(0x1c253c),
        tint_a2: c(0x283459),
        tint_t: c(0x11272b),
        tint_g: c(0x132b25),
        tint_w: c(0x2b2419),
        tint_r: c(0x2a1a1e),
        input_bg: c(0x151924),
        log_bg: c(0x0c0f17),
    }
}

pub fn light() -> Palette {
    Palette {
        light: true,
        bg: c(0xe9edf5),
        side: c(0xf0f3f9),
        card: c(0xffffff),
        card2: c(0xf7f9fd),
        hero: c(0xe9f0ff),
        hero_off: c(0xf5f7fc),
        compat: c(0xe6f6f0),
        stroke: c(0xdbe1ec),
        stroke2: c(0xc3ccdb),
        text: c(0x111727),
        strong: c(0x0e1424),
        muted: c(0x5a6479),
        dim: c(0x8a94a9),
        good: c(0x12b981),
        green_txt: c(0x0b8f60),
        warn: c(0xd98a1c),
        bad: c(0xe5484d),
        accent: c(0x4f6ef7),
        accent2: c(0x0fa392),
        link: c(0x3f57dd),
        blue_txt: c(0x3f57dd),
        sel_txt: c(0x2f47c9),
        w02: c(0xf3f6fb),
        w04: c(0xeef2f9),
        w05: c(0xebeff7),
        w06: c(0xe8ecf4),
        w08: c(0xe2e7f0),
        w10: c(0xdbe1ec),
        w12: c(0xd2d9e6),
        w16: c(0xb9c3d4),
        tint_a: c(0xe6ebfd),
        tint_a2: c(0xd6dffc),
        tint_t: c(0xdff4f1),
        tint_g: c(0xddf5ec),
        tint_w: c(0xfbf0dd),
        tint_r: c(0xfbe6e7),
        input_bg: c(0xf2f5fa),
        log_bg: c(0xf5f7fb),
    }
}

impl Palette {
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
