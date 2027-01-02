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
        // Тёмная тема в стиле референса Figma (Modern Dashboard UI Kit):
        // нейтральный графит без синевы, фон #191919, сайдбар #212121,
        // поля #161616 с обводкой #474747, активные элементы #282828,
        // акцент — светло-серый #e7e7e7 (как выбранный сегмент в макете).
        bg: c(0x191919),
        side: c(0x212121),
        card: c(0x1c1c1c),
        card2: c(0x161616),
        hero: c(0x212121),
        hero_off: c(0x1a1a1a),
        compat: c(0x1d2422),
        stroke: c(0x2e2e2e),
        stroke2: c(0x474747),
        text: c(0xffffff),
        strong: c(0xffffff),
        muted: c(0xcfcfcf),
        dim: c(0x8f8f8f),
        good: c(0x6fd08c),
        green_txt: c(0xa8e3b6),
        warn: c(0xe6b35c),
        bad: c(0xf07c7c),
        accent: c(0xe7e7e7),
        accent2: c(0xcfcfcf),
        link: c(0xffffff),
        blue_txt: c(0xe7e7e7),
        sel_txt: c(0xffffff),
        w02: c(0x1e1e1e),
        w04: c(0x222222),
        w05: c(0x252525),
        w06: c(0x282828),
        w08: c(0x2e2e2e),
        w10: c(0x333333),
        w12: c(0x3b3b3b),
        w16: c(0x474747),
        tint_a: c(0x282828),
        tint_a2: c(0x303030),
        tint_t: c(0x202625),
        tint_g: c(0x1c2a21),
        tint_w: c(0x2c2518),
        tint_r: c(0x2e1c1c),
        input_bg: c(0x161616),
        log_bg: c(0x131313),
    }
}

pub fn light() -> Palette {
    Palette {
        light: true,
        // Светлая версия той же нейтральной темы: без синевы, акцент —
        // тёмный графит #191919 (как активный сегмент), поля #f8f8f8.
        bg: c(0xf4f4f4),
        side: c(0xebebeb),
        card: c(0xffffff),
        card2: c(0xf7f7f7),
        hero: c(0xeeeeee),
        hero_off: c(0xf2f2f2),
        compat: c(0xe6efec),
        stroke: c(0xdcdcdc),
        stroke2: c(0xbdbdbd),
        text: c(0x191919),
        strong: c(0x0a0a0a),
        muted: c(0x565656),
        dim: c(0x767676),
        good: c(0x148f5e),
        green_txt: c(0x0b6e46),
        warn: c(0xa86400),
        bad: c(0xc22a2a),
        accent: c(0x191919),
        accent2: c(0x3d3d3d),
        link: c(0x191919),
        blue_txt: c(0x191919),
        sel_txt: c(0x0a0a0a),
        w02: c(0xf0f0f0),
        w04: c(0xeaeaea),
        w05: c(0xe4e4e4),
        w06: c(0xdedede),
        w08: c(0xd5d5d5),
        w10: c(0xcacaca),
        w12: c(0xbcbcbc),
        w16: c(0xa8a8a8),
        tint_a: c(0xe8e8e8),
        tint_a2: c(0xd8d8d8),
        tint_t: c(0xe1e8e6),
        tint_g: c(0xdaeee0),
        tint_w: c(0xf5ead2),
        tint_r: c(0xf6d9d9),
        input_bg: c(0xf8f8f8),
        log_bg: c(0xf1f1f1),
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
        w.inactive.bg_stroke = Stroke::new(1.0_f32, self.stroke2);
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
