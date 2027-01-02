use crate::theme::Palette;
use eframe::egui::{self, Align2, Color32, FontFamily, FontId, Pos2, Rect, Response, Rounding, Sense, Stroke, Ui, Vec2};

pub fn fam_sb() -> FontFamily {
    FontFamily::Name("sb".into())
}
pub fn fam_bold() -> FontFamily {
    FontFamily::Name("bold".into())
}

pub fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_premultiplied(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()), f(a.a(), b.a()))
}

pub fn text(ui: &mut Ui, s: impl Into<String>, size: f32, color: Color32) -> Response {
    ui.add(egui::Label::new(egui::RichText::new(s.into()).size(size).color(color)))
}

pub fn sb(ui: &mut Ui, s: impl Into<String>, size: f32, color: Color32) -> Response {
    ui.add(egui::Label::new(
        egui::RichText::new(s.into()).font(FontId::new(size, fam_sb())).color(color),
    ))
}

pub fn bold(ui: &mut Ui, s: impl Into<String>, size: f32, color: Color32) -> Response {
    ui.add(egui::Label::new(
        egui::RichText::new(s.into()).font(FontId::new(size, fam_bold())).color(color),
    ))
}

pub fn dim_label(ui: &mut Ui, s: impl Into<String>, size: f32, color: Color32) {
    // Второстепенные подписи не мельче 12 px — читаемость важнее плотности.
    ui.add(egui::Label::new(egui::RichText::new(s.into()).size(size.max(12.0)).color(color)));
}

/// Tabular numerals: Consolas даёт одинаковую ширину цифр для всех чисел,
/// пингов, портов, счётчиков и времени.
pub fn num(ui: &mut Ui, s: impl Into<String>, size: f32, color: Color32) -> Response {
    ui.add(egui::Label::new(
        egui::RichText::new(s.into())
            .font(FontId::new(size, FontFamily::Monospace))
            .color(color),
    ))
}

pub fn num_sb(ui: &mut Ui, s: impl Into<String>, size: f32, color: Color32) -> Response {
    ui.add(egui::Label::new(
        egui::RichText::new(s.into())
            .font(FontId::new(size, FontFamily::Monospace))
            .strong()
            .color(color),
    ))
}

/// Ссылка-кнопка без фона (ghost): «подробнее», «свернуть», вторичные действия.
pub fn link_btn(ui: &mut Ui, p: &Palette, label: &str) -> bool {
    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        FontId::new(12.0, fam_sb()),
        p.link,
    );
    let size = Vec2::new(galley.size().x + 6.0, (galley.size().y + 4.0).max(22.0));
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(rect, Rounding::same(6.0_f32), p.w08);
    }
    ui.painter().galley(
        rect.center() - galley.size() * 0.5,
        galley,
        if resp.hovered() { p.text } else { p.link },
    );
    if resp.has_focus() {
        ui.painter().rect_stroke(
            rect.expand(1.0),
            Rounding::same(6.0_f32),
            Stroke::new(1.5_f32, p.accent),
        );
    }
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

/// Ghost-кнопка: прозрачная, с заметным ховером (вторичные действия рядом с primary).
pub fn btn_ghost(ui: &mut Ui, p: &Palette, label: &str, enabled: bool) -> bool {
    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        FontId::new(12.5, fam_sb()),
        p.text,
    );
    let w = galley.size().x + 24.0;
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 32.0), sense);
    if enabled && resp.hovered() {
        ui.painter().rect_filled(rect, Rounding::same(10.0_f32), p.w08);
        ui.painter().rect_stroke(rect, Rounding::same(10.0_f32), Stroke::new(1.0_f32, p.stroke2));
    }
    if resp.has_focus() && enabled {
        ui.painter().rect_stroke(
            rect.expand(2.0),
            Rounding::same(12.0_f32),
            Stroke::new(1.5_f32, p.accent),
        );
    }
    let fg = if !enabled {
        p.dim
    } else if resp.hovered() {
        p.strong
    } else {
        p.link
    };
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::new(12.5, fam_sb()),
        fg,
    );
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));
    if resp.hovered() && enabled {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked() && enabled
}

pub fn card(ui: &mut Ui, p: &Palette, pad: f32, add: impl FnOnce(&mut Ui)) {
    card_fill(ui, p, pad, p.card, add);
}

pub fn card_fill(ui: &mut Ui, p: &Palette, pad: f32, fill: Color32, add: impl FnOnce(&mut Ui)) {
    egui::Frame::none()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, p.stroke))
        .rounding(Rounding::same(16.0_f32))
        .inner_margin(egui::Margin::same(pad))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
            add(ui);
        });
}

pub fn card_head(ui: &mut Ui, p: &Palette, title: &str, tag: Option<&str>) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.add(egui::Label::new(
            egui::RichText::new(title.to_uppercase())
                .font(FontId::new(11.0, fam_bold()))
                .color(p.muted),
        ));
        if let Some(t) = tag {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                pill(ui, p, t, p.w05, p.muted);
            });
        }
    });
    ui.add_space(2.0);
}

pub fn pill(ui: &mut Ui, _p: &Palette, label: &str, bg: Color32, fg: Color32) -> Response {
    egui::Frame::none()
        .fill(bg)
        .rounding(Rounding::same(99.0_f32))
        .inner_margin(egui::Margin::symmetric(9.0_f32, 4.0_f32))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(label.to_string())
                        .font(FontId::new(11.5, fam_sb()))
                        .color(fg),
                )
                .wrap_mode(egui::TextWrapMode::Extend),
            );
        })
        .response
}

/// Пилюля с числовым значением (tabular numerals).
pub fn num_pill(ui: &mut Ui, label: &str, bg: Color32, fg: Color32) -> Response {
    egui::Frame::none()
        .fill(bg)
        .rounding(Rounding::same(99.0_f32))
        .inner_margin(egui::Margin::symmetric(9.0_f32, 4.0_f32))
        .show(ui, |ui| {
            num(ui, label, 11.5, fg);
        })
        .response
}

pub fn dot(ui: &mut Ui, color: Color32, size: f32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter().circle_filled(r.center(), size * 0.5, color);
}

pub fn switch(ui: &mut Ui, p: &Palette, value: &mut bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(42.0, 24.0), Sense::click());
    let on = *value;
    let painter = ui.painter();
    ui.painter().circle_filled(rect.center(), 0.0, Color32::TRANSPARENT);
    let bg = if on {
        if resp.hovered() {
            lerp(p.accent, Color32::WHITE, 0.14)
        } else {
            p.accent
        }
    } else if resp.hovered() {
        p.w16
    } else {
        p.w12
    };
    painter.rect_filled(rect, Rounding::same(12.0_f32), bg);
    let (kx, kc) = if on {
        (rect.right() - 12.0, Color32::WHITE)
    } else if p.light {
        (rect.left() + 12.0, Color32::WHITE)
    } else {
        (rect.left() + 12.0, p.muted)
    };
    painter.circle_filled(Pos2::new(kx, rect.center().y), 9.0, kc);
    if resp.has_focus() {
        ui.painter().rect_stroke(
            rect.expand(2.5),
            Rounding::same(14.0_f32),
            Stroke::new(1.5_f32, p.accent),
        );
    }
    resp.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::Checkbox,
            true,
            on,
            crate::i18n::t("Переключатель"),
        )
    });
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.clicked() {
        *value = !*value;
        return true;
    }
    false
}

pub fn btn(ui: &mut Ui, p: &Palette, label: &str, primary: bool, small: bool, enabled: bool) -> bool {
    btn_sized(ui, p, label, primary, small, enabled, None)
}

pub fn btn_sized(
    ui: &mut Ui,
    p: &Palette,
    label: &str,
    primary: bool,
    small: bool,
    enabled: bool,
    min_width: Option<f32>,
) -> bool {
    let height = if small { 32.0 } else { 40.0 };
    let font_size = if small { 12.5 } else { 13.0 };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), FontId::new(font_size, fam_sb()), Color32::WHITE);
    let pad_x = if small { 14.0 } else { 18.0 };
    let w = (galley.size().x + pad_x * 2.0).max(min_width.unwrap_or(if small { 64.0 } else { 88.0 }));
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, height), sense);
    let (bg, fg, stroke) = if !enabled {
        (p.w05, p.dim, p.stroke)
    } else if primary {
        (
            if resp.hovered() { lerp(p.accent, Color32::WHITE, 0.14) } else { p.accent },
            Color32::from_rgb(7, 17, 26),
            Color32::TRANSPARENT,
        )
    } else {
        (
            if resp.hovered() { p.w10 } else { p.w05 },
            p.text,
            p.stroke2,
        )
    };
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(10.0_f32), bg);
    if stroke != Color32::TRANSPARENT {
        painter.rect_stroke(rect, Rounding::same(10.0_f32), Stroke::new(1.0_f32, stroke));
    }
    painter.text(rect.center(), Align2::CENTER_CENTER, label, FontId::new(font_size, fam_sb()), fg);
    if resp.has_focus() && enabled {
        ui.painter().rect_stroke(
            rect.expand(2.5),
            Rounding::same(12.0_f32),
            Stroke::new(1.5_f32, p.accent),
        );
    }
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));
    if resp.hovered() && enabled {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked() && enabled
}

/// Segmented control. Returns Some(index) when user clicks a segment.
pub fn segmented(ui: &mut Ui, p: &Palette, options: &[&str], selected: usize, min_w: f32) -> Option<usize> {
    let font_size = 12.0;
    let mut widths = Vec::new();
    for o in options {
        let g = ui.painter().layout_no_wrap(o.to_string(), FontId::new(font_size, fam_sb()), Color32::WHITE);
        widths.push((g.size().x + 24.0).max(min_w));
    }
    let total_w: f32 = widths.iter().sum::<f32>() + 6.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total_w, 34.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(10.0_f32), p.w05);
    painter.rect_stroke(rect, Rounding::same(10.0_f32), Stroke::new(1.0_f32, p.stroke));
    let mut clicked = None;
    let mut x = rect.left() + 3.0;
    for (i, o) in options.iter().enumerate() {
        let r = Rect::from_min_size(Pos2::new(x, rect.top() + 3.0), Vec2::new(widths[i], 28.0));
        let resp = ui.interact(r, ui.id().with(("seg", rect.left() as i32, rect.top() as i32, i)), Sense::click());
        let sel = i == selected;
        if sel {
            painter.rect_filled(r, Rounding::same(8.0_f32), p.w12);
        } else if resp.hovered() {
            painter.rect_filled(r, Rounding::same(8.0_f32), p.w08);
        }
        painter.text(
            r.center(),
            Align2::CENTER_CENTER,
            *o,
            FontId::new(font_size, fam_sb()),
            if sel { p.strong } else { p.muted },
        );
        if resp.has_focus() {
            painter.rect_stroke(r, Rounding::same(8.0_f32), Stroke::new(1.5_f32, p.accent));
        }
        resp.widget_info(|| {
            egui::WidgetInfo::selected(egui::WidgetType::RadioButton, true, sel, *o)
        });
        if resp.clicked() {
            clicked = Some(i);
        }
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        x += widths[i];
    }
    clicked
}

/// Icon buttons (theme toggle etc.). Returns Response.
pub fn icon_btn(ui: &mut Ui, p: &Palette, kind: IconKind, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let bg = if resp.hovered() { p.w10 } else { p.w04 };
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(10.0_f32), bg);
    painter.rect_stroke(
        rect,
        Rounding::same(10.0_f32),
        Stroke::new(1.0_f32, if resp.hovered() { p.stroke2 } else { p.stroke }),
    );
    let inner = Rect::from_center_size(rect.center(), Vec2::splat(size * 0.46));
    draw_icon(painter, inner, kind, if resp.hovered() { p.text } else { p.muted }, 1.8);
    if resp.has_focus() {
        ui.painter().rect_stroke(
            rect.expand(2.0),
            Rounding::same(12.0_f32),
            Stroke::new(1.5_f32, p.accent),
        );
    }
    let label = match kind {
        IconKind::Sun | IconKind::Moon => crate::i18n::t("Переключить тему"),
        IconKind::XMark => crate::i18n::t("Закрыть"),
        IconKind::Search => crate::i18n::t("Поиск"),
        IconKind::Sliders => crate::i18n::t("Настройки"),
        _ => crate::i18n::t("Кнопка"),
    };
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

/// Красивый «орб» кнопки питания: многослойный градиент (радиальные кольца +
/// угловой перелив + верхний блик + тёмный кант), мягкое свечение при активном
/// обходе и подсветка при наведении. Рисуется мешем высокой плотности, без
/// грубых ступеней градиента.
pub fn power_orb(painter: &egui::Painter, center: Pos2, size: f32, active: bool, hovered: bool, p: &Palette) {
    // Все радиусы считаются от выделенного квадрата `size`, чтобы свечение
    // и кант не выходили за границы карточки.
    let unit = (size / 72.0).max(0.2);
    if active {
        // мягкое внешнее свечение (не больше половины выделенной области)
        let glow_a = if hovered { 34 } else { 20 };
        let glow_outer = 34.5 * unit;
        let radius = if hovered { 29.0 * unit } else { 28.0 * unit };
        painter.circle_filled(center, glow_outer, Color32::from_rgba_unmultiplied(p.accent2.r(), p.accent2.g(), p.accent2.b(), glow_a / 2));
        painter.circle_filled(center, radius + 4.0 * unit, Color32::from_rgba_unmultiplied(p.accent2.r(), p.accent2.g(), p.accent2.b(), glow_a));
        orb_mesh(painter, center, radius, 14, 96, |x, y, rn| {
            // угловой перелив: синий слева-сверху → бирюзовый справа-снизу
            let t = ((x + y) * 0.5 + 0.5).clamp(0.0, 1.0);
            let mut c = lerp(p.accent, p.accent2, t);
            // верхний-левый блик (стеклянность)
            let hx = x + 0.34;
            let hy = y + 0.40;
            let hd = (hx * hx + hy * hy).sqrt();
            let hi = (1.0 - hd / 0.95).clamp(0.0, 1.0);
            let hi = hi * hi * (0.34 + if hovered { 0.10 } else { 0.0 });
            c = lerp(c, Color32::WHITE, hi);
            // лёгкое затемнение к краю
            let edge = ((rn - 0.72) / 0.28).clamp(0.0, 1.0);
            c = lerp(c, Color32::from_rgb(0x1e, 0x2a, 0x5c), edge * 0.18);
            c
        });
        // тонкий светлый кант внутри и тёмная окантовка снаружи
        painter.circle_stroke(center, radius - 0.8 * unit, Stroke::new(1.4_f32, Color32::from_white_alpha(46)));
        painter.circle_stroke(center, radius + 0.5 * unit, Stroke::new(1.0_f32, Color32::from_black_alpha(40)));
        draw_icon(
            painter,
            egui::Rect::from_center_size(center, Vec2::splat(23.0 * unit)),
            IconKind::Power,
            Color32::from_rgb(7, 17, 26),
            2.5,
        );
    } else {
        // Неактивное состояние: мягкий объёмный диск без резких колец
        let radius = 28.0 * unit;
        painter.circle_filled(center, radius + 6.0 * unit, p.w04);
        orb_mesh(painter, center, radius, 10, 72, |_x, y, rn| {
            let top = ((y + 1.0) * 0.5).clamp(0.0, 1.0);
            let base = if hovered { lerp(p.w10, p.w06, top) } else { lerp(p.w08, p.w04, top) };
            let edge = ((rn - 0.72) / 0.28).clamp(0.0, 1.0);
            lerp(base, p.w12, edge * 0.6)
        });
        painter.circle_stroke(center, radius, Stroke::new(1.0_f32, if hovered { p.stroke2 } else { p.stroke }));
        painter.circle_stroke(
            center,
            radius - 1.2 * unit,
            Stroke::new(1.0_f32, Color32::from_white_alpha(if p.light { 140 } else { 18 })),
        );
        draw_icon(
            painter,
            egui::Rect::from_center_size(center, Vec2::splat(22.0 * unit)),
            IconKind::Power,
            if hovered { p.text } else { p.muted },
            2.4,
        );
    }
}

/// Радиальный градиентный меш: центр + `rings` колец по `segs` сегментов.
fn orb_mesh(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    rings: usize,
    segs: usize,
    color_at: impl Fn(f32, f32, f32) -> Color32,
) {
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(center, color_at(0.0, 0.0, 0.0));
    for k in 1..=rings {
        let rn = k as f32 / rings as f32;
        for j in 0..segs {
            let a = j as f32 / segs as f32 * std::f32::consts::TAU;
            let (x, y) = (a.cos(), a.sin());
            let pos = center + egui::vec2(x, y) * radius * rn;
            mesh.colored_vertex(pos, color_at(x * rn, y * rn, rn));
        }
    }
    for j in 0..segs {
        let j1 = (j + 1) % segs;
        mesh.add_triangle(0, 1 + j as u32, 1 + j1 as u32);
    }
    for k in 0..(rings - 1) {
        let base0 = 1 + k * segs;
        let base1 = 1 + (k + 1) * segs;
        for j in 0..segs {
            let j1 = (j + 1) % segs;
            let a = (base0 + j) as u32;
            let b = (base0 + j1) as u32;
            let c = (base1 + j) as u32;
            let d = (base1 + j1) as u32;
            mesh.add_triangle(a, c, b);
            mesh.add_triangle(b, c, d);
        }
    }
    painter.add(egui::Shape::mesh(mesh));
}

pub fn gradient_circle(painter: &egui::Painter, center: Pos2, radius: f32, c1: Color32, c2: Color32) {
    let mut mesh = egui::Mesh::default();
    let n = 40usize;
    mesh.colored_vertex(center, lerp(c1, c2, 0.5));
    for i in 0..n {
        let a = i as f32 / n as f32 * std::f32::consts::TAU;
        let dir = egui::vec2(a.cos(), a.sin());
        let t = ((dir.x + dir.y) * 0.5 + 0.5).clamp(0.0, 1.0);
        mesh.colored_vertex(center + dir * radius, lerp(c1, c2, t));
    }
    for i in 0..n {
        mesh.add_triangle(0, 1 + i as u32, 1 + ((i + 1) % n) as u32);
    }
    painter.add(egui::Shape::mesh(mesh));
}

pub fn ring(
    ui: &mut Ui,
    p: &Palette,
    diameter: f32,
    thickness: f32,
    frac: f32,
    color: Color32,
    big: Option<(&str, &str)>,
    small_num: Option<&str>,
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(diameter), Sense::hover());
    let painter = ui.painter();
    let center = rect.center();
    let radius = diameter * 0.5 - thickness * 0.5 - 1.0;
    painter.circle_stroke(center, radius, Stroke::new(thickness, p.w08));
    let frac = frac.clamp(0.0, 1.0);
    if frac > 0.001 {
        let n = ((frac * 72.0).ceil() as usize).max(2);
        let start = -std::f32::consts::FRAC_PI_2;
        let pts: Vec<Pos2> = (0..=n)
            .map(|i| {
                let a = start + frac * std::f32::consts::TAU * (i as f32 / n as f32);
                center + egui::vec2(a.cos(), a.sin()) * radius
            })
            .collect();
        painter.add(egui::Shape::line(pts, Stroke::new(thickness, color)));
    }
    if let Some((top, bottom)) = big {
        painter.text(
            center + egui::vec2(0.0, -9.0),
            Align2::CENTER_CENTER,
            top,
            FontId::new(diameter * 0.21, fam_bold()),
            p.text,
        );
        painter.text(
            center + egui::vec2(0.0, 13.0),
            Align2::CENTER_CENTER,
            bottom,
            FontId::new(10.0, fam_sb()),
            p.muted,
        );
    } else if let Some(num) = small_num {
        painter.text(center, Align2::CENTER_CENTER, num, FontId::new(diameter * 0.29, fam_bold()), p.text);
    }
    resp
}

// ---------------------------------------------------------------- icons

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Dashboard,
    Layers,
    Gamepad,
    Bolt,
    Shield,
    Database,
    Sliders,
    Wifi,
    Moon,
    Sun,
    Search,
    Plus,
    Download,
    Help,
    Check,
    XMark,
    Power,
    Folder,
    FileText,
    Filter,
    FileExclude,
    Network,
}

fn arc(center: Pos2, r: f32, a0_deg: f32, a1_deg: f32, n: usize) -> Vec<Pos2> {
    let mut pts = Vec::with_capacity(n + 1);
    for i in 0..=n {
        let t = i as f32 / n as f32;
        let a = (a0_deg + (a1_deg - a0_deg) * t).to_radians();
        pts.push(Pos2::new(center.x + r * a.cos(), center.y + r * a.sin()));
    }
    pts
}

pub fn draw_icon(painter: &egui::Painter, rect: Rect, kind: IconKind, color: Color32, stroke_w: f32) {
    let s = rect.width().min(rect.height()) / 24.0;
    let c = rect.center() - egui::vec2(12.0 * s, 12.0 * s);
    let p = |x: f32, y: f32| Pos2::new(c.x + x * s, c.y + y * s);
    let st = Stroke::new((stroke_w * s).max(1.0), color);
    let line = |pts: Vec<Pos2>| egui::Shape::line(pts, st);
    let poly = |pts: Vec<Pos2>| egui::Shape::convex_polygon(pts, color, Stroke::NONE);
    let rr = |x0: f32, y0: f32, x1: f32, y1: f32| Rect::from_min_max(p(x0, y0), p(x1, y1));
    match kind {
        IconKind::Dashboard => {
            for (x0, y0, x1, y1) in [(3.0, 3.0, 10.5, 10.5), (13.5, 3.0, 21.0, 10.5), (3.0, 13.5, 10.5, 21.0), (13.5, 13.5, 21.0, 21.0)] {
                painter.rect_stroke(rr(x0, y0, x1, y1), Rounding::same(2.2 * s), st);
            }
        }
        IconKind::Layers => {
            painter.add(line(vec![p(12.0, 3.0), p(21.0, 8.0), p(12.0, 13.0), p(3.0, 8.0), p(12.0, 3.0)]));
            painter.add(line(vec![p(3.0, 12.4), p(12.0, 17.4), p(21.0, 12.4)]));
            painter.add(line(vec![p(3.0, 16.6), p(12.0, 21.6), p(21.0, 16.6)]));
        }
        IconKind::Gamepad => {
            painter.rect_stroke(rr(2.5, 6.5, 21.5, 17.5), Rounding::same(5.5 * s), st);
            painter.add(line(vec![p(7.0, 10.4), p(7.0, 14.4)]));
            painter.add(line(vec![p(5.0, 12.4), p(9.0, 12.4)]));
            painter.circle_filled(p(15.5, 11.2), 1.1 * s, color);
            painter.circle_filled(p(17.9, 13.8), 1.1 * s, color);
        }
        IconKind::Bolt => {
            painter.add(poly(vec![
                p(13.2, 2.0), p(4.8, 13.4), p(10.8, 13.4), p(9.8, 22.0), p(18.2, 10.6), p(12.2, 10.6),
            ]));
        }
        IconKind::Shield => {
            painter.add(line(vec![
                p(12.0, 3.0), p(19.0, 6.0), p(19.0, 11.5), p(17.6, 15.4), p(14.8, 18.6), p(12.0, 20.6),
                p(9.2, 18.6), p(6.4, 15.4), p(5.0, 11.5), p(5.0, 6.0), p(12.0, 3.0),
            ]));
            painter.add(line(vec![p(8.8, 12.2), p(11.0, 14.4), p(15.2, 10.0)]));
        }
        IconKind::Database => {
            painter.add(line(arc(Pos2::new(c.x + 12.0 * s, c.y + 5.5 * s), 7.5 * s, 0.0, 360.0, 28)));
            painter.add(line(vec![p(4.5, 5.5), p(4.5, 11.5)]));
            painter.add(line(vec![p(19.5, 5.5), p(19.5, 11.5)]));
            painter.add(line(vec![p(4.5, 11.5), p(19.5, 11.5)]));
            painter.add(line(arc(Pos2::new(c.x + 12.0 * s, c.y + 11.5 * s), 7.5 * s, 0.0, 180.0, 18)));
            painter.add(line(vec![p(4.5, 11.5), p(4.5, 17.5)]));
            painter.add(line(vec![p(19.5, 11.5), p(19.5, 17.5)]));
            painter.add(line(arc(Pos2::new(c.x + 12.0 * s, c.y + 17.5 * s), 7.5 * s, 0.0, 180.0, 18)));
        }
        IconKind::Sliders => {
            for (y, cx) in [(7.0, 15.0), (12.0, 9.0), (17.0, 16.0)] {
                let x0 = if cx < 12.0 { 11.5 } else { 4.0 };
                let x1 = if cx < 12.0 { 20.0 } else { 12.5 };
                painter.add(line(vec![p(4.0, y), p(cx - 2.0, y)]));
                painter.add(line(vec![p(cx + 2.0, y), p(20.0, y)]));
                let _ = (x0, x1);
                painter.circle_stroke(p(cx, y), 2.0 * s, st);
            }
        }
        IconKind::Wifi => {
            let center = Pos2::new(c.x + 12.0 * s, c.y + 19.5 * s);
            painter.add(line(arc(center, 16.5 * s, -138.0, -42.0, 18)));
            painter.add(line(arc(center, 11.0 * s, -136.0, -44.0, 16)));
            painter.add(line(arc(center, 5.8 * s, -132.0, -48.0, 12)));
            painter.circle_filled(p(12.0, 19.2), 1.3 * s, color);
        }
        IconKind::Moon => {
            // Серп: толстая дуга, открытая вправо (не выпуклая — convex_polygon ломалась).
            let pts = arc(Pos2::new(c.x + 11.6 * s, c.y + 12.0 * s), 8.6 * s, 48.0, 312.0, 26);
            painter.add(egui::Shape::line(pts, Stroke::new((stroke_w * 1.55 * s).max(1.7), color)));
        }
        IconKind::Sun => {
            painter.circle_stroke(p(12.0, 12.0), 4.0 * s, st);
            for i in 0..8 {
                let a = (i as f32 * 45.0).to_radians();
                let d = egui::vec2(a.cos(), a.sin());
                let center = p(12.0, 12.0);
                painter.add(line(vec![center + d * 6.3 * s, center + d * 9.0 * s]));
            }
        }
        IconKind::Search => {
            painter.circle_stroke(p(11.0, 11.0), 7.0 * s, st);
            painter.add(line(vec![p(16.2, 16.2), p(20.0, 20.0)]));
        }
        IconKind::Plus => {
            painter.add(line(vec![p(12.0, 5.0), p(12.0, 19.0)]));
            painter.add(line(vec![p(5.0, 12.0), p(19.0, 12.0)]));
        }
        IconKind::Download => {
            painter.add(line(vec![p(12.0, 3.0), p(12.0, 15.0)]));
            painter.add(line(vec![p(7.0, 10.0), p(12.0, 15.0), p(17.0, 10.0)]));
            painter.add(line(vec![p(4.0, 19.0), p(20.0, 19.0)]));
        }
        IconKind::Help => {
            painter.circle_stroke(p(12.0, 12.0), 9.0 * s, st);
            painter.text(p(12.0, 12.0), Align2::CENTER_CENTER, "?", FontId::new(13.0 * s, fam_bold()), color);
        }
        IconKind::Check => {
            painter.add(egui::Shape::line(vec![p(5.0, 12.5), p(9.5, 17.0), p(19.0, 7.5)], Stroke::new((3.0 * s).max(1.4), color)));
        }
        IconKind::XMark => {
            painter.add(line(vec![p(6.0, 6.0), p(18.0, 18.0)]));
            painter.add(line(vec![p(18.0, 6.0), p(6.0, 18.0)]));
        }
        IconKind::Power => {
            let center = Pos2::new(c.x + 12.0 * s, c.y + 13.2 * s);
            let pts = arc(center, 7.2 * s, -52.0, 232.0, 32);
            let cap_r = (st.width * 0.5).max(0.8);
            // round caps у дуги и вертикальной черты — мягче и аккуратнее
            if let (Some(first), Some(last)) = (pts.first().copied(), pts.last().copied()) {
                painter.circle_filled(first, cap_r, color);
                painter.circle_filled(last, cap_r, color);
            }
            painter.add(egui::Shape::line(pts, st));
            painter.add(line(vec![p(12.0, 3.2), p(12.0, 11.6)]));
            painter.circle_filled(p(12.0, 3.2), cap_r, color);
            painter.circle_filled(p(12.0, 11.6), cap_r, color);
        }
        IconKind::Folder => {
            painter.add(line(vec![p(3.0, 6.5), p(9.0, 6.5), p(11.0, 9.0), p(21.0, 9.0), p(21.0, 19.0), p(3.0, 19.0), p(3.0, 6.5)]));
        }
        IconKind::FileText => {
            // лист с загнутым уголком и строками текста
            painter.add(line(vec![
                p(5.5, 3.0), p(14.0, 3.0), p(18.5, 7.5), p(18.5, 21.0), p(5.5, 21.0), p(5.5, 3.0),
            ]));
            painter.add(line(vec![p(14.0, 3.0), p(14.0, 7.5), p(18.5, 7.5)]));
            painter.add(line(vec![p(8.5, 12.0), p(15.5, 12.0)]));
            painter.add(line(vec![p(8.5, 15.2), p(15.5, 15.2)]));
            painter.add(line(vec![p(8.5, 18.2), p(13.0, 18.2)]));
        }
        IconKind::Filter => {
            // воронка фильтра
            painter.add(line(vec![
                p(3.5, 5.0), p(20.5, 5.0), p(14.0, 12.2), p(14.0, 19.5), p(10.0, 21.5), p(10.0, 12.2), p(3.5, 5.0),
            ]));
        }
        IconKind::FileExclude => {
            painter.add(line(vec![
                p(5.5, 3.0), p(14.0, 3.0), p(18.5, 7.5), p(18.5, 21.0), p(5.5, 21.0), p(5.5, 3.0),
            ]));
            painter.add(line(vec![p(14.0, 3.0), p(14.0, 7.5), p(18.5, 7.5)]));
            painter.add(line(vec![p(9.0, 12.2), p(15.0, 18.2)]));
            painter.add(line(vec![p(15.0, 12.2), p(9.0, 18.2)]));
        }
        IconKind::Network => {
            // глобус: круглая сеть для IP-списков
            painter.circle_stroke(p(12.0, 12.0), 8.8 * s, st);
            painter.add(line(vec![p(3.2, 12.0), p(20.8, 12.0)]));
            painter.add(line(vec![p(12.0, 3.2), p(12.0, 20.8)]));
            painter.add(egui::Shape::line(
                arc(Pos2::new(c.x + 12.0 * s, c.y + 12.0 * s), 8.8 * s, 90.0, 270.0, 20).into_iter().map(|mut q| { q.x = 2.0 * (c.x + 12.0 * s) - q.x; q }).collect(),
                Stroke::new((st.width * 0.7).max(1.0), color),
            ));
            painter.add(egui::Shape::line(
                arc(Pos2::new(c.x + 12.0 * s, c.y + 12.0 * s), 8.8 * s, 90.0, 270.0, 20),
                Stroke::new((st.width * 0.7).max(1.0), color),
            ));
        }
    }
}

pub fn service_icon(ui: &mut Ui, id: &str, size: f32) -> Response {
    let bytes: &'static [u8] = match id {
        "discord" => include_bytes!("../../assets/icons/discord.svg"),
        "youtube" => include_bytes!("../../assets/icons/youtube.svg"),
        "instagram" => include_bytes!("../../assets/icons/instagram.svg"),
        "telegram" => include_bytes!("../../assets/icons/telegram.svg"),
        "x" => include_bytes!("../../assets/icons/x.svg"),
        "twitch" => include_bytes!("../../assets/icons/twitch.svg"),
        "soundcloud" => include_bytes!("../../assets/icons/soundcloud.svg"),
        "spotify" => include_bytes!("../../assets/icons/spotify.svg"),
        "steam" => include_bytes!("../../assets/icons/steam.svg"),
        "facebook" => include_bytes!("../../assets/icons/facebook.svg"),
        "whatsapp" => include_bytes!("../../assets/icons/whatsapp.svg"),
        "viber" => include_bytes!("../../assets/icons/viber.svg"),
        "signal" => include_bytes!("../../assets/icons/signal.svg"),
        "linkedin" => include_bytes!("../../assets/icons/linkedin.svg"),
        "tiktok" => include_bytes!("../../assets/icons/tiktok.svg"),
        "threads" => include_bytes!("../../assets/icons/threads.svg"),
        "bbc" => include_bytes!("../../assets/icons/bbc.svg"),
        "dw" => include_bytes!("../../assets/icons/dw.svg"),
        "svoboda" => include_bytes!("../../assets/icons/svoboda.svg"),
        "patreon" => include_bytes!("../../assets/icons/patreon.svg"),
        "rutracker" => include_bytes!("../../assets/icons/rutracker.svg"),
        "meduza" => include_bytes!("../../assets/icons/meduza.svg"),
        _ => include_bytes!("../../assets/icons/x.svg"),
    };
    let uri = format!("bytes://icons/{}.svg", id);
    let img = egui::Image::new(egui::ImageSource::Bytes {
        uri: uri.into(),
        bytes: bytes.into(),
    })
    .fit_to_exact_size(Vec2::splat(size));
    ui.add(img)
}

/// Colored icon tile (dark square, brand-colored SVG inside). Для сервисов без
/// готовой SVG-иконки — цветной квадрат с буквенными инициалами.
pub fn icon_tile(ui: &mut Ui, id: &str, tile: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(tile), Sense::hover());
    let known = matches!(
        id,
        "discord" | "youtube" | "instagram" | "telegram" | "x" | "twitch" | "soundcloud" | "spotify" | "steam"
            | "facebook" | "whatsapp" | "viber" | "signal" | "linkedin" | "tiktok" | "threads"
            | "bbc" | "dw" | "svoboda" | "patreon" | "rutracker" | "meduza"
    );
    if known {
        ui.painter()
            .rect_filled(rect, Rounding::same(tile * 0.28), Color32::from_rgb(0x1b, 0x22, 0x33));
        let inner = Rect::from_center_size(rect.center(), Vec2::splat(tile * 0.52));
        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(inner));
        service_icon(&mut child, id, tile * 0.52);
    } else {
        let hash = id
            .bytes()
            .fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32));
        let palette = [
            Color32::from_rgb(0x18, 0x77, 0xf2),
            Color32::from_rgb(0x25, 0xd3, 0x66),
            Color32::from_rgb(0x7c, 0x3a, 0xed),
            Color32::from_rgb(0xec, 0x48, 0x99),
            Color32::from_rgb(0xf5, 0x9e, 0x0b),
            Color32::from_rgb(0x0e, 0xa5, 0xe9),
            Color32::from_rgb(0xef, 0x44, 0x44),
        ];
        let col = palette[(hash as usize) % palette.len()];
        ui.painter()
            .rect_filled(rect, Rounding::same(tile * 0.28), col);
        let label = match id {
            "facebook" => "f",
            "whatsapp" => "WA",
            "viber" => "Vi",
            "signal" => "Si",
            "linkedin" => "in",
            "tiktok" => "Tt",
            "threads" => "@",
            "meduza" => "Mz",
            "bbc" => "BBC",
            "dw" => "DW",
            "svoboda" => "Св",
            "patreon" => "P",
            "rutracker" => "RT",
            _ => "?",
        };
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            FontId::new(tile * 0.36, FontFamily::Proportional),
            Color32::WHITE,
        );
    }
    resp
}

pub fn sparkline(painter: &egui::Painter, rect: Rect, color: Color32, fill: Color32) {
    let pts: [(f32, f32); 8] = [
        (0.0, 0.82), (0.14, 0.78), (0.28, 0.72), (0.42, 0.74), (0.56, 0.55), (0.70, 0.60),
        (0.84, 0.33), (1.0, 0.10),
    ];
    let mut line: Vec<Pos2> = Vec::new();
    for (x, y) in pts {
        line.push(Pos2::new(rect.left() + x * rect.width(), rect.top() + y * rect.height()));
    }
    let mut area = line.clone();
    area.push(Pos2::new(rect.right(), rect.bottom()));
    area.push(Pos2::new(rect.left(), rect.bottom()));
    painter.add(egui::Shape::convex_polygon(area, fill, Stroke::NONE));
    painter.add(egui::Shape::line(line, Stroke::new(2.0_f32, color)));
}

/// Text field with rounded background.
pub fn text_edit(ui: &mut Ui, p: &Palette, value: &mut String, hint: &str, width: f32) -> Response {
    let resp = ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(egui::RichText::new(hint).color(p.dim))
            .desired_width(width)
            .frame(true)
            .font(FontId::new(13.0, FontFamily::Proportional))
            .text_color(p.text)
            .margin(egui::Margin::symmetric(12.0_f32, 9.0_f32)),
    );
    resp
}
