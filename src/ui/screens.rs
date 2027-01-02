use super::widgets::*;
use super::{App, Modal, Tab};
use crate::backend::{CheckReport, Snapshot, Status};
use crate::probe;
use crate::shield;
use crate::theme::Palette;
use crate::util;
use eframe::egui::{self, Align, Align2, Color32, FontFamily, FontId, Layout, Margin, RichText, Rounding, Sense, Stroke, Ui, Vec2};


struct Svc {
    id: &'static str,
    name: &'static str,
    desc: &'static str,
    host: &'static str,
}

const SVCS: &[Svc] = &[
    Svc { id: "discord", name: "Discord", desc: "Голос, чаты, медиа", host: "discord.com" },
    Svc { id: "youtube", name: "YouTube", desc: "Видео, Shorts, музыка", host: "www.youtube.com" },
    Svc { id: "instagram", name: "Instagram", desc: "Лента, Reels, Direct", host: "www.instagram.com" },
    Svc { id: "telegram", name: "Telegram", desc: "Web, голос, медиа", host: "telegram.org" },
    Svc { id: "x", name: "X (Twitter)", desc: "Лента и видео", host: "x.com" },
    Svc { id: "soundcloud", name: "SoundCloud", desc: "Музыка и подкасты", host: "soundcloud.com" },
    Svc { id: "facebook", name: "Facebook", desc: "Соцсеть, группы, видео", host: "www.facebook.com" },
    Svc { id: "whatsapp", name: "WhatsApp", desc: "Мессенджер, звонки", host: "web.whatsapp.com" },
    Svc { id: "viber", name: "Viber", desc: "Мессенджер, звонки", host: "www.viber.com" },
    Svc { id: "signal", name: "Signal", desc: "Приватный мессенджер", host: "signal.org" },
    Svc { id: "linkedin", name: "LinkedIn", desc: "Профессиональная сеть", host: "www.linkedin.com" },
    Svc { id: "tiktok", name: "TikTok", desc: "Короткие видео", host: "www.tiktok.com" },
    Svc { id: "threads", name: "Threads", desc: "Соцсеть Meta", host: "www.threads.net" },
    Svc { id: "meduza", name: "Meduza", desc: "Новости", host: "meduza.io" },
    Svc { id: "bbc", name: "BBC", desc: "Новости и медиа", host: "www.bbc.com" },
    Svc { id: "dw", name: "DW", desc: "Новости и медиа", host: "www.dw.com" },
    Svc { id: "svoboda", name: "Радио Свобода", desc: "Новости", host: "www.svoboda.org" },
    Svc { id: "patreon", name: "Patreon", desc: "Подписки и авторы", host: "www.patreon.com" },
    Svc { id: "rutracker", name: "RuTracker", desc: "Торренты", host: "rutracker.org" },
    // Twitch, Spotify и Steam открываются напрямую — в проверках и сервисах не нужны.
];

/// Сериализация фоновых операций DoH/DNS-прокси из UI: одновременные
/// переключения (вкл/выкл) не должны оставлять DNS на остановленном прокси.
static DOH_UI_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn result_for<'a>(report: &'a Option<CheckReport>, host: &str) -> Option<&'a probe::ProbeResult> {
    report.as_ref().and_then(|r| r.results.iter().find(|x| x.host == host))
}

fn hline(ui: &mut Ui, p: &Palette) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(r, Rounding::ZERO, p.w08);
}

/// Two columns with fixed ratio.
fn row2(ui: &mut Ui, p: &Palette, ratio: f32, gap: f32, left: impl FnOnce(&mut Ui), right: impl FnOnce(&mut Ui)) {
    let _ = p;
    let total = ui.available_width();
    let lw = ((total - gap) * ratio).floor().max(220.0);
    let rw = (total - gap - lw).max(200.0);
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.allocate_ui_with_layout(Vec2::new(lw, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(lw);
            left(ui);
        });
        ui.allocate_ui_with_layout(Vec2::new(rw, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(rw);
            right(ui);
        });
    });
}

fn progress_bar(ui: &mut Ui, p: &Palette, frac: f32, color: Color32) {
    let w = ui.available_width();
    let (r, _) = ui.allocate_exact_size(Vec2::new(w, 6.0), Sense::hover());
    ui.painter().rect_filled(r, Rounding::same(3.0_f32), p.w08);
    let fw = (w * frac.clamp(0.0, 1.0)).max(0.0);
    if fw > 1.0 {
        let fr = egui::Rect::from_min_size(r.min, Vec2::new(fw, r.height()));
        ui.painter().rect_filled(fr, Rounding::same(3.0_f32), color);
    }
}

fn stat_block(ui: &mut Ui, p: &Palette, label: &str, value: &str) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 1.0;
        dim_label(ui, label, 11.0, p.dim);
        num_sb(ui, value, 17.5, p.text);
    });
}

fn stat_chip(ui: &mut Ui, p: &Palette, value: &str, label: &str, width: f32, pad: f32) {
    ui.allocate_ui_with_layout(Vec2::new(width, 0.0), Layout::top_down(Align::Min), |ui| {
        ui.set_width(width);
        egui::Frame::none()
            .fill(p.card)
            .stroke(Stroke::new(1.0_f32, p.stroke))
            .rounding(Rounding::same(14.0_f32))
            .inner_margin(Margin::same(pad))
            .show(ui, |ui| {
                ui.set_width((width - pad * 2.0).max(10.0));
                ui.spacing_mut().item_spacing.y = 1.0;
                num_sb(ui, value, 19.0, p.text);
                dim_label(ui, label, 11.5, p.muted);
            });
    });
}

/// Ряд из N одинаковых по ширине ячеек.
fn chips_row(ui: &mut Ui, p: &Palette, pad: f32, items: &[(&str, &str)]) {
    let total = ui.available_width();
    let gap = 10.0;
    let n = items.len() as f32;
    let w = ((total - gap * (n - 1.0)) / n).floor();
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        for (value, label) in items {
            stat_chip(ui, p, value, label, w, pad);
        }
    });
}

fn section_head(ui: &mut Ui, p: &Palette, title: &str, action: Option<&str>) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        sb(ui, title, 15.0, p.text);
        if let Some(a) = action {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let resp = ui.add(
                    egui::Label::new(
                        RichText::new(a).font(FontId::new(12.5, fam_sb())).color(p.link),
                    )
                    .sense(Sense::click()),
                );
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if resp.clicked() {
                    clicked = true;
                }
            });
        }
    });
    clicked
}

/// Как `setting_row`, но с фиксированной шириной правой колонки (для полей ввода).
fn setting_row_w(
    ui: &mut Ui,
    p: &Palette,
    title: &str,
    desc: &str,
    control_w: f32,
    mut control: impl FnMut(&mut Ui),
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        let max_text = (ui.available_width() - control_w - 16.0).max(160.0);
        ui.allocate_ui_with_layout(Vec2::new(max_text, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(max_text);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                sb(ui, title, 13.0, p.text);
                ui.add(egui::Label::new(RichText::new(desc).size(11.5).color(p.muted)).wrap());
            });
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            control(ui);
        });
    });
    hline(ui, p);
}

fn setting_row(
    ui: &mut Ui,
    p: &Palette,
    title: &str,
    desc: &str,
    mut control: impl FnMut(&mut Ui),
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        let max_text = (ui.available_width() - 176.0).max(160.0);
        ui.allocate_ui_with_layout(Vec2::new(max_text, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(max_text);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                sb(ui, title, 13.5, p.text);
                ui.add(egui::Label::new(RichText::new(desc).size(12.0).color(p.muted)).wrap());
            });
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            control(ui);
        });
    });
    hline(ui, p);
}

/// Поле поиска с иконкой (как на вкладке «Сервисы»).
fn search_field(ui: &mut Ui, p: &Palette, value: &mut String, hint: &str, width: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 36.0), Sense::hover());
    ui.painter().rect_filled(rect, Rounding::same(11.0_f32), p.w04);
    ui.painter().rect_stroke(rect, Rounding::same(11.0_f32), Stroke::new(1.0_f32, p.stroke));
    draw_icon(
        ui.painter(),
        egui::Rect::from_center_size(egui::pos2(rect.left() + 22.0, rect.center().y), Vec2::splat(15.0)),
        IconKind::Search,
        p.dim,
        2.0,
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(egui::Rect::from_min_max(
                egui::pos2(rect.left() + 38.0, rect.top() + 5.0),
                egui::pos2(rect.right() - 10.0, rect.bottom() - 5.0),
            ))
            .layout(Layout::left_to_right(Align::Center)),
    );
    child.add(
        egui::TextEdit::singleline(value)
            .hint_text(RichText::new(hint).color(p.dim))
            .frame(false)
            .desired_width((width - 50.0).max(40.0))
            .text_color(p.text)
            .font(FontId::new(13.0, FontFamily::Proportional)),
    );
}

/// Заголовок аккордеона: стрелка, название, необязательный тег справа.
/// Возвращает true, если состояние изменилось.
fn accordion_header(ui: &mut Ui, p: &Palette, title: &str, tag: Option<&str>, open: &mut bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 32.0), Sense::click());
    let painter = ui.painter();
    // Треугольник рисуем фигурой: символы ▾/▸ есть не во всех шрифтах.
    let cx = rect.left() + 8.0;
    let cy = rect.center().y;
    let tri = if *open {
        vec![
            egui::pos2(cx - 4.5, cy - 2.5),
            egui::pos2(cx + 4.5, cy - 2.5),
            egui::pos2(cx, cy + 3.0),
        ]
    } else {
        vec![
            egui::pos2(cx - 2.5, cy - 4.5),
            egui::pos2(cx + 3.0, cy),
            egui::pos2(cx - 2.5, cy + 4.5),
        ]
    };
    painter.add(egui::Shape::convex_polygon(tri, p.muted, Stroke::NONE));
    painter.text(
        egui::pos2(rect.left() + 22.0, rect.center().y),
        Align2::LEFT_CENTER,
        title,
        FontId::new(14.0, fam_sb()),
        p.text,
    );
    if let Some(t) = tag {
        painter.text(
            egui::pos2(rect.right() - 2.0, rect.center().y),
            Align2::RIGHT_CENTER,
            t,
            FontId::new(12.0, fam_sb()),
            p.muted,
        );
    }
    if resp.has_focus() {
        ui.painter().rect_stroke(
            rect,
            Rounding::same(8.0_f32),
            Stroke::new(1.5_f32, p.accent),
        );
    }
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, title));
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.clicked() {
        *open = !*open;
        return true;
    }
    false
}

/// Карточка-аккордеон: заголовок всегда виден, содержимое — только в раскрытом виде.
fn accordion_card(
    ui: &mut Ui,
    p: &Palette,
    pad: f32,
    title: &str,
    tag: Option<&str>,
    open: &mut bool,
    add: impl FnOnce(&mut Ui),
) {
    card(ui, p, pad, |ui| {
        accordion_header(ui, p, title, tag, open);
        if *open {
            ui.add_space(4.0);
            add(ui);
        }
    });
}

/// Понятная причина ошибки Telegram-прокси вместо сырого текста из лога.
fn friendly_tg_error(err: &str) -> String {
    let low = err.to_ascii_lowercase();
    if low.contains("timed out") || low.contains("timeout") || low.contains("таймаут") {
        crate::i18n::t(
            "Не удалось подключиться к Cloudflare: сеть не отвечает. Проверьте интернет или нажмите «Повторить подбор».",
        )
        .to_string()
    } else if low.contains("address already in use") || low.contains("10048") {
        crate::i18n::t(
            "Нужный порт уже занят другим приложением. Закройте лишнюю программу или укажите другой порт.",
        )
        .to_string()
    } else if low.contains("dns") || low.contains("lookup") || low.contains("resolve") {
        crate::i18n::t(
            "Не удалось найти домены Cloudflare (проверьте DNS или включите DoH).",
        )
        .to_string()
    } else if low.contains("refused") || low.contains("10061") {
        crate::i18n::t("Cloudflare отклонил подключение. Попробуйте «Повторить подбор».").to_string()
    } else {
        util::truncate_chars(err, 140)
    }
}

/// Цвет задержки по порогам: <150 мс — норма, 150–400 — средне, >400 — предупреждение.
fn ping_color(p: &Palette, ms: u64) -> Color32 {
    if ms < 150 {
        p.green_txt
    } else if ms <= 400 {
        p.warn
    } else {
        p.bad
    }
}

/// Короткое время из "02.01.2027, 03:19:27" -> "03:19:27" для компактных подвалов.
fn short_when(when: &str) -> String {
    let t = when.trim();
    let last = t.split_whitespace().last().unwrap_or("");
    if last.contains(':') {
        last.trim_matches(',').to_string()
    } else {
        t.to_string()
    }
}

/// Короткая подпись режима WARP для превью в «Настройках».
fn warp_mode_short(cfg: &crate::config::Config) -> String {
    match cfg.warp_mode() {
        "apex" if cfg.warp_apex_all => crate::i18n::t("Apex (весь IPv4)").to_string(),
        "apex" => crate::i18n::t("Apex").to_string(),
        "apps" => crate::i18n::t("приложения").to_string(),
        "all" => crate::i18n::t("весь IPv4").to_string(),
        _ => crate::i18n::t("выкл").to_string(),
    }
}

fn list_file_icon(file: &str) -> IconKind {
    match file {
        "list-google.txt" | "list-extra.txt" => IconKind::Filter,
        "list-exclude.txt" => IconKind::FileExclude,
        "ipset-all.txt" | "ipset-exclude.txt" => IconKind::Network,
        _ => IconKind::FileText,
    }
}

/// Ячейка фиксированной ширины (для выравнивания колонок в таблицах).
fn fixed_cell<R>(
    ui: &mut Ui,
    width: f32,
    height: f32,
    layout: Layout,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(layout));
    add(&mut child)
}

/// «3 процесса» / «5 процессов» / «3 processes».
fn processes_label(n: usize) -> String {
    if crate::i18n::is_english() {
        return crate::i18n::fmt_t("{} процессов", &[format!("{}", n)]);
    }
    let word = match (n % 10, n % 100) {
        (1, x) if x != 11 => "процесс",
        (2..=4, x) if !(12..=14).contains(&x) => "процесса",
        _ => "процессов",
    };
    format!("{} {}", n, word)
}

impl App {
    pub fn screen(&mut self, ui: &mut Ui, pad: f32) {
        if self.snap.legacy_zapret && self.tab == Tab::Dashboard {
            let p = self.p;
            card_fill(ui, &p, pad, p.tint_w, |ui| {
                sb(ui, crate::i18n::t("Обнаружена запущенная служба zapret (Flowseal)"), 13.5, p.warn);
                dim_label(
                    ui,
                    crate::i18n::t("Старый сервис использует свой winws2 и может конфликтовать. При включении обхода Просвет автоматически остановит его (нужны права администратора) и дальше будет управлять обходом сам."),
                    12.0,
                    p.muted,
                );
            });
            ui.add_space(14.0);
        }
        if let Err(e) = self.backend.paths.runtime_ok() {
            let p = self.p;
            card_fill(ui, &p, pad, p.tint_w, |ui| {
                sb(ui, crate::i18n::t("Не найдены файлы движка"), 13.5, p.warn);
                dim_label(
                    ui,
                    crate::i18n::fmt_t("{} — проверьте папку runtime рядом с exe ({}).", &[format!("{}", e), format!("{}", self.backend.paths.runtime.display())]),
                    12.0,
                    p.muted,
                );
            });
            ui.add_space(14.0);
        }
        match self.tab {
            Tab::Dashboard => self.screen_dashboard(ui, pad),
            Tab::Services => self.screen_services(ui, pad),
            Tab::Compat => self.screen_compat(ui, pad),
            Tab::Strategies => self.screen_strategies(ui, pad),
            Tab::Check => self.screen_check(ui, pad),
            Tab::Lists => self.screen_lists(ui, pad),
            Tab::Settings => self.screen_settings(ui, pad),
        }
    }

    // ===================================================== DASHBOARD
    fn screen_dashboard(&mut self, ui: &mut Ui, pad: f32) {
        let p = self.p;
        let snap = self.snap.clone();
        let cfg = self.cfg.clone();
        let active = snap.status.is_active();
        let mut power_clicked = false;

        let mut open_services = false;
        let mut activity_filter = self.ui_state.activity_filter;
        let mut expanded_events = std::mem::take(&mut self.expanded_events);

        row2(ui, &p, 0.60, 14.0, |ui| {
            card_fill(ui, &p, pad + 2.0, if active { p.hero } else { p.hero_off }, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 16.0;
                    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(72.0), Sense::click());
                    let painter = ui.painter();
                    power_orb(painter, rect.center(), 72.0, active, resp.hovered(), &p);
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if resp.clicked() {
                        power_clicked = true;
                    }
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        let (eyebrow, ecolor, title, sub, sub_color) = match &snap.status {
                            Status::Running { strategy, .. } => (
                                crate::i18n::t("ЗАЩИТА АКТИВНА"),
                                p.accent2,
                                crate::i18n::t("Обход включён"),
                                crate::i18n::fmt_t("Стратегия {} · движок работает", &[format!("{}", strategy)]),
                                p.muted,
                            ),
                            Status::PausedByShield { apps, .. } => (
                                crate::i18n::t("ПАУЗА ИЗ-ЗА ИГРЫ"),
                                p.warn,
                                crate::i18n::t("Обход на паузе"),
                                crate::i18n::fmt_t("{} — обход приостановлен, чтобы не мешать приложению. Трафик игры не изменяется.", &[format!("{}", apps.join(", "))]),
                                p.muted,
                            ),
                            Status::Stopped => (
                                crate::i18n::t("ОБХОД ВЫКЛЮЧЕН"),
                                p.muted,
                                crate::i18n::t("Обход выключен"),
                                if snap.elevated {
                                    crate::i18n::t("Нажмите на кнопку, чтобы включить обход. Профиль сети загрузится автоматически.").to_string()
                                } else {
                                    crate::i18n::t("При включении появится запрос прав администратора (UAC) — это нужно для драйвера WinDivert.").to_string()
                                },
                                p.muted,
                            ),
                            Status::Error { message } => (
                                crate::i18n::t("ОШИБКА"),
                                p.bad,
                                crate::i18n::t("Обход не запустился"),
                                util::truncate_chars(message, 180),
                                p.bad,
                            ),
                        };
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 7.0;
                            dot(ui, ecolor, 7.0);
                            sb(ui, eyebrow, 10.5, ecolor);
                        });
                        bold(ui, title, 21.0, p.text);
                        ui.add(egui::Label::new(RichText::new(sub).size(12.5).color(sub_color)).wrap());
                        ui.add_space(3.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
                            let mode = if cfg.engine_mode == "native" { "native" } else { "compat" };
                            pill(ui, &p, mode, p.tint_a, p.blue_txt);
                            let strat = match &snap.status {
                                Status::Running { strategy, .. } => strategy.clone(),
                                _ => cfg.strategy.clone(),
                            };
                            if !strat.is_empty() {
                                pill(ui, &p, &strat, p.w05, p.text);
                            }
                            if let Status::Running { pid, .. } = &snap.status {
                                num_pill(ui, &crate::i18n::fmt_t("pid {}", &[format!("{}", pid)]), p.w05, p.muted);
                            }
                            if let Some(t) = snap.started_at {
                                num_pill(ui, &util::fmt_duration(t.elapsed()), p.w05, p.muted);
                            }
                        });
                    });
                });
                ui.add_space(8.0);
                hline(ui, &p);
                ui.add_space(6.0);
                let stats: [(&str, String); 3] = [
                    (crate::i18n::t("Запусков обхода"), snap.runs.to_string()),
                    (crate::i18n::t("Пауз из-за игр"), snap.pauses.to_string()),
                    (crate::i18n::t("Приложений под защитой"), shield::protected_total(&cfg).to_string()),
                ];
                ui.columns(3, |cols| {
                    for (i, (label, value)) in stats.iter().enumerate() {
                        stat_block(&mut cols[i], &p, label, value);
                    }
                });
            });
            ui.add_space(16.0);
            if section_head(ui, &p, crate::i18n::t("Сервисы"), Some(crate::i18n::t("Все сервисы →"))) {
                open_services = true;
            }
            ui.add_space(2.0);
            Self::service_tiles(ui, p, &snap, 3, 10.0, 6);
            ui.add_space(16.0);
            card(ui, &p, pad, |ui| {
                ui.horizontal(|ui| {
                    sb(ui, crate::i18n::t("Активность"), 15.0, p.text);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let labels = [crate::i18n::t("Всё"), crate::i18n::t("Ошибки"), crate::i18n::t("Важное")];
                        let sel = (activity_filter as usize).min(2);
                        if let Some(i) = segmented(ui, &p, &labels, sel, 44.0) {
                            activity_filter = i as u8;
                        }
                    });
                });
                ui.add_space(2.0);
                let filter = activity_filter;
                let filtered: Vec<&crate::backend::Event> = snap
                    .events
                    .iter()
                    .filter(|ev| match filter {
                        1 => ev.kind == 3,
                        2 => ev.kind == 0 || ev.kind == 3,
                        _ => true,
                    })
                    .collect();
                if filtered.is_empty() {
                    dim_label(
                        ui,
                        if snap.events.is_empty() {
                            crate::i18n::t("Событий пока нет. Включите обход или запустите проверку.")
                        } else {
                            crate::i18n::t("Нет событий по выбранному фильтру.")
                        },
                        12.5,
                        p.muted,
                    );
                    return;
                }
                // Группируем одинаковые события по всей ленте (не только соседние):
                // Telegram-прокси запущен ×2, даже если между ними другое событие.
                let mut groups: Vec<Vec<&crate::backend::Event>> = Vec::new();
                for ev in filtered {
                    if let Some(g) = groups.iter_mut().find(|g| {
                        g.first()
                            .is_some_and(|first| first.title == ev.title && first.kind == ev.kind)
                    }) {
                        g.push(ev);
                    } else {
                        groups.push(vec![ev]);
                    }
                }
                let mut toggle_key: Option<String> = None;
                for group in groups.iter().take(6) {
                    let ev = group[0];
                    let count = group.len();
                    let key = format!("{}|{}", ev.title, ev.time);
                    let expanded = expanded_events.contains(&key);
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
                        // Единый стиль иконок: одинаковый нейтральный тайл с тонкой
                        // обводкой, цветом различается только смысл события.
                        let (fg, icon) = match ev.kind {
                            0 => (p.link, IconKind::Bolt),
                            1 => (p.accent2, IconKind::Layers),
                            2 => (p.good, IconKind::Check),
                            _ => (p.warn, IconKind::Shield),
                        };
                        ui.painter().rect_filled(r, Rounding::same(8.0_f32), p.w06);
                        ui.painter().rect_stroke(r, Rounding::same(8.0_f32), Stroke::new(1.0_f32, p.stroke));
                        draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(15.0)), icon, fg, 1.8);
                        let w = (ui.available_width() - 2.0).max(120.0);
                        ui.allocate_ui_with_layout(Vec2::new(w, 0.0), Layout::top_down(Align::Min), |ui| {
                            ui.set_width(w);
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let title = ui.add(
                                    egui::Label::new(RichText::new(ev.title.clone()).font(FontId::new(12.5, fam_sb())).color(p.text))
                                        .sense(Sense::click()),
                                );
                                if title.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                }
                                if title.clicked() {
                                    toggle_key = Some(key.clone());
                                }
                                if count > 1 {
                                    num_pill(ui, &crate::i18n::fmt_t("×{}", &[format!("{}", count)]), p.tint_a, p.blue_txt);
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    num(ui, ev.time.clone(), 11.5, p.dim);
                                });
                            });
                            let is_long = ev.detail.chars().count() > 64;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                if expanded {
                                    ui.add(egui::Label::new(RichText::new(ev.detail.clone()).size(12.0).color(p.muted)).wrap());
                                } else {
                                    let short = util::truncate_chars(&ev.detail, 64);
                                    ui.add(egui::Label::new(RichText::new(short).size(12.0).color(p.muted)).truncate());
                                }
                                if is_long {
                                    if link_btn(ui, &p, if expanded { crate::i18n::t("свернуть") } else { crate::i18n::t("подробнее") }) {
                                        toggle_key = Some(key.clone());
                                    }
                                }
                            });
                        });
                    });
                    ui.add_space(3.0);
                }
                if let Some(k) = toggle_key {
                    if !expanded_events.remove(&k) {
                        expanded_events.insert(k);
                    }
                }
            });
        }, |ui| {
            card(ui, &p, pad, |ui| {
                card_head(ui, &p, crate::i18n::t("Последняя проверка"), Some(crate::i18n::t("TLS-рукопожатие")));
                let busy = snap.busy.is_some();
                match &snap.report {
                    Some(rep) if !rep.results.is_empty() => {
                        let (ok, total, avg) = crate::backend::report_summary(rep);
                        ui.horizontal(|ui| {
                            num_sb(ui, format!("{}/{}", ok, total), 19.0, if ok == total { p.green_txt } else { p.warn });
                            ui.label(RichText::new("·").size(12.0).color(p.dim));
                            num_sb(
                                ui,
                                &crate::i18n::fmt_t("{} мс", &[format!("{}", avg)]),
                                12.0,
                                ping_color(&p, avg),
                            );
                            dim_label(ui, &format!("· {}", rep.when), 12.0, p.muted);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if btn(ui, &p, crate::i18n::t("Обновить"), false, true, !busy) {
                                    self.backend.run_check();
                                }
                            });
                        });
                        if ok < total {
                            let failed: Vec<String> = rep.results.iter().filter(|r| !r.ok).map(|r| r.name.clone()).collect();
                            dim_label(ui, &crate::i18n::fmt_t("Недоступны: {}", &[failed.join(", ")]), 12.0, p.bad);
                        }
                        ui.add_space(1.0);
                        let mut shown = 0;
                        let via_proxy = rep.results.iter().find(|r| r.ok && r.via_proxy);
                        for r in rep.results.iter().filter(|r| r.ok && !r.via_proxy).take(4) {
                            let col = ping_color(&p, r.ms);
                            ui.horizontal(|ui| {
                                sb(ui, r.name.clone(), 12.5, p.text);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    // Единая колонка задержек: фиксированная ширина, правый край.
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(84.0, 18.0),
                                        Layout::right_to_left(Align::Center),
                                        |ui| {
                                            num_sb(ui, &crate::i18n::fmt_t("{} мс", &[format!("{}", r.ms)]), 12.0, col);
                                        },
                                    );
                                });
                            });
                            progress_bar(ui, &p, (r.ms as f32 / 500.0).clamp(0.04, 1.0), col);
                            ui.add_space(3.0);
                            shown += 1;
                        }
                        if let Some(r) = via_proxy {
                            ui.horizontal(|ui| {
                                sb(ui, r.name.clone(), 12.5, p.text);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(84.0, 18.0),
                                        Layout::right_to_left(Align::Center),
                                        |ui| {
                                            dim_label(ui, crate::i18n::t("через прокси"), 12.0, p.green_txt);
                                        },
                                    );
                                });
                            });
                            progress_bar(ui, &p, 1.0, p.accent2);
                            ui.add_space(3.0);
                        }
                        if shown == 0 && via_proxy.is_none() {
                            dim_label(ui, crate::i18n::t("Все проверенные сервисы сейчас недоступны."), 12.0, p.muted);
                        }
                        ui.add_space(2.0);
                        dim_label(
                            ui,
                            crate::i18n::fmt_t("Проверка: {} · {}", &[format!("{}", rep.when), format!("{}", if rep.via_bypass { crate::i18n::t("через обход") } else { crate::i18n::t("напрямую (обход выключен)") })]),
                            11.0,
                            p.dim,
                        );
                    }
                    _ => {
                        if let Some(h) = &snap.health {
                            ui.horizontal(|ui| {
                                bold(ui, format!("{}/{}", h.ok, h.total), 19.0, if h.total > 0 && h.ok == h.total { p.green_txt } else { p.warn });
                                dim_label(
                                    ui,
                                    &crate::i18n::fmt_t("· {} мс · {}", &[format!("{}", h.avg_ms), format!("{}", h.when)]),
                                    12.0,
                                    p.muted,
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if btn(ui, &p, crate::i18n::t("Проверить всё"), false, true, !busy) {
                                        self.backend.run_check();
                                    }
                                });
                            });
                            if !h.failed.is_empty() {
                                dim_label(ui, &crate::i18n::fmt_t("Недоступны: {}", &[h.failed.join(", ")]), 12.0, p.bad);
                            }
                            ui.add_space(2.0);
                            dim_label(
                                ui,
                                crate::i18n::t("Последняя диагностика доступности. Полная проверка сервисов покажет задержки по каждому."),
                                12.0,
                                p.muted,
                            );
                        } else {
                            dim_label(
                                ui,
                                crate::i18n::t("Данных пока нет. Запустите проверку — здесь появятся задержки рукопожатия по сервисам."),
                                12.0,
                                p.muted,
                            );
                            ui.add_space(6.0);
                            if btn(ui, &p, crate::i18n::t("Проверить всё"), false, true, snap.busy.is_none()) {
                                self.backend.run_check();
                            }
                        }
                    }
                }
                ui.add_space(8.0);
                hline(ui, &p);
                ui.add_space(6.0);
                dim_label(
                    ui,
                    crate::i18n::t("Трафик идёт напрямую, без VPN и прокси — скорость ограничена только вашим интернетом."),
                    11.5,
                    p.dim,
                );
            });
            ui.add_space(14.0);
            card(ui, &p, pad, |ui| {
                card_head(
                    ui,
                    &p,
                    crate::i18n::t("База списков"),
                    Some(&snap.lists.updated.map(util::format_unix).unwrap_or_else(|| "—".into())),
                );
                let st = &snap.lists;
                ui.columns(2, |cols| {
                    cols[0].vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        num_sb(ui, st.domains.to_string(), 21.0, p.text);
                        dim_label(ui, crate::i18n::t("доменов"), 11.5, p.muted);
                    });
                    cols[1].vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        num_sb(ui, st.ips.to_string(), 21.0, p.text);
                        dim_label(ui, crate::i18n::t("IP-адресов"), 11.5, p.muted);
                    });
                });
                ui.add_space(4.0);
                num(
                    ui,
                    &crate::i18n::fmt_t(
                        "{} источников · {} доменов · {} IP · конфликтов {}",
                        &[
                            format!("{}", st.files),
                            format!("{}", st.domains),
                            format!("{}", st.ips),
                            format!("{}", st.conflicts),
                        ],
                    ),
                    12.0,
                    p.muted,
                );
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    let busy = snap.lists_updating;
                    if btn(ui, &p, if busy { crate::i18n::t("Обновляется…") } else { crate::i18n::t("Обновить сейчас") }, true, true, !busy) {
                        self.backend.update_lists();
                    }
                });
                if let Some(msg) = &snap.lists_message {
                    // Успешное обновление уже видно в сводке и дате выше — здесь только ошибки.
                    if msg.starts_with(crate::i18n::t("Ошибка")) || msg.starts_with("Error") {
                        dim_label(ui, msg.clone(), 12.0, p.warn);
                    }
                }
            });
        });

        if open_services {
            self.tab = Tab::Services;
        }
        self.ui_state.activity_filter = activity_filter;
        self.expanded_events = expanded_events;

        // Уведомления об ошибках с действиями (DoH / WARP) — вместо только тостов/логов.
        if let Some(err) = snap.doh_start_error.clone() {
            ui.add_space(14.0);
            card_fill(ui, &p, pad, p.tint_w, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    dot(ui, p.warn, 7.0);
                    sb(ui, crate::i18n::t("DoH не применён при старте"), 13.5, p.warn);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if btn(ui, &p, crate::i18n::t("Скрыть"), false, true, true) {
                            self.backend.set_doh_start_error(None);
                        }
                        if btn(
                            ui,
                            &p,
                            if self.doh_retry_busy { crate::i18n::t("Применяю…") } else { crate::i18n::t("Повторить") },
                            true,
                            true,
                            !self.doh_retry_busy,
                        ) {
                            self.retry_doh(ui.ctx());
                        }
                    });
                });
                ui.add(egui::Label::new(RichText::new(err).size(12.0).color(p.muted)).wrap());
            });
        }
        if let Some(err) = snap.warp_error.clone() {
            ui.add_space(14.0);
            card_fill(ui, &p, pad, p.tint_w, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    dot(ui, p.warn, 7.0);
                    sb(ui, crate::i18n::t("Встроенный WARP недоступен — трафик идёт напрямую"), 13.5, p.warn);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if btn(ui, &p, crate::i18n::t("Пропустить"), false, true, true) {
                            self.backend.dismiss_warp();
                        }
                        if btn(ui, &p, crate::i18n::t("Повторить подбор"), true, true, true) {
                            self.backend.retry_warp();
                        }
                    });
                });
                ui.add(egui::Label::new(RichText::new(err).size(12.0).color(p.muted)).wrap());
            });
        }


        if power_clicked {
            self.power_clicked();
        }
    }

    fn service_tiles(ui: &mut Ui, p: Palette, snap: &Snapshot, max_cols: usize, gap: f32, limit: usize) {
        let avail = ui.available_width();
        let cols = if avail < 700.0 { 2 } else { max_cols };
        let tw = ((avail - gap * (cols as f32 - 1.0)) / cols as f32).floor();
        let shown: Vec<&Svc> = SVCS.iter().take(limit).collect();
        for chunk in shown.chunks(cols) {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for svc in chunk {
                    ui.allocate_ui_with_layout(Vec2::new(tw, 0.0), Layout::top_down(Align::Min), |ui| {
                        ui.set_width(tw);
                        let res = result_for(&snap.report, svc.host);
                        // Telegram при IP-блокировке не проходит прямую проверку,
                        // но работает через встроенный WS-прокси.
                        let tg_via = svc.id == "telegram"
                            && snap.tg_proxy.running
                            && !matches!(res, Some(r) if r.ok && !r.via_proxy);
                        egui::Frame::none()
                            .fill(p.card)
                            .stroke(Stroke::new(1.0_f32, p.stroke))
                            .rounding(Rounding::same(14.0_f32))
                            .inner_margin(Margin::same(11.0_f32))
                            .show(ui, |ui| {
                                ui.set_width((tw - 22.0).max(10.0));
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    icon_tile(ui, svc.id, 38.0);
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        sb(ui, svc.name, 13.0, p.text);
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 5.0;
                                            if tg_via {
                                                dot(ui, p.good, 6.0);
                                                dim_label(ui, crate::i18n::t("Через прокси"), 11.0, p.muted);
                                            } else {
                                                match res {
                                                    Some(r) if r.ok => {
                                                        dot(ui, p.good, 6.0);
                                                        dim_label(ui, crate::i18n::t("Работает"), 11.0, p.muted);
                                                    }
                                                    Some(_) => {
                                                        dot(ui, p.bad, 6.0);
                                                        dim_label(ui, crate::i18n::t("Недоступен"), 11.0, p.muted);
                                                    }
                                                    None => {
                                                        dot(ui, p.dim, 6.0);
                                                        dim_label(ui, crate::i18n::t("Не проверялся"), 11.0, p.dim);
                                                    }
                                                }
                                            }
                                        });
                                    });
                                    if tg_via {
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            num_sb(ui, &crate::i18n::fmt_t("порт {}", &[format!("{}", snap.tg_proxy.port)]), 11.5, p.green_txt);
                                        });
                                    } else if let Some(r) = res {
                                        if r.ok {
                                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                num_sb(ui, &crate::i18n::fmt_t("{} мс", &[format!("{}", r.ms)]), 11.5, ping_color(&p, r.ms));
                                            });
                                        }
                                    }
                                });
                            });
                    });
                }
            });
            ui.add_space(gap);
        }
    }

    // ===================================================== SERVICES
    fn screen_services(&mut self, ui: &mut Ui, pad: f32) {
        let p = self.p;
        let snap = self.snap.clone();
        let cfg = self.cfg.clone();
        let avail = ui.available_width();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let btn_w = 196.0;
            let search_w = (avail - btn_w - 8.0).max(160.0);
            search_field(ui, &p, &mut self.svc_search, crate::i18n::t("Поиск сервиса или домена…"), search_w);
            if btn(ui, &p, crate::i18n::t("+ Добавить домен или IP"), true, false, true) {
                self.add_domain.clear();
                self.add_domain_msg = None;
                self.modal = Some(Modal::AddDomain);
            }
        });
        ui.add_space(14.0);
        let st = &snap.lists;
        let n_targets = probe::TARGETS.len().to_string();
        chips_row(
            ui,
            &p,
            pad - 4.0,
            &[
                (&n_targets, crate::i18n::t("сервисов проверяется")),
                (&st.domains.to_string(), crate::i18n::t("доменов в списках")),
                (&st.ips.to_string(), crate::i18n::t("IP-адресов в списках")),
                (&st.files.to_string(), crate::i18n::t("файлов списков")),
            ],
        );
        ui.add_space(14.0);

        // ---- Встроенный Telegram-прокси (tg-ws-proxy-rs): обход IP-блока Telegram
        {
            let tg = snap.tg_proxy.clone();
            let own_domains = cfg.tg_proxy_cf_domains.trim().to_string();
            let worker_domains = cfg.tg_proxy_worker_domains.trim().to_string();
            let tg_domains = if !own_domains.is_empty() {
                own_domains.clone()
            } else if !worker_domains.is_empty() {
                worker_domains.clone()
            } else {
                crate::i18n::t("публичный пул CF").to_string()
            };
            let tg_transport = if tg.transport.is_empty() {
                "—".to_string()
            } else {
                tg.transport.clone()
            };
            let mut adv_open = self.ui_state.tg_advanced_open;
            // Акцентный виджет-баннер: лёгкая подложка и обводка в тон акценту.
            let banner_fill = lerp(p.card, p.accent, if p.light { 0.055 } else { 0.10 });
            let banner_stroke = lerp(p.stroke, p.accent, if p.light { 0.45 } else { 0.55 });
            egui::Frame::none()
                .fill(banner_fill)
                .stroke(Stroke::new(1.5_f32, banner_stroke))
                .rounding(Rounding::same(16.0_f32))
                .inner_margin(Margin::same(pad + 2.0_f32))
                .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    icon_tile(ui, "telegram", 44.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        sb(ui, crate::i18n::t("Telegram через WebSocket-прокси"), 16.0, p.text);
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::i18n::t(
                                    "Встроенный tg-ws-proxy: MTProto → TLS/WebSocket через Cloudflare в обход блокировки Telegram по IP. Работает независимо от DPI-обхода.",
                                ))
                                .size(12.0)
                                .color(p.muted),
                            )
                            .wrap(),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if tg.running {
                            pill(ui, &p, crate::i18n::t("работает"), p.tint_g, p.green_txt);
                        } else if tg.starting {
                            pill(ui, &p, crate::i18n::t("запуск…"), p.tint_w, p.warn);
                        } else if tg.enabled {
                            pill(ui, &p, crate::i18n::t("остановлен"), p.tint_r, p.bad);
                        } else {
                            pill(ui, &p, crate::i18n::t("выключен"), p.w05, p.muted);
                        }
                    });
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    let mut on = cfg.tg_proxy;
                    if switch(ui, &p, &mut on) {
                        self.set_cfg(|c| c.tg_proxy = on);
                    }
                    let (summary, scol) = if tg.running {
                        (
                            crate::i18n::fmt_t(
                                "Работает · порт {} · транспорт {} · {}",
                                &[format!("{}", tg.port), tg_transport.clone(), tg_domains.clone()],
                            ),
                            p.green_txt,
                        )
                    } else if tg.starting {
                        (
                            crate::i18n::fmt_t(
                                "Запуск… · порт {} · транспорт {}",
                                &[format!("{}", tg.port), tg_transport.clone()],
                            ),
                            p.warn,
                        )
                    } else if tg.error.is_some() {
                        (
                            crate::i18n::fmt_t(
                                "Остановлен · порт {} · транспорт {} · причина ниже",
                                &[format!("{}", tg.port), tg_transport.clone()],
                            ),
                            p.bad,
                        )
                    } else if on {
                        (
                            crate::i18n::t("Запуск прокси… загружаю список Cloudflare-доменов").to_string(),
                            p.muted,
                        )
                    } else {
                        (crate::i18n::t("Прокси выключен").to_string(), p.muted)
                    };
                    ui.add(egui::Label::new(RichText::new(summary).size(12.5).color(scol)).wrap());
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                    let can_link = tg.running && !tg.link.is_empty();
                    if btn(ui, &p, crate::i18n::t("Подключить Telegram"), true, true, can_link) {
                        match crate::tg_proxy::open_link(&tg.link) {
                            Ok(()) => self.toast(Some(crate::i18n::t(
                                "Открываю Telegram — подтвердите подключение прокси",
                            )
                            .into())),
                            Err(e) => self.toast(Some(crate::i18n::fmt_t(
                                "Не удалось открыть Telegram: {}",
                                &[util::truncate_chars(&e, 80)],
                            ))),
                        }
                    }
                    if btn(
                        ui,
                        &p,
                        if snap.tg_check_busy {
                            crate::i18n::t("Проверка прокси…")
                        } else {
                            crate::i18n::t("Проверить прокси")
                        },
                        false,
                        true,
                        tg.running && !snap.tg_check_busy,
                    ) {
                        self.backend.run_tg_check();
                    }
                    if btn_ghost(ui, &p, crate::i18n::t("Скопировать ссылку"), can_link) {
                        ui.ctx().copy_text(tg.link.clone());
                        self.toast(Some(crate::i18n::t("Ссылка прокси скопирована").into()));
                    }
                    if btn_ghost(ui, &p, crate::i18n::t("Повторить подбор"), true) {
                        self.backend.tg_reprobe();
                        self.toast(Some(crate::i18n::t("Повторяю подбор транспорта Telegram-прокси…").into()));
                    }
                });
                ui.add_space(4.0);
                if let Some(err) = tg.error.as_ref() {
                    let friendly = friendly_tg_error(err);
                    let resp = ui.add(
                        egui::Label::new(
                            RichText::new(crate::i18n::fmt_t("Ошибка прокси: {}", &[friendly]))
                                .size(12.0)
                                .color(p.bad),
                        )
                        .wrap(),
                    );
                    resp.on_hover_text(err.clone());
                } else if !tg.enabled {
                    dim_label(
                        ui,
                        crate::i18n::t("Включите прокси и нажмите «Подключить Telegram» — Telegram Desktop начнёт ходить через Cloudflare."),
                        12.0,
                        p.dim,
                    );
                } else if !tg.running && !tg.starting {
                    dim_label(ui, crate::i18n::t("Запуск прокси… загружаю список Cloudflare-доменов"), 12.0, p.dim);
                }
                if let Some((ok, detail)) = snap.tg_check.as_ref() {
                    if *ok {
                        dim_label(
                            ui,
                            crate::i18n::t("Прокси отвечает: Telegram доступен через Cloudflare"),
                            12.0,
                            p.green_txt,
                        );
                    } else {
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::i18n::fmt_t("Прокси не ответил: {}", &[detail.clone()]))
                                    .size(12.0)
                                    .color(p.bad),
                            )
                            .wrap(),
                        );
                    }
                }
                ui.add_space(4.0);
                hline(ui, &p);
                ui.add_space(2.0);
                accordion_header(
                    ui,
                    &p,
                    crate::i18n::t("Прокси и домены (расширенное)"),
                    Some(&crate::i18n::fmt_t("порт {}", &[format!("{}", tg.port)])),
                    &mut adv_open,
                );
                if adv_open {
                    ui.add_space(4.0);
                    let mut auto_tr = cfg.tg_proxy_auto_transport;
                    setting_row(
                        ui,
                        &p,
                        crate::i18n::t("Автоподбор транспорта (TLS/443 ↔ plain/80)"),
                        crate::i18n::t("Проверять доступность Cloudflare-доменов по TLS и plain WebSocket и выбирать рабочий транспорт автоматически. Ручной переключатель ниже действует только при выключенном автоподборе."),
                        |ui| {
                            if switch(ui, &p, &mut auto_tr) {
                                self.set_cfg(|c| c.tg_proxy_auto_transport = auto_tr);
                            }
                        },
                    );
                    let mut plain_ws = cfg.tg_proxy_cf_plain;
                    setting_row(
                        ui,
                        &p,
                        crate::i18n::t("Cloudflare без TLS (ws:// порт 80)"),
                        crate::i18n::t("Ручной режим (при выключенном автоподборе): обычный WebSocket на порт 80 вместо TLS/443. MTProto остаётся зашифрован, но метаданные соединения видны."),
                        |ui| {
                            if switch(ui, &p, &mut plain_ws) {
                                self.set_cfg(|c| c.tg_proxy_cf_plain = plain_ws);
                            }
                        },
                    );
                    setting_row_w(
                        ui,
                        &p,
                        crate::i18n::t("Свой домен Cloudflare (kws1…kws5)"),
                        crate::i18n::t("Необязательно. Свой домен в Cloudflare с A-записями kws1–kws5 на IP Telegram и SSL/TLS = Flexible — надёжнее публичного пула."),
                        300.0,
                        |ui| {
                            let resp = text_edit(
                                ui,
                                &p,
                                &mut self.tg_cf_edit,
                                crate::i18n::t("например, mydomain.com"),
                                280.0,
                            );
                            if resp.lost_focus() {
                                let v = self.tg_cf_edit.trim().to_string();
                                if v != self.cfg.tg_proxy_cf_domains {
                                    self.set_cfg(|c| c.tg_proxy_cf_domains = v);
                                }
                            }
                        },
                    );
                    setting_row_w(
                        ui,
                        &p,
                        crate::i18n::t("Cloudflare Worker (необязательно)"),
                        crate::i18n::t("Домен своего Worker (*.workers.dev): туннелирует TCP до DC Telegram. Не требует своего домена; код Worker — в docs/CfWorker.md репозитория tg-ws-proxy."),
                        300.0,
                        |ui| {
                            let resp = text_edit(
                                ui,
                                &p,
                                &mut self.tg_worker_edit,
                                crate::i18n::t("например, my-proxy.workers.dev"),
                                280.0,
                            );
                            if resp.lost_focus() {
                                let v = self.tg_worker_edit.trim().to_string();
                                if v != self.cfg.tg_proxy_worker_domains {
                                    self.set_cfg(|c| c.tg_proxy_worker_domains = v);
                                }
                            }
                        },
                    );
                    let mut pub_domains = cfg.tg_proxy_default_domains;
                    setting_row(
                        ui,
                        &p,
                        crate::i18n::t("Публичный пул доменов Cloudflare"),
                        crate::i18n::t("Брать список рабочих CF-доменов Flowseal с GitHub (20 доменов, резервные 5 — встроены). Выключите, если указали свой домен или Worker."),
                        |ui| {
                            if switch(ui, &p, &mut pub_domains) {
                                self.set_cfg(|c| c.tg_proxy_default_domains = pub_domains);
                            }
                        },
                    );
                    let mut h2 = cfg.tg_proxy_h2;
                    setting_row(
                        ui,
                        &p,
                        crate::i18n::t("HTTP/2 для медиа"),
                        crate::i18n::t("Мультиплексировать фото/видео через Cloudflare /api (HTTP/2). Если медиа не грузится — попробуйте выключить."),
                        |ui| {
                            if switch(ui, &p, &mut h2) {
                                self.set_cfg(|c| c.tg_proxy_h2 = h2);
                            }
                        },
                    );
                    dim_label(
                        ui,
                        &crate::i18n::fmt_t(
                            "Ядро: tg-ws-proxy-rs (MIT) · порт {} · лог: logs\\tg_proxy.log",
                            &[format!("{}", tg.port)],
                        ),
                        12.0,
                        p.dim,
                    );
                }
            });
            self.ui_state.tg_advanced_open = adv_open;
            ui.add_space(14.0);
        }

        let q = self.svc_search.trim().to_ascii_lowercase();
        let list: Vec<&Svc> = SVCS
            .iter()
            .filter(|s| {
                q.is_empty()
                    || s.name.to_ascii_lowercase().contains(&q)
                    || crate::i18n::t(s.name).to_ascii_lowercase().contains(&q)
                    || s.id.contains(&q)
                    || s.desc.to_ascii_lowercase().contains(&q)
                    || crate::i18n::t(s.desc).to_ascii_lowercase().contains(&q)
            })
            .collect();
        if list.is_empty() {
            card(ui, &p, pad, |ui| {
                dim_label(ui, crate::i18n::t("Ничего не найдено. Добавьте свой домен кнопкой выше."), 12.5, p.muted);
            });
            return;
        }
        let gap = 12.0;
        let cols = if avail < 760.0 { 2 } else { 3 };
        let cw = ((avail - gap * (cols as f32 - 1.0)) / cols as f32).floor();
        for chunk in list.chunks(cols) {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for svc in chunk {
                    ui.allocate_ui_with_layout(Vec2::new(cw, 0.0), Layout::top_down(Align::Min), |ui| {
                        ui.set_width(cw);
                        let res = result_for(&snap.report, svc.host);
                        // Telegram при IP-блокировке не проходит прямую проверку,
                        // но работает через встроенный WS-прокси — показываем это
                        // (если только прямая проверка не прошла сама).
                        let tg_via = svc.id == "telegram"
                            && snap.tg_proxy.running
                            && !matches!(res, Some(r) if r.ok && !r.via_proxy);
                        card(ui, &p, pad, |ui| {
                            // Одинаковая высота всех плиток сервисов.
                            ui.set_min_height(128.0);
                            ui.horizontal(|ui| {
                                icon_tile(ui, svc.id, 42.0);
                                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                    match res {
                                        _ if tg_via => {
                                            // Та же плашка, что у остальных работающих сервисов.
                                            pill(ui, &p, crate::i18n::t("работает"), p.tint_g, p.green_txt);
                                        }
                                        Some(r) if r.ok => {
                                            pill(ui, &p, crate::i18n::t("работает"), p.tint_g, p.green_txt);
                                        }
                                        Some(_) => {
                                            pill(ui, &p, crate::i18n::t("недоступен"), p.tint_r, p.bad);
                                        }
                                        None => {
                                            pill(ui, &p, crate::i18n::t("не проверялся"), p.w05, p.muted);
                                        }
                                    }
                                });
                            });
                            ui.add_space(2.0);
                            sb(ui, svc.name, 15.0, p.text);
                            dim_label(ui, crate::i18n::t(svc.desc), 12.0, p.muted);
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                match res {
                                    _ if tg_via => {
                                        dot(ui, p.good, 7.0);
                                        dim_label(
                                            ui,
                                            &crate::i18n::fmt_t(
                                                "Через прокси · порт {}",
                                                &[format!("{}", snap.tg_proxy.port)],
                                            ),
                                            12.0,
                                            p.green_txt,
                                        );
                                    }
                                    Some(r) if r.ok => {
                                        dot(ui, p.good, 7.0);
                                        dim_label(ui, crate::i18n::t("Обход работает"), 12.0, p.green_txt);
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            num_sb(ui, &crate::i18n::fmt_t("{} мс", &[format!("{}", r.ms)]), 12.0, ping_color(&p, r.ms));
                                        });
                                    }
                                    Some(r) => {
                                        dot(ui, p.bad, 7.0);
                                        ui.add(
                                            egui::Label::new(RichText::new(util::truncate_chars(&r.error, 42)).size(11.5).color(p.bad)).wrap(),
                                        );
                                    }
                                    None => {
                                        dot(ui, p.dim, 7.0);
                                        dim_label(ui, svc.host, 12.0, p.dim);
                                    }
                                }
                            });
                            ui.add_space(2.0);
                            hline(ui, &p);
                            let (foot, full) = match snap.report.as_ref() {
                                Some(r) => (
                                    crate::i18n::fmt_t("проверено {}", &[short_when(&r.when)]),
                                    crate::i18n::fmt_t("Проверено: {}", &[r.when.clone()]),
                                ),
                                None => (
                                    crate::i18n::t("не проверялось").to_string(),
                                    crate::i18n::t("Проверка ещё не запускалась").to_string(),
                                ),
                            };
                            ui.add_space(1.0);
                            ui.add(
                                egui::Label::new(RichText::new(foot).size(12.0).color(p.dim)),
                            )
                            .on_hover_text(full);
                        });
                    });
                }
            });
            ui.add_space(gap);
        }
    }

    // ===================================================== COMPATIBILITY
    fn screen_compat(&mut self, ui: &mut Ui, pad: f32) {
        let p = self.p;
        let snap = self.snap.clone();
        let cfg = self.cfg.clone();
        let pause_hits: Vec<_> = snap.shield_running.iter().filter(|h| h.pause).cloned().collect();
        let paused = matches!(snap.status, Status::PausedByShield { .. });
        let active = snap.status.is_active();

        card_fill(ui, &p, pad + 2.0, p.compat, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 16.0;
                let (r, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
                ui.painter().rect_filled(r, Rounding::same(17.0_f32), p.good);
                draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(28.0)), IconKind::Shield, Color32::WHITE, 2.0);
                let mut shield_on = cfg.shield_enabled;
                let changed_shield = {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 7.0;
                            dot(ui, if shield_on { p.good } else { p.dim }, 7.0);
                            sb(
                                ui,
                                if shield_on { crate::i18n::t("ЩИТ СОВМЕСТИМОСТИ ВКЛЮЧЁН") } else { crate::i18n::t("ЩИТ СОВМЕСТИМОСТИ ВЫКЛЮЧЕН") },
                                10.5,
                                if shield_on { p.green_txt } else { p.muted },
                            );
                        });
                        bold(ui, if shield_on { crate::i18n::t("Чужие приложения не затронуты") } else { crate::i18n::t("Щит выключен — приложения не защищены") }, 22.0, p.text);
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    crate::i18n::t("Просвет изменяет только трафик сервисов из списка обхода. Лаунчеры и добавленные вручную игры/приложения идут напрямую — байт в байт. В compat-режиме обход приостанавливается, пока запущено добавленное вручную приложение."),
                                )
                                .size(12.5)
                                .color(p.muted),
                            )
                            .wrap(),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                        switch(ui, &p, &mut shield_on)
                    })
                    .inner
                };
                if changed_shield {
                    self.set_cfg(|c| c.shield_enabled = shield_on);
                }
            });
            ui.add_space(12.0);
            hline(ui, &p);
            ui.add_space(10.0);
            let engine_txt = if paused {
                crate::i18n::t("приостановлен")
            } else if matches!(snap.status, Status::Running { .. }) {
                crate::i18n::t("работает")
            } else {
                crate::i18n::t("выключен")
            };
            let stats: [(&str, String); 4] = [
                (crate::i18n::t("Приложений под защитой"), shield::protected_total(&cfg).to_string()),
                (crate::i18n::t("Запущено лаунчеров / вручную"), format!("{} / {}", snap.shield_running.len().saturating_sub(pause_hits.len()), pause_hits.len())),
                (crate::i18n::t("Пауз из-за приложений"), snap.pauses.to_string()),
                (crate::i18n::t("Обход сейчас"), engine_txt.to_string()),
            ];
            ui.columns(4, |cols| {
                for (i, (label, value)) in stats.iter().enumerate() {
                    stat_block(&mut cols[i], &p, label, value);
                }
            });
        });

        ui.add_space(14.0);
        let mut pending_unprotect: Option<String> = None;
        let mut compat_q = std::mem::take(&mut self.compat_search);
        let mut compat_expanded = std::mem::take(&mut self.compat_expanded);
        row2(ui, &p, 0.58, 14.0, |ui| {
            card(ui, &p, pad, |ui| {
                card_head(ui, &p, crate::i18n::t("Лаунчеры и защищённые приложения"), Some(&crate::i18n::fmt_t("под защитой: {}", &[format!("{}", shield::protected_total(&cfg))])));
                search_field(
                    ui,
                    &p,
                    &mut compat_q,
                    crate::i18n::t("Поиск по названию или exe…"),
                    ui.available_width(),
                );
                ui.add_space(4.0);
                dim_label(
                    ui,
                    crate::i18n::t("Лаунчеры просто идут напрямую — обход на них не влияет. Игры из списка при запуске ставят обход на паузу (в compat) или исключаются из обхода по процессу (в native)."),
                    12.0,
                    p.muted,
                );
                ui.add_space(4.0);
                let q = compat_q.trim().to_ascii_lowercase();
                let matches = |title: &str, exe: &str| {
                    q.is_empty()
                        || title.to_ascii_lowercase().contains(&q)
                        || exe.to_ascii_lowercase().contains(&q)
                };
                let mut shown_any = false;
                // Запущенные защищённые процессы: группируем по приложению/лаунчеру
                // (Steam · 3 процесса) с раскрытием списка процессов.
                let draw_hit_status = |ui: &mut Ui, pause: bool| {
                    if pause {
                        if paused {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                    sb(ui, crate::i18n::t("обход приостановлен"), 12.0, p.warn);
                                });
                                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                    dim_label(ui, crate::i18n::t("0 изменённых пакетов"), 11.0, p.dim);
                                });
                            });
                        } else {
                            sb(ui, if active { crate::i18n::t("не трогаем") } else { crate::i18n::t("защищён") }, 12.0, p.green_txt);
                        }
                    } else {
                        dim_label(ui, crate::i18n::t("лаунчер · не мешает"), 12.0, p.dim);
                    }
                };
                if snap.shield_running.is_empty() {
                    dim_label(ui, crate::i18n::t("Сейчас защищённые лаунчеры и приложения не запущены."), 12.0, p.dim);
                    ui.add_space(4.0);
                } else {
                    let mut groups: Vec<(String, Vec<&crate::shield::ProtectedHit>)> = Vec::new();
                    for hit in &snap.shield_running {
                        if let Some((_, v)) = groups.iter_mut().find(|(t, _)| t == &hit.title) {
                            v.push(hit);
                        } else {
                            groups.push((hit.title.clone(), vec![hit]));
                        }
                    }
                    let mut toggle_group: Option<String> = None;
                    for (title, hits) in &groups {
                        let exes: String = hits.iter().map(|h| h.exe.clone()).collect::<Vec<_>>().join(" ");
                        if !matches(title, &exes) {
                            continue;
                        }
                        shown_any = true;
                        let first = hits[0];
                        let count = hits.len();
                        let is_open = compat_expanded.contains(title);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
                            ui.painter().rect_filled(r, Rounding::same(10.0_f32), if first.pause { p.accent } else { p.w12 });
                            draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(16.0)), if first.pause { IconKind::Gamepad } else { IconKind::Layers }, Color32::WHITE, 1.8);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    sb(ui, title.clone(), 13.0, p.text);
                                    pill(ui, &p, crate::i18n::t("запущено"), p.tint_g, p.green_txt);
                                    if count > 1 {
                                        ui.label(RichText::new("·").size(12.0).color(p.dim));
                                        dim_label(ui, &processes_label(count), 12.0, p.muted);
                                    }
                                });
                                if count == 1 {
                                    let line = ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 5.0;
                                        ui.add(egui::Label::new(RichText::new(first.exe.clone()).size(12.0).color(p.muted)));
                                        dim_label(ui, "·", 12.0, p.dim);
                                        num(ui, format!("pid {}", first.pid), 12.0, p.muted);
                                        dim_label(ui, &format!("· {}", crate::i18n::t_dyn(&first.kind)), 12.0, p.muted);
                                    });
                                    line.response.on_hover_text(format!("{} · pid {} · {}", first.exe, first.pid, crate::i18n::t_dyn(&first.kind)));
                                } else {
                                    let exes_list: Vec<String> = hits.iter().map(|h| h.exe.clone()).collect();
                                    let short = util::truncate_chars(&exes_list.join(", "), 58);
                                    dim_label(ui, short, 12.0, p.muted);
                                }
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                draw_hit_status(ui, first.pause);
                                if count > 1 {
                                    ui.add_space(4.0);
                                    if link_btn(ui, &p, if is_open { crate::i18n::t("свернуть") } else { crate::i18n::t("подробнее") }) {
                                        toggle_group = Some(title.clone());
                                    }
                                }
                            });
                        });
                        if count > 1 && is_open {
                            for h in hits {
                                ui.horizontal(|ui| {
                                    ui.add_space(42.0);
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    dot(ui, if h.pause { p.warn } else { p.dim }, 5.0);
                                    ui.add(egui::Label::new(RichText::new(h.exe.clone()).size(12.0).color(p.muted)));
                                    dim_label(ui, "·", 12.0, p.dim);
                                    num(ui, format!("pid {}", h.pid), 12.0, p.dim);
                                    dim_label(ui, &format!("· {}", crate::i18n::t_dyn(&h.kind)), 12.0, p.dim);
                                });
                            }
                        }
                        ui.add_space(2.0);
                        hline(ui, &p);
                        ui.add_space(2.0);
                    }
                    if let Some(k) = toggle_group {
                        if !compat_expanded.remove(&k) {
                            compat_expanded.insert(k);
                        }
                    }
                }
                // manually added apps
                if !cfg.protected_apps.is_empty() {
                    for exe in &cfg.protected_apps {
                        if !matches("", exe) {
                            continue;
                        }
                        shown_any = true;
                        let running = snap.shield_running.iter().any(|h| h.exe.eq_ignore_ascii_case(exe));
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                            ui.painter().rect_filled(r, Rounding::same(8.0_f32), p.w08);
                            draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(14.0)), IconKind::Help, p.link, 1.8);
                            sb(ui, exe.clone(), 12.5, p.text);
                            dim_label(ui, if running { crate::i18n::t("запущено · обход на паузе") } else { crate::i18n::t("добавлено вручную") }, 11.5, p.muted);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if icon_btn(ui, &p, IconKind::XMark, 26.0).on_hover_text(crate::i18n::t("Убрать из щита")).clicked() {
                                    pending_unprotect = Some(exe.clone());
                                }
                            });
                        });
                        hline(ui, &p);
                    }
                }
                // builtin list
                dim_label(
                    ui,
                    crate::i18n::t("Игры не входят в список по умолчанию — добавьте нужную игру по процессу или имени exe (кнопка справа)."),
                    11.0,
                    p.dim,
                );
                ui.add_space(2.0);
                for app in shield::BUILTIN {
                    if snap.shield_running.iter().any(|h| h.title == app.title) {
                        continue;
                    }
                    if !matches(app.title, &app.exes.join(" ")) {
                        continue;
                    }
                    shown_any = true;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                        ui.painter().rect_filled(r, Rounding::same(8.0_f32), p.w06);
                        draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(14.0)), if app.pause { IconKind::Gamepad } else { IconKind::Layers }, p.muted, 1.7);
                        sb(ui, app.title, 12.5, p.text);
                        dim_label(ui, crate::i18n::t(app.kind), 11.5, p.dim);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            dim_label(ui, if app.pause { crate::i18n::t("игра · пауза при запуске") } else { crate::i18n::t("лаунчер · защищён") }, 11.5, p.dim);
                        });
                    });
                    hline(ui, &p);
                }
                if q.is_empty() {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                        ui.painter().rect_filled(r, Rounding::same(8.0_f32), p.w06);
                        draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(14.0)), IconKind::Help, p.muted, 1.8);
                        sb(ui, crate::i18n::t("Любое неизвестное приложение"), 12.5, p.text);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            dim_label(ui, crate::i18n::t("не трогаем"), 11.5, p.muted);
                        });
                    });
                }
                if !q.is_empty() && !shown_any {
                    dim_label(ui, crate::i18n::t("Ничего не найдено по запросу."), 12.0, p.muted);
                }
                ui.add_space(2.0);
                if !pause_hits.is_empty() && !cfg.auto_pause && active {
                    ui.add_space(4.0);
                    dim_label(
                        ui,
                        crate::i18n::t("Внимание: защищённое приложение запущено, но автопауза выключена — обход может мешать ему. Включите автопаузу или щит."),
                        12.0,
                        p.warn,
                    );
                }
            });
        }, |ui| {
            card(ui, &p, pad, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
                    ui.painter().rect_filled(r, Rounding::same(12.0_f32), p.accent);
                    draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(20.0)), IconKind::Help, Color32::from_rgb(7, 17, 26), 2.0);
                    sb(ui, crate::i18n::t("Проверить приложение"), 15.0, p.text);
                });
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(crate::i18n::t("Найдём приложение, проверим его без обхода и либо исключим трафик из обхода, либо подберём ему отдельную стратегию — не ломая Discord и YouTube."))
                            .size(12.5)
                            .color(p.muted),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);
                if btn_sized(ui, &p, crate::i18n::t("Проверить приложение"), true, false, true, Some(ui.available_width())) {
                    self.open_protect_modal();
                }
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(crate::i18n::t("Шаги: 1. Проверяем без обхода · 2. Щит или отдельная стратегия · 3. Проверяем все сервисы"))
                            .size(11.5)
                            .color(p.dim),
                    )
                    .wrap(),
                );
            });
            ui.add_space(14.0);
            card(ui, &p, pad, |ui| {
                card_head(ui, &p, crate::i18n::t("Правила щита"), None);
                let mut shield_on = cfg.shield_enabled;
                setting_row(ui, &p, crate::i18n::t("Не трогать лаунчеры и добавленные приложения"), crate::i18n::t("Встроенный список лаунчеров + ручные приложения"), |ui| {
                    let mut v = shield_on;
                    if switch(ui, &p, &mut v) {
                        shield_on = v;
                    }
                });
                if shield_on != cfg.shield_enabled {
                    self.set_cfg(|c| c.shield_enabled = shield_on);
                }
                let mut autopause = cfg.auto_pause;
                setting_row(ui, &p, crate::i18n::t("Автопауза приложений · compat"), crate::i18n::t("Пауза обхода, пока запущено добавленное приложение (compat-режим)"), |ui| {
                    let mut v = autopause;
                    if switch(ui, &p, &mut v) {
                        autopause = v;
                    }
                });
                if autopause != cfg.auto_pause {
                    self.set_cfg(|c| c.auto_pause = autopause);
                }
                dim_label(ui, crate::i18n::t("Игры добавляются вручную; в native их трафик исключается по процессу, Discord и YouTube продолжают работать."), 12.0, p.dim);
            });
        });
        self.compat_search = compat_q;
        self.compat_expanded = compat_expanded;
        if let Some(exe) = pending_unprotect {
            self.unprotect_exe(&exe);
        }
    }

    // ===================================================== STRATEGIES
    fn screen_strategies(&mut self, ui: &mut Ui, pad: f32) {
        let p = self.p;
        let snap = self.snap.clone();
        let cfg = self.cfg.clone();
        let busy = snap.busy.is_some();

        // Текущий выбор и почему он выбран — одной строкой сверху.
        {
            let test = snap.test.clone().unwrap_or_default();
            let row = test.rows.iter().find(|r| r.strategy == cfg.strategy);
            let when = snap.health.as_ref().map(|h| h.when.clone()).unwrap_or_else(|| "—".into());
            let detail = match row {
                Some(r) if r.total > 0 && r.note.is_empty() => crate::i18n::fmt_t(
                    "{} · {}/{} · {} мс · тест {}",
                    &[cfg.strategy.clone(), format!("{}", r.ok), format!("{}", r.total), format!("{}", r.avg_ms), when],
                ),
                Some(r) => crate::i18n::fmt_t(
                    "{} · {}",
                    &[cfg.strategy.clone(), util::truncate_chars(&r.note, 80)],
                ),
                None => crate::i18n::fmt_t("{} · тест ещё не проводился", &[cfg.strategy.clone()]),
            };
            card(ui, &p, pad, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
                    ui.painter().rect_filled(r, Rounding::same(12.0_f32), p.accent);
                    draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(19.0)), IconKind::Bolt, Color32::from_rgb(7, 17, 26), 0.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 7.0;
                            dim_label(ui, crate::i18n::t("Текущая стратегия"), 12.0, p.muted);
                            bold(ui, cfg.strategy.clone(), 17.0, p.text);
                            pill(ui, &p, crate::i18n::t("выбрана"), p.tint_a2, p.sel_txt);
                        });
                        dim_label(ui, detail, 12.0, p.muted);
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if cfg.autopilot {
                            pill(ui, &p, crate::i18n::t("автопилот включён"), p.tint_g, p.green_txt);
                        } else {
                            pill(ui, &p, crate::i18n::t("автопилот выключен"), p.w05, p.muted);
                        }
                        ui.add_space(6.0);
                        if btn(ui, &p, if busy { crate::i18n::t("Проверка…") } else { crate::i18n::t("Проверить") }, false, true, !busy) {
                            self.backend.run_health();
                        }
                    });
                });
            });
            ui.add_space(14.0);
        }

        card(ui, &p, pad, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 14.0;
                let (r, _) = ui.allocate_exact_size(Vec2::splat(42.0), Sense::hover());
                ui.painter().rect_filled(r, Rounding::same(13.0_f32), p.accent);
                draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(21.0)), IconKind::Bolt, Color32::from_rgb(7, 17, 26), 0.0);
                let text_w = (ui.available_width() - 250.0).max(220.0);
                ui.allocate_ui_with_layout(Vec2::new(text_w, 0.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(text_w);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        sb(ui, crate::i18n::t("Автопилот"), 14.5, p.text);
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::i18n::t("Проверяем стратегии по очереди и выбираем лучшую для вашей сети: успешные TLS-рукопожатия и время отклика. Замер занимает около минуты и требует прав администратора."))
                                    .size(12.5)
                                    .color(p.muted),
                            )
                            .wrap(),
                        );
                    });
                });
                let mut auto = cfg.autopilot;
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let enabled = !busy && snap.elevated;
                    if btn(ui, &p, if busy { crate::i18n::t("Идёт тест…") } else { crate::i18n::t("Перетестировать") }, true, true, enabled) {
                        self.backend.run_autopilot();
                    }
                    ui.add_space(4.0);
                    if switch(ui, &p, &mut auto) {
                        self.set_cfg(|c| c.autopilot = auto);
                    }
                });
            });
            if let Some(prog) = &snap.test_progress {
                ui.add_space(10.0);
                let frac = if prog.1 == 0 { 0.0 } else { prog.0 as f32 / prog.1 as f32 };
                progress_bar(ui, &p, frac, p.accent);
                ui.add_space(4.0);
                dim_label(
                    ui,
                    crate::i18n::fmt_t("Тестирование: {}/{} · {}", &[format!("{}", prog.0), format!("{}", prog.1), format!("{}", prog.2)]),
                    11.5,
                    p.muted,
                );
            } else if busy {
                if let Some(b) = &snap.busy {
                    ui.add_space(6.0);
                    dim_label(ui, b.clone(), 11.5, p.muted);
                }
            }
            if !snap.elevated {
                ui.add_space(6.0);
                dim_label(
                    ui,
                    crate::i18n::t("Чтобы автопилот мог запускать движок, приложение должно работать с правами администратора (кнопка включения обхода перезапускает его с UAC)."),
                    11.5,
                    p.warn,
                );
            }
        });

        // Здоровье соединения: последний health-check + ручная диагностика.
        ui.add_space(14.0);
        card(ui, &p, pad, |ui| {
            ui.horizontal(|ui| {
                let text_w = (ui.available_width() - 230.0).max(200.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(text_w, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_width(text_w);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            sb(ui, crate::i18n::t("Здоровье соединения"), 14.0, p.text);
                            if let Some(h) = &snap.health {
                                let ok_all = h.total > 0 && h.ok == h.total;
                                if ok_all {
                                    dim_label(
                                        ui,
                                        crate::i18n::fmt_t(
                                            "Доступно {}/{} · среднее {} мс · {}",
                                            &[
                                                format!("{}", h.ok),
                                                format!("{}", h.total),
                                                format!("{}", h.avg_ms),
                                                format!("{}", h.when),
                                            ],
                                        ),
                                        12.0,
                                        p.green_txt,
                                    );
                                } else {
                                    dim_label(
                                        ui,
                                        crate::i18n::fmt_t(
                                            "Доступно {}/{} · среднее {} мс · недоступны: {} · {}",
                                            &[
                                                format!("{}", h.ok),
                                                format!("{}", h.total),
                                                format!("{}", h.avg_ms),
                                                if h.failed.is_empty() {
                                                    "—".to_string()
                                                } else {
                                                    h.failed.join(", ")
                                                },
                                                format!("{}", h.when),
                                            ],
                                        ),
                                        12.0,
                                        p.bad,
                                    );
                                }
                                if h.confirmed {
                                    dim_label(
                                        ui,
                                        crate::i18n::t("Деградация подтверждена повторной проверкой — запускался автопилот"),
                                        11.0,
                                        p.warn,
                                    );
                                }
                            } else {
                                dim_label(
                                    ui,
                                    crate::i18n::t("Проверка ещё не запускалась. 5 целей: Discord, YouTube, X, SoundCloud, RuTracker."),
                                    12.0,
                                    p.muted,
                                );
                            }
                        });
                    },
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let label = if busy {
                        crate::i18n::t("Идёт проверка…")
                    } else {
                        crate::i18n::t("Продиагностировать сейчас")
                    };
                    if btn(ui, &p, label, false, true, !busy) {
                        self.backend.run_health();
                    }
                });
            });
        });

        let native_mode = cfg.engine_mode == "native";

        // Технические детали (статистика native, TTLS/autottl) — в раскрытии.
        {
            ui.add_space(14.0);
            let mut tech_open = self.ui_state.tech_open;
            let native_tag = if native_mode { Some("native") } else { None };
            accordion_card(
                ui,
                &p,
                pad,
                crate::i18n::t("Технические детали"),
                native_tag,
                &mut tech_open,
                |ui| {
                    dim_label(
                        ui,
                        &crate::i18n::fmt_t(
                            "Пресет native: {} · TTL/autottl и профили TLS подбираются пресетом и автопилотом.",
                            &[format!("{}", cfg.native_preset)],
                        ),
                        12.0,
                        p.muted,
                    );
                    if let Some(st) = &snap.native_stats {
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                            let ok_bg = if st.errors > 0 { p.tint_w } else { p.tint_g };
                            let ok_fg = if st.errors > 0 { p.warn } else { p.green_txt };
                            pill(ui, &p, &crate::i18n::fmt_t("Пакеты: {}", &[format!("{}", st.packets)]), p.w04, p.muted);
                            pill(ui, &p, &crate::i18n::fmt_t("Обработано: {}", &[format!("{}", st.bypassed)]), p.tint_a, p.blue_txt);
                            pill(ui, &p, &crate::i18n::fmt_t("desync: {}", &[format!("{}", st.desync_packets)]), p.tint_t, p.green_txt);
                            pill(ui, &p, &crate::i18n::fmt_t("Ошибки: {}", &[format!("{}", st.errors)]), ok_bg, ok_fg);
                            pill(ui, &p, &crate::i18n::fmt_t("щит: {}", &[format!("{}", st.skip_shield)]), p.w04, p.muted);
                            if st.autottl > 0 || st.ttl > 0 {
                                pill(ui, &p, &crate::i18n::fmt_t("autottl: {} · TTL {}", &[format!("{}", st.autottl), format!("{}", st.ttl)]), p.w04, p.muted);
                            }
                        });
                        ui.add_space(6.0);
                        dim_label(
                            ui,
                            format!(
                                "TLS {} · IP TLS {} · Telegram {} · DoT {} · Googlevideo {} · YouTube {} · QUIC {} · Discord {}",
                                st.tls,
                                st.ip_tls,
                                st.telegram,
                                st.dot,
                                st.googlevideo,
                                st.youtube,
                                st.domain_quic + st.ip_quic,
                                st.discord
                            ),
                            12.0,
                            p.muted,
                        );
                    } else {
                        ui.add_space(2.0);
                        dim_label(ui, crate::i18n::t("Статистика native появится, когда движок запущен в native-режиме."), 12.0, p.dim);
                    }
                },
            );
            self.ui_state.tech_open = tech_open;
        }

        // Профили по сервисам (compat-мультистратегия и native-стратегии Flowseal).
        ui.add_space(14.0);
        let mut profiles_open = self.ui_state.profiles_open;
        {
            let active_n = cfg
                .service_strategies
                .values()
                .filter(|v| !v.trim().is_empty())
                .count();
            let tag = if active_n == 0 {
                crate::i18n::t("как основная").to_string()
            } else {
                crate::i18n::fmt_t("переопределено: {}", &[format!("{}", active_n)])
            };
            accordion_card(
                ui,
                &p,
                pad,
                crate::i18n::t("Профили по сервисам"),
                Some(&tag),
                &mut profiles_open,
                |ui| {
            dim_label(
                ui,
                crate::i18n::t("Гибридный конфиг: для выбранных сервисов берутся их профили (Youtube/Googlevideo, Discord Voice/Media, Domain/IP TLS/QUIC) из другой стратегии, остальное — из основной. В native-режиме те же стратегии применяются через нативный парсер Flowseal."),
                11.5,
                p.muted,
            );
            ui.add_space(4.0);
            let groups: Vec<(&str, &str, String)> = if native_mode {
                vec![
                    ("google", "Google / YouTube", "Youtube, Googlevideo, GooglevideoWS".to_string()),
                    ("discord", "Discord", crate::i18n::t("Discord Voice, Discord Media").to_string()),
                    ("telegram", "Telegram", crate::i18n::t("Telegram MTProto и домены").to_string()),
                    ("general", crate::i18n::t("Остальные сайты и IP"), "Domain TLS/Quic, IP TLS/Quic".to_string()),
                    ("dot", "DoT / DoQ", crate::i18n::t("DNS-over-TLS/QUIC (853)").to_string()),
                    ("voice", crate::i18n::t("Голос Discord"), "Discord Voice (STUN/UDP)".to_string()),
                ]
            } else {
                vec![
                    ("google", "Google / YouTube", "Youtube, Googlevideo, GooglevideoWS".to_string()),
                    ("discord", "Discord", "Discord Voice, Discord Media".to_string()),
                    ("general", crate::i18n::t("Остальные сайты и IP"), "Domain TLS/Quic, IP TLS/Quic".to_string()),
                    ("games", crate::i18n::t("Игры (GameFilter)"), crate::i18n::t("GameFilter TCP/UDP — работает при включённом Game Filter").to_string()),
                ]
            };
            let mut changed: Option<(String, String)> = None;
            for (gid, title, desc) in &groups {
                let gid = *gid;
                let title = *title;
                let desc: &str = desc.as_str();
                let cur = cfg.service_strategies.get(gid).cloned().unwrap_or_default();
                let cur_label = if cur.is_empty() {
                    crate::i18n::fmt_t("Как основная ({})", &[format!("{}", cfg.strategy)])
                } else {
                    cur.clone()
                };
                setting_row(ui, &p, title, desc, |ui| {
                    egui::ComboBox::from_id_salt(("svc_strat", gid))
                        .selected_text(crate::util::truncate_chars(&cur_label, 26))
                        .width(190.0)
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(cur.is_empty(), crate::i18n::fmt_t("Как основная ({})", &[format!("{}", cfg.strategy)]))
                                .clicked()
                            {
                                changed = Some((gid.to_string(), String::new()));
                            }
                            for s in &snap.library {
                                if ui.selectable_label(cur == s.name, s.name.clone()).clicked() {
                                    changed = Some((gid.to_string(), s.name.clone()));
                                }
                            }
                        });
                });
            }
            if let Some((g, name)) = changed {
                self.set_cfg(|c| {
                    if name.is_empty() {
                        c.service_strategies.remove(&g);
                    } else {
                        c.service_strategies.insert(g.clone(), name.clone());
                    }
                });
                let detail = if name.is_empty() {
                    crate::i18n::t("как основная стратегия").to_string()
                } else {
                    name.clone()
                };
                self.backend
                    .push_event(0, crate::i18n::t("Профиль сервиса изменён"), &format!("{} → {}", g, detail));
                self.toast(Some(if name.is_empty() {
                    crate::i18n::t("Профиль сервиса: как основная").into()
                } else {
                    crate::i18n::fmt_t("Профиль {}: {}", &[format!("{}", g), format!("{}", name)])
                }));
            }
            let warns = crate::strategies::hybrid_warnings(
                &snap.library,
                &cfg.strategy,
                &cfg.service_strategies,
            );
            for w in &warns {
                dim_label(ui, format!("⚠ {}", w), 11.0, p.warn);
            }
            if native_mode {
                for g in ["telegram", "dot", "voice"] {
                    if let Some(name) = cfg.service_strategies.get(g) {
                        let name = name.trim();
                        if !name.is_empty() && !snap.library.iter().any(|s| s.name == name) {
                            dim_label(
                                ui,
                                format!("⚠ {}: {} — {}", g, name, crate::i18n::t("стратегия не найдена")),
                                11.0,
                                p.warn,
                            );
                        }
                    }
                }
            }
            let active: Vec<String> = cfg
                .service_strategies
                .iter()
                .filter(|(_, v)| !v.trim().is_empty())
                .map(|(k, v)| {
                    let gname = match k.as_str() {
                        "google" => "Google",
                        "discord" => "Discord",
                        "telegram" => "Telegram",
                        "dot" => "DoT / DoQ",
                        "voice" => crate::i18n::t("Голос Discord"),
                        "games" => crate::i18n::t("Игры"),
                        _ => crate::i18n::t("Общие"),
                    };
                    format!("{} → {}", gname, v)
                })
                .collect();
            if active.is_empty() {
                dim_label(
                    ui,
                    crate::i18n::t("Все сервисы используют основную стратегию (мультистратегия не переопределена)."),
                    11.0,
                    p.dim,
                );
            } else {
                dim_label(ui, crate::i18n::fmt_t("Активные переопределения: {}", &[format!("{}", active.join(" · "))]), 11.0, p.muted);
            }
                },
            );
        }
        self.ui_state.profiles_open = profiles_open;

        ui.add_space(14.0);
        let count = snap.library.len();
        let test = snap.test.clone().unwrap_or_default();
        let best = test.best.clone();
        ui.horizontal(|ui| {
            sb(ui, crate::i18n::t("Библиотека стратегий"), 15.0, p.text);
            dim_label(ui, crate::i18n::fmt_t("· основная · {} из Flowseal general*.bat", &[format!("{}", count)]), 12.0, p.dim);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let labels = [crate::i18n::t("Все"), crate::i18n::t("Проверенные")];
                let sel = (self.ui_state.strat_filter as usize).min(1);
                if let Some(i) = segmented(ui, &p, &labels, sel, 54.0) {
                    self.ui_state.strat_filter = i as u8;
                }
            });
        });
        ui.add_space(4.0);
        let filter_now = self.ui_state.strat_filter;
        let visible: Vec<&crate::strategies::Strategy> = snap
            .library
            .iter()
            .filter(|s| {
                filter_now == 0
                    || test
                        .rows
                        .iter()
                        .any(|r| r.strategy == s.name && r.total > 0)
            })
            .collect();
        if visible.is_empty() {
            card(ui, &p, pad, |ui| {
                dim_label(
                    ui,
                    crate::i18n::t("Проверенных стратегий пока нет — запустите автопилот или перетестирование."),
                    12.0,
                    p.muted,
                );
            });
            ui.add_space(6.0);
        }
        let mut clicked: Option<String> = None;
        for strat in visible {
            let sel = strat.name == cfg.strategy;
            let row = test.rows.iter().find(|r| r.strategy == strat.name);
            card_fill(ui, &p, 10.0, if sel { p.tint_a } else { p.card }, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    // Компактный статус теста вместо крупного кольца.
                    let mut badge_resp = None;
                    ui.allocate_ui_with_layout(Vec2::new(52.0, 24.0), Layout::left_to_right(Align::Center), |ui| {
                        match row {
                            Some(r) if r.total > 0 && !r.note.contains("не запустился") && !r.note.contains("failed to start") => {
                                let col = if r.ok == r.total { p.green_txt } else if r.ok * 2 >= r.total { p.warn } else { p.bad };
                                let bg = if r.ok == r.total { p.tint_g } else if r.ok * 2 >= r.total { p.tint_w } else { p.tint_r };
                                badge_resp = Some(ui.allocate_ui_with_layout(Vec2::new(52.0, 24.0), Layout::left_to_right(Align::Center), |ui| {
                                    num_pill(ui, &format!("{}/{}", r.ok, r.total), bg, col)
                                }).inner);
                            }
                            Some(_) => {
                                pill(ui, &p, "!", p.tint_r, p.bad);
                            }
                            None => {
                                dim_label(ui, "—", 12.0, p.dim);
                            }
                        }
                    });
                    if let (Some(resp), Some(r)) = (badge_resp, row) {
                        if !r.groups.is_empty() {
                            let parts: Vec<String> = r
                                .groups
                                .iter()
                                .map(|(g, o, t, _)| {
                                    let name = match g.as_str() {
                                        "google" => "Google",
                                        "discord" => "Discord",
                                        "telegram" => "Telegram",
                                        _ => crate::i18n::t("Общие"),
                                    };
                                    format!("{} {}/{}", name, o, t)
                                })
                                .collect();
                            resp.on_hover_text(parts.join(" · "));
                        }
                    }
                    let mid_w = (ui.available_width() - 168.0).max(140.0);
                    ui.allocate_ui_with_layout(Vec2::new(mid_w, 0.0), Layout::top_down(Align::Min), |ui| {
                        ui.set_width(mid_w);
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            sb(ui, strat.name.clone(), 13.5, p.text);
                            if best.as_deref() == Some(strat.name.as_str()) {
                                pill(ui, &p, crate::i18n::t("рекомендована"), p.tint_g, p.green_txt);
                            }
                            if sel {
                                pill(ui, &p, crate::i18n::t("выбрана"), p.tint_a2, p.sel_txt);
                            }
                        });
                        let line = format!("{} · {}", strat.summary, strat.file);
                        ui.add(
                            egui::Label::new(RichText::new(util::truncate_chars(&line, 60)).size(12.0).color(p.muted)).truncate(),
                        )
                        .on_hover_text(format!("{}\n{}", strat.summary, strat.file));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if sel {
                            btn(ui, &p, crate::i18n::t("Выбрана"), false, true, true);
                        } else if btn(ui, &p, crate::i18n::t("Выбрать"), false, true, !busy) {
                            clicked = Some(strat.name.clone());
                        }
                        ui.add_space(6.0);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                if let Some(r) = row {
                                    if r.note.is_empty() {
                                        num_sb(ui, &crate::i18n::fmt_t("{} мс", &[format!("{}", r.avg_ms)]), 12.0, ping_color(&p, r.avg_ms));
                                    } else {
                                        dim_label(ui, crate::i18n::t("ошибка"), 12.0, p.bad);
                                    }
                                } else {
                                    dim_label(ui, crate::i18n::t("не тестировалась"), 12.0, p.dim);
                                }
                            });
                            if let Some(r) = row {
                                if r.note.is_empty() {
                                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                        dim_label(ui, &crate::i18n::fmt_t("успех {}/{}", &[format!("{}", r.ok), format!("{}", r.total)]), 11.5, p.dim);
                                    });
                                } else {
                                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                        dim_label(ui, util::truncate_chars(&r.note, 32), 12.0, p.bad);
                                    });
                                }
                            }
                        });
                    });
                });
            });
            ui.add_space(6.0);
        }

        let _ = &mut self.test_select_note;
        if let Some(name) = clicked {
            self.set_cfg(|c| c.strategy = name.clone());
            self.backend.push_event(0, crate::i18n::t("Выбрана стратегия"), &name);
            if snap.status.is_active() {
                self.toast(Some(crate::i18n::fmt_t("Стратегия {} — применяю…", &[format!("{}", name)])));
            } else {
                self.toast(Some(crate::i18n::fmt_t("Стратегия {} выбрана", &[format!("{}", name)])));
            }
        }
        if test.done {
            dim_label(
                ui,
                crate::i18n::fmt_t("Последний тест: {} стратегий · 5 целей · лучшая: {}", &[format!("{}", test.rows.len()), format!("{}", best.unwrap_or_else(|| crate::i18n::t("не найдена").into()))]),
                11.5,
                p.dim,
            );
        } else {
            dim_label(ui, crate::i18n::t("Автопилот ещё не запускался в этой сессии — результаты появятся здесь."), 11.5, p.dim);
        }

        // История переключений стратегий/профилей (auto-откаты, выборы автопилота).
        ui.add_space(14.0);
        card(ui, &p, pad, |ui| {
            card_head(
                ui,
                &p,
                crate::i18n::t("История переключений"),
                Some(&format!("{}", snap.history.len())),
            );
            if snap.history.is_empty() {
                dim_label(
                    ui,
                    crate::i18n::t("Переключений ещё не было — здесь появятся авто-откаты и выборы автопилота."),
                    11.5,
                    p.dim,
                );
            } else {
                for h in snap.history.iter().take(8) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        dim_label(ui, &h.time, 11.5, p.dim);
                        sb(ui, format!("{} → {}", h.from, h.to), 11.5, p.text);
                        dim_label(ui, util::truncate_chars(&h.reason, 90), 11.0, p.muted);
                    });
                }
            }
        });
    }

    // ===================================================== CHECK
    fn screen_check(&mut self, ui: &mut Ui, pad: f32) {
        let p = self.p;
        let snap = self.snap.clone();
        let cfg = self.cfg.clone();
        let busy = snap.busy.is_some();
        let report = snap.report.clone();

        row2(ui, &p, 0.36, 14.0, |ui| {
            card_fill(ui, &p, pad + 4.0, p.card, |ui| {
                ui.set_min_height(236.0);
                ui.with_layout(Layout::top_down(Align::Center), |ui| {
                    ui.add_space(8.0);
                    match &report {
                        Some(rep) => {
                            let total = rep.results.len().max(1);
                            let frac = rep.ok_count as f32 / total as f32;
                            ring(ui, &p, 112.0, 6.0, frac, p.accent2, Some((&format!("{}/{}", rep.ok_count, rep.results.len()), crate::i18n::t("доступны"))), None);
                            ui.add_space(6.0);
                            bold(
                                ui,
                                if rep.ok_count == rep.results.len() { crate::i18n::t("Все сервисы доступны") } else { crate::i18n::t("Есть недоступные сервисы") },
                                17.0,
                                p.text,
                            );
                            ui.add_space(2.0);
                            dim_label(
                                ui,
                                format!("{} · {}", rep.when, if rep.via_bypass { crate::i18n::t("через обход") } else { crate::i18n::t("напрямую") }),
                                12.0,
                                p.muted,
                            );
                        }
                        None => {
                            if let Some(h) = &snap.health {
                                let frac = if h.total > 0 { h.ok as f32 / h.total as f32 } else { 0.0 };
                                ring(ui, &p, 112.0, 6.0, frac, p.accent2, Some((&format!("{}/{}", h.ok, h.total), crate::i18n::t("целей"))), None);
                                ui.add_space(6.0);
                                bold(ui, crate::i18n::t("Последняя диагностика доступности"), 16.5, p.text);
                                ui.add_space(2.0);
                                dim_label(
                                    ui,
                                    &crate::i18n::fmt_t(
                                        "{} мс · {} · {}",
                                        &[format!("{}", h.avg_ms), format!("{}", h.when), if h.failed.is_empty() {
                                            crate::i18n::t("все цели доступны").to_string()
                                        } else {
                                            crate::i18n::fmt_t("недоступны: {}", &[h.failed.join(", ")])
                                        }],
                                    ),
                                    12.0,
                                    if h.failed.is_empty() { p.muted } else { p.bad },
                                );
                                ui.add_space(2.0);
                                dim_label(
                                    ui,
                                    crate::i18n::t("Полная проверка сервисов ещё не запускалась — нажмите «Проверить всё»."),
                                    12.0,
                                    p.muted,
                                );
                            } else {
                                ring(ui, &p, 112.0, 6.0, 0.0, p.accent2, Some(("—", crate::i18n::t("нет данных"))), None);
                                ui.add_space(6.0);
                                bold(ui, crate::i18n::t("Проверка ещё не запускалась"), 16.5, p.text);
                                ui.add_space(2.0);
                                dim_label(
                                    ui,
                                    if matches!(snap.status, Status::Running { .. }) {
                                        crate::i18n::t("Проверка выполнит TLS-рукопожатия через текущий обход.")
                                    } else {
                                        crate::i18n::t("Обход выключен — проверка пойдёт напрямую и покажет, что блокирует провайдер.")
                                    },
                                    12.0,
                                    p.muted,
                                );
                            }
                        }
                    }
                    ui.add_space(10.0);
                    if btn(ui, &p, if busy { crate::i18n::t("Проверяем…") } else { crate::i18n::t("Проверить всё") }, true, false, !busy) {
                        self.backend.run_check();
                    }
                    ui.add_space(4.0);
                });
            });
        }, |ui| {
            card(ui, &p, pad, |ui| {
                ui.set_min_height(236.0);
                card_head(ui, &p, crate::i18n::t("Система"), None);
                let rows: Vec<(bool, bool, String, String)> = if let Some(rep) = &report {
                    rep.checks.iter().map(|c| (c.ok, c.warn, c.title.clone(), c.value.clone())).collect()
                } else {
                    let rt = self.backend.paths.runtime_ok();
                    vec![
                        (
                            snap.elevated,
                            !snap.elevated,
                            crate::i18n::t("Права администратора").into(),
                            if snap.elevated { crate::i18n::t("есть").into() } else { crate::i18n::t("нет — движок не запустится").into() },
                        ),
                        (
                            rt.is_ok(),
                            false,
                            crate::i18n::t("Файлы движка").into(),
                            if rt.is_ok() { crate::i18n::t("на месте").into() } else { crate::i18n::t("отсутствуют").into() },
                        ),
                        (
                            true,
                            matches!(snap.status, Status::Stopped),
                            crate::i18n::t("Движок обхода").into(),
                            match &snap.status {
                                Status::Stopped => crate::i18n::t("выключен").into(),
                                Status::Running { pid, .. } => crate::i18n::fmt_t("работает · pid {}", &[format!("{}", pid)]),
                                Status::PausedByShield { .. } => crate::i18n::t("пауза из-за игры").into(),
                                Status::Error { message } => crate::i18n::fmt_t("ошибка: {}", &[format!("{}", util::truncate_chars(message, 50))]),
                            },
                        ),
                        (
                            cfg.shield_enabled,
                            !cfg.shield_enabled,
                            crate::i18n::t("Щит совместимости").into(),
                            crate::i18n::fmt_t("{} · {} приложений · запущено {}", &[format!("{}", if cfg.shield_enabled { crate::i18n::t("включён") } else { crate::i18n::t("выключен") }), format!("{}", shield::protected_total(&cfg)), format!("{}", snap.shield_running.len())]),
                        ),
                        (
                            snap.lists.conflicts == 0,
                            snap.lists.conflicts > 0,
                            crate::i18n::t("Списки доменов и IP").into(),
                            crate::i18n::fmt_t("{} доменов · {} IP · конфликтов {}", &[format!("{}", snap.lists.domains), format!("{}", snap.lists.ips), format!("{}", snap.lists.conflicts)]),
                        ),
                    ]
                };
                for (ok, warn, title, value) in rows {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
                        let (bg, fg, icon) = if !ok {
                            (p.tint_r, p.bad, IconKind::XMark)
                        } else if warn {
                            (p.tint_w, p.warn, IconKind::Help)
                        } else {
                            (p.tint_g, p.good, IconKind::Check)
                        };
                        ui.painter().circle_filled(r.center(), 11.0, bg);
                        draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(12.0)), icon, fg, 2.4);
                        ui.add(egui::Label::new(RichText::new(title).size(12.5).color(p.text)));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add(
                                egui::Label::new(RichText::new(value).size(11.5).color(if !ok { p.bad } else { p.muted }))
                                    .truncate(),
                            );
                        });
                    });
                    ui.add_space(1.0);
                }
            });
        });

        if !snap.check_history.is_empty() {
            ui.add_space(14.0);
            card(ui, &p, pad, |ui| {
                card_head(
                    ui,
                    &p,
                    crate::i18n::t("История проверок"),
                    Some(&crate::i18n::fmt_t("последних {}", &[format!("{}", snap.check_history.len())])),
                );
                for (i, rep) in snap.check_history.iter().take(5).enumerate() {
                    let (ok, total, avg) = crate::backend::report_summary(rep);
                    let all_ok = total > 0 && ok == total;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        dot(ui, if all_ok { p.good } else { p.warn }, 7.0);
                        if i == 0 {
                            sb(ui, crate::i18n::t("текущая"), 12.5, p.text);
                        }
                        dim_label(ui, rep.when.clone(), 12.0, p.muted);
                        ui.allocate_ui_with_layout(Vec2::new(48.0, 18.0), Layout::right_to_left(Align::Center), |ui| {
                            num_sb(ui, format!("{}/{}", ok, total), 12.5, if all_ok { p.green_txt } else { p.warn });
                        });
                        dim_label(ui, crate::i18n::t("среднее"), 12.0, p.muted);
                        num(ui, &crate::i18n::fmt_t("{} мс", &[format!("{}", avg)]), 12.0, ping_color(&p, avg));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            dim_label(
                                ui,
                                if rep.via_bypass { crate::i18n::t("через обход") } else { crate::i18n::t("напрямую") },
                                12.0,
                                p.dim,
                            );
                        });
                    });
                }
            });
        }

        ui.add_space(14.0);
        card(ui, &p, pad, |ui| {
            ui.horizontal(|ui| {
                ui.add(egui::Label::new(
                    RichText::new(crate::i18n::t("Журнал проверки").to_uppercase())
                        .font(FontId::new(11.0, fam_bold()))
                        .color(p.muted),
                ));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let labels = [crate::i18n::t("Компактный вид"), crate::i18n::t("Сырой лог")];
                    let sel = if self.ui_state.check_compact { 0 } else { 1 };
                    if let Some(i) = segmented(ui, &p, &labels, sel, 70.0) {
                        self.ui_state.check_compact = i == 0;
                    }
                    ui.add_space(8.0);
                    dim_label(ui, "prosvet check --all", 12.0, p.dim);
                });
            });
            ui.add_space(4.0);
            egui::Frame::none()
                .fill(p.log_bg)
                .stroke(Stroke::new(1.0_f32, p.stroke))
                .rounding(Rounding::same(12.0_f32))
                .inner_margin(Margin::same(14.0_f32))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    match &report {
                        Some(rep) => {
                            if self.ui_state.check_compact {
                                // Компактная таблица: статус, сервис, домен и задержка по колонкам.
                                let (w_st, w_name, w_ms) = (52.0_f32, 136.0_f32, 92.0_f32);
                                let host_w = (ui.available_width() - w_st - w_name - w_ms - 24.0).max(120.0);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    for (label, w, right) in [
                                        (crate::i18n::t("СТАТУС"), w_st, false),
                                        (crate::i18n::t("СЕРВИС"), w_name, false),
                                        (crate::i18n::t("ДОМЕН"), host_w, false),
                                        (crate::i18n::t("ЗАДЕРЖКА"), w_ms, true),
                                    ] {
                                        let layout = if right { Layout::right_to_left(Align::Center) } else { Layout::left_to_right(Align::Center) };
                                        fixed_cell(ui, w, 16.0, layout, |ui| {
                                            ui.add(egui::Label::new(RichText::new(label).font(FontId::new(10.5, fam_bold())).color(p.dim)));
                                        });
                                    }
                                });
                                ui.add_space(2.0);
                                hline(ui, &p);
                                ui.add_space(3.0);
                                for r in &rep.results {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        fixed_cell(ui, w_st, 20.0, Layout::left_to_right(Align::Center), |ui| {
                                            ui.add(egui::Label::new(
                                                RichText::new(if r.ok { "[ok]" } else { "[!!]" })
                                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                                    .color(if r.ok { p.green_txt } else { p.bad }),
                                            ));
                                        });
                                        fixed_cell(ui, w_name, 20.0, Layout::left_to_right(Align::Center), |ui| {
                                            ui.add(egui::Label::new(RichText::new(r.name.clone()).size(12.5).color(p.text)).truncate());
                                        });
                                        fixed_cell(ui, host_w, 20.0, Layout::left_to_right(Align::Center), |ui| {
                                            let resp = ui.add(egui::Label::new(RichText::new(r.host.clone()).size(12.0).color(p.muted)).truncate());
                                            if !r.ok && !r.error.is_empty() {
                                                resp.on_hover_text(r.error.clone());
                                            }
                                        });
                                        fixed_cell(ui, w_ms, 20.0, Layout::right_to_left(Align::Center), |ui| {
                                            if r.via_proxy && r.ok {
                                                dim_label(ui, crate::i18n::t("через прокси"), 12.0, p.green_txt);
                                            } else if r.ok {
                                                num_sb(ui, &crate::i18n::fmt_t("{} мс", &[format!("{}", r.ms)]), 12.0, ping_color(&p, r.ms));
                                            } else {
                                                dim_label(ui, crate::i18n::t("ошибка"), 12.0, p.bad);
                                            }
                                        });
                                    });
                                }
                            } else {
                                for line in &rep.log {
                                    let col = match (line.level, p.light) {
                                        (0, true) => Color32::from_rgb(0x64, 0x74, 0x8b),
                                        (0, false) => Color32::from_rgb(0x7a, 0x85, 0x9c),
                                        (1, true) => Color32::from_rgb(0x0f, 0x9d, 0x6b),
                                        (1, false) => Color32::from_rgb(0x63, 0xe2, 0xa8),
                                        (2, true) => Color32::from_rgb(0x1e, 0x29, 0x3b),
                                        (2, false) => Color32::from_rgb(0xe3, 0xe8, 0xf5),
                                        (_, true) => Color32::from_rgb(0xd1, 0x43, 0x43),
                                        (_, false) => Color32::from_rgb(0xff, 0x8a, 0x8a),
                                    };
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 10.0;
                                        ui.add(egui::Label::new(
                                            RichText::new(&line.time)
                                                .font(FontId::new(11.5, FontFamily::Monospace))
                                                .color(if p.light {
                                                    Color32::from_rgb(0x8a, 0x97, 0xaa)
                                                } else {
                                                    Color32::from_rgb(0x56, 0x60, 0x78)
                                                }),
                                        ));
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&line.text)
                                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                                    .color(col),
                                            )
                                            .wrap(),
                                        );
                                    });
                                }
                            }
                        }
                        None => {
                            dim_label(
                                ui,
                                crate::i18n::t("Здесь появится журнал: права, движок, щит, списки и TLS-рукопожатия по каждому сервису."),
                                12.0,
                                p.muted,
                            );
                        }
                    }
                });
        });
        let dns_blocked = report
            .as_ref()
            .map(|r| r.results.iter().any(|x| !x.ok && x.error.starts_with("DNS:")))
            .unwrap_or(false);
        if dns_blocked {
            ui.add_space(14.0);
            card_fill(ui, &p, pad, p.tint_w, |ui| {
                sb(ui, crate::i18n::t("Обнаружена DNS-блокировка"), 13.5, p.warn);
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(if self.cfg.doh_enabled {
                            crate::i18n::t("Часть доменов всё ещё не резолвится. Проверьте, что «DNS через HTTPS (встроенный DoH)» в Настройках включён и применился (нужны права администратора), либо включите Secure DNS в браузере/Windows 11.")
                        } else {
                            crate::i18n::t("Часть доменов не резолвится системным DNS (Instagram, Facebook, WhatsApp…). Обход DPI не меняет DNS: включите «DNS через HTTPS (встроенный DoH)» в Настройках Просвета (нужны права администратора) — Просвет сам переключит системный DNS на doh.sb + NextDNS (рабочие IP Meta). Альтернатива — Secure DNS в браузере/Windows 11.")
                        })
                        .size(12.0)
                        .color(p.muted),
                    )
                    .wrap(),
                );
            });
        }
    }

    // ===================================================== LISTS
    fn screen_lists(&mut self, ui: &mut Ui, pad: f32) {
        let p = self.p;
        let snap = self.snap.clone();
        let cfg = self.cfg.clone();
        let st = &snap.lists;
        card(ui, &p, pad, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    dim_label(ui, crate::i18n::t("Списки доменов и IP"), 12.0, p.muted);
                    let summary = crate::i18n::fmt_t(
                        "обновлено {} · {} источников · {} доменов · {} IP · конфликтов {}",
                        &[
                            st.updated.map(util::format_unix).unwrap_or_else(|| "—".into()),
                            format!("{}", st.files),
                            format!("{}", st.domains),
                            format!("{}", st.ips),
                            format!("{}", st.conflicts),
                        ],
                    );
                    num_sb(ui, summary, 13.5, p.text);
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let busy = snap.lists_updating;
                    if btn(ui, &p, if busy { crate::i18n::t("Обновляется…") } else { crate::i18n::t("Обновить сейчас") }, true, true, !busy) {
                        self.backend.update_lists();
                    }
                    if btn(ui, &p, crate::i18n::t("Показать файлы"), false, true, true) {
                        let _ = std::process::Command::new(crate::util::sys32("explorer.exe")).arg(self.backend.paths.lists()).spawn();
                    }
                });
            });
            if let Some(msg) = &snap.lists_message {
                // Успешное «Обновлено: …» дублирует сводку выше — показываем только ошибки.
                let err = msg.starts_with(crate::i18n::t("Ошибка")) || msg.starts_with("Error");
                if err {
                    ui.add_space(4.0);
                    dim_label(ui, msg.clone(), 12.0, p.warn);
                }
            }
        });
        ui.add_space(14.0);
        card(ui, &p, pad, |ui| {
            card_head(ui, &p, crate::i18n::t("Файлы списков"), Some("runtime/lists"));
            for f in &st.per_file {
                let desc = crate::lists::MAIN_FILES
                    .iter()
                    .find(|(n, _)| *n == f.file)
                    .map(|(_, d)| *d)
                    .unwrap_or("");
                let icon = list_file_icon(&f.file);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
                    ui.painter().rect_filled(r, Rounding::same(10.0_f32), p.w05);
                    ui.painter().rect_stroke(r, Rounding::same(10.0_f32), Stroke::new(1.0_f32, p.stroke));
                    draw_icon(
                        ui.painter(),
                        egui::Rect::from_center_size(r.center(), Vec2::splat(18.0)),
                        icon,
                        p.muted,
                        1.7,
                    );
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        sb(ui, f.file.clone(), 13.0, p.text);
                        dim_label(ui, desc, 11.5, p.muted);
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let mut parts: Vec<String> = Vec::new();
                        if f.ips > 0 {
                            parts.push(format!("{} IP", f.ips));
                        }
                        if f.domains > 0 {
                            parts.push(crate::i18n::fmt_t("{} доменов", &[format!("{}", f.domains)]));
                        }
                        parts.push(util::human_bytes(f.bytes));
                        num_sb(ui, parts.join(" · "), 12.0, p.text);
                    });
                });
                ui.add_space(2.0);
                hline(ui, &p);
            }
            // user rules
            let user_file = self.backend.paths.lists().join("list-general-user.txt");
            let user_lines = std::fs::read_to_string(&user_file)
                .map(|s| {
                    s.lines()
                        .map(|l| l.trim())
                        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.eq_ignore_ascii_case("domain.example.abc"))
                        .count()
                })
                .unwrap_or(0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                let (r, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
                ui.painter().rect_filled(r, Rounding::same(10.0_f32), p.w05);
                draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(16.0)), IconKind::Plus, p.link, 2.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    sb(ui, crate::i18n::t("Свои правила"), 13.0, p.text);
                    dim_label(ui, crate::i18n::t("Домены, добавленные вручную (list-general-user.txt)"), 11.5, p.muted);
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if btn(ui, &p, crate::i18n::t("+ Добавить домен или IP"), false, true, true) {
                        self.add_domain.clear();
                        self.add_domain_msg = None;
                        self.modal = Some(Modal::AddDomain);
                    }
                    ui.add_space(4.0);
                    num_sb(ui, &crate::i18n::fmt_t("{} доменов", &[format!("{}", user_lines)]), 12.0, p.text);
                });
            });
        });
        ui.add_space(14.0);
        card(ui, &p, pad, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 14.0;
                let (r, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
                ui.painter().rect_filled(r, Rounding::same(12.0_f32), p.accent);
                draw_icon(ui.painter(), egui::Rect::from_center_size(r.center(), Vec2::splat(19.0)), IconKind::Download, Color32::from_rgb(7, 17, 26), 2.0);
                let text_w = (ui.available_width() - 270.0).max(180.0);
                ui.allocate_ui_with_layout(Vec2::new(text_w, 0.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(text_w);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        sb(ui, crate::i18n::t("Автообновление списков"), 13.5, p.text);
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::i18n::fmt_t("Источники: Flowseal/zapret-discord-youtube (list-general, list-google, list-exclude, ipset) + Re:filter (domains_all, ooni, community, ipsum, discord_ips). Проверка при запуске, если прошло больше 6 часов. Конфликтов с защищёнными приложениями: {}.", &[format!("{}", st.conflicts)]))
                                .size(12.0)
                                .color(p.muted),
                            )
                            .wrap(),
                        );
                    });
                });
                let mut auto = cfg.lists_auto_update;
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if switch(ui, &p, &mut auto) {
                        self.set_cfg(|c| c.lists_auto_update = auto);
                    }
                });
            });
            if !snap.library_errors.is_empty() {
                ui.add_space(6.0);
                dim_label(ui, crate::i18n::fmt_t("Ошибки разбора стратегий: {}", &[format!("{}", snap.library_errors.join("; "))]), 11.5, p.warn);
            }
        });
    }

    // ===================================================== SETTINGS
    fn screen_settings(&mut self, ui: &mut Ui, pad: f32) {
        let p = self.p;
        let cfg = self.cfg.clone();
        let elevated = self.snap.elevated;
        let diag_busy = self.snap.diag_busy;
        let diag_result = self.snap.diag_result.clone();
        let mut open = self.ui_state.settings_open;
        let on_off = |b: bool| {
            if b {
                crate::i18n::t("включён").to_string()
            } else {
                crate::i18n::t("выключен").to_string()
            }
        };
        let theme_preview = match cfg.theme.as_str() {
            "light" => crate::i18n::t("Светлая"),
            "system" => crate::i18n::t("Системная"),
            _ => crate::i18n::t("Тёмная"),
        };
        let basic_preview = crate::i18n::fmt_t(
            "{} · автозапуск {} · масштаб {}%",
            &[theme_preview.to_string(), on_off(cfg.autostart), cfg.ui_scale.to_string()],
        );
        let network_preview = crate::i18n::fmt_t(
            "hosts {} · DoH {} · DNS-прокси {}",
            &[
                on_off(crate::lists::hosts_applied()),
                on_off(cfg.doh_enabled),
                on_off(cfg.doh_proxy),
            ],
        );
        let games_preview = crate::i18n::fmt_t(
            "{} · {} · WARP {}",
            &[cfg.engine_mode.clone(), cfg.strategy.clone(), warp_mode_short(&cfg)],
        );
        let update_preview = crate::i18n::fmt_t(
            "v{} · автообновление GitHub",
            &[crate::VERSION.to_string()],
        );

        // ---- 1. Базовое: автозапуск, трей, тема, масштаб, язык, автопилот
        accordion_card(
            ui,
            &p,
            pad,
            crate::i18n::t("Базовое"),
            Some(&basic_preview),
            &mut open[0],
            |ui| {
                let mut v = cfg.autostart;
                setting_row(ui, &p, crate::i18n::t("Автозапуск с Windows"), crate::i18n::t("Задача планировщика «Prosvet» с наивысшими правами при входе в систему"), |ui| {
                    let mut x = v;
                    if switch(ui, &p, &mut x) {
                        v = x;
                    }
                });
                if v != cfg.autostart {
                    if v && !elevated {
                        self.toast(Some(crate::i18n::t("Для автозапуска запустите приложение от имени администратора").into()));
                    } else {
                        match util::set_autostart(v, cfg.start_minimized) {
                            Ok(()) => {
                                self.set_cfg(|c| c.autostart = v);
                                self.toast(Some(if v { crate::i18n::t("Автозапуск включён").into() } else { crate::i18n::t("Автозапуск выключен").into() }));
                            }
                            Err(e) => self.toast(Some(crate::i18n::fmt_t("Автозапуск: {}", &[format!("{}", util::truncate_chars(&e, 120))]))),
                        }
                    }
                }
                let mut sm = cfg.start_minimized;
                setting_row(ui, &p, crate::i18n::t("Запускать свёрнутым"), crate::i18n::t("При автозапуске окно сразу сворачивается, обход работает в фоне"), |ui| {
                    let mut x = sm;
                    if switch(ui, &p, &mut x) {
                        sm = x;
                    }
                });
                if sm != cfg.start_minimized {
                    if cfg.autostart && elevated {
                        let _ = util::set_autostart(true, sm);
                    }
                    self.set_cfg(|c| c.start_minimized = sm);
                }
                let mut ctt = cfg.close_to_tray;
                setting_row(
                    ui,
                    &p,
                    crate::i18n::t("Закрытие окна → в трей"),
                    crate::i18n::t("Кнопка X сворачивает окно в трей и не выключает обход; выход — через меню иконки в трее"),
                    |ui| {
                        let mut x = ctt;
                        if switch(ui, &p, &mut x) {
                            ctt = x;
                        }
                    },
                );
                if ctt != cfg.close_to_tray {
                    self.set_cfg(|c| c.close_to_tray = ctt);
                }
                let themes = ["dark", "light", "system"];
                let tlabels = [crate::i18n::t("Тёмная"), crate::i18n::t("Светлая"), crate::i18n::t("Системная")];
                let tsel = themes.iter().position(|t| *t == cfg.theme).unwrap_or(0);
                let mut tnew: Option<&str> = None;
                setting_row(ui, &p, crate::i18n::t("Тема"), crate::i18n::t("Тёмная, светлая или как в системе"), |ui| {
                    if let Some(i) = segmented(ui, &p, &tlabels, tsel, 64.0) {
                        tnew = Some(themes[i]);
                    }
                });
                if let Some(t) = tnew {
                    self.set_cfg(|c| c.theme = t.to_string());
                }
                let scales = [100u32, 125, 150];
                let slabels = ["100%", "125%", "150%"];
                let ssel = scales.iter().position(|x| *x == cfg.ui_scale).unwrap_or(0);
                let mut snew: Option<u32> = None;
                setting_row(
                    ui,
                    &p,
                    crate::i18n::t("Масштаб интерфейса"),
                    crate::i18n::t("Размер шрифтов и элементов для HiDPI-экранов: 100%, 125% или 150%"),
                    |ui| {
                        if let Some(i) = segmented(ui, &p, &slabels, ssel, 56.0) {
                            snew = Some(scales[i]);
                        }
                    },
                );
                if let Some(s) = snew {
                    if s != cfg.ui_scale {
                        self.set_cfg(|c| c.ui_scale = s);
                    }
                }
                let mut cm = cfg.compact;
                setting_row(ui, &p, crate::i18n::t("Компактный режим"), crate::i18n::t("Меньше отступов, больше данных на экране"), |ui| {
                    let mut x = cm;
                    if switch(ui, &p, &mut x) {
                        cm = x;
                    }
                });
                if cm != cfg.compact {
                    self.set_cfg(|c| c.compact = cm);
                }
                let mut mi = cfg.mica;
                setting_row(
                    ui,
                    &p,
                    crate::i18n::t("Mica-фон окна"),
                    crate::i18n::t("Полупрозрачный фон Windows 11 (на Windows 10 игнорируется)"),
                    |ui| {
                        let mut x = mi;
                        if switch(ui, &p, &mut x) {
                            mi = x;
                        }
                    },
                );
                if mi != cfg.mica {
                    self.set_cfg(|c| c.mica = mi);
                }
                let langs = ["ru", "en"];
                let llabels = ["Русский", "English"];
                let lsel = if cfg.lang == "en" { 1 } else { 0 };
                let mut lnew: Option<&str> = None;
                setting_row(
                    ui,
                    &p,
                    "Язык / Language",
                    "Язык интерфейса · Interface language",
                    |ui| {
                        if let Some(i) = segmented(ui, &p, &llabels, lsel, 70.0) {
                            lnew = Some(langs[i]);
                        }
                    },
                );
                if let Some(l) = lnew {
                    if l != cfg.lang {
                        let is_en = l == "en";
                        self.set_cfg(|c| c.lang = l.to_string());
                        self.toast(Some(if is_en { "Language: English".into() } else { "Язык: русский".into() }));
                    }
                }
                let mut auto = cfg.autopilot;
                setting_row(
                    ui,
                    &p,
                    crate::i18n::t("Автопилот стратегий"),
                    crate::i18n::t("При перетестировании автоматически выбирать лучшую стратегию"),
                    |ui| {
                        let mut x = auto;
                        if switch(ui, &p, &mut x) {
                            auto = x;
                        }
                    },
                );
                if auto != cfg.autopilot {
                    self.set_cfg(|c| c.autopilot = auto);
                }
                dim_label(
                    ui,
                    crate::i18n::t("Глобальная горячая клавиша: Ctrl+Alt+P — вкл/выкл обход. В трее: «Пауза на 1 час»."),
                    12.0,
                    p.dim,
                );
            },
        );
        ui.add_space(14.0);

        // ---- 2. Сеть: hosts, DoH, локальный DNS-прокси
        accordion_card(
            ui,
            &p,
            pad,
            crate::i18n::t("Сеть"),
            Some(&network_preview),
            &mut open[1],
            |ui| {
                let hosts_on = crate::lists::hosts_applied();
                let mut hosts_action: Option<bool> = None;
                let hosts_desc = if hosts_on {
                    crate::i18n::t("Блок Prosvet активен в hosts: Telegram (web/API) и Discord CDN")
                } else {
                    crate::i18n::t("Прописать IP Telegram (web/API) и Discord (cdn/media) в системный hosts — помогает, когда провайдер блокирует эти домены по DNS")
                };
                setting_row(ui, &p, crate::i18n::t("Hosts для Telegram и Discord"), hosts_desc, |ui| {
                    if btn(ui, &p, if hosts_on { crate::i18n::t("Убрать") } else { crate::i18n::t("Применить") }, false, true, true) {
                        hosts_action = Some(!hosts_on);
                    }
                });
                if let Some(apply) = hosts_action {
                    if !elevated {
                        self.toast(Some(crate::i18n::t("Для изменения hosts запустите приложение от имени администратора").into()));
                    } else if apply {
                        match crate::lists::apply_hosts(&self.backend.paths) {
                            Ok(n) => {
                                self.backend.push_event(
                                    1,
                                    crate::i18n::t("Hosts обновлён"),
                                    &crate::i18n::fmt_t("Добавлено записей: {} (Telegram, Discord)", &[format!("{}", n)]),
                                );
                                self.toast(Some(crate::i18n::fmt_t("Hosts обновлён: {} записей", &[format!("{}", n)])));
                            }
                            Err(e) => self.toast(Some(util::truncate_chars(&e, 130))),
                        }
                    } else {
                        match crate::lists::remove_hosts() {
                            Ok(()) => {
                                self.backend
                                    .push_event(2, crate::i18n::t("Hosts очищен"), crate::i18n::t("Блок Prosvet удалён из hosts"));
                                self.toast(Some(crate::i18n::t("Блок Prosvet удалён из hosts").into()));
                            }
                            Err(e) => self.toast(Some(util::truncate_chars(&e, 130))),
                        }
                    }
                }
                let doh_on = cfg.doh_enabled;
                let mut doh_action: Option<bool> = None;
                setting_row(
                    ui,
                    &p,
                    crate::i18n::t("DNS через HTTPS (встроенный DoH)"),
                    if doh_on {
                        crate::i18n::t("Системный DNS Windows переключён на DoH: doh.sb + NextDNS. Лечит DNS-блокировки Instagram/Facebook/WhatsApp")
                    } else {
                        crate::i18n::t("Настроить системный DNS Windows на DoH (doh.sb + NextDNS) — обходит DNS-блокировки. Требуются права администратора")
                    },
                    |ui| {
                        if btn(ui, &p, if doh_on { crate::i18n::t("Выключить") } else { crate::i18n::t("Включить") }, false, true, true) {
                            doh_action = Some(!doh_on);
                        }
                    },
                );
                let mut proxy_on = cfg.doh_proxy;
                let mut proxy_changed = false;
                setting_row(
                    ui,
                    &p,
                    crate::i18n::t("Локальный DNS-прокси (DoH-шлюз)"),
                    crate::i18n::t("Слушать DNS на 127.0.0.1:53 и пересылать по HTTPS (doh.sb/NextDNS/dns.google/cloudflare); для WhatsApp/Instagram/Facebook выбирает только доступные IP (Meta чередует рабочие и заблокированные). Системный DNS переключается на 127.0.0.1"),
                    |ui| {
                        if switch(ui, &p, &mut proxy_on) {
                            proxy_changed = true;
                        }
                    },
                );
                if proxy_changed {
                    if DOH_UI_BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        self.toast(Some(crate::i18n::t("Дождитесь завершения операции DoH").into()));
                    } else {
                        self.set_cfg(|c| c.doh_proxy = proxy_on);
                        if doh_on && elevated {
                            let data_dir = self.backend.paths.data_dir.clone();
                            let ctx = ui.ctx().clone();
                            if proxy_on {
                                self.spawn_bg(&ctx, move || {
                                    let res = match crate::dns_proxy::start() {
                                        Ok(()) => crate::doh::apply_system_local(&data_dir),
                                        Err(e) => Err(crate::i18n::fmt_t(
                                            "Локальный DNS-прокси не запущен: {} (порт 53 занят другим приложением?)",
                                            &[e],
                                        )),
                                    };
                                    Box::new(move |app: &mut crate::ui::App| {
                                        DOH_UI_BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
                                        match res {
                                            Ok(msg) => {
                                                app.backend.set_doh_start_error(None);
                                                app.backend.push_event(1, crate::i18n::t("DoH включён"), &msg);
                                                app.toast(Some(msg));
                                            }
                                            Err(e) => {
                                                app.backend.set_doh_start_error(Some(e.clone()));
                                                app.toast(Some(util::truncate_chars(&e, 140)));
                                            }
                                        }
                                    })
                                });
                            } else {
                                self.spawn_bg(&ctx, move || {
                                    let ok = crate::doh::apply_system(&data_dir).is_ok();
                                    Box::new(move |_app: &mut crate::ui::App| {
                                        if ok {
                                            crate::dns_proxy::stop();
                                        }
                                        DOH_UI_BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
                                    })
                                });
                            }
                        } else {
                            DOH_UI_BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                }
                if let Some(apply) = doh_action {
                    if !elevated {
                        self.toast(Some(crate::i18n::t("Для настройки DoH запустите приложение от имени администратора").into()));
                    } else if DOH_UI_BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        self.toast(Some(crate::i18n::t("Дождитесь завершения операции DoH").into()));
                    } else {
                        let data_dir = self.backend.paths.data_dir.clone();
                        let proxy = cfg.doh_proxy;
                        let ctx = ui.ctx().clone();
                        self.spawn_bg(&ctx, move || {
                            let res = if apply {
                                if proxy {
                                    match crate::dns_proxy::start() {
                                        Ok(()) => crate::doh::apply_system_local(&data_dir),
                                        Err(e) => Err(crate::i18n::fmt_t(
                                            "Локальный DNS-прокси не запущен: {} (порт 53 занят другим приложением?)",
                                            &[e],
                                        )),
                                    }
                                } else {
                                    crate::doh::apply_system(&data_dir)
                                }
                            } else {
                                crate::doh::revert_system(&data_dir)
                            };
                            Box::new(move |app: &mut crate::ui::App| {
                                DOH_UI_BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
                                match res {
                                    Ok(msg) => {
                                        if apply {
                                            app.set_cfg(|c| c.doh_enabled = true);
                                            app.backend.set_doh_start_error(None);
                                            app.backend.push_event(1, crate::i18n::t("DoH включён"), &msg);
                                        } else {
                                            app.set_cfg(|c| c.doh_enabled = false);
                                            app.backend.set_doh_start_error(None);
                                            crate::dns_proxy::stop();
                                            app.backend.push_event(2, crate::i18n::t("DoH выключен"), &msg);
                                        }
                                        app.toast(Some(msg));
                                    }
                                    Err(e) => {
                                        if apply {
                                            let m = crate::i18n::fmt_t("DoH не применён при старте: {}", &[format!("{}", e)]);
                                            app.backend.set_doh_start_error(Some(m));
                                        }
                                        app.toast(Some(util::truncate_chars(&format!("{}", e), 140)));
                                    }
                                }
                            })
                        });
                    }
                }
            },
        );
        ui.add_space(14.0);

        // ---- 3. Игры и WARP: движок, Game Filter, автопауза, WARP
        accordion_card(
            ui,
            &p,
            pad,
            crate::i18n::t("Игры и WARP"),
            Some(&games_preview),
            &mut open[2],
            |ui| {
                let mut ap = cfg.auto_pause;
                setting_row(ui, &p, crate::i18n::t("Автопауза при запуске игр · compat"), crate::i18n::t("Останавливать winws2, пока запущена защищённая игра, и возобновлять после выхода"), |ui| {
                    let mut x = ap;
                    if switch(ui, &p, &mut x) {
                        ap = x;
                    }
                });
                if ap != cfg.auto_pause {
                    self.set_cfg(|c| c.auto_pause = ap);
                }
                let mut gf = cfg.game_filter;
                setting_row(ui, &p, "Game Filter", crate::i18n::t("Расширить обход на все TCP/UDP-порты 1024–65535. Может мешать играм — держите щит включённым"), |ui| {
                    let mut x = gf;
                    if switch(ui, &p, &mut x) {
                        gf = x;
                    }
                });
                if gf != cfg.game_filter {
                    self.set_cfg(|c| c.game_filter = gf);
                    self.toast(Some(crate::i18n::t("Game Filter применён — обход перезапущен при необходимости").into()));
                }
                let modes = ["compat", "native"];
                let mode_sel = if cfg.engine_mode == "native" { 1 } else { 0 };
                let mut mode_new: Option<&str> = None;
                setting_row(
                    ui,
                    &p,
                    crate::i18n::t("Режим движка"),
                    crate::i18n::t("compat — winws2.exe + Lua Flowseal (стабильный). native — основной Rust-движок: WinDivert + профили ALT13 (IPv4/IPv6, Domain TLS/HTTP, IP TLS, Googlevideo, Youtube, QUIC, Telegram, DoT/DoQ, Discord Voice); при сбое автоматически включается compat"),
                    |ui| {
                        if let Some(i) = segmented(ui, &p, &["compat", "native"], mode_sel, 76.0) {
                            mode_new = Some(modes[i]);
                        }
                    },
                );
                if let Some(m) = mode_new {
                    self.set_cfg(|c| c.engine_mode = m.to_string());
                    self.backend.push_event(
                        0,
                        if m == "native" { crate::i18n::t("Движок: native") } else { crate::i18n::t("Движок: compat") },
                        if m == "native" {
                            crate::i18n::t("WinDivert + профили ALT13 (IPv4/IPv6, Domain TLS/HTTP, IP TLS, Googlevideo, Youtube, QUIC, Telegram, DoT/DoQ, Discord Voice); при ошибке native автоматически откатывается на compat")
                        } else {
                            crate::i18n::t("winws2.exe + стратегии Flowseal")
                        },
                    );
                    self.toast(Some(if m == "native" { crate::i18n::t("Native-режим включён").into() } else { crate::i18n::t("Compat-режим включён").into() }));
                }
                // Встроенный WARP: единый выбор режима.
                ui.add_space(4.0);
                hline(ui, &p);
                ui.add_space(6.0);
                sb(ui, crate::i18n::t("Встроенный WARP (WireGuard / MASQUE)"), 13.5, p.text);
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(crate::i18n::t(
                            "Туннель Cloudflare WARP для обхода IP-геоблокировок (WireGuard, а если провайдер режет его данные — MASQUE поверх HTTP/2/TLS 443 или HTTP/3 QUIC/UDP 443; при сбоях WARP-идентичность и endpoint'ы ротируются автоматически). Работает только в native-режиме при включённом обходе; при недоступности WARP трафик идёт напрямую (fail-open).",
                        ))
                        .size(12.0)
                        .color(p.muted),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);
                let modes = ["off", "apex", "apps", "all"];
                let mlabels = [
                    crate::i18n::t("Выключен"),
                    crate::i18n::t("Только Apex Legends"),
                    crate::i18n::t("Выбранные приложения"),
                    crate::i18n::t("Весь IPv4"),
                ];
                let cur_mode = cfg.warp_mode();
                let msel = modes.iter().position(|m| *m == cur_mode).unwrap_or(0);
                let mut mnew: Option<&str> = None;
                if let Some(i) = segmented(ui, &p, &mlabels, msel, 60.0) {
                    mnew = Some(modes[i]);
                }
                if let Some(m) = mnew {
                    if m != cur_mode {
                        self.set_cfg(|c| c.warp_mode = Some(m.to_string()));
                    }
                }
                ui.add_space(5.0);
                let mode_desc = match cur_mode {
                    "apex" => crate::i18n::t(
                        "Через WARP идёт только трафик Apex Legends и связанных процессов EA/лаунчеров, пока игра запущена.",
                    ),
                    "apps" => crate::i18n::t(
                        "Через WARP идут только выбранные приложения, пока хотя бы одно из них запущено.",
                    ),
                    "all" => crate::i18n::t(
                        "Через WARP идёт весь исходящий IPv4, пока обход включён (IPv6 и Discord не туннелируются).",
                    ),
                    _ => crate::i18n::t("Встроенный WARP выключен — туннелирование не используется."),
                };
                dim_label(ui, mode_desc, 12.0, p.muted);
                if cur_mode == "apex" {
                    // Плашка-опция для тех, у кого туннелирование только процессов Apex не работает:
                    // весь IPv4 через WARP автоматически, пока запущен Apex Legends.
                    ui.add_space(5.0);
                    let mut apex_all = cfg.warp_apex_all;
                    let plaque_fill = if apex_all { p.tint_a } else { p.w04 };
                    let plaque_stroke = if apex_all { lerp(p.stroke, p.accent, 0.5) } else { p.stroke };
                    egui::Frame::none()
                        .fill(plaque_fill)
                        .stroke(Stroke::new(1.0_f32, plaque_stroke))
                        .rounding(Rounding::same(12.0_f32))
                        .inner_margin(Margin::same(10.0_f32))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 12.0;
                                let text_w = (ui.available_width() - 56.0).max(160.0);
                                ui.allocate_ui_with_layout(
                                    Vec2::new(text_w, 0.0),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.set_width(text_w);
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            sb(ui, crate::i18n::t("Весь трафик через WARP при запуске Apex"), 13.0, p.text);
                                            if apex_all {
                                                pill(ui, &p, crate::i18n::t("включено"), p.tint_g, p.green_txt);
                                            }
                                        });
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(crate::i18n::t(
                                                    "Если игра не подключается при туннелировании только Apex/EA: при запуске Apex Legends через WARP пойдёт весь IPv4, а после выхода туннель автоматически выключится.",
                                                ))
                                                .size(12.0)
                                                .color(p.muted),
                                            )
                                            .wrap(),
                                        );
                                    },
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if switch(ui, &p, &mut apex_all) {}
                                });
                            });
                        });
                    if apex_all != cfg.warp_apex_all {
                        self.set_cfg(|c| c.warp_apex_all = apex_all);
                    }
                }
                if cur_mode == "apps" {
                    ui.add_space(5.0);
                    let mut remove_app: Option<String> = None;
                    ui.horizontal(|ui| {
                        dim_label(
                            ui,
                            &crate::i18n::fmt_t("Приложения: {}", &[format!("{}", cfg.warp_apps.len())]),
                            12.0,
                            p.muted,
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if btn(ui, &p, crate::i18n::t("+ Добавить приложение"), false, true, true) {
                                self.open_warp_apps_modal();
                            }
                        });
                    });
                    if cfg.warp_apps.is_empty() {
                        ui.add_space(3.0);
                        dim_label(
                            ui,
                            crate::i18n::t("Приложения не выбраны — добавьте хотя бы одно, иначе WARP не включится."),
                            12.0,
                            p.warn,
                        );
                    } else {
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                            for app in &cfg.warp_apps {
                                egui::Frame::none()
                                    .fill(p.w05)
                                    .stroke(Stroke::new(1.0_f32, p.stroke))
                                    .rounding(Rounding::same(9.0_f32))
                                    .inner_margin(Margin::symmetric(8.0_f32, 3.0_f32))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 4.0;
                                            sb(ui, app.clone(), 12.5, p.text);
                                            if icon_btn(ui, &p, IconKind::XMark, 22.0)
                                                .on_hover_text(crate::i18n::t("Убрать из списка"))
                                                .clicked()
                                            {
                                                remove_app = Some(app.clone());
                                            }
                                        });
                                    });
                            }
                        });
                    }
                    if let Some(app) = remove_app {
                        self.set_cfg(|c| c.warp_apps.retain(|x| !x.eq_ignore_ascii_case(&app)));
                    }
                }
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                    if btn(
                        ui,
                        &p,
                        if self.warp_check_busy {
                            crate::i18n::t("Проверка WARP…")
                        } else {
                            crate::i18n::t("Проверить WARP")
                        },
                        false,
                        true,
                        !self.warp_check_busy,
                    ) {
                        self.warp_check_busy = true;
                        self.warp_check_result = None;
                        let data_dir = self.backend.paths.data_dir.clone();
                        let ctx = ui.ctx().clone();
                        self.spawn_bg(&ctx, move || {
                            let res = crate::warp_tunnel::check_connection(&data_dir);
                            Box::new(move |app: &mut crate::ui::App| {
                                app.warp_check_busy = false;
                                match &res {
                                    Ok(msg) => {
                                        let d = crate::i18n::fmt_t("WARP доступен: {}", &[msg.clone()]);
                                        app.backend.push_event(1, crate::i18n::t("Проверка WARP"), &d);
                                        app.toast(Some(d));
                                    }
                                    Err(e) => {
                                        let d = crate::i18n::fmt_t(
                                            "WARP недоступен: {}",
                                            &[util::truncate_chars(e, 160)],
                                        );
                                        app.backend.push_event(3, crate::i18n::t("Проверка WARP"), &d);
                                        app.toast(Some(util::truncate_chars(&d, 140)));
                                    }
                                }
                                app.warp_check_result = Some(res);
                            })
                        });
                    }
                    dim_label(
                        ui,
                        crate::i18n::t("Проверяет WireGuard-handshake и прохождение данных через Cloudflare WARP, не меняя маршрутизацию."),
                        12.0,
                        p.dim,
                    );
                });
                if let Some(res) = &self.warp_check_result {
                    ui.add_space(3.0);
                    match res {
                        Ok(msg) => {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(crate::i18n::fmt_t("WARP доступен: {}", &[msg.clone()]))
                                        .size(12.5)
                                        .color(p.green_txt),
                                )
                                .wrap(),
                            );
                        }
                        Err(e) => {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(crate::i18n::fmt_t(
                                        "WARP недоступен: {}",
                                        &[util::truncate_chars(e, 200)],
                                    ))
                                    .size(12.5)
                                    .color(p.bad),
                                )
                                .wrap(),
                            );
                        }
                    }
                }
                ui.add_space(6.0);
                hline(ui, &p);
                ui.add_space(4.0);
                dim_label(ui, crate::i18n::fmt_t("Стратегия: {} · библиотека: {} шт.", &[format!("{}", cfg.strategy), format!("{}", self.snap.library.len())]), 12.0, p.dim);
            },
        );
        ui.add_space(14.0);

        // ---- 4. Обновление и диагностика
        accordion_card(
            ui,
            &p,
            pad,
            crate::i18n::t("Обновление и диагностика"),
            Some(&update_preview),
            &mut open[3],
            |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        bold(ui, crate::i18n::fmt_t("Просвет {}", &[format!("{}", crate::VERSION)]), 15.0, p.text);
                        dim_label(ui, crate::i18n::t("Разработано компанией Flow Labs Team"), 12.0, p.muted);
                        dim_label(ui, crate::i18n::t("Flow Labs — поток, который меняет привычное."), 12.0, p.dim);
                        dim_label(ui, crate::i18n::t("Rust · egui · Windows 10/11 · MIT · без телеметрии и рекламы"), 12.0, p.muted);
                        dim_label(ui, crate::i18n::t("Движок: zapret2 (bol-van) · стратегии и списки: Flowseal · драйвер: WinDivert"), 12.0, p.dim);
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if btn(ui, &p, crate::i18n::t("Папка данных"), false, true, true) {
                            let _ = std::process::Command::new(crate::util::sys32("explorer.exe")).arg(&self.backend.paths.data_dir).spawn();
                        }
                        if btn(ui, &p, crate::i18n::t("Папка runtime"), false, true, true) {
                            let _ = std::process::Command::new(crate::util::sys32("explorer.exe")).arg(&self.backend.paths.runtime).spawn();
                        }
                    });
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    dim_label(
                        ui,
                        &crate::i18n::fmt_t(
                            "Автообновление: {}",
                            &["GitHub · Flow-Labs-Team/Prosvet".to_string()],
                        ),
                        12.0,
                        p.dim,
                    );
                    let upd_busy = self.update_rx.is_some();
                    if btn(
                        ui,
                        &p,
                        if upd_busy {
                            crate::i18n::t("Проверка обновлений…")
                        } else {
                            crate::i18n::t("Проверить обновления")
                        },
                        false,
                        true,
                        !upd_busy,
                    ) {
                        let (tx, rx) = std::sync::mpsc::channel();
                        self.update_rx = Some(rx);
                        let data_dir = self.backend.paths.data_dir.clone();
                        let exe_dir = self.backend.paths.exe_dir.clone();
                        let ctx = ui.ctx().clone();
                        std::thread::spawn(move || {
                            let res = (|| -> Result<(bool, String, String), String> {
                                let m = crate::update::fetch_manifest(crate::update::DEFAULT_UPDATE_URL)?;
                                if !crate::update::is_newer(&m.version, crate::VERSION) {
                                    return Ok((false, m.version, String::new()));
                                }
                                let msg = crate::update::download_and_stage(&m, &data_dir, &exe_dir)?;
                                Ok((true, m.version, msg))
                            })();
                            let _ = tx.send(res);
                            ctx.request_repaint();
                        });
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if btn(
                        ui,
                        &p,
                        if diag_busy {
                            crate::i18n::t("Сбор диагностики…")
                        } else {
                            crate::i18n::t("Собрать диагностику")
                        },
                        false,
                        true,
                        !diag_busy,
                    ) {
                        self.backend.collect_diagnostics();
                    }
                    if let Some((ok, path)) = diag_result.as_ref() {
                        if *ok {
                            dim_label(
                                ui,
                                &crate::i18n::fmt_t("Диагностика: {}", &[path.clone()]),
                                12.0,
                                p.dim,
                            );
                            if btn(ui, &p, crate::i18n::t("Открыть папку"), false, true, true) {
                                use std::os::windows::process::CommandExt as _;
                                let _ = std::process::Command::new(crate::util::sys32("explorer.exe"))
                                    .raw_arg(format!("/select,\"{}\"", path))
                                    .spawn();
                            }
                        } else {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(crate::i18n::fmt_t(
                                        "Ошибка диагностики: {}",
                                        &[util::truncate_chars(path, 140)],
                                    ))
                                    .size(12.0)
                                    .color(p.bad),
                                )
                                .wrap(),
                            );
                        }
                    }
                });
                ui.add_space(4.0);
                dim_label(
                    ui,
                    &crate::i18n::fmt_t("Конфигурация: {}", &[format!("{}", self.backend.paths.config_file().display())]),
                    12.0,
                    p.dim,
                );
            },
        );
        self.ui_state.settings_open = open;
    }
}
