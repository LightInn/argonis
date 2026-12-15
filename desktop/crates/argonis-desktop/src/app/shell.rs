//! L'enveloppe de chaque page : la barre d'état en haut (le serveur ouvert, ce qui charge, la mise
//! à jour), le rail de navigation à gauche (un raccourci clavier par page), les bannières
//! (mise à jour prête, installation proposée), la palette de commandes (Ctrl+K) et les toasts.

use argonis_client::model::DeviceStatus;
use eframe::egui::{self, Color32, Vec2};

use super::{App, InstallState, Page};
use crate::common::{time, version};
use crate::platform::update::{self, Status};
use crate::ui::icons::Icon;
use crate::ui::widgets::{self as w, ButtonKind};
use crate::ui::{fx, icons, motion, theme};

/// Largeur du rail déplié, replié
const RAIL_W: f32 = 224.0;
const RAIL_W_SMALL: f32 = 60.0;
/// Sous cette largeur de fenêtre le rail se replie tout seul
const AUTO_COLLAPSE_BELOW: f32 = 960.0;
/// Hauteur de la barre d'état
const STATUS_H: f32 = 30.0;

/// La palette de commandes : ouverte ou non, ce qui est tapé, la ligne choisie
#[derive(Clone, Default)]
pub struct Palette {
    pub open: bool,
    pub query: String,
    pub pick: usize,
    /// Le champ doit prendre le clavier à l'image suivante
    focus: bool,
}

#[derive(Clone, Debug, PartialEq)]
enum Cmd {
    Go(Page),
    Server(String),
    Refresh,
    CheckUpdate,
    ToggleRail,
}

struct Entry {
    label: String,
    hint: String,
    icon: Icon,
    key: &'static str,
    cmd: Cmd,
}

pub fn root(app: &mut App, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    keys(app, &ctx);
    status_line(app, ui);
    banners(app, ui);

    let narrow = ctx.content_rect().width() < AUTO_COLLAPSE_BELOW;
    let collapsed = app.settings.rail_collapsed || narrow;
    rail(app, ui, collapsed);

    egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::BG)).show(ui, |ui| match app.page {
        Page::Overview => super::pages::overview::show(app, ui),
        Page::Findings => super::pages::findings::show(app, ui),
        Page::Pair => super::pages::pair::show(app, ui),
        Page::Settings => super::pages::settings::show(app, ui),
    });

    palette(app, &ctx);
    w::toasts(&ctx, &mut app.toasts);
}

// ---- Clavier

/// 1, 2, 3 et `,` ouvrent les pages, Ctrl+K la palette, F5 ou Ctrl+R actualisent, Échap ferme le
/// détail (jamais pendant qu'un champ de texte a le clavier)
fn keys(app: &mut App, ctx: &egui::Context) {
    let typing = ctx.egui_wants_keyboard_input();
    let (palette, refresh, escape, pressed) = ctx.input(|i| {
        let palette = i.modifiers.command && i.key_pressed(egui::Key::K);
        let refresh = i.key_pressed(egui::Key::F5) || (i.modifiers.command && i.key_pressed(egui::Key::R));
        let escape = i.key_pressed(egui::Key::Escape);
        let pressed = if i.modifiers.any() {
            None
        } else {
            [
                (egui::Key::Num1, Page::Overview),
                (egui::Key::Num2, Page::Findings),
                (egui::Key::Num3, Page::Pair),
                (egui::Key::Comma, Page::Settings),
            ]
            .into_iter()
            .find(|(k, _)| i.key_pressed(*k))
            .map(|(_, p)| p)
        };
        (palette, refresh, escape, pressed)
    });
    if palette {
        toggle_palette(app);
    }
    if refresh {
        app.refresh_current();
    }
    if app.palette.open {
        return;
    }
    if escape
        && !typing
        && let Some(id) = app.current.clone()
    {
        let v = app.view(&id);
        v.vuln = None;
        v.vuln_loading = false;
    }
    if let Some(p) = pressed.filter(|_| !typing) {
        // Les pages d'un serveur demandent un serveur ouvert
        if matches!(p, Page::Overview | Page::Findings) && app.current.is_none() {
            return;
        }
        app.go(p);
    }
}

fn toggle_palette(app: &mut App) {
    app.palette.open = !app.palette.open;
    app.palette.query.clear();
    app.palette.pick = 0;
    app.palette.focus = true;
}

// ---- Barre d'état

fn status_line(app: &mut App, ui: &mut egui::Ui) {
    let current = app.current.clone().and_then(|id| app.profile(&id).cloned());
    let loading = app.current.clone().is_some_and(|id| {
        let v = app.view(&id);
        v.loading > 0 || v.connecting
    });
    let summary_age =
        app.current.clone().and_then(|id| app.view(&id).summary.as_ref().map(|s| time::ago(&s.generated_at)));
    let encrypted = app.current.clone().is_some_and(|id| app.view(&id).conn.is_some());
    let status = app.updater.status();
    let mut open_update = false;
    let mut pal = false;
    egui::Panel::top("status_line")
        .exact_size(STATUS_H)
        .frame(egui::Frame::new().fill(theme::NAV))
        .show_separator_line(false)
        .show(ui, |ui| {
            let rect = ui.max_rect();
            let p = ui.painter().clone();
            fx::groove_h(&p, rect.x_range(), rect.bottom());
            let y = rect.center().y;
            let mut x = rect.left() + theme::S3;
            let g = p.layout_no_wrap("Argonis".into(), theme::semibold_font(12.0), theme::TEXT);
            let wd = g.size().x;
            p.galley(egui::pos2(x, y - g.size().y / 2.0), g, theme::TEXT);
            x += wd + theme::S3;
            let sep = |x: &mut f32| {
                p.vline(*x, egui::Rangef::new(y - 6.0, y + 6.0), egui::Stroke::new(1.0, theme::BORDER_HI));
                *x += theme::S3;
            };
            sep(&mut x);
            match &current {
                Some(c) => {
                    let (color, label) = status_dot(c.status);
                    p.circle_filled(egui::pos2(x + 3.0, y), 3.5, color);
                    x += 12.0;
                    let g = p.layout_no_wrap(c.name.clone(), theme::T_XS.strong().font(), theme::TEXT);
                    let nw = g.size().x.min(260.0);
                    p.galley(egui::pos2(x, y - g.size().y / 2.0), g, theme::TEXT);
                    x += nw + theme::S2;
                    let g = p.layout_no_wrap(label.into(), theme::T_XS.font(), theme::SUB);
                    let lw = g.size().x;
                    p.galley(egui::pos2(x, y - g.size().y / 2.0), g, theme::SUB);
                    x += lw + theme::S3;
                    if let Some(age) = summary_age {
                        sep(&mut x);
                        let g = p.layout_no_wrap(format!("mis à jour {age}"), theme::T_XS.font(), theme::SUB);
                        p.galley(egui::pos2(x, y - g.size().y / 2.0), g, theme::SUB);
                    }
                }
                None => {
                    let g = p.layout_no_wrap("Aucun serveur appairé".into(), theme::T_XS.font(), theme::SUB);
                    p.galley(egui::pos2(x, y - g.size().y / 2.0), g, theme::SUB);
                }
            }
            // À droite, de droite à gauche
            let mut rx = rect.right() - theme::S3;
            let g = p.layout_no_wrap(
                format!("v{}", update::short(version::VERSION)),
                theme::T_XS.font(),
                theme::DISABLED_TEXT,
            );
            rx -= g.size().x;
            p.galley(egui::pos2(rx, y - g.size().y / 2.0), g, theme::DISABLED_TEXT);
            rx -= theme::S3;
            let update_text = match &status {
                Status::Ready(v) => {
                    Some((format!("Version {} prête — redémarrer", update::short(v)), theme::PRIMARY, true))
                }
                Status::Downloading(v) => {
                    Some((format!("Téléchargement de la {}…", update::short(v)), theme::SUB, false))
                }
                _ => None,
            };
            if let Some((text, color, clickable)) = update_text {
                let g = p.layout_no_wrap(text, theme::T_XS.strong().font(), color);
                let wd = g.size().x;
                let r = egui::Rect::from_min_size(
                    egui::pos2(rx - wd - 8.0, rect.top() + 4.0),
                    Vec2::new(wd + 16.0, STATUS_H - 8.0),
                );
                if clickable {
                    let resp = ui.interact(r, ui.scope_id().with("status_update"), egui::Sense::click());
                    let t = w::hover_t(ui, resp.id, resp.hovered());
                    p.rect_filled(r, theme::r(theme::R_SM), theme::tint(theme::PRIMARY, 0.12 + 0.1 * t));
                    w::hand(ui, &resp);
                    open_update = resp.clicked();
                }
                p.galley(egui::pos2(r.left() + 8.0, y - g.size().y / 2.0), g, color);
                rx = r.left() - theme::S3;
            }
            if encrypted {
                let g = p.layout_no_wrap("session chiffrée".into(), theme::T_XS.font(), theme::GREEN);
                rx -= g.size().x;
                p.galley(egui::pos2(rx, y - g.size().y / 2.0), g, theme::GREEN);
                rx -= 14.0;
                icons::paint(
                    &p,
                    Icon::Lock,
                    egui::Rect::from_center_size(egui::pos2(rx + 5.0, y), Vec2::splat(11.0)),
                    theme::GREEN,
                );
                rx -= theme::S3;
            }
            if loading {
                let mut ui2 = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(egui::Rect::from_min_max(
                            egui::pos2(rx - 130.0, rect.top()),
                            egui::pos2(rx, rect.bottom()),
                        ))
                        .layout(egui::Layout::right_to_left(egui::Align::Center)),
                );
                fx::ascii_loader(&mut ui2, 8, theme::PRIMARY);
            }
            let _ = &mut pal;
        });
    if open_update {
        app.install_update();
    }
}

fn status_dot(st: DeviceStatus) -> (Color32, &'static str) {
    match st {
        DeviceStatus::Approved => (theme::GREEN, "connecté"),
        DeviceStatus::Pending => (theme::GOLD, "en attente"),
        DeviceStatus::Rejected => (theme::ROSE, "refusé"),
        DeviceStatus::Revoked => (theme::ROSE, "révoqué"),
    }
}

// ---- Bannières

fn banners(app: &mut App, ui: &mut egui::Ui) {
    let ready = match app.updater.status() {
        Status::Ready(v) => Some(v),
        _ => None,
    };
    let offer = app.install == InstallState::Offered;
    let working = app.install == InstallState::Working;
    if ready.is_none() && !offer && !working {
        return;
    }
    let mut do_update = false;
    let mut do_install = None;
    let mut decline = false;
    let mut notes = false;
    egui::Panel::top("banners")
        .frame(egui::Frame::new().fill(theme::tint(theme::PRIMARY, 0.07)).inner_margin(egui::Margin::symmetric(16, 8)))
        .show_separator_line(false)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = theme::S3;
                if let Some(v) = &ready {
                    w::icon_square(ui, Icon::Download, 16.0, theme::PRIMARY);
                    ui.label(
                        theme::T_SM
                            .strong()
                            .rich(format!("Argonis Desktop {} est prêt.", update::short(v)), theme::TEXT),
                    );
                    ui.label(theme::T_SM.rich("Elle s'installe en un instant et l'application redémarre.", theme::SUB));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if w::button(ui, "Redémarrer maintenant", ButtonKind::Primary).clicked() {
                            do_update = true;
                        }
                        if w::button(ui, "Notes de version", ButtonKind::Ghost).clicked() {
                            notes = true;
                        }
                    });
                } else if working {
                    w::loading(ui, "Installation en cours…");
                } else {
                    w::icon_square(ui, Icon::Download, 16.0, theme::PRIMARY);
                    ui.label(theme::T_SM.strong().rich("Installer Argonis sur ce poste ?", theme::TEXT));
                    ui.label(theme::T_SM.rich(
                        "Il rejoint le menu des applications ; les mises à jour restent automatiques.",
                        theme::SUB,
                    ));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if w::button(ui, "Installer", ButtonKind::Primary).clicked() {
                            do_install = Some((true, true));
                        }
                        if w::button(ui, "Non merci", ButtonKind::Ghost).clicked() {
                            decline = true;
                        }
                    });
                }
            });
        });
    if do_update {
        app.install_update();
    }
    if let Some((menu, desktop)) = do_install {
        app.start_install(menu, desktop);
    }
    if decline {
        app.decline_install();
    }
    if notes {
        ui.ctx().open_url(egui::OpenUrl::new_tab(version::notes_url_for(&ready.unwrap_or_default())));
    }
}

// ---- Rail

fn rail(app: &mut App, ui: &mut egui::Ui, collapsed: bool) {
    let width = if collapsed { RAIL_W_SMALL } else { RAIL_W };
    let mut go: Option<Page> = None;
    let mut select: Option<String> = None;
    let mut open_palette = false;
    let mut toggle = false;
    let profiles: Vec<_> = app.profiles.iter().map(|p| (p.device_id.clone(), p.name.clone(), p.status)).collect();
    let findings_total =
        app.current.clone().and_then(|id| app.view(&id).summary.as_ref().map(|s| s.counts.total())).unwrap_or(0);
    let urgent = app.current.clone().and_then(|id| app.view(&id).summary.as_ref().map(|s| s.urgent)).unwrap_or(0);
    let page = app.page;
    let current = app.current.clone();
    let demo = app.demo.is_some();

    egui::Panel::left("rail")
        .exact_size(width)
        .resizable(false)
        .frame(egui::Frame::new().fill(theme::NAV).inner_margin(egui::Margin {
            left: theme::S2 as i8,
            right: theme::S2 as i8,
            top: theme::S3 as i8,
            bottom: theme::S3 as i8,
        }))
        .show(ui, |ui| {
            let full = ui.clip_rect();
            fx::groove_v(ui.painter(), full.right(), full.y_range());
            ui.spacing_mut().item_spacing.y = 0.0;
            if brand(ui, collapsed).clicked() {
                go = Some(if current.is_some() { Page::Overview } else { Page::Pair });
            }
            ui.add_space(theme::S4);
            egui::ScrollArea::vertical()
                .id_salt("rail_scroll")
                .auto_shrink([false, false])
                .max_height((ui.available_height() - 112.0).max(40.0))
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    group_title(ui, "Serveurs", collapsed);
                    for (id, name, st) in &profiles {
                        let on =
                            current.as_deref() == Some(id.as_str()) && matches!(page, Page::Overview | Page::Findings);
                        let (color, _) = status_dot(*st);
                        if nav_row(ui, Mark::Dot(color), name, "", on, collapsed, None).on_hover_text(name).clicked() {
                            select = Some(id.clone());
                        }
                    }
                    if nav_row(
                        ui,
                        Mark::Icon(Icon::Plus),
                        "Appairer un serveur",
                        "3",
                        page == Page::Pair,
                        collapsed,
                        None,
                    )
                    .clicked()
                    {
                        go = Some(Page::Pair);
                    }
                    if current.is_some() {
                        ui.add_space(theme::S3);
                        group_title(ui, "Ce serveur", collapsed);
                        if nav_row(
                            ui,
                            Mark::Icon(Icon::Overview),
                            "Vue d'ensemble",
                            "1",
                            page == Page::Overview,
                            collapsed,
                            None,
                        )
                        .clicked()
                        {
                            go = Some(Page::Overview);
                        }
                        let badge = (findings_total > 0)
                            .then(|| (findings_total.to_string(), if urgent > 0 { theme::ROSE } else { theme::SUB }));
                        if nav_row(
                            ui,
                            Mark::Icon(Icon::Findings),
                            "Failles",
                            "2",
                            page == Page::Findings,
                            collapsed,
                            badge,
                        )
                        .clicked()
                        {
                            go = Some(Page::Findings);
                        }
                    }
                });
            ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                if demo && !collapsed {
                    let (line, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 18.0), egui::Sense::hover());
                    ui.painter().text(
                        egui::pos2(line.left() + 6.0, line.center().y),
                        egui::Align2::LEFT_CENTER,
                        "MODE DÉMONSTRATION",
                        theme::T_AXIS.strong().font(),
                        theme::GOLD,
                    );
                }
                if nav_row(
                    ui,
                    Mark::Icon(if collapsed { Icon::ChevronRight } else { Icon::ChevronDown }),
                    if collapsed { "Déplier" } else { "Replier" },
                    "",
                    false,
                    collapsed,
                    None,
                )
                .clicked()
                {
                    toggle = true;
                }
                ui.add_space(theme::S1);
                if nav_row(ui, Mark::Icon(Icon::Settings), "Réglages", ",", page == Page::Settings, collapsed, None)
                    .clicked()
                {
                    go = Some(Page::Settings);
                }
                ui.add_space(theme::S1);
                if palette_hint(ui, collapsed).clicked() {
                    open_palette = true;
                }
            });
        });
    if let Some(id) = select {
        app.select(&id);
        if !matches!(app.page, Page::Overview | Page::Findings) {
            app.go(Page::Overview);
        }
    }
    if let Some(p) = go {
        app.go(p);
    }
    if open_palette {
        toggle_palette(app);
    }
    if toggle {
        app.settings.rail_collapsed = !app.settings.rail_collapsed;
        app.settings.save();
    }
}

enum Mark {
    Icon(Icon),
    Dot(Color32),
}

fn group_title(ui: &mut egui::Ui, title: &str, collapsed: bool) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 18.0), egui::Sense::hover());
    if collapsed {
        fx::dither_rule(
            ui.painter(),
            egui::Rect::from_min_max(
                egui::pos2(r.left() + 14.0, r.center().y - 1.0),
                egui::pos2(r.right() - 14.0, r.center().y + 1.0),
            ),
            theme::MUTED,
        );
        return;
    }
    let g = ui.painter().layout_no_wrap(title.to_uppercase(), theme::T_2XS.font(), theme::SUB);
    let gw = g.size().x;
    ui.painter().galley(egui::pos2(r.left() + 8.0, r.center().y - g.size().y / 2.0), g, theme::SUB);
    let x0 = r.left() + 8.0 + gw + theme::S2;
    fx::dither_rule(
        ui.painter(),
        egui::Rect::from_min_max(egui::pos2(x0, r.center().y - 1.0), egui::pos2(r.right() - 6.0, r.center().y + 1.0)),
        theme::MUTED,
    );
    ui.add_space(2.0);
}

/// Une ligne du rail (`NAV_ROW_H`) : icône ou point, étiquette, la touche de la page à droite ;
/// survol : un cran de surface ; la page où l'on est : la teinte, une barre et un lavis tramé.
fn nav_row(
    ui: &mut egui::Ui,
    mark: Mark,
    label: &str,
    key: &str,
    selected: bool,
    collapsed: bool,
    badge: Option<(String, Color32)>,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), theme::NAV_ROW_H), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let t = w::hover_t(ui, resp.id, resp.hovered());
        let s = ui.ctx().animate_bool_with_time(
            resp.id.with("sel"),
            selected,
            if motion::enabled() { motion::HOVER } else { 0.0 },
        );
        let p = ui.painter();
        let fill = theme::lerp(theme::lerp(theme::NAV, theme::HOVER_ROW, t), theme::selected_fill(), s);
        p.rect_filled(rect, theme::r(theme::R_MD), fill);
        if selected {
            fx::dither_wash(p, rect.shrink(1.0), fx::WASH);
            let bar = egui::Rect::from_min_size(egui::pos2(rect.left(), rect.center().y - 8.0), Vec2::new(3.0, 16.0));
            p.rect_filled(bar, theme::r(2), theme::PRIMARY);
        }
        let ink = theme::lerp(theme::lerp(theme::SUB, theme::TEXT, t), theme::PRIMARY, s);
        let cx = if collapsed { rect.center().x } else { rect.left() + 20.0 };
        let at = egui::pos2(cx, rect.center().y);
        match mark {
            Mark::Icon(i) => icons::paint(p, i, egui::Rect::from_center_size(at, Vec2::splat(18.0)), ink),
            Mark::Dot(c) => {
                p.circle_filled(at, 4.5, c);
            }
        }
        if !collapsed {
            let right_pad = if badge.is_some() || !key.is_empty() { 40.0 } else { 12.0 };
            let col = theme::lerp(theme::lerp(theme::SUB2, theme::TEXT, t), theme::TEXT, s);
            let g = w::galley(ui, theme::T_SM, label, col, rect.width() - 42.0 - right_pad);
            ui.painter().galley(egui::pos2(rect.left() + 42.0, rect.center().y - g.size().y / 2.0), g, col);
            if let Some((text, c)) = badge {
                let g = w::galley(ui, theme::T_XS.strong(), &text, c, 36.0);
                let bw = g.size().x + 12.0;
                let br = egui::Rect::from_min_size(
                    egui::pos2(rect.right() - 8.0 - bw, rect.center().y - 9.0),
                    Vec2::new(bw, 18.0),
                );
                ui.painter().rect_filled(br, theme::r(theme::R_SM), c.gamma_multiply(0.15));
                ui.painter().galley(egui::pos2(br.left() + 6.0, rect.center().y - g.size().y / 2.0), g, c);
            } else if !key.is_empty() {
                let kc = theme::lerp(theme::DISABLED_TEXT, theme::SUB2, t.max(s));
                ui.painter().text(
                    rect.right_center() - Vec2::new(12.0, 0.0),
                    egui::Align2::RIGHT_CENTER,
                    key,
                    egui::FontId::proportional(11.0),
                    kc,
                );
            }
        }
        if resp.has_focus() {
            ui.painter().rect_stroke(
                rect.shrink(1.0),
                theme::r(theme::R_MD - 1),
                egui::Stroke::new(1.5, theme::PRIMARY.gamma_multiply(0.75)),
                egui::StrokeKind::Inside,
            );
        }
    }
    w::hand(ui, &resp);
    if collapsed {
        return resp
            .on_hover_text(format!("{label}{}", if key.is_empty() { String::new() } else { format!("  ({key})") }));
    }
    resp
}

/// L'invite de la palette, en pied de rail
fn palette_hint(ui: &mut egui::Ui, collapsed: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 32.0), egui::Sense::click());
    let t = w::hover_t(ui, resp.id, resp.hovered());
    ui.painter().rect_filled(rect, theme::r(theme::R_MD), theme::FIELD);
    ui.painter().rect_stroke(
        rect,
        theme::r(theme::R_MD),
        w::stroke(theme::lerp(theme::BORDER, theme::BORDER_HI, t)),
        egui::StrokeKind::Inside,
    );
    let c = theme::lerp(theme::SUB, theme::TEXT, t);
    if collapsed {
        icons::paint(ui.painter(), Icon::Command, egui::Rect::from_center_size(rect.center(), Vec2::splat(15.0)), c);
    } else {
        icons::paint(
            ui.painter(),
            Icon::Search,
            egui::Rect::from_center_size(rect.left_center() + Vec2::new(16.0, 0.0), Vec2::splat(13.0)),
            c,
        );
        ui.painter().text(
            rect.left_center() + Vec2::new(32.0, 0.0),
            egui::Align2::LEFT_CENTER,
            "Commandes",
            egui::FontId::proportional(12.5),
            c,
        );
        ui.painter().text(
            rect.right_center() - Vec2::new(10.0, 0.0),
            egui::Align2::RIGHT_CENTER,
            "Ctrl K",
            egui::FontId::proportional(11.0),
            theme::DISABLED_TEXT,
        );
    }
    w::hand(ui, &resp);
    resp
}

/// La marque en tête de rail : l'icône dans un carré arrondi à anneau turquoise, le mot-symbole.
fn brand(ui: &mut egui::Ui, collapsed: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 44.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let t = w::hover_t(ui, resp.id, resp.hovered());
        let size = 36.0;
        let x = if collapsed { rect.center().x - size / 2.0 } else { rect.left() + 4.0 };
        let logo = egui::Rect::from_min_size(egui::pos2(x, rect.center().y - size / 2.0), Vec2::splat(size));
        egui::Image::from_bytes("bytes://argonis-icon.png", include_bytes!("../../assets/icon/argonis.png").as_slice())
            .corner_radius(theme::r(theme::R_LG))
            .paint_at(ui, logo);
        if !collapsed {
            let g = ui.painter().layout_no_wrap(
                "ARGONIS".into(),
                theme::display_font(19.0),
                theme::lerp(theme::TEXT, theme::PRIMARY_SOFT, t),
            );
            ui.painter().galley(egui::pos2(logo.right() + theme::S3, rect.center().y - 12.0), g, theme::TEXT);
            ui.painter().text(
                egui::pos2(logo.right() + theme::S3, rect.center().y + 12.0),
                egui::Align2::LEFT_CENTER,
                "VEILLE DES FAILLES",
                egui::FontId::proportional(9.0),
                theme::lerp(theme::SUB, theme::PRIMARY_SOFT, t),
            );
        }
    }
    w::hand(ui, &resp);
    resp
}

// ---- Palette de commandes

fn entries(app: &mut App) -> Vec<Entry> {
    let mut v = vec![
        Entry {
            label: "Vue d'ensemble".into(),
            hint: "Page".into(),
            icon: Icon::Overview,
            key: "1",
            cmd: Cmd::Go(Page::Overview),
        },
        Entry {
            label: "Liste des failles".into(),
            hint: "Page".into(),
            icon: Icon::Findings,
            key: "2",
            cmd: Cmd::Go(Page::Findings),
        },
        Entry {
            label: "Appairer un serveur".into(),
            hint: "Page".into(),
            icon: Icon::Plus,
            key: "3",
            cmd: Cmd::Go(Page::Pair),
        },
        Entry {
            label: "Réglages".into(),
            hint: "Page".into(),
            icon: Icon::Settings,
            key: ",",
            cmd: Cmd::Go(Page::Settings),
        },
    ];
    if app.current.is_none() {
        v.retain(|e| !matches!(e.cmd, Cmd::Go(Page::Overview | Page::Findings)));
    }
    for p in &app.profiles {
        v.push(Entry {
            label: format!("Ouvrir {}", p.name),
            hint: "Serveur".into(),
            icon: Icon::Server,
            key: "",
            cmd: Cmd::Server(p.device_id.clone()),
        });
    }
    if app.current.is_some() {
        v.push(Entry {
            label: "Actualiser les données".into(),
            hint: "Action".into(),
            icon: Icon::Refresh,
            key: "F5",
            cmd: Cmd::Refresh,
        });
    }
    if app.updater.follows() {
        v.push(Entry {
            label: "Chercher une mise à jour".into(),
            hint: "Action".into(),
            icon: Icon::Download,
            key: "",
            cmd: Cmd::CheckUpdate,
        });
    }
    v.push(Entry {
        label: if app.settings.rail_collapsed { "Déplier le rail".into() } else { "Replier le rail".into() },
        hint: "Affichage".into(),
        icon: Icon::ChevronRight,
        key: "",
        cmd: Cmd::ToggleRail,
    });
    v
}

/// Minuscules sans accents, pour chercher « reglages » et trouver « Réglages ».
fn fold(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .map(|c| match c {
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'à' | 'â' | 'ä' => 'a',
            'î' | 'ï' => 'i',
            'ô' | 'ö' => 'o',
            'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            c => c,
        })
        .collect()
}

fn palette(app: &mut App, ctx: &egui::Context) {
    if !app.palette.open {
        return;
    }
    let all = entries(app);
    let q = fold(app.palette.query.trim());
    let shown: Vec<&Entry> = all.iter().filter(|e| q.is_empty() || fold(&e.label).contains(&q)).collect();
    app.palette.pick = app.palette.pick.min(shown.len().saturating_sub(1));
    let (up, down, enter, esc) = ctx.input(|i| {
        (
            i.key_pressed(egui::Key::ArrowUp),
            i.key_pressed(egui::Key::ArrowDown),
            i.key_pressed(egui::Key::Enter),
            i.key_pressed(egui::Key::Escape),
        )
    });
    if up && app.palette.pick > 0 {
        app.palette.pick -= 1;
    }
    if down && app.palette.pick + 1 < shown.len() {
        app.palette.pick += 1;
    }
    let mut run: Option<Cmd> = enter.then(|| shown.get(app.palette.pick).map(|e| e.cmd.clone())).flatten();
    let mut close = esc;

    // Voile
    let screen = ctx.content_rect();
    egui::Area::new(egui::Id::unique("palette_scrim")).order(egui::Order::Foreground).fixed_pos(screen.min).show(
        ctx,
        |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
            ui.painter().rect_filled(rect, 0, Color32::from_black_alpha(150));
            if resp.clicked() {
                close = true;
            }
        },
    );
    let width = (screen.width() - 48.0).clamp(280.0, 560.0);
    egui::Area::new(egui::Id::unique("palette_box"))
        .order(egui::Order::Tooltip)
        .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0, screen.height() * 0.16))
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(theme::POPUP)
                .stroke(w::stroke(theme::CONTROL_BORDER))
                .corner_radius(theme::r(theme::R_LG))
                .shadow(theme::SHADOW_LG)
                .inner_margin(egui::Margin::same(theme::S2 as i8))
                .show(ui, |ui| {
                    ui.set_width(width);
                    let resp =
                        w::search_field(ui, &mut app.palette.query, "Aller à une page, un serveur, une action…", width);
                    if app.palette.focus {
                        resp.request_focus();
                        app.palette.focus = false;
                    }
                    if resp.changed() {
                        app.palette.pick = 0;
                    }
                    ui.add_space(theme::S2);
                    if shown.is_empty() {
                        ui.add_space(theme::S2);
                        ui.vertical_centered(|ui| {
                            ui.label(theme::T_SM.rich("Aucune commande ne correspond.", theme::SUB))
                        });
                        ui.add_space(theme::S2);
                    }
                    ui.spacing_mut().item_spacing.y = 2.0;
                    for (i, e) in shown.iter().enumerate() {
                        let (rect, r) = ui.allocate_exact_size(Vec2::new(width, 34.0), egui::Sense::click());
                        if r.hovered() && ctx.input(|i| i.pointer.delta() != Vec2::ZERO) {
                            app.palette.pick = i;
                        }
                        let on = app.palette.pick == i;
                        if on {
                            ui.painter().rect_filled(rect, theme::r(theme::R_MD), theme::selected_fill());
                            ui.painter().rect_filled(
                                egui::Rect::from_min_size(
                                    egui::pos2(rect.left(), rect.center().y - 8.0),
                                    Vec2::new(3.0, 16.0),
                                ),
                                theme::r(2),
                                theme::PRIMARY,
                            );
                        }
                        icons::paint(
                            ui.painter(),
                            e.icon,
                            egui::Rect::from_center_size(rect.left_center() + Vec2::new(20.0, 0.0), Vec2::splat(16.0)),
                            if on { theme::PRIMARY } else { theme::SUB },
                        );
                        ui.painter().text(
                            rect.left_center() + Vec2::new(40.0, 0.0),
                            egui::Align2::LEFT_CENTER,
                            &e.label,
                            theme::T_SM.font(),
                            if on { theme::TEXT } else { theme::SUB2 },
                        );
                        let right = if e.key.is_empty() { e.hint.as_str() } else { e.key };
                        ui.painter().text(
                            rect.right_center() - Vec2::new(12.0, 0.0),
                            egui::Align2::RIGHT_CENTER,
                            right,
                            egui::FontId::proportional(11.5),
                            theme::DISABLED_TEXT,
                        );
                        w::hand(ui, &r);
                        if r.clicked() {
                            run = Some(e.cmd.clone());
                        }
                    }
                });
        });

    if let Some(cmd) = run {
        close = true;
        match cmd {
            Cmd::Go(p) => app.go(p),
            Cmd::Server(id) => app.select(&id),
            Cmd::Refresh => app.refresh_current(),
            Cmd::CheckUpdate => {
                app.updater.check_now();
                app.notify("Recherche d'une mise à jour…");
            }
            Cmd::ToggleRail => {
                app.settings.rail_collapsed = !app.settings.rail_collapsed;
                app.settings.save();
            }
        }
    }
    if close {
        app.palette.open = false;
    }
}
