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
use crate::ui::{fx, gel, icons, motion, theme};

/// Largeur du rail déplié, replié
const RAIL_W: f32 = 224.0;
const RAIL_W_SMALL: f32 = 60.0;
/// Sous cette largeur de fenêtre le rail se replie tout seul
const AUTO_COLLAPSE_BELOW: f32 = 960.0;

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

/// Le rayon des coins de la fenêtre : arrondie tant qu'elle flotte, droite une fois agrandie
pub fn window_radius(ctx: &egui::Context) -> f32 {
    if ctx.input(|i| i.viewport().maximized.unwrap_or(false) || i.viewport().fullscreen.unwrap_or(false)) {
        0.0
    } else {
        16.0
    }
}

pub fn root(app: &mut App, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    crate::ui::gel::begin_frame(ui, window_radius(&ctx));
    keys(app, &ctx);
    window_edges(app, &ctx);
    title_bar(app, ui);
    banners(app, ui);

    let narrow = ctx.content_rect().width() < AUTO_COLLAPSE_BELOW;
    let collapsed = app.settings.rail_collapsed || narrow;
    rail(app, ui, collapsed);

    egui::CentralPanel::default().frame(egui::Frame::new()).show(ui, |ui| match app.page {
        Page::Overview => super::pages::overview::show(app, ui),
        Page::Findings => super::pages::findings::show(app, ui),
        Page::Pair => super::pages::pair::show(app, ui),
        Page::Settings => super::pages::settings::show(app, ui),
        Page::Projects => super::pages::projects::show(app, ui),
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
                (egui::Key::Num4, Page::Projects),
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

// ---- Barre de titre

/// La barre du haut est la barre de titre de la fenêtre : la marque, le serveur ouvert, ce qui
/// charge, la mise à jour, puis les trois boutons de la fenêtre. Le vide entre eux déplace la
/// fenêtre ; un double clic l'agrandit ou la ramène.
const TITLE_H: f32 = 52.0;
const WIN_BTN: f32 = 32.0;

fn title_bar(app: &mut App, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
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
    let mut home = false;
    egui::Panel::top("title_bar").exact_size(TITLE_H).frame(egui::Frame::new()).show_separator_line(false).show(
        ui,
        |ui| {
            let rect = ui.max_rect();
            let p = ui.painter().clone();
            let y = rect.center().y;
            // Le fond de la barre déplace la fenêtre ; ce qui est posé dessus passe devant
            let drag = ui.interact(rect, ui.scope_id().with("title_drag"), egui::Sense::click_and_drag());
            if drag.drag_started_by(egui::PointerButton::Primary) {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }
            if drag.double_clicked() {
                let max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!max));
            }

            // À droite : les boutons de la fenêtre, de droite à gauche
            let mut rx = rect.right() - theme::S3;
            rx -= window_buttons(
                ui,
                egui::Rect::from_min_max(egui::pos2(rect.left(), rect.top()), egui::pos2(rx, rect.bottom())),
            );
            rx -= theme::S5;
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
                    Some((format!("Version {} prête — redémarrer", update::short(v)), theme::ON_PRIMARY, true))
                }
                Status::Downloading(v) => {
                    Some((format!("Téléchargement de la {}…", update::short(v)), theme::SUB, false))
                }
                _ => None,
            };
            if let Some((text, color, clickable)) = update_text {
                let g = p.layout_no_wrap(text, theme::T_XS.strong().font(), color);
                let wd = g.size().x;
                let r = egui::Rect::from_min_size(egui::pos2(rx - wd - 20.0, y - 13.0), Vec2::new(wd + 28.0, 26.0));
                let resp = ui.interact(r, ui.scope_id().with("title_update"), egui::Sense::click());
                if clickable {
                    gel::surface(
                        ui,
                        r,
                        gel::Style::Raised,
                        13.0,
                        theme::PRIMARY,
                        w::hover_t(ui, resp.id, resp.hovered()),
                        w::lift(ui, &resp, true),
                    );
                    w::hand(ui, &resp);
                    open_update = resp.clicked();
                }
                p.galley(egui::pos2(r.left() + 14.0, y - g.size().y / 2.0), g, color);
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
                            egui::pos2(rx - 56.0, rect.top()),
                            egui::pos2(rx, rect.bottom()),
                        ))
                        .layout(egui::Layout::right_to_left(egui::Align::Center)),
                );
                fx::ascii_loader(&mut ui2, 8, theme::PRIMARY);
            }

            // À gauche : la marque, puis le serveur ouvert
            let mut x = rect.left() + theme::S4;
            let logo = egui::Rect::from_center_size(egui::pos2(x + 17.0, y), Vec2::splat(34.0));
            let logo_resp = ui.interact(logo.expand(4.0), ui.scope_id().with("title_logo"), egui::Sense::click());
            let lj = w::lift(ui, &logo_resp, true);
            egui::Image::from_bytes(
                "bytes://argonis-icon.png",
                include_bytes!("../../assets/icon/argonis.png").as_slice(),
            )
            .corner_radius(theme::r(4))
            .paint_at(ui, logo.expand(lj));
            w::hand(ui, &logo_resp);
            home = logo_resp.clicked();
            x = logo.right() + theme::S3;
            let g = p.layout_no_wrap("Argonis".into(), theme::display_font(20.0), theme::TEXT);
            let wd = g.size().x;
            p.galley(egui::pos2(x, y - g.size().y / 2.0), g, theme::TEXT);
            x += wd + theme::S5;
            let chip_h = 28.0;
            match &current {
                Some(c) => {
                    let (color, label) = status_dot(c.status);
                    let name = p.layout_no_wrap(c.label().to_owned(), theme::T_XS.strong().font(), theme::TEXT);
                    let lab = p.layout_no_wrap(label.into(), theme::T_XS.font(), theme::SUB);
                    let age = summary_age
                        .map(|a| p.layout_no_wrap(format!("mis à jour {a}"), theme::T_XS.font(), theme::SUB));
                    let inner = 12.0
                        + 10.0
                        + name.size().x.min(260.0)
                        + 8.0
                        + lab.size().x
                        + age.as_ref().map_or(0.0, |g| 16.0 + g.size().x)
                        + 12.0;
                    let chip = egui::Rect::from_min_size(egui::pos2(x, y - 4.0), Vec2::new(inner, chip_h));
                    p.rect_filled(chip, 4.0, theme::INSET);
                    p.rect_stroke(chip, 4.0, egui::Stroke::new(1.0, theme::BORDER), egui::StrokeKind::Inside);
                    let mut cx = chip.left() + 12.0;
                    p.circle_filled(egui::pos2(cx + 3.0, y), 3.5, color);
                    cx += 14.0;
                    let nw = name.size().x.min(260.0);
                    p.galley(egui::pos2(cx, y - name.size().y / 2.0), name, theme::TEXT);
                    cx += nw + 8.0;
                    let lw = lab.size().x;
                    p.galley(egui::pos2(cx, y - lab.size().y / 2.0), lab, theme::SUB);
                    cx += lw + 16.0;
                    if let Some(g) = age {
                        p.galley(egui::pos2(cx, y - g.size().y / 2.0), g, theme::SUB);
                    }
                }
                None => {
                    let g = p.layout_no_wrap("Aucun projet".into(), theme::T_XS.font(), theme::SUB);
                    p.galley(egui::pos2(x, y - g.size().y / 2.0), g, theme::SUB);
                }
            }
        },
    );
    if home {
        app.go(if app.current.is_some() { Page::Overview } else { Page::Pair });
    }
    if open_update {
        app.install_update();
    }
}

/// Réduire, agrandir ou restaurer, fermer : trois gouttes rondes à droite de la barre. Rend la
/// place qu'elles prennent.
fn window_buttons(ui: &mut egui::Ui, bar: egui::Rect) -> f32 {
    use egui::ViewportCommand as V;
    let ctx = ui.ctx().clone();
    let (maximized, fullscreen) =
        ctx.input(|i| (i.viewport().maximized.unwrap_or(false), i.viewport().fullscreen.unwrap_or(false)));
    let kinds = ["min", "max", "close"];
    let gap = 6.0;
    let total = kinds.len() as f32 * WIN_BTN + (kinds.len() as f32 - 1.0) * gap;
    for (i, what) in kinds.iter().enumerate() {
        let rect = egui::Rect::from_center_size(
            egui::pos2(bar.right() - total + 4.0 + i as f32 * (WIN_BTN + gap), bar.center().y),
            Vec2::splat(WIN_BTN),
        );
        let resp = ui.interact(rect, ui.scope_id().with(("win", *what)), egui::Sense::click());
        let close = *what == "close";
        let t = w::hover_t(ui, resp.id, resp.hovered());
        let tone = if close { theme::lerp(theme::CARD, theme::ROSE, 0.7) } else { theme::CARD_HI };
        gel::surface(
            ui,
            rect,
            gel::Style::Raised,
            4.0,
            theme::lerp(theme::PANEL, tone, t),
            t,
            w::lift(ui, &resp, true),
        );
        let ink = if close && t > 0.5 { theme::ON_PRIMARY } else { theme::lerp(theme::SUB2, theme::TEXT, t) };
        let c = rect.center();
        let st = egui::Stroke::new(1.6, ink);
        let p = ui.painter();
        match *what {
            "min" => {
                p.line_segment([c + Vec2::new(-5.0, 0.0), c + Vec2::new(5.0, 0.0)], st);
            }
            "max" if maximized || fullscreen => {
                p.rect_stroke(
                    egui::Rect::from_min_size(c + Vec2::new(-5.0, -2.0), Vec2::splat(7.0)),
                    2.0,
                    st,
                    egui::StrokeKind::Middle,
                );
                p.line_segment([c + Vec2::new(-2.0, -5.0), c + Vec2::new(5.0, -5.0)], st);
                p.line_segment([c + Vec2::new(5.0, -5.0), c + Vec2::new(5.0, 2.0)], st);
            }
            "max" => {
                p.rect_stroke(egui::Rect::from_center_size(c, Vec2::splat(9.0)), 2.5, st, egui::StrokeKind::Middle);
            }
            _ => {
                p.line_segment([c + Vec2::new(-4.5, -4.5), c + Vec2::new(4.5, 4.5)], st);
                p.line_segment([c + Vec2::new(-4.5, 4.5), c + Vec2::new(4.5, -4.5)], st);
            }
        }
        w::hand(ui, &resp);
        if resp.clicked() {
            ctx.send_viewport_cmd(match *what {
                "min" => V::Minimized(true),
                "max" => V::Maximized(!(maximized || fullscreen)),
                _ => V::Close,
            });
        }
    }
    total
}

/// Redimensionner une fenêtre sans bordure : une fine zone le long de ses bords et de ses coins,
/// où un appui lance le redimensionnement du système (rien tant qu'elle est agrandie).
fn window_edges(app: &App, ctx: &egui::Context) {
    use egui::viewport::ResizeDirection as D;
    if !matches!(app.run, super::RunMode::Normal)
        || ctx.input(|i| i.viewport().maximized.unwrap_or(false) || i.viewport().fullscreen.unwrap_or(false))
    {
        return;
    }
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else { return };
    let r = ctx.content_rect();
    let e = 5.0;
    let (l, rt, t, b) = (pos.x < r.left() + e, pos.x > r.right() - e, pos.y < r.top() + e, pos.y > r.bottom() - e);
    let dir = match (l, rt, t, b) {
        (true, _, true, _) => Some((D::NorthWest, egui::CursorIcon::ResizeNwSe)),
        (_, true, true, _) => Some((D::NorthEast, egui::CursorIcon::ResizeNeSw)),
        (true, _, _, true) => Some((D::SouthWest, egui::CursorIcon::ResizeNeSw)),
        (_, true, _, true) => Some((D::SouthEast, egui::CursorIcon::ResizeNwSe)),
        (true, ..) => Some((D::West, egui::CursorIcon::ResizeHorizontal)),
        (_, true, ..) => Some((D::East, egui::CursorIcon::ResizeHorizontal)),
        (_, _, true, _) => Some((D::North, egui::CursorIcon::ResizeVertical)),
        (_, _, _, true) => Some((D::South, egui::CursorIcon::ResizeVertical)),
        _ => None,
    };
    if let Some((d, cursor)) = dir {
        ctx.set_cursor_icon(cursor);
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(d));
        }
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
        .frame(egui::Frame::new().inner_margin(egui::Margin { left: 16, right: 16, top: 0, bottom: 8 }))
        .show_separator_line(false)
        .show(ui, |ui| {
            w::card_with(ui, theme::tint(theme::PRIMARY, 0.16), theme::BORDER, 10.0, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = theme::S3;
                    if let Some(v) = &ready {
                        w::icon_square(ui, Icon::Download, 16.0, theme::PRIMARY);
                        ui.label(
                            theme::T_SM
                                .strong()
                                .rich(format!("Argonis Desktop {} est prêt.", update::short(v)), theme::TEXT),
                        );
                        ui.label(
                            theme::T_SM.rich("Elle s'installe en un instant et l'application redémarre.", theme::SUB),
                        );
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
                })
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
    let profiles: Vec<_> = app.profiles.iter().map(|p| (p.device_id.clone(), p.label().to_owned(), p.status)).collect();
    let findings_total =
        app.current.clone().and_then(|id| app.view(&id).summary.as_ref().map(|s| s.counts.total())).unwrap_or(0);
    let urgent = app.current.clone().and_then(|id| app.view(&id).summary.as_ref().map(|s| s.urgent)).unwrap_or(0);
    let page = app.page;
    let current = app.current.clone();
    let demo = app.demo.is_some();

    egui::Panel::left("rail")
        .exact_size(width)
        .resizable(false)
        .frame(egui::Frame::new().inner_margin(egui::Margin {
            left: theme::S2 as i8,
            right: theme::S2 as i8,
            top: theme::S3 as i8,
            bottom: theme::S3 as i8,
        }))
        .show(ui, |ui| {
            let full = ui.clip_rect();
            fx::groove_v(ui.painter(), full.right(), full.y_range());
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.add_space(theme::S2);
            egui::ScrollArea::vertical()
                .id_salt("rail_scroll")
                .auto_shrink([false, false])
                .max_height((ui.available_height() - 112.0).max(40.0))
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    group_title(ui, "Projets", collapsed);
                    for (id, name, st) in &profiles {
                        let on =
                            current.as_deref() == Some(id.as_str()) && matches!(page, Page::Overview | Page::Findings);
                        let (color, _) = status_dot(*st);
                        if nav_row(ui, Mark::Dot(color), name, "", on, collapsed, None).on_hover_text(name).clicked() {
                            select = Some(id.clone());
                        }
                    }
                    if profiles.len() > 1
                        && nav_row(
                            ui,
                            Mark::Icon(Icon::Server),
                            "Tous les projets",
                            "4",
                            page == Page::Projects,
                            collapsed,
                            None,
                        )
                        .clicked()
                    {
                        go = Some(Page::Projects);
                    }
                    if nav_row(
                        ui,
                        Mark::Icon(Icon::Plus),
                        "Ajouter un projet",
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
                        group_title(ui, "Ce projet", collapsed);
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
        let row = rect.shrink2(Vec2::new(2.0, 1.0));
        {
            let p = ui.painter();
            if s > 0.01 {
                p.rect_filled(row, 3.0, theme::lerp(theme::NAV, theme::tint(theme::PRIMARY, 0.2), s));
                p.rect_filled(
                    egui::Rect::from_min_size(row.left_top(), Vec2::new(2.0, row.height())),
                    1.0,
                    theme::PRIMARY.gamma_multiply(s),
                );
            } else if t > 0.01 {
                p.rect_filled(row, 3.0, theme::HOVER_ROW.gamma_multiply(t));
            }
        }
        let p = ui.painter();
        let ink = theme::lerp(theme::lerp(theme::SUB, theme::TEXT, t), theme::PRIMARY_SOFT, s);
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
                ui.painter().rect_filled(br, 3.0, c.gamma_multiply(0.22));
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
    ui.painter().rect_filled(rect, 4.0, theme::FIELD);
    ui.painter().rect_stroke(
        rect,
        4.0,
        egui::Stroke::new(1.0, theme::lerp(theme::BORDER, theme::BORDER_HI, t)),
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
            label: "Tous les projets".into(),
            hint: "Page".into(),
            icon: Icon::Server,
            key: "4",
            cmd: Cmd::Go(Page::Projects),
        },
        Entry {
            label: "Ajouter un projet".into(),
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
            label: format!("Ouvrir {}", p.label()),
            hint: "Projet".into(),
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
                        w::search_field(ui, &mut app.palette.query, "Aller à une page, un projet, une action…", width);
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
