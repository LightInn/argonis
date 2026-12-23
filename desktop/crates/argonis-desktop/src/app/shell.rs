//! La fenêtre : la barre de titre (la marque, le serveur ouvert, la recherche), le rail des
//! vues et des serveurs à gauche, les bannières, la palette (Ctrl K), le clavier et les avis.

use argonis_client::Profile;
use argonis_client::model::DeviceStatus;
use eframe::egui::{self, Color32, Pos2, Rect, Sense, Vec2};

use super::need::Need;
use super::{App, InstallState, RunMode};
use crate::common::{num, version};
use crate::platform::update::{self, Status};
use crate::table::layout::Preset;
use crate::table::query::SortKey;
use crate::table::{Tone, filter::Group};
use crate::ui::icons::{self, Icon};
use crate::ui::palette::Entry;
use crate::ui::widgets::{self as w, ButtonKind};
use crate::ui::{cell, filterbar, gel, theme};
use crate::views::{Intent, ViewId, findings};

const TITLE_H: f32 = 44.0;
const WIN_BTN: f32 = 30.0;
const RAIL_W: f32 = 196.0;
const RAIL_NARROW: f32 = 56.0;
/// Au-dessous, le rail n'a que ses icônes
const NARROW: f32 = 960.0;

pub fn root(app: &mut App, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    gel::begin_frame(ui, window_radius(&ctx));
    keys(app, &ctx);
    window_edges(app, &ctx);
    title_bar(app, ui);
    banners(app, ui);
    rail(app, ui);
    egui::CentralPanel::default().frame(egui::Frame::new()).show(ui, |ui| {
        if app.pairing {
            super::pair::show(app, ui);
        } else {
            super::screens::show(app, ui);
        }
    });
    palette(app, &ctx);
    w::toasts(&ctx, &mut app.toasts);
}

// ---- Clavier

/// 1 à 6 ouvrent les vues, Ctrl K la palette, F5 ou Ctrl R actualisent, « / » cherche dans le
/// tableau, Échap ferme le détail puis vide la sélection
fn keys(app: &mut App, ctx: &egui::Context) {
    let pressed = |m: egui::Modifiers, k: egui::Key| ctx.input_mut(|i| i.consume_key(m, k));
    if pressed(egui::Modifiers::COMMAND, egui::Key::K) {
        app.palette.toggle();
    }
    if pressed(egui::Modifiers::NONE, egui::Key::F5) || pressed(egui::Modifiers::COMMAND, egui::Key::R) {
        app.refresh_current();
    }
    if app.palette.open || ctx.egui_wants_keyboard_input() || egui::Popup::is_any_open(ctx) {
        return;
    }
    if pressed(egui::Modifiers::NONE, egui::Key::Slash) {
        ctx.memory_mut(|m| m.request_focus(filterbar::search_id()));
    }
    if pressed(egui::Modifiers::NONE, egui::Key::Escape)
        && let Some(t) = app.tables.get_mut(&app.view)
        && t.grid.open.take().is_none()
    {
        t.grid.selected.clear();
    }
    let digits = [egui::Key::Num1, egui::Key::Num2, egui::Key::Num3, egui::Key::Num4, egui::Key::Num5, egui::Key::Num6];
    for (key, view) in digits.into_iter().zip(ViewId::ALL) {
        if pressed(egui::Modifiers::NONE, key) {
            app.go(view);
        }
    }
}

// ---- Barre de titre

/// Ce que dit la barre du serveur ouvert
fn connection_state(app: &App) -> Option<(String, Tone)> {
    let id = app.current.as_ref()?;
    let v = app.servers.get(id)?;
    Some(if v.unreachable.is_some() {
        ("Injoignable".to_owned(), Tone::High)
    } else if v.connecting {
        ("Ouverture de la session…".to_owned(), Tone::Muted)
    } else if v.busy() {
        ("Lecture…".to_owned(), Tone::Muted)
    } else if v.conn.is_some() {
        ("TLS 1.3, certificat épinglé".to_owned(), Tone::Muted)
    } else {
        ("Hors session".to_owned(), Tone::Muted)
    })
}

fn title_bar(app: &mut App, ui: &mut egui::Ui) {
    let name = app.current.as_ref().and_then(|id| app.profile(id)).map(|p| p.label().to_owned());
    let state = connection_state(app);
    let demo = app.demo.is_some();
    let mut open_palette = false;
    egui::Panel::top("title_bar").exact_size(TITLE_H).frame(egui::Frame::new()).show_separator_line(false).show(
        ui,
        |ui| {
            let bar = ui.max_rect();
            let painter = ui.painter().clone();
            theme::divide_h(&painter, bar.x_range(), bar.bottom() - 0.5);
            title_drag(ui, bar);
            let buttons = window_buttons(ui, bar);
            open_palette = search_button(ui, bar, buttons);
            logo(&painter, Pos2::new(bar.left() + 16.0, bar.center().y - 8.0), 16.0);
            let mut x = bar.left() + 42.0;
            let mut text = |t: &str, ty: theme::Type, color: Color32| {
                let g = w::galley(ui, ty, t, color, 260.0);
                let width = g.size().x;
                painter.galley(Pos2::new(x, bar.center().y - g.size().y / 2.0), g, color);
                x += width + 12.0;
            };
            text("Argonis", theme::T_13.strong(), theme::TEXT);
            if let Some(name) = &name {
                text(&crate::common::text::line(name), theme::T_13, theme::SUB2);
            }
            if let Some((state, tone)) = &state {
                text(state, theme::T_XS, cell::color(*tone));
            }
            if demo {
                text("Démonstration", theme::T_XS, theme::GOLD);
            }
        },
    );
    if open_palette {
        app.palette.toggle();
    }
}

fn search_button(ui: &egui::Ui, bar: Rect, right: f32) -> bool {
    let width = if bar.width() < NARROW { 40.0 } else { 232.0 };
    let rect = Rect::from_min_size(
        Pos2::new(bar.right() - right - width - 12.0, bar.center().y - 14.0),
        Vec2::new(width, 28.0),
    );
    let resp = ui.interact(rect, ui.scope_id().with("search"), Sense::click());
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    ui.painter().rect_filled(rect, theme::r(theme::R_MD), theme::lerp(theme::FIELD, theme::CARD_HI, hover));
    let icon = Rect::from_center_size(Pos2::new(rect.left() + 16.0, rect.center().y), Vec2::splat(13.0));
    icons::paint(ui.painter(), Icon::Search, icon, theme::SUB);
    if width > 100.0 {
        let g = w::galley(ui, theme::T_XS, "Chercher ou agir", theme::SUB, width);
        ui.painter().galley(Pos2::new(rect.left() + 30.0, rect.center().y - g.size().y / 2.0), g, theme::SUB);
        let k = w::galley(ui, theme::T_MONO_XS, "Ctrl K", theme::SUB, width);
        let at = Pos2::new(rect.right() - 10.0 - k.size().x, rect.center().y - k.size().y / 2.0);
        ui.painter().galley(at, k, theme::SUB);
    }
    w::hand(ui, &resp);
    resp.clicked()
}

// ---- Rail

/// Le chiffre à côté d'une vue : ce qui y attend
fn badge(app: &App, view: ViewId) -> Option<(usize, Tone)> {
    let v = app.servers.get(app.current.as_ref()?)?;
    let (n, tone) = match view {
        ViewId::Actions => {
            let p = v.plan.data.as_ref()?;
            let urgent = p.urgent_count();
            if urgent > 0 { (urgent, Tone::Danger) } else { (p.useful(), Tone::Neutral) }
        }
        ViewId::Findings => (v.summary.data.as_ref()?.urgent_relevant as usize, Tone::Danger),
        ViewId::Intrusions => (v.intrusion.data.as_ref()?.signals.iter().filter(|g| !g.closed).count(), Tone::Danger),
        ViewId::Machines => {
            let silent = v.summary.data.as_ref()?.nodes.iter().filter(|n| n.silent && !n.revoked).count();
            (silent, Tone::High)
        }
        ViewId::Journal | ViewId::Settings => return None,
    };
    (n > 0).then_some((n, tone))
}

struct RailItem<'a> {
    icon: Option<Icon>,
    /// La marque d'un serveur, à la place de l'icône
    dot: Option<Color32>,
    label: &'a str,
    note: Option<(String, Tone)>,
    on: bool,
    tip: &'a str,
}

fn rail_item(ui: &mut egui::Ui, item: &RailItem<'_>, narrow: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 32.0), Sense::click());
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    let fill = if item.on { theme::CARD_HI } else { theme::HOVER_CTRL.gamma_multiply(hover) };
    let p = ui.painter();
    p.rect_filled(rect, theme::r(theme::R_MD), fill);
    if item.on {
        p.rect_filled(Rect::from_min_size(rect.min, Vec2::new(3.0, rect.height())), 0.0, theme::PRIMARY);
    }
    let ink = if item.on { theme::TEXT } else { theme::lerp(theme::SUB2, theme::TEXT, hover) };
    let mark = Pos2::new(rect.left() + 20.0, rect.center().y);
    if let Some(icon) = item.icon {
        icons::paint(p, icon, Rect::from_center_size(mark, Vec2::splat(15.0)), ink);
    }
    if let Some(dot) = item.dot {
        p.rect_filled(Rect::from_center_size(mark, Vec2::splat(8.0)), 0.0, dot);
    }
    let note = item.note.as_ref().map(|(n, tone)| {
        let color = if *tone == Tone::Neutral { theme::SUB } else { cell::color(*tone) };
        (w::galley(ui, theme::T_XS.mono(), n, color, 80.0), color)
    });
    if narrow {
        if let Some((_, color)) = note {
            p.rect_filled(
                Rect::from_center_size(rect.right_top() + Vec2::new(-10.0, 8.0), Vec2::splat(5.0)),
                0.0,
                color,
            );
        }
    } else {
        let room = rect.width() - 48.0 - note.as_ref().map_or(0.0, |(g, _)| g.size().x);
        let label = w::galley(ui, theme::T_13, &crate::common::text::line(item.label), ink, room);
        p.galley(Pos2::new(rect.left() + 38.0, rect.center().y - label.size().y / 2.0), label, ink);
        if let Some((g, color)) = note {
            p.galley(Pos2::new(rect.right() - 10.0 - g.size().x, rect.center().y - g.size().y / 2.0), g, color);
        }
    }
    w::hand(ui, &resp);
    let clicked = resp.clicked();
    if !item.tip.is_empty() {
        resp.on_hover_text(item.tip);
    }
    clicked
}

enum RailClick {
    View(ViewId),
    Server(String),
    Pair,
}

fn rail(app: &mut App, ui: &mut egui::Ui) {
    let narrow = ui.available_width() < NARROW;
    let width = if narrow { RAIL_NARROW } else { RAIL_W };
    let mut go = None;
    egui::Panel::left("rail")
        .resizable(false)
        .exact_size(width)
        .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(8, 10)))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            for (i, view) in ViewId::ALL.into_iter().enumerate() {
                let tip = format!("{}  ({})", view.question(), i + 1);
                let item = RailItem {
                    icon: Some(view.icon()),
                    dot: None,
                    label: view.label(),
                    note: badge(app, view).map(|(n, t)| (n.to_string(), t)),
                    on: !app.pairing && app.view == view,
                    tip: &tip,
                };
                if rail_item(ui, &item, narrow) {
                    go = Some(RailClick::View(view));
                }
            }
            ui.add_space(theme::S4);
            if !narrow {
                ui.label(theme::T_2XS.rich("SERVEURS", theme::SUB));
                ui.add_space(theme::S1);
            }
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                if let Some(click) = server_list(app, ui, narrow) {
                    go = Some(click);
                }
            });
        });
    match go {
        Some(RailClick::View(view)) => app.go(view),
        Some(RailClick::Server(id)) => app.select(&id),
        Some(RailClick::Pair) => app.pairing = true,
        None => {}
    }
}

fn need_of(app: &App, p: &Profile) -> Need {
    app.servers.get(&p.device_id).map_or_else(
        || if p.status == DeviceStatus::Approved { Need::Unknown } else { Need::Pending },
        |d| Need::of(p, d),
    )
}

fn server_list(app: &App, ui: &mut egui::Ui, narrow: bool) -> Option<RailClick> {
    let mut out = None;
    for p in &app.profiles {
        let need = need_of(app, p);
        let tip = format!("{} — {}", p.label(), need.sentence());
        let item = RailItem {
            icon: None,
            dot: Some(need.color()),
            label: p.label(),
            note: None,
            on: !app.pairing && app.current.as_deref() == Some(p.device_id.as_str()),
            tip: &tip,
        };
        if rail_item(ui, &item, narrow) {
            out = Some(RailClick::Server(p.device_id.clone()));
        }
    }
    let add = RailItem {
        icon: Some(Icon::Plus),
        dot: None,
        label: "Appairer",
        note: None,
        on: app.pairing,
        tip: "Ajouter un serveur avec son QR code",
    };
    if rail_item(ui, &add, narrow) {
        out = Some(RailClick::Pair);
    }
    out
}

// ---- Palette

enum Cmd {
    View(ViewId),
    Preset(ViewId, Preset),
    Gesture(String),
    Vuln(String),
    Target(String, String),
    Server(String),
    Refresh,
    Pair,
}

fn push(out: &mut (Vec<Entry>, Vec<Cmd>), entry: Entry, cmd: Cmd) {
    out.0.push(entry);
    out.1.push(cmd);
}

/// Tout ce qu'on peut chercher ou faire, avec ce que chaque entrée déclenche
fn entries(app: &App) -> (Vec<Entry>, Vec<Cmd>) {
    let mut out = (Vec::new(), Vec::new());
    for view in ViewId::ALL {
        let label = format!("{} — {}", view.label(), view.question());
        push(&mut out, Entry::new(view.icon(), label, "Vue"), Cmd::View(view));
    }
    push(&mut out, Entry::new(Icon::Refresh, "Actualiser", "Commande"), Cmd::Refresh);
    push(&mut out, Entry::new(Icon::Plus, "Appairer un serveur", "Commande"), Cmd::Pair);
    for view in ViewId::ALL {
        let saved = app.settings.tables.get(view.schema().id).map(|p| p.presets.clone()).unwrap_or_default();
        for preset in view.presets().into_iter().chain(saved) {
            let label = format!("{} : {}", view.label(), preset.name);
            push(&mut out, Entry::new(Icon::Search, label, "Preset"), Cmd::Preset(view, preset));
        }
    }
    for p in &app.profiles {
        push(&mut out, Entry::new(Icon::Server, p.label(), "Serveur"), Cmd::Server(p.device_id.clone()));
    }
    if let Some(v) = app.current.as_ref().and_then(|id| app.servers.get(id)) {
        for a in v.plan.data.iter().flat_map(|p| &p.actions) {
            push(&mut out, Entry::new(Icon::Overview, a.title.clone(), "Geste"), Cmd::Gesture(a.id.clone()));
        }
        for t in v.summary.data.iter().flat_map(|s| &s.targets) {
            let label = format!("{} ({})", t.display_name(), t.node);
            let cmd = Cmd::Target(t.display_name().to_owned(), t.node.clone());
            push(&mut out, Entry::new(Icon::Server, label, "Cible"), cmd);
        }
        let mut seen = std::collections::HashSet::new();
        for f in v.findings.data.iter().flat_map(|d| &d.list) {
            if seen.insert(f.vuln_id.as_str()) {
                let mut entry = Entry::new(Icon::Findings, format!("{}  {}", f.vuln_id, f.summary), "Faille");
                entry.search.push_str(&crate::table::query::fold(&f.cves.join(" ")));
                push(&mut out, entry, Cmd::Vuln(f.vuln_id.clone()));
            }
        }
    }
    out
}

fn palette(app: &mut App, ctx: &egui::Context) {
    if !app.palette.open {
        return;
    }
    // Les entrées ne se construisent que palette ouverte
    let (list, mut commands) = entries(app);
    let Some(i) = app.palette.show(ctx, &list) else { return };
    if i >= commands.len() {
        return;
    }
    let id = app.current.clone().unwrap_or_default();
    match commands.swap_remove(i) {
        Cmd::View(view) => app.go(view),
        Cmd::Preset(view, preset) => {
            app.tables.entry(view).or_insert_with(|| super::screen::TableState::new(view)).apply(preset);
            app.go(view);
        }
        Cmd::Gesture(action) => app.open_gesture(&id, &action),
        Cmd::Vuln(vuln) => app.run_intent(&id, Intent::OpenVuln(vuln), String::new()),
        Cmd::Target(name, node) => {
            let filter = Group::all(findings::on_target(&name, &node));
            app.show_findings(Preset::new("", filter, vec![SortKey::desc("priority")]));
        }
        Cmd::Server(server) => app.select(&server),
        Cmd::Refresh => app.refresh_current(),
        Cmd::Pair => app.pairing = true,
    }
}

// ---- Fenêtre

/// Le rayon des coins de la fenêtre : arrondie tant qu'elle flotte, droite une fois agrandie
pub fn window_radius(ctx: &egui::Context) -> f32 {
    if ctx.input(|i| i.viewport().maximized.unwrap_or(false) || i.viewport().fullscreen.unwrap_or(false)) {
        0.0
    } else {
        16.0
    }
}

/// Le logo, celui du header du dashboard : sur une grille 7-3-7, deux carrés clairs (en haut à
/// gauche, en bas à droite) et un sourd en haut à droite
pub fn logo(p: &egui::Painter, at: Pos2, size: f32) {
    let u = size / 17.0;
    let muted = Color32::from_rgb(0x4d, 0x53, 0x4c);
    for (dx, dy, c) in [(0.0, 0.0, theme::TEXT), (10.0, 0.0, muted), (10.0, 10.0, theme::TEXT)] {
        let r = Rect::from_min_size(at + Vec2::new(dx * u, dy * u), Vec2::splat(7.0 * u));
        p.rect_filled(r, 0.0, c);
    }
}

/// Le vide de la barre déplace la fenêtre ; un double clic l'agrandit ou la restaure
fn title_drag(ui: &egui::Ui, bar: Rect) {
    let ctx = ui.ctx();
    let drag = ui.interact(bar, ui.scope_id().with("title_drag"), Sense::click_and_drag());
    if drag.drag_started_by(egui::PointerButton::Primary) {
        ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
    }
    if drag.double_clicked() {
        let max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!max));
    }
}

fn window_buttons(ui: &egui::Ui, bar: Rect) -> f32 {
    use egui::ViewportCommand as V;
    let ctx = ui.ctx().clone();
    let (maximized, fullscreen) =
        ctx.input(|i| (i.viewport().maximized.unwrap_or(false), i.viewport().fullscreen.unwrap_or(false)));
    let kinds = ["min", "max", "close"];
    let gap = 2.0;
    let total = num::f32_of(kinds.len()) * WIN_BTN + (num::f32_of(kinds.len()) - 1.0) * gap;
    for (i, what) in kinds.iter().enumerate() {
        let rect = Rect::from_center_size(
            egui::pos2(bar.right() - total + 4.0 + num::f32_of(i) * (WIN_BTN + gap), bar.center().y),
            Vec2::splat(WIN_BTN),
        );
        let resp = ui.interact(rect, ui.scope_id().with(("win", *what)), Sense::click());
        let close = *what == "close";
        let t = w::hover_t(ui, resp.id, resp.hovered());
        let tone = if close { theme::ROSE } else { theme::CARD_HI };
        if t > 0.01 {
            ui.painter().rect_filled(rect, theme::r(theme::R_MD), tone.gamma_multiply(t));
        }
        let ink = if close && t > 0.5 { theme::ON_PRIMARY } else { theme::lerp(theme::SUB, theme::TEXT, t) };
        let c = rect.center();
        let st = egui::Stroke::new(1.3, ink);
        let p = ui.painter();
        match *what {
            "min" => {
                p.line_segment([c + Vec2::new(-5.0, 0.0), c + Vec2::new(5.0, 0.0)], st);
            }
            "max" if maximized || fullscreen => {
                p.rect_stroke(
                    Rect::from_min_size(c + Vec2::new(-5.0, -2.0), Vec2::splat(7.0)),
                    2.0,
                    st,
                    egui::StrokeKind::Middle,
                );
                p.line_segment([c + Vec2::new(-2.0, -5.0), c + Vec2::new(5.0, -5.0)], st);
                p.line_segment([c + Vec2::new(5.0, -5.0), c + Vec2::new(5.0, 2.0)], st);
            }
            "max" => {
                p.rect_stroke(Rect::from_center_size(c, Vec2::splat(9.0)), 2.5, st, egui::StrokeKind::Middle);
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
    if !matches!(app.run, RunMode::Normal)
        || ctx.input(|i| i.viewport().maximized.unwrap_or(false) || i.viewport().fullscreen.unwrap_or(false))
    {
        return;
    }
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else { return };
    let screen = ctx.content_rect();
    let edge = 5.0;
    let (left, right, top, bottom) = (
        pos.x < screen.left() + edge,
        pos.x > screen.right() - edge,
        pos.y < screen.top() + edge,
        pos.y > screen.bottom() - edge,
    );
    let dir = match (left, right, top, bottom) {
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
    if let Some((direction, cursor)) = dir {
        ctx.set_cursor_icon(cursor);
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(direction));
        }
    }
}

// ---- Bannières

fn banners(app: &mut App, ui: &mut egui::Ui) {
    let ready = match app.updater.status() {
        Status::Ready(v) => Some(v),
        Status::Idle | Status::UpToDate | Status::Downloading(_) | Status::Failed(_) => None,
    };
    let offer = app.install == InstallState::Offered;
    let working = app.install == InstallState::Working;
    if ready.is_none() && !offer && !working {
        return;
    }
    let (mut restart, mut notes, mut install, mut decline) = (false, false, false, false);
    egui::Panel::top("banners")
        .frame(egui::Frame::new().inner_margin(egui::Margin { left: 16, right: 16, top: 0, bottom: 8 }))
        .show_separator_line(false)
        .show(ui, |ui| {
            egui::Frame::new().fill(theme::tint(theme::PRIMARY, 0.16)).inner_margin(egui::Margin::same(10)).show(
                ui,
                |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = theme::S3;
                        if let Some(v) = &ready {
                            (restart, notes) = update_banner(ui, v);
                        } else if working {
                            ui.label(theme::T_13.rich("Installation en cours…", theme::SUB2));
                        } else {
                            (install, decline) = install_banner(ui);
                        }
                    })
                },
            );
        });
    if restart {
        app.install_update();
    }
    if install {
        // Au menu des applications et sur le bureau
        app.start_install(true, true);
    }
    if decline {
        app.decline_install();
    }
    if notes {
        ui.ctx().open_url(egui::OpenUrl::new_tab(version::notes_url_for(&ready.unwrap_or_default())));
    }
}

/// La bannière d'une mise à jour prête. Rend (redémarrer, notes de version).
fn update_banner(ui: &mut egui::Ui, ready: &str) -> (bool, bool) {
    w::icon_square(ui, Icon::Download, 16.0, theme::PRIMARY);
    ui.label(theme::T_SM.strong().rich(format!("Argonis Desktop {} est prêt.", update::short(ready)), theme::TEXT));
    ui.label(theme::T_SM.rich("Elle s'installe en un instant et l'application redémarre.", theme::SUB));
    let (mut restart, mut notes) = (false, false);
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        restart = w::button(ui, "Redémarrer maintenant", ButtonKind::Primary).clicked();
        notes = w::button(ui, "Notes de version", ButtonKind::Ghost).clicked();
    });
    (restart, notes)
}

/// La bannière qui propose d'installer Argonis sur ce poste. Rend (installer, non merci).
fn install_banner(ui: &mut egui::Ui) -> (bool, bool) {
    w::icon_square(ui, Icon::Download, 16.0, theme::PRIMARY);
    ui.label(theme::T_SM.strong().rich("Installer Argonis sur ce poste ?", theme::TEXT));
    ui.label(
        theme::T_SM.rich("Il rejoint le menu des applications ; les mises à jour restent automatiques.", theme::SUB),
    );
    let (mut install, mut decline) = (false, false);
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        install = w::button(ui, "Installer", ButtonKind::Primary).clicked();
        decline = w::button(ui, "Non merci", ButtonKind::Ghost).clicked();
    });
    (install, decline)
}
