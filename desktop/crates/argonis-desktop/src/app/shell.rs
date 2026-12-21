//! L'enveloppe de chaque page : la barre du haut (la marque, le projet ouvert, onglets, la
//! recherche, les réglages), les bannières (mise à jour prête, installation proposée), la palette
//! de commandes (Ctrl+K) et les toasts. Pas de barre latérale : tout passe par les onglets, la
//! palette et le clavier.

use crate::common::num;
use eframe::egui::{self, Color32, Vec2};

use super::need::Need;
use super::{App, InstallState, Page};
use crate::common::version;
use crate::platform::update::{self, Status};
use crate::ui::icons::Icon;
use crate::ui::widgets::{self as w, ButtonKind};
use crate::ui::{fx, gel, icons, theme};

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
    gel::begin_frame(ui, window_radius(&ctx));
    keys(app, &ctx);
    window_edges(app, &ctx);
    title_bar(app, ui);
    banners(app, ui);

    egui::CentralPanel::default().frame(egui::Frame::new()).show(ui, |ui| match app.page {
        Page::Overview => super::pages::overview::show(app, ui),
        Page::Findings => super::pages::findings::show(app, ui),
        Page::History => super::pages::history::show(app, ui),
        Page::Intrusions => super::pages::intrusions::show(app, ui),
        Page::Pair => super::pages::pair::show(app, ui),
        Page::Settings => super::pages::settings::show(app, ui),
        Page::Projects => super::pages::projects::show(app, ui),
    });

    if !app.settings.sober {
        dock(app, &ctx);
    }
    palette(app, &ctx);
    w::toasts(&ctx, &mut app.toasts);
}

/// L'icône d'un onglet, dans le dock
const fn tab_icon(p: Page) -> Icon {
    match p {
        Page::Overview => Icon::Overview,
        Page::Findings => Icon::Findings,
        Page::History => Icon::History,
        Page::Intrusions => Icon::Shield,
        Page::Pair | Page::Settings | Page::Projects => Icon::Server,
    }
}

/// Ce qu'un onglet doit savoir pour se dessiner : la page ouverte, si un serveur l'est, et (dans
/// le dock seulement) si la place manque pour les libellés
#[derive(Clone, Copy)]
struct TabState {
    page: Page,
    has_server: bool,
    /// Le serveur ouvert ne donne à cet appareil qu'un dossier (v0.19)
    limited: bool,
    narrow: bool,
}

impl TabState {
    fn of(app: &App, narrow: bool) -> Self {
        let limited = app.current.as_ref().and_then(|id| app.views.get(id)).is_some_and(super::ServerView::is_limited);
        Self { page: app.page, has_server: app.current.is_some(), limited, narrow }
    }

    /// Les pages d'un serveur demandent un serveur ouvert ; « Projets » est toujours là.
    /// L'historique et les intrusions couvrent toute la flotte : masqués à un accès limité.
    const fn enabled(self, page: Page) -> bool {
        (self.has_server && !(self.limited && fleet_only(page))) || matches!(page, Page::Projects)
    }
}

/// Une page de toute la flotte, fermée à un appareil limité à un dossier (v0.19)
pub const fn fleet_only(page: Page) -> bool {
    matches!(page, Page::History | Page::Intrusions)
}

// ---- Dock

/// Le dock : marge intérieure, hauteur, largeur d'un bouton outil
const DOCK_PAD: f32 = 8.0;
const DOCK_H: f32 = 60.0;
const DOCK_TOOL: f32 = 44.0;

/// Le dock en verre (docs/design/atlas.md, Navigation) : posé en bas, au centre, la seule surface avec une
/// ombre. L'onglet actif est un aplat clair, texte en nuit ; à droite, la recherche et les
/// réglages. Le mode sobre le remplace par les onglets plats de la barre du haut.
fn dock(app: &mut App, ctx: &egui::Context) {
    let screen = ctx.content_rect();
    let tabs = TabState::of(app, screen.width() < 900.0);
    let widths: Vec<f32> = TABS.iter().map(|(_, label)| dock_item_width(ctx, label, tabs.narrow)).collect();
    let total =
        DOCK_PAD * 2.0 + widths.iter().sum::<f32>() + 2.0 * num::f32_of(TABS.len()) + 13.0 + DOCK_TOOL * 2.0 + 2.0;
    let rect = egui::Rect::from_min_size(
        egui::pos2((screen.center().x - total / 2.0).round(), screen.bottom() - 24.0 - DOCK_H),
        Vec2::new(total, DOCK_H),
    );
    w::DOCK_ROOM.store(num::u32_of(DOCK_H + 24.0), std::sync::atomic::Ordering::Relaxed);
    let mut go: Option<Page> = None;
    let mut open_palette = false;
    egui::Area::new(egui::Id::unique("dock")).order(egui::Order::Foreground).fixed_pos(rect.min).show(ctx, |ui| {
        let painter = ui.painter().clone();
        dock_glass(&painter, rect);
        let mid_y = rect.center().y;
        let mut x = rect.left() + DOCK_PAD;
        for (index, ((page, label), width)) in TABS.iter().zip(&widths).enumerate() {
            let cell = egui::Rect::from_min_size(egui::pos2(x, mid_y - 22.0), Vec2::new(*width, 44.0));
            x += width + 2.0;
            if dock_tab(ui, &painter, (cell, mid_y), (index, *page, label), tabs) {
                go = Some(*page);
            }
        }
        x += 5.0;
        painter.vline(x, egui::Rangef::new(mid_y - 14.0, mid_y + 14.0), egui::Stroke::new(1.0, theme::DOCK_LINE));
        x += 8.0;
        for (tool, icon, tip) in [
            (0, Icon::Search, "Tout Argonis : pages, projets, commandes  (Ctrl K)"),
            (1, Icon::Settings, "Réglages  ( , )"),
        ] {
            let cell = egui::Rect::from_min_size(egui::pos2(x, mid_y - 22.0), Vec2::new(DOCK_TOOL, 44.0));
            x += DOCK_TOOL + 2.0;
            let on = tool == 1 && tabs.page == Page::Settings;
            if dock_tool(ui, &painter, cell, (tool, icon, tip), on) {
                if tool == 0 {
                    open_palette = true;
                } else {
                    go = Some(Page::Settings);
                }
            }
        }
    });
    if let Some(p) = go {
        app.go(p);
    }
    if open_palette {
        toggle_palette(app);
    }
}

/// La largeur d'un onglet du dock : l'icône seule si la place manque, sinon l'icône et le libellé
fn dock_item_width(ctx: &egui::Context, label: &str, narrow: bool) -> f32 {
    if narrow {
        48.0
    } else {
        ctx.fonts_mut(|f| f.layout_no_wrap(label.to_owned(), theme::T_13.strong().font(), theme::TEXT).size().x) + 46.0
    }
}

/// Le verre du dock : son ombre, son fond, son filet et le reflet du haut
fn dock_glass(painter: &egui::Painter, rect: egui::Rect) {
    let rad = theme::r(20);
    painter.add(
        egui::epaint::Shadow { offset: [0, 10], blur: 30, spread: 0, color: Color32::from_black_alpha(115) }
            .as_shape(rect, rad),
    );
    painter.rect(rect, rad, theme::DOCK, egui::Stroke::new(1.0, theme::DOCK_LINE), egui::StrokeKind::Inside);
    painter.hline(rect.x_range().shrink(20.0), rect.top() + 1.5, egui::Stroke::new(1.0, Color32::from_white_alpha(10)));
}

/// Le fond d'une case du dock : un aplat clair si elle est active, un voile qui monte au survol
fn dock_cell_fill(painter: &egui::Painter, cell: egui::Rect, on: bool, hover: f32) {
    if on {
        painter.rect_filled(cell, theme::r(14), theme::DOCK_ON);
    } else if hover > 0.01 {
        painter.rect_filled(cell, theme::r(14), Color32::from_white_alpha(num::u8_of(hover * 14.0)));
    }
}

/// Un onglet du dock `(case, milieu)`, `(rang, page, libellé)` ; rend vrai s'il vient d'être cliqué
fn dock_tab(
    ui: &egui::Ui,
    painter: &egui::Painter,
    (cell, mid_y): (egui::Rect, f32),
    (index, page, label): (usize, Page, &str),
    tabs: TabState,
) -> bool {
    let enabled = tabs.enabled(page);
    let resp = ui.interact(
        cell,
        ui.scope_id().with(("dock", index)),
        if enabled { egui::Sense::click() } else { egui::Sense::hover() },
    );
    let hover = if enabled { w::hover_t(ui, resp.id, resp.hovered()) } else { 0.0 };
    let on = tabs.page == page;
    dock_cell_fill(painter, cell, on, hover);
    let ink = if on {
        theme::BG
    } else if enabled {
        theme::lerp(theme::SUB2, theme::TEXT, hover)
    } else {
        theme::MUTED
    };
    let icon_x = if tabs.narrow { cell.center().x } else { cell.left() + 21.0 };
    let icon_rect = egui::Rect::from_center_size(egui::pos2(icon_x, mid_y), Vec2::splat(14.0));
    icons::paint(painter, tab_icon(page), icon_rect, ink);
    if !tabs.narrow {
        let font = if on { theme::T_13.strong().font() } else { theme::T_13.font() };
        painter.text(egui::pos2(cell.left() + 35.0, mid_y), egui::Align2::LEFT_CENTER, label, font, ink);
    }
    if !enabled {
        return false;
    }
    w::hand(ui, &resp);
    let clicked = resp.clicked();
    resp.on_hover_text(if tabs.narrow {
        format!("{label}  (touche {})", index + 1)
    } else {
        format!("Touche {}", index + 1)
    });
    clicked
}

/// Un bouton outil du dock (recherche, réglages) ; rend vrai s'il vient d'être cliqué
fn dock_tool(
    ui: &egui::Ui,
    painter: &egui::Painter,
    cell: egui::Rect,
    (tool, icon, tip): (i32, Icon, &str),
    on: bool,
) -> bool {
    let resp = ui.interact(cell, ui.scope_id().with(("dock_tool", tool)), egui::Sense::click());
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    dock_cell_fill(painter, cell, on, hover);
    let ink = if on { theme::BG } else { theme::lerp(theme::SUB2, theme::TEXT, hover) };
    icons::paint(painter, icon, egui::Rect::from_center_size(cell.center(), Vec2::splat(14.0)), ink);
    w::hand(ui, &resp);
    let clicked = resp.clicked();
    resp.on_hover_text(tip);
    clicked
}

// ---- Clavier

/// 1 à 5 ouvrent les onglets, `,` les réglages, Ctrl+K la palette, F5 ou Ctrl+R actualisent, Échap ferme le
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
                (egui::Key::Num3, Page::History),
                (egui::Key::Num4, Page::Intrusions),
                (egui::Key::Num5, Page::Projects),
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
        if matches!(p, Page::Overview | Page::Findings | Page::History | Page::Intrusions) && app.current.is_none() {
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

// ---- Barre du haut

/// La barre du haut est aussi la barre de titre de la fenêtre : la marque et le projet ouvert à
/// gauche, les onglets au centre, la recherche (Ctrl+K), les réglages et les boutons de la
/// fenêtre à droite. Le vide entre eux déplace la fenêtre ; un double clic l'agrandit.
const TITLE_H: f32 = 56.0;
const WIN_BTN: f32 = 30.0;

/// Les onglets, dans l'ordre des touches 1, 2, 3, 4
const TABS: [(Page, &str); 5] = [
    (Page::Overview, "Vue d'ensemble"),
    (Page::Findings, "Failles"),
    (Page::History, "Historique"),
    (Page::Intrusions, "Intrusions"),
    (Page::Projects, "Projets"),
];

/// Le logo, celui du header du dashboard : sur une grille 7-3-7, deux carrés clairs (en haut à
/// gauche, en bas à droite) et un sourd en haut à droite
pub fn logo(p: &egui::Painter, at: egui::Pos2, size: f32) {
    let u = size / 17.0;
    let muted = Color32::from_rgb(0x4d, 0x53, 0x4c);
    for (dx, dy, c) in [(0.0, 0.0, theme::TEXT), (10.0, 0.0, muted), (10.0, 10.0, theme::TEXT)] {
        let r = egui::Rect::from_min_size(at + Vec2::new(dx * u, dy * u), Vec2::splat(7.0 * u));
        p.rect_filled(r, 0.0, c);
    }
}

/// Le projet ouvert, tel que son bouton le montre dans la barre du haut
struct ProjectBadge {
    label: String,
    dot: Color32,
    encrypted: bool,
    demo: bool,
    /// Un autre projet demande quelque chose de pressant : la couleur de sa marque
    elsewhere: Option<Color32>,
}

impl ProjectBadge {
    fn of(app: &mut App) -> Self {
        let current = app.current.clone().and_then(|id| app.profile(&id).cloned());
        let (label, dot) = current.as_ref().map_or_else(
            || ("Aucun projet".to_owned(), theme::MUTED),
            |c| (c.label().to_owned(), Need::of(c, app.view(&c.device_id)).color()),
        );
        let encrypted = app.current.clone().is_some_and(|id| app.view(&id).conn.is_some());
        // Seul ce qui presse ailleurs se signale ici : un geste urgent, un serveur injoignable
        let open = app.current.clone();
        let elsewhere = app
            .profiles
            .clone()
            .iter()
            .filter(|p| Some(&p.device_id) != open.as_ref())
            .map(|p| Need::of(p, app.view(&p.device_id)))
            .filter(|n| n.presses())
            .min()
            .map(Need::color);
        Self { label, dot, encrypted, demo: app.demo.is_some(), elsewhere }
    }
}

/// Ce qui a été cliqué dans la barre du haut, appliqué une fois la barre dessinée
#[derive(Default)]
struct TitleClicks {
    update: bool,
    home: bool,
    palette: bool,
    go: Option<Page>,
    /// Le bouton du projet, quand il ouvre ou ferme son menu
    menu: Option<egui::Rect>,
}

fn title_bar(app: &mut App, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    let project = ProjectBadge::of(app);
    let loading = app.current.clone().is_some_and(|id| {
        let v = app.view(&id);
        v.loading > 0 || v.connecting
    });
    let status = app.updater.status();
    let tabs = TabState::of(app, false);
    let sober = app.settings.sober;
    if sober {
        w::DOCK_ROOM.store(0, std::sync::atomic::Ordering::Relaxed);
    }
    let mut clicks = TitleClicks::default();
    egui::Panel::top("title_bar").exact_size(TITLE_H).frame(egui::Frame::new()).show_separator_line(false).show(
        ui,
        |ui| {
            let bar = ui.max_rect();
            let painter = ui.painter().clone();
            theme::divide_h(&painter, bar.x_range(), bar.bottom() - 0.5);
            title_drag(ui, bar);
            let right = title_right(ui, &painter, bar, (&status, loading, tabs.page), &mut clicks);
            let left_end = title_left(ui, &painter, bar, &project, &mut clicks);
            // Au centre : les onglets, en mode sobre seulement (sinon, le dock en bas)
            if sober && let Some(page) = flat_tabs(ui, &painter, (bar, left_end, right), tabs) {
                clicks.go = Some(page);
            }
        },
    );
    if let Some(btn) = clicks.menu {
        toggle_project_menu(&ctx, btn);
    }
    project_menu(app, &ctx);
    if clicks.home {
        app.go(if app.current.is_some() { Page::Overview } else { Page::Pair });
    }
    if let Some(p) = clicks.go {
        app.go(p);
    }
    if clicks.palette {
        toggle_palette(app);
    }
    if clicks.update {
        app.install_update();
    }
}

/// Le vide de la barre déplace la fenêtre ; un double clic l'agrandit ou la restaure
fn title_drag(ui: &egui::Ui, bar: egui::Rect) {
    let ctx = ui.ctx();
    let drag = ui.interact(bar, ui.scope_id().with("title_drag"), egui::Sense::click_and_drag());
    if drag.drag_started_by(egui::PointerButton::Primary) {
        ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
    }
    if drag.double_clicked() {
        let max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!max));
    }
}

/// À droite, de droite à gauche : fenêtre, réglages, recherche, mise à jour, chargement
/// `(état de la mise à jour, chargement, page ouverte)`. Rend l'abscisse où s'arrête ce qui est posé.
fn title_right(
    ui: &mut egui::Ui,
    painter: &egui::Painter,
    bar: egui::Rect,
    (status, loading, page): (&Status, bool, Page),
    clicks: &mut TitleClicks,
) -> f32 {
    let mut rx = bar.right() - theme::S3;
    rx -= window_buttons(ui, egui::Rect::from_min_max(egui::pos2(bar.left(), bar.top()), egui::pos2(rx, bar.bottom())));
    rx -= theme::S4;
    let gear = egui::Rect::from_center_size(egui::pos2(rx - 16.0, bar.center().y), Vec2::splat(32.0));
    if title_gear(ui, painter, gear, page == Page::Settings) {
        clicks.go = Some(Page::Settings);
    }
    rx = gear.left() - theme::S2;
    let (search, palette) = title_search(ui, painter, bar, rx);
    clicks.palette = palette;
    rx = search.left() - theme::S3;
    if let Some((pill, update)) = title_update(ui, painter, bar, rx, status) {
        clicks.update = update;
        rx = pill.left() - theme::S3;
    }
    if loading {
        title_loader(ui, bar, rx);
        rx -= 64.0;
    }
    rx
}

/// Le bouton des réglages ; rend vrai s'il vient d'être cliqué
fn title_gear(ui: &egui::Ui, painter: &egui::Painter, gear: egui::Rect, on: bool) -> bool {
    let resp = ui.interact(gear, ui.scope_id().with("title_gear"), egui::Sense::click());
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    if hover > 0.01 || on {
        gel::surface(ui, gear, gel::Style::Raised, (f32::from(theme::R_MD), theme::CARD_HI), hover);
    }
    icons::paint(
        painter,
        Icon::Settings,
        egui::Rect::from_center_size(gear.center(), Vec2::splat(16.0)),
        if on { theme::TEXT } else { theme::lerp(theme::SUB, theme::TEXT, hover) },
    );
    w::hand(ui, &resp);
    let clicked = resp.clicked();
    resp.on_hover_text("Réglages  ( , )");
    clicked
}

/// Le champ de recherche, posé avant `right` : il ouvre la palette. Une loupe seule si la place
/// manque. Rend sa place et s'il vient d'être cliqué.
fn title_search(ui: &egui::Ui, painter: &egui::Painter, bar: egui::Rect, right: f32) -> (egui::Rect, bool) {
    let mid_y = bar.center().y;
    let narrow = bar.width() < 1180.0;
    let width = if narrow { 40.0 } else { 248.0 };
    let search = egui::Rect::from_min_size(egui::pos2(right - width, mid_y - 16.0), Vec2::new(width, 32.0));
    let resp = ui.interact(search, ui.scope_id().with("title_search"), egui::Sense::click());
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    gel::surface(ui, search, gel::Style::Inset, (f32::from(theme::R_MD), theme::FIELD), hover);
    icons::paint(
        painter,
        Icon::Search,
        egui::Rect::from_center_size(
            egui::pos2(if narrow { search.center().x } else { search.left() + 16.0 }, mid_y),
            Vec2::splat(13.0),
        ),
        theme::lerp(theme::SUB, theme::TEXT, hover),
    );
    if !narrow {
        painter.text(
            egui::pos2(search.left() + 32.0, mid_y),
            egui::Align2::LEFT_CENTER,
            "Rechercher, aller à…",
            theme::T_13.font(),
            theme::lerp(theme::SUB, theme::SUB2, hover),
        );
        let keycap = egui::Rect::from_min_size(egui::pos2(search.right() - 50.0, mid_y - 10.0), Vec2::new(42.0, 20.0));
        painter.rect_stroke(keycap, theme::r(theme::R_XS), w::stroke(theme::CONTROL_BORDER), egui::StrokeKind::Inside);
        painter.text(keycap.center(), egui::Align2::CENTER_CENTER, "Ctrl K", theme::T_MONO_XS.font(), theme::SUB);
    }
    w::hand(ui, &resp);
    (search, resp.clicked())
}

/// La mise à jour en cours de téléchargement, ou prête (cliquable : elle redémarre), posée avant
/// `right`. Rend sa place et si elle vient d'être cliquée ; rien sans mise à jour en vue.
fn title_update(
    ui: &egui::Ui,
    painter: &egui::Painter,
    bar: egui::Rect,
    right: f32,
    status: &Status,
) -> Option<(egui::Rect, bool)> {
    let (text, clickable) = match status {
        Status::Ready(v) => (format!("Version {} prête — redémarrer", update::short(v)), true),
        Status::Downloading(v) => (format!("Téléchargement de la {}…", update::short(v)), false),
        Status::Idle | Status::UpToDate | Status::Failed(_) => return None,
    };
    let mid_y = bar.center().y;
    let color = if clickable { theme::TEXT } else { theme::SUB };
    let galley = painter.layout_no_wrap(text, theme::T_XS.font(), color);
    let width = galley.size().x;
    let pill = egui::Rect::from_min_size(egui::pos2(right - width - 28.0, mid_y - 14.0), Vec2::new(width + 28.0, 28.0));
    let resp = ui.interact(pill, ui.scope_id().with("title_update"), egui::Sense::click());
    let clicked = clickable && update_pill_ready(ui, painter, (pill, mid_y), &resp);
    painter.galley(egui::pos2(pill.left() + 22.0, mid_y - galley.size().y / 2.0), galley, color);
    Some((pill, clicked))
}

/// La mise à jour prête `(place, milieu)` est un bouton : son relief au survol et son point. Rend
/// vrai s'il vient d'être cliqué.
fn update_pill_ready(
    ui: &egui::Ui,
    painter: &egui::Painter,
    (pill, mid_y): (egui::Rect, f32),
    resp: &egui::Response,
) -> bool {
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    gel::surface(ui, pill, gel::Style::Raised, (f32::from(theme::R_MD), theme::PANEL), hover);
    painter.rect_filled(
        egui::Rect::from_center_size(egui::pos2(pill.left() + 12.0, mid_y), Vec2::splat(6.0)),
        0.0,
        theme::PRIMARY,
    );
    w::hand(ui, resp);
    resp.clicked()
}

/// Le chargement en cours, posé juste avant `right`
fn title_loader(ui: &mut egui::Ui, bar: egui::Rect, right: f32) {
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(egui::Rect::from_min_max(egui::pos2(right - 56.0, bar.top()), egui::pos2(right, bar.bottom())))
            .layout(egui::Layout::right_to_left(egui::Align::Center)),
    );
    fx::ascii_loader(&mut child, 8, theme::SUB);
}

/// À gauche : la marque, puis le projet ouvert (un menu). Rend l'abscisse où le centre peut
/// commencer.
fn title_left(
    ui: &egui::Ui,
    painter: &egui::Painter,
    bar: egui::Rect,
    project: &ProjectBadge,
    clicks: &mut TitleClicks,
) -> f32 {
    let mid_y = bar.center().y;
    let (mut x, home) = title_brand(ui, painter, bar.left() + theme::S5, mid_y);
    clicks.home = home;
    painter.vline(x, egui::Rangef::new(mid_y - 10.0, mid_y + 10.0), egui::Stroke::new(1.0, theme::BORDER));
    x += theme::S3;
    let (btn, clicked) = project_button(ui, painter, bar, x, project);
    if clicked {
        clicks.menu = Some(btn);
    }
    btn.right() + theme::S5
}

/// La marque (le logo et « Argonis », qui ramène à l'accueil), posée à partir de `x`. Rend
/// l'abscisse du filet qui la suit et si elle vient d'être cliquée.
fn title_brand(ui: &egui::Ui, painter: &egui::Painter, mut x: f32, mid_y: f32) -> (f32, bool) {
    let mark = egui::Rect::from_min_size(egui::pos2(x, mid_y - 10.0), Vec2::new(98.0, 20.0));
    let resp = ui.interact(mark, ui.scope_id().with("title_logo"), egui::Sense::click());
    logo(painter, egui::pos2(x, mid_y - 8.0), 16.0);
    x += 26.0;
    let galley = painter.layout_no_wrap("Argonis".into(), theme::semibold_font(16.0), theme::TEXT);
    let width = galley.size().x;
    painter.galley(egui::pos2(x, mid_y - galley.size().y / 2.0), galley, theme::TEXT);
    w::hand(ui, &resp);
    x += width + theme::S4;
    (x, resp.clicked())
}

/// Le bouton du projet ouvert, posé à partir de `x`. Rend sa place et s'il vient d'être cliqué.
fn project_button(
    ui: &egui::Ui,
    painter: &egui::Painter,
    bar: egui::Rect,
    x: f32,
    project: &ProjectBadge,
) -> (egui::Rect, bool) {
    let name = painter.layout_no_wrap(project.label.clone(), theme::T_13.strong().font(), theme::TEXT);
    let name_w = name.size().x.min(220.0);
    let extra = if project.demo { 46.0 } else { 0.0 } + if project.encrypted { 18.0 } else { 0.0 };
    let btn = egui::Rect::from_min_size(egui::pos2(x, bar.center().y - 15.0), Vec2::new(name_w + 54.0 + extra, 30.0));
    let resp = ui.interact(btn, ui.scope_id().with("title_project"), egui::Sense::click());
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    if hover > 0.01 {
        gel::surface(ui, btn, gel::Style::Raised, (f32::from(theme::R_MD), theme::CARD_HI), hover);
    }
    project_button_contents(painter, (btn, bar), (name, name_w), project);
    w::hand(ui, &resp);
    let clicked = resp.clicked();
    if project.encrypted {
        resp.on_hover_text("Connecté par une session chiffrée");
    }
    (btn, clicked)
}

/// Le contenu du bouton de projet, de gauche à droite : le point d'état, le nom (coupé à sa
/// largeur), le cadenas d'une session chiffrée, l'étiquette DÉMO, le chevron du menu
fn project_button_contents(
    painter: &egui::Painter,
    (btn, bar): (egui::Rect, egui::Rect),
    (name, name_w): (std::sync::Arc<egui::Galley>, f32),
    project: &ProjectBadge,
) {
    let mid_y = bar.center().y;
    let mut cx = btn.left() + 12.0;
    painter.rect_filled(egui::Rect::from_center_size(egui::pos2(cx + 3.0, mid_y), Vec2::splat(7.0)), 0.0, project.dot);
    cx += 16.0;
    painter
        .with_clip_rect(egui::Rect::from_min_max(egui::pos2(cx, bar.top()), egui::pos2(cx + name_w, bar.bottom())))
        .galley(egui::pos2(cx, mid_y - name.size().y / 2.0), name, theme::TEXT);
    cx += name_w + 8.0;
    if project.encrypted {
        let lock = egui::Rect::from_center_size(egui::pos2(cx + 5.0, mid_y), Vec2::splat(11.0));
        icons::paint(painter, Icon::Lock, lock, theme::SUB);
        cx += 18.0;
    }
    if project.demo {
        let tag = egui::Rect::from_min_size(egui::pos2(cx, mid_y - 9.0), Vec2::new(40.0, 18.0));
        painter.rect_stroke(tag, theme::r(theme::R_XS), w::stroke(theme::CONTROL_BORDER), egui::StrokeKind::Inside);
        painter.text(tag.center(), egui::Align2::CENTER_CENTER, "DÉMO", theme::T_MONO_XS.font(), theme::GOLD);
        cx += 46.0;
    }
    let chevron = egui::Rect::from_center_size(egui::pos2(cx + 5.0, mid_y), Vec2::splat(11.0));
    icons::paint(painter, Icon::ChevronUpDown, chevron, theme::SUB);
    // Un autre projet presse : une marque sur le chevron, le menu dit lequel
    if let Some(color) = project.elsewhere {
        painter.rect_filled(egui::Rect::from_center_size(chevron.right_top(), Vec2::splat(5.0)), 0.0, color);
    }
}

/// Les onglets plats du mode sobre `(barre, début, fin)` : centrés s'il y a la place, sinon
/// collés au projet, et absents s'ils ne tiennent pas. Rend la page cliquée.
fn flat_tabs(
    ui: &egui::Ui,
    painter: &egui::Painter,
    (bar, left_end, rx): (egui::Rect, f32, f32),
    tabs: TabState,
) -> Option<Page> {
    let ty = theme::T_13.strong();
    let widths: Vec<f32> = TABS.iter().map(|(_, label)| w::text_width(ui, ty, label) + 32.0).collect();
    let total = widths.iter().sum::<f32>() + 6.0;
    let mut tx = (bar.center().x - total / 2.0).max(left_end);
    if tx + total > rx {
        tx = left_end;
    }
    let mut go = None;
    if tx + total <= rx + 1.0 {
        let track = egui::Rect::from_min_size(egui::pos2(tx, bar.center().y - 17.0), Vec2::new(total, 34.0));
        gel::surface(ui, track, gel::Style::Inset, (f32::from(theme::R_MD) + 2.0, theme::INSET), 0.0);
        let mut sx = track.left() + 3.0;
        for (index, ((page, label), width)) in TABS.iter().zip(&widths).enumerate() {
            let cell = egui::Rect::from_min_size(egui::pos2(sx, track.top() + 3.0), Vec2::new(*width, 28.0));
            sx += width;
            if flat_tab(ui, painter, cell, (index, *page, label), tabs) {
                go = Some(*page);
            }
        }
    }
    go
}

/// Un onglet plat `(rang, page, libellé)` ; rend vrai s'il vient d'être cliqué
fn flat_tab(
    ui: &egui::Ui,
    painter: &egui::Painter,
    cell: egui::Rect,
    (index, page, label): (usize, Page, &str),
    tabs: TabState,
) -> bool {
    let enabled = tabs.enabled(page);
    let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
    let resp = ui.interact(cell, ui.scope_id().with(("tab", index)), sense);
    let hover = if enabled { w::hover_t(ui, resp.id, resp.hovered()) } else { 0.0 };
    let on = tabs.page == page;
    if on {
        gel::surface(ui, cell, gel::Style::Raised, (f32::from(theme::R_MD), theme::CARD_HI), 1.0);
    }
    let ink = if on {
        theme::TEXT
    } else if enabled {
        theme::lerp(theme::SUB, theme::TEXT, hover)
    } else {
        theme::MUTED
    };
    painter.text(cell.center(), egui::Align2::CENTER_CENTER, label, theme::T_13.strong().font(), ink);
    if !enabled {
        return false;
    }
    w::hand(ui, &resp);
    let clicked = resp.clicked();
    resp.on_hover_text(format!("Touche {}", index + 1));
    clicked
}

// ---- Menu du projet

/// Ouvre ou ferme le menu du projet, posé sous son bouton
fn toggle_project_menu(ctx: &egui::Context, btn: egui::Rect) {
    let id = egui::Id::unique("project_menu");
    let open: bool = ctx.data(|d| d.get_temp(id)).unwrap_or(false);
    ctx.data_mut(|d| d.insert_temp(id, !open));
    ctx.data_mut(|d| d.insert_temp(id.with("at"), btn.left_bottom()));
}

/// Le menu du projet ouvert : les projets appairés, puis « Tous les projets » et « Ajouter ».
fn project_menu(app: &mut App, ctx: &egui::Context) {
    let id = egui::Id::unique("project_menu");
    if !ctx.data(|d| d.get_temp::<bool>(id)).unwrap_or(false) {
        return;
    }
    let at: egui::Pos2 = ctx.data(|d| d.get_temp(id.with("at"))).unwrap_or_default();
    let profiles: Vec<(String, String, Need)> = app
        .profiles
        .clone()
        .iter()
        .map(|p| (p.device_id.clone(), p.label().to_owned(), Need::of(p, app.view(&p.device_id))))
        .collect();
    let current = app.current.clone();
    let mut select: Option<String> = None;
    let mut go: Option<Page> = None;
    let area = egui::Area::new(id.with("area"))
        .order(egui::Order::Foreground)
        .fixed_pos(at + Vec2::new(0.0, 6.0))
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(theme::POPUP)
                .stroke(w::stroke(theme::CONTROL_BORDER))
                .corner_radius(theme::r(theme::R_LG))
                .inner_margin(egui::Margin::same(6))
                .show(ui, |ui| (select, go) = menu_body(ui, &profiles, current.as_deref()));
        });
    if select.is_some() || go.is_some() || menu_closes(ctx, area.response.rect, at) {
        ctx.data_mut(|d| d.insert_temp(id, false));
    }
    if let Some(sid) = select {
        app.select(&sid);
        if !matches!(app.page, Page::Overview | Page::Findings | Page::History | Page::Intrusions) {
            app.go(Page::Overview);
        }
    }
    if let Some(p) = go {
        app.go(p);
    }
}

/// Le contenu du menu : l'en-tête, un rang par projet `(id, nom, ce qu'il demande)`, puis « Tous
/// les projets » et « Ajouter ». Rend le projet choisi et la page demandée.
fn menu_body(
    ui: &mut egui::Ui,
    profiles: &[(String, String, Need)],
    current: Option<&str>,
) -> (Option<String>, Option<Page>) {
    ui.set_width(280.0);
    ui.spacing_mut().item_spacing.y = 0.0;
    let (mut select, mut go) = (None, None);
    let (header, _) = ui.allocate_exact_size(Vec2::new(280.0, 26.0), egui::Sense::hover());
    ui.painter().text(
        egui::pos2(header.left() + 10.0, header.center().y),
        egui::Align2::LEFT_CENTER,
        "PROJETS",
        theme::T_2XS.font(),
        theme::SUB,
    );
    for (pid, name, need) in profiles {
        let row = Row { mark: Some(need.color()), icon: None, label: name, note: &need.short() };
        if menu_row(ui, &row, current == Some(pid.as_str())) {
            select = Some(pid.clone());
        }
    }
    ui.add_space(4.0);
    theme::divide_h(ui.painter(), egui::Rangef::new(ui.cursor().left(), ui.cursor().left() + 280.0), ui.cursor().top());
    ui.add_space(4.0);
    if menu_row(ui, &Row { mark: None, icon: Some(Icon::Server), label: "Tous les projets", note: "" }, false) {
        go = Some(Page::Projects);
    }
    if menu_row(ui, &Row { mark: None, icon: Some(Icon::Plus), label: "Ajouter un projet", note: "" }, false) {
        go = Some(Page::Pair);
    }
    (select, go)
}

/// Un rang du menu : sa marque d'état ou son icône, son libellé, et à droite ce qu'il demande
struct Row<'a> {
    mark: Option<Color32>,
    icon: Option<Icon>,
    label: &'a str,
    note: &'a str,
}

/// Un rang du menu, et une coche s'il est le projet ouvert. Rend vrai s'il vient d'être cliqué.
fn menu_row(ui: &mut egui::Ui, &Row { mark, icon, label, note }: &Row<'_>, on: bool) -> bool {
    let (row, resp) = ui.allocate_exact_size(Vec2::new(280.0, 34.0), egui::Sense::click());
    let hover = w::hover_t(ui, resp.id, resp.hovered());
    if hover > 0.01 || on {
        let fill = if on { theme::PRIMARY.gamma_multiply(0.14) } else { theme::HOVER_ROW.gamma_multiply(hover) };
        ui.painter().rect_filled(row, theme::r(theme::R_MD), fill);
    }
    let lead = egui::pos2(row.left() + 16.0, row.center().y);
    if let Some(color) = mark {
        ui.painter().rect_filled(egui::Rect::from_center_size(lead, Vec2::splat(7.0)), 0.0, color);
    }
    if let Some(icon) = icon {
        icons::paint(ui.painter(), icon, egui::Rect::from_center_size(lead, Vec2::splat(14.0)), theme::SUB);
    }
    ui.painter().text(
        egui::pos2(row.left() + 34.0, row.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        theme::T_13.font(),
        if on { theme::TEXT } else { theme::lerp(theme::SUB2, theme::TEXT, hover) },
    );
    if on {
        let check = egui::Rect::from_center_size(row.right_center() - Vec2::new(16.0, 0.0), Vec2::splat(12.0));
        icons::paint(ui.painter(), Icon::Check, check, theme::PRIMARY);
    }
    if !note.is_empty() {
        ui.painter().text(
            row.right_center() - Vec2::new(32.0, 0.0),
            egui::Align2::RIGHT_CENTER,
            note,
            theme::T_XS.font(),
            mark.unwrap_or(theme::SUB),
        );
    }
    w::hand(ui, &resp);
    resp.clicked()
}

/// Le menu se ferme sur Échap, ou sur un clic hors de lui et hors de la barre au-dessus de lui
/// (où son bouton le ferme déjà)
fn menu_closes(ctx: &egui::Context, menu: egui::Rect, at: egui::Pos2) -> bool {
    ctx.input(|i| i.key_pressed(egui::Key::Escape))
        || (ctx.input(|i| i.pointer.any_pressed())
            && !ctx.input(|i| i.pointer.interact_pos()).is_some_and(|p| menu.contains(p))
            && ctx.cumulative_frame_nr() > 0
            && !ctx
                .input(|i| i.pointer.interact_pos())
                .is_some_and(|p| p.y < at.y && p.x >= at.x - 2.0 && p.x <= at.x + 400.0))
}

// ---- Fenêtre

/// Réduire, agrandir ou restaurer, fermer : trois gouttes rondes à droite de la barre. Rend la
/// place qu'elles prennent.
fn window_buttons(ui: &egui::Ui, bar: egui::Rect) -> f32 {
    use egui::ViewportCommand as V;
    let ctx = ui.ctx().clone();
    let (maximized, fullscreen) =
        ctx.input(|i| (i.viewport().maximized.unwrap_or(false), i.viewport().fullscreen.unwrap_or(false)));
    let kinds = ["min", "max", "close"];
    let gap = 2.0;
    let total = num::f32_of(kinds.len()) * WIN_BTN + (num::f32_of(kinds.len()) - 1.0) * gap;
    for (i, what) in kinds.iter().enumerate() {
        let rect = egui::Rect::from_center_size(
            egui::pos2(bar.right() - total + 4.0 + num::f32_of(i) * (WIN_BTN + gap), bar.center().y),
            Vec2::splat(WIN_BTN),
        );
        let resp = ui.interact(rect, ui.scope_id().with(("win", *what)), egui::Sense::click());
        let close = *what == "close";
        let t = w::hover_t(ui, resp.id, resp.hovered());
        let tone = if close { theme::ROSE } else { theme::CARD_HI };
        if t > 0.01 {
            gel::surface(ui, rect, gel::Style::Wash, (f32::from(theme::R_MD), tone.gamma_multiply(t)), t);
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
            w::card_with(ui, theme::tint(theme::PRIMARY, 0.16), theme::BORDER, 10.0, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = theme::S3;
                    if let Some(v) = &ready {
                        (restart, notes) = update_banner(ui, v);
                    } else if working {
                        w::loading(ui, "Installation en cours…");
                    } else {
                        (install, decline) = install_banner(ui);
                    }
                })
            });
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

// ---- Palette de commandes

/// Les pages de la palette, dans l'ordre : (libellé, icône, touche, page)
const PAGE_ENTRIES: [(&str, Icon, &str, Page); 7] = [
    ("Vue d'ensemble", Icon::Overview, "1", Page::Overview),
    ("Liste des failles", Icon::Findings, "2", Page::Findings),
    ("Historique", Icon::History, "3", Page::History),
    ("Intrusions", Icon::Shield, "4", Page::Intrusions),
    ("Tous les projets", Icon::Server, "5", Page::Projects),
    ("Ajouter un projet", Icon::Plus, "", Page::Pair),
    ("Réglages", Icon::Settings, ",", Page::Settings),
];

fn entries(app: &App) -> Vec<Entry> {
    let mut list: Vec<Entry> = PAGE_ENTRIES
        .iter()
        .map(|&(label, icon, key, page)| Entry {
            label: label.into(),
            hint: "Page".into(),
            icon,
            key,
            cmd: Cmd::Go(page),
        })
        .collect();
    if app.current.is_none() {
        list.retain(|e| !matches!(e.cmd, Cmd::Go(Page::Overview | Page::Findings | Page::History | Page::Intrusions)));
    } else if TabState::of(app, false).limited {
        list.retain(|e| !matches!(e.cmd, Cmd::Go(p) if fleet_only(p)));
    }
    for profile in &app.profiles {
        list.push(Entry {
            label: format!("Ouvrir {}", profile.label()),
            hint: "Projet".into(),
            icon: Icon::Server,
            key: "",
            cmd: Cmd::Server(profile.device_id.clone()),
        });
    }
    if app.current.is_some() {
        list.push(Entry {
            label: "Actualiser les données".into(),
            hint: "Action".into(),
            icon: Icon::Refresh,
            key: "F5",
            cmd: Cmd::Refresh,
        });
    }
    if app.updater.follows() {
        list.push(Entry {
            label: "Chercher une mise à jour".into(),
            hint: "Action".into(),
            icon: Icon::Download,
            key: "",
            cmd: Cmd::CheckUpdate,
        });
    }
    list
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
    let query = fold(app.palette.query.trim());
    let shown: Vec<&Entry> = all.iter().filter(|e| query.is_empty() || fold(&e.label).contains(&query)).collect();
    app.palette.pick = app.palette.pick.min(shown.len().saturating_sub(1));
    let (enter, mut close) = palette_keys(ctx, &mut app.palette, shown.len());
    let mut run: Option<Cmd> = enter.then(|| shown.get(app.palette.pick).map(|e| e.cmd.clone())).flatten();

    let screen = ctx.content_rect();
    if palette_scrim(ctx, screen) {
        close = true;
    }
    let width = (screen.width() - 48.0).clamp(280.0, 560.0);
    if let Some(cmd) = palette_box(ctx, &mut app.palette, &shown, (screen, width)) {
        run = Some(cmd);
    }

    if let Some(cmd) = run {
        close = true;
        run_command(app, cmd);
    }
    if close {
        app.palette.open = false;
    }
}

/// Les flèches déplacent la ligne choisie parmi `count`. Rend (Entrée, Échap).
fn palette_keys(ctx: &egui::Context, palette: &mut Palette, count: usize) -> (bool, bool) {
    let (up, down, enter, escape) = ctx.input(|i| {
        (
            i.key_pressed(egui::Key::ArrowUp),
            i.key_pressed(egui::Key::ArrowDown),
            i.key_pressed(egui::Key::Enter),
            i.key_pressed(egui::Key::Escape),
        )
    });
    if up && palette.pick > 0 {
        palette.pick -= 1;
    }
    if down && palette.pick + 1 < count {
        palette.pick += 1;
    }
    (enter, escape)
}

/// Le voile sous la palette ; rend vrai s'il vient d'être cliqué (la palette se ferme)
fn palette_scrim(ctx: &egui::Context, screen: egui::Rect) -> bool {
    let mut clicked = false;
    egui::Area::new(egui::Id::unique("palette_scrim")).order(egui::Order::Foreground).fixed_pos(screen.min).show(
        ctx,
        |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
            ui.painter().rect_filled(rect, 0, Color32::from_black_alpha(160));
            clicked = resp.clicked();
        },
    );
    clicked
}

/// La boîte de la palette `(écran, largeur)` : le champ, puis une ligne par commande. Rend la
/// commande cliquée.
fn palette_box(
    ctx: &egui::Context,
    palette: &mut Palette,
    shown: &[&Entry],
    (screen, width): (egui::Rect, f32),
) -> Option<Cmd> {
    let mut clicked = None;
    egui::Area::new(egui::Id::unique("palette_box"))
        .order(egui::Order::Tooltip)
        .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0, screen.height() * 0.16))
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(theme::POPUP)
                .stroke(w::stroke(theme::CONTROL_BORDER))
                .corner_radius(theme::r(theme::R_LG))
                .shadow(theme::SHADOW_LG)
                .inner_margin(egui::Margin::same(num::i8_of(theme::S2)))
                .show(ui, |ui| {
                    ui.set_width(width);
                    palette_field(ui, palette, width);
                    ui.add_space(theme::S2);
                    if shown.is_empty() {
                        palette_empty(ui);
                    }
                    ui.spacing_mut().item_spacing.y = 2.0;
                    for (index, &entry) in shown.iter().enumerate() {
                        if palette_row(ui, palette, (index, entry), width) {
                            clicked = Some(entry.cmd.clone());
                        }
                    }
                });
        });
    clicked
}

/// Le champ de la palette : il prend le clavier à l'ouverture, et revient à la première ligne
/// quand ce qui est tapé change
fn palette_field(ui: &mut egui::Ui, palette: &mut Palette, width: f32) {
    let resp = w::search_field(ui, &mut palette.query, "Aller à une page, un projet, une action…", width);
    if palette.focus {
        resp.request_focus();
        palette.focus = false;
    }
    if resp.changed() {
        palette.pick = 0;
    }
}

/// Rien ne correspond à ce qui est tapé
fn palette_empty(ui: &mut egui::Ui) {
    ui.add_space(theme::S2);
    ui.vertical_centered(|ui| ui.label(theme::T_SM.rich("Aucune commande ne correspond.", theme::SUB)));
    ui.add_space(theme::S2);
}

/// Une ligne de la palette `(rang, commande)` : le survol la choisit. Rend vrai si elle vient
/// d'être cliquée.
fn palette_row(ui: &mut egui::Ui, palette: &mut Palette, (index, entry): (usize, &Entry), width: f32) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 34.0), egui::Sense::click());
    if resp.hovered() && ui.ctx().input(|i| i.pointer.delta() != Vec2::ZERO) {
        palette.pick = index;
    }
    paint_palette_row(ui.painter(), rect, entry, palette.pick == index);
    w::hand(ui, &resp);
    resp.clicked()
}

/// Le dessin d'une ligne : la sélection et son trait, l'icône, le libellé, la touche ou le genre
fn paint_palette_row(painter: &egui::Painter, rect: egui::Rect, entry: &Entry, on: bool) {
    if on {
        painter.rect_filled(rect, theme::r(theme::R_MD), theme::selected_fill());
        painter.rect_filled(
            egui::Rect::from_min_size(egui::pos2(rect.left(), rect.center().y - 8.0), Vec2::new(3.0, 16.0)),
            theme::r(2),
            theme::PRIMARY,
        );
    }
    icons::paint(
        painter,
        entry.icon,
        egui::Rect::from_center_size(rect.left_center() + Vec2::new(20.0, 0.0), Vec2::splat(16.0)),
        if on { theme::PRIMARY } else { theme::SUB },
    );
    painter.text(
        rect.left_center() + Vec2::new(40.0, 0.0),
        egui::Align2::LEFT_CENTER,
        &entry.label,
        theme::T_SM.font(),
        if on { theme::TEXT } else { theme::SUB2 },
    );
    let right = if entry.key.is_empty() { entry.hint.as_str() } else { entry.key };
    painter.text(
        rect.right_center() - Vec2::new(12.0, 0.0),
        egui::Align2::RIGHT_CENTER,
        right,
        egui::FontId::proportional(11.5),
        theme::DISABLED_TEXT,
    );
}

/// Lance une commande de la palette
fn run_command(app: &mut App, cmd: Cmd) {
    match cmd {
        Cmd::Go(p) => app.go(p),
        Cmd::Server(id) => app.select(&id),
        Cmd::Refresh => app.refresh_current(),
        Cmd::CheckUpdate => {
            app.updater.check_now();
            app.notify("Recherche d'une mise à jour…");
        }
    }
}
