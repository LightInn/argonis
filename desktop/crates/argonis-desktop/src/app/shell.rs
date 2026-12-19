//! L'enveloppe de chaque page : la barre du haut (la marque, le projet ouvert, onglets, la
//! recherche, les réglages), les bannières (mise à jour prête, installation proposée), la palette
//! de commandes (Ctrl+K) et les toasts. Pas de barre latérale : tout passe par les onglets, la
//! palette et le clavier.

use crate::common::num;
use argonis_client::model::DeviceStatus;
use eframe::egui::{self, Color32, Vec2};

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
        _ => Icon::Server,
    }
}

/// Le dock en verre (docs/design/atlas.md, Navigation) : posé en bas, au centre, la seule surface avec une
/// ombre. L'onglet actif est un aplat clair, texte en nuit ; à droite, la recherche et les
/// réglages. Le mode sobre le remplace par les onglets plats de la barre du haut.
fn dock(app: &mut App, ctx: &egui::Context) {
    let screen = ctx.content_rect();
    let page = app.page;
    let has_server = app.current.is_some();
    let ty = theme::T_13.strong();
    let narrow = screen.width() < 900.0;
    let item_w = |label: &str| -> f32 {
        if narrow {
            48.0
        } else {
            ctx.fonts_mut(|f| f.layout_no_wrap(label.to_owned(), ty.font(), theme::TEXT).size().x) + 46.0
        }
    };
    let widths: Vec<f32> = TABS.iter().map(|(_, l)| item_w(l)).collect();
    let (pad, h, tool) = (8.0, 60.0, 44.0);
    let total = pad * 2.0 + widths.iter().sum::<f32>() + 2.0 * num::f32_of(TABS.len()) + 13.0 + tool * 2.0 + 2.0;
    let rect = egui::Rect::from_min_size(
        egui::pos2((screen.center().x - total / 2.0).round(), screen.bottom() - 24.0 - h),
        Vec2::new(total, h),
    );
    w::DOCK_ROOM.store(num::u32_of(h + 24.0), std::sync::atomic::Ordering::Relaxed);
    let mut go: Option<Page> = None;
    let mut open_palette = false;
    egui::Area::new(egui::Id::unique("dock")).order(egui::Order::Foreground).fixed_pos(rect.min).show(ctx, |ui| {
        let p = ui.painter().clone();
        let rad = theme::r(20);
        p.add(
            egui::epaint::Shadow { offset: [0, 10], blur: 30, spread: 0, color: Color32::from_black_alpha(115) }
                .as_shape(rect, rad),
        );
        p.rect(rect, rad, theme::DOCK, egui::Stroke::new(1.0, theme::DOCK_LINE), egui::StrokeKind::Inside);
        p.hline(rect.x_range().shrink(20.0), rect.top() + 1.5, egui::Stroke::new(1.0, Color32::from_white_alpha(10)));
        let y = rect.center().y;
        let mut x = rect.left() + pad;
        for (i, ((pg, label), wd)) in TABS.iter().zip(&widths).enumerate() {
            let cell = egui::Rect::from_min_size(egui::pos2(x, y - 22.0), Vec2::new(*wd, 44.0));
            x += wd + 2.0;
            let enabled = has_server || *pg == Page::Projects;
            let resp = ui.interact(
                cell,
                ui.scope_id().with(("dock", i)),
                if enabled { egui::Sense::click() } else { egui::Sense::hover() },
            );
            let t = if enabled { w::hover_t(ui, resp.id, resp.hovered()) } else { 0.0 };
            let on = page == *pg;
            if on {
                p.rect_filled(cell, theme::r(14), theme::DOCK_ON);
            } else if t > 0.01 {
                p.rect_filled(cell, theme::r(14), Color32::from_white_alpha(num::u8_of(t * 14.0)));
            }
            let ink = if on {
                theme::BG
            } else if enabled {
                theme::lerp(theme::SUB2, theme::TEXT, t)
            } else {
                theme::MUTED
            };
            let ic = if narrow { cell.center().x } else { cell.left() + 21.0 };
            icons::paint(&p, tab_icon(*pg), egui::Rect::from_center_size(egui::pos2(ic, y), Vec2::splat(14.0)), ink);
            if !narrow {
                let font = if on { ty.font() } else { theme::T_13.font() };
                p.text(egui::pos2(cell.left() + 35.0, y), egui::Align2::LEFT_CENTER, *label, font, ink);
            }
            if enabled {
                w::hand(ui, &resp);
                if resp.clicked() {
                    go = Some(*pg);
                }
                resp.on_hover_text(if narrow {
                    format!("{label}  (touche {})", i + 1)
                } else {
                    format!("Touche {}", i + 1)
                });
            }
        }
        x += 5.0;
        p.vline(x, egui::Rangef::new(y - 14.0, y + 14.0), egui::Stroke::new(1.0, theme::DOCK_LINE));
        x += 8.0;
        for (k, icon, tip) in [
            (0, Icon::Search, "Tout Argonis : pages, projets, commandes  (Ctrl K)"),
            (1, Icon::Settings, "Réglages  ( , )"),
        ] {
            let cell = egui::Rect::from_min_size(egui::pos2(x, y - 22.0), Vec2::new(tool, 44.0));
            x += tool + 2.0;
            let resp = ui.interact(cell, ui.scope_id().with(("dock_tool", k)), egui::Sense::click());
            let t = w::hover_t(ui, resp.id, resp.hovered());
            let on = k == 1 && page == Page::Settings;
            if on {
                p.rect_filled(cell, theme::r(14), theme::DOCK_ON);
            } else if t > 0.01 {
                p.rect_filled(cell, theme::r(14), Color32::from_white_alpha(num::u8_of(t * 14.0)));
            }
            let ink = if on { theme::BG } else { theme::lerp(theme::SUB2, theme::TEXT, t) };
            icons::paint(&p, icon, egui::Rect::from_center_size(cell.center(), Vec2::splat(14.0)), ink);
            w::hand(ui, &resp);
            if resp.clicked() {
                if k == 0 {
                    open_palette = true;
                } else {
                    go = Some(Page::Settings);
                }
            }
            resp.on_hover_text(tip);
        }
    });
    if let Some(p) = go {
        app.go(p);
    }
    if open_palette {
        toggle_palette(app);
    }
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

fn title_bar(app: &mut App, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    let current = app.current.clone().and_then(|id| app.profile(&id).cloned());
    let loading = app.current.clone().is_some_and(|id| {
        let v = app.view(&id);
        v.loading > 0 || v.connecting
    });
    let encrypted = app.current.clone().is_some_and(|id| app.view(&id).conn.is_some());
    let status = app.updater.status();
    let page = app.page;
    let has_server = app.current.is_some();
    let demo = app.demo.is_some();
    let sober = app.settings.sober;
    if sober {
        w::DOCK_ROOM.store(0, std::sync::atomic::Ordering::Relaxed);
    }
    let mut open_update = false;
    let mut home = false;
    let mut go: Option<Page> = None;
    let mut open_palette = false;
    let mut menu_btn: Option<egui::Rect> = None;
    egui::Panel::top("title_bar").exact_size(TITLE_H).frame(egui::Frame::new()).show_separator_line(false).show(
        ui,
        |ui| {
            let rect = ui.max_rect();
            let p = ui.painter().clone();
            let y = rect.center().y;
            theme::divide_h(&p, rect.x_range(), rect.bottom() - 0.5);
            let drag = ui.interact(rect, ui.scope_id().with("title_drag"), egui::Sense::click_and_drag());
            if drag.drag_started_by(egui::PointerButton::Primary) {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }
            if drag.double_clicked() {
                let max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!max));
            }

            // À droite, de droite à gauche : fenêtre, réglages, recherche, mise à jour, chargement
            let mut rx = rect.right() - theme::S3;
            rx -= window_buttons(
                ui,
                egui::Rect::from_min_max(egui::pos2(rect.left(), rect.top()), egui::pos2(rx, rect.bottom())),
            );
            rx -= theme::S4;
            let gear = egui::Rect::from_center_size(egui::pos2(rx - 16.0, y), Vec2::splat(32.0));
            let gr = ui.interact(gear, ui.scope_id().with("title_gear"), egui::Sense::click());
            let gt = w::hover_t(ui, gr.id, gr.hovered());
            let on = page == Page::Settings;
            if gt > 0.01 || on {
                gel::surface(ui, gear, gel::Style::Raised, f32::from(theme::R_MD), theme::CARD_HI, gt, 0.0);
            }
            icons::paint(
                &p,
                Icon::Settings,
                egui::Rect::from_center_size(gear.center(), Vec2::splat(16.0)),
                if on { theme::TEXT } else { theme::lerp(theme::SUB, theme::TEXT, gt) },
            );
            w::hand(ui, &gr);
            if gr.clicked() {
                go = Some(Page::Settings);
            }
            gr.on_hover_text("Réglages  ( , )");
            rx = gear.left() - theme::S2;

            let narrow = rect.width() < 1180.0;
            let sw = if narrow { 40.0 } else { 248.0 };
            let search = egui::Rect::from_min_size(egui::pos2(rx - sw, y - 16.0), Vec2::new(sw, 32.0));
            let sr = ui.interact(search, ui.scope_id().with("title_search"), egui::Sense::click());
            let st = w::hover_t(ui, sr.id, sr.hovered());
            gel::surface(ui, search, gel::Style::Inset, f32::from(theme::R_MD), theme::FIELD, st, 0.0);
            icons::paint(
                &p,
                Icon::Search,
                egui::Rect::from_center_size(
                    egui::pos2(if narrow { search.center().x } else { search.left() + 16.0 }, y),
                    Vec2::splat(13.0),
                ),
                theme::lerp(theme::SUB, theme::TEXT, st),
            );
            if !narrow {
                p.text(
                    egui::pos2(search.left() + 32.0, y),
                    egui::Align2::LEFT_CENTER,
                    "Rechercher, aller à…",
                    theme::T_13.font(),
                    theme::lerp(theme::SUB, theme::SUB2, st),
                );
                let k = egui::Rect::from_min_size(egui::pos2(search.right() - 50.0, y - 10.0), Vec2::new(42.0, 20.0));
                p.rect_stroke(k, theme::r(theme::R_XS), w::stroke(theme::CONTROL_BORDER), egui::StrokeKind::Inside);
                p.text(k.center(), egui::Align2::CENTER_CENTER, "Ctrl K", theme::T_MONO_XS.font(), theme::SUB);
            }
            w::hand(ui, &sr);
            open_palette = sr.clicked();
            rx = search.left() - theme::S3;

            let update_text = match &status {
                Status::Ready(v) => Some((format!("Version {} prête — redémarrer", update::short(v)), true)),
                Status::Downloading(v) => Some((format!("Téléchargement de la {}…", update::short(v)), false)),
                _ => None,
            };
            if let Some((text, clickable)) = update_text {
                let color = if clickable { theme::TEXT } else { theme::SUB };
                let g = p.layout_no_wrap(text, theme::T_XS.font(), color);
                let wd = g.size().x;
                let r = egui::Rect::from_min_size(egui::pos2(rx - wd - 28.0, y - 14.0), Vec2::new(wd + 28.0, 28.0));
                let resp = ui.interact(r, ui.scope_id().with("title_update"), egui::Sense::click());
                if clickable {
                    let t = w::hover_t(ui, resp.id, resp.hovered());
                    gel::surface(ui, r, gel::Style::Raised, f32::from(theme::R_MD), theme::PANEL, t, 0.0);
                    p.rect_filled(
                        egui::Rect::from_center_size(egui::pos2(r.left() + 12.0, y), Vec2::splat(6.0)),
                        0.0,
                        theme::PRIMARY,
                    );
                    w::hand(ui, &resp);
                    open_update = resp.clicked();
                }
                p.galley(egui::pos2(r.left() + 22.0, y - g.size().y / 2.0), g, color);
                rx = r.left() - theme::S3;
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
                fx::ascii_loader(&mut ui2, 8, theme::SUB);
                rx -= 64.0;
            }

            // À gauche : la marque, puis le projet ouvert (un menu)
            let mut x = rect.left() + theme::S5;
            let mark = egui::Rect::from_min_size(egui::pos2(x, y - 10.0), Vec2::new(98.0, 20.0));
            let mr = ui.interact(mark, ui.scope_id().with("title_logo"), egui::Sense::click());
            logo(&p, egui::pos2(x, y - 8.0), 16.0);
            x += 26.0;
            let g = p.layout_no_wrap("Argonis".into(), theme::semibold_font(16.0), theme::TEXT);
            let wd = g.size().x;
            p.galley(egui::pos2(x, y - g.size().y / 2.0), g, theme::TEXT);
            w::hand(ui, &mr);
            home = mr.clicked();
            x += wd + theme::S4;
            p.vline(x, egui::Rangef::new(y - 10.0, y + 10.0), egui::Stroke::new(1.0, theme::BORDER));
            x += theme::S3;
            let (label, dot) = match &current {
                Some(c) => (c.label().to_owned(), status_dot(c.status).0),
                None => ("Aucun projet".to_owned(), theme::MUTED),
            };
            let name = p.layout_no_wrap(label, theme::T_13.strong().font(), theme::TEXT);
            let nw = name.size().x.min(220.0);
            let extra = if demo { 46.0 } else { 0.0 } + if encrypted { 18.0 } else { 0.0 };
            let btn = egui::Rect::from_min_size(egui::pos2(x, y - 15.0), Vec2::new(nw + 54.0 + extra, 30.0));
            let br = ui.interact(btn, ui.scope_id().with("title_project"), egui::Sense::click());
            let bt = w::hover_t(ui, br.id, br.hovered());
            if bt > 0.01 {
                gel::surface(ui, btn, gel::Style::Raised, f32::from(theme::R_MD), theme::CARD_HI, bt, 0.0);
            }
            let mut cx = btn.left() + 12.0;
            p.rect_filled(egui::Rect::from_center_size(egui::pos2(cx + 3.0, y), Vec2::splat(7.0)), 0.0, dot);
            cx += 16.0;
            p.with_clip_rect(egui::Rect::from_min_max(egui::pos2(cx, rect.top()), egui::pos2(cx + nw, rect.bottom())))
                .galley(egui::pos2(cx, y - name.size().y / 2.0), name, theme::TEXT);
            cx += nw + 8.0;
            if encrypted {
                icons::paint(
                    &p,
                    Icon::Lock,
                    egui::Rect::from_center_size(egui::pos2(cx + 5.0, y), Vec2::splat(11.0)),
                    theme::SUB,
                );
                cx += 18.0;
            }
            if demo {
                let r = egui::Rect::from_min_size(egui::pos2(cx, y - 9.0), Vec2::new(40.0, 18.0));
                p.rect_stroke(r, theme::r(theme::R_XS), w::stroke(theme::CONTROL_BORDER), egui::StrokeKind::Inside);
                p.text(r.center(), egui::Align2::CENTER_CENTER, "DÉMO", theme::T_MONO_XS.font(), theme::GOLD);
                cx += 46.0;
            }
            icons::paint(
                &p,
                Icon::ChevronUpDown,
                egui::Rect::from_center_size(egui::pos2(cx + 5.0, y), Vec2::splat(11.0)),
                theme::SUB,
            );
            w::hand(ui, &br);
            if br.clicked() {
                menu_btn = Some(btn);
            }
            let left_end = btn.right() + theme::S5;
            if encrypted {
                br.on_hover_text("Connecté par une session chiffrée");
            }

            // Au centre : les onglets, en mode sobre seulement (sinon, le dock en bas)
            let ty = theme::T_13.strong();
            let flat_tabs: &[(Page, &str)] = if sober { &TABS } else { &[] };
            let widths: Vec<f32> = flat_tabs.iter().map(|(_, l)| w::text_width(ui, ty, l) + 32.0).collect();
            let total = widths.iter().sum::<f32>() + 6.0;
            let mut tx = (rect.center().x - total / 2.0).max(left_end);
            if tx + total > rx {
                tx = left_end;
            }
            if !flat_tabs.is_empty() && tx + total <= rx + 1.0 {
                let track = egui::Rect::from_min_size(egui::pos2(tx, y - 17.0), Vec2::new(total, 34.0));
                gel::surface(ui, track, gel::Style::Inset, f32::from(theme::R_MD) + 2.0, theme::INSET, 0.0, 0.0);
                let mut sx = track.left() + 3.0;
                for (i, ((pg, label), wd)) in flat_tabs.iter().zip(&widths).enumerate() {
                    let cell = egui::Rect::from_min_size(egui::pos2(sx, track.top() + 3.0), Vec2::new(*wd, 28.0));
                    sx += wd;
                    let enabled = has_server || *pg == Page::Projects;
                    let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
                    let resp = ui.interact(cell, ui.scope_id().with(("tab", i)), sense);
                    let t = if enabled { w::hover_t(ui, resp.id, resp.hovered()) } else { 0.0 };
                    let on = page == *pg;
                    if on {
                        gel::surface(ui, cell, gel::Style::Raised, f32::from(theme::R_MD), theme::CARD_HI, 1.0, 0.0);
                    }
                    let ink = if on {
                        theme::TEXT
                    } else if enabled {
                        theme::lerp(theme::SUB, theme::TEXT, t)
                    } else {
                        theme::MUTED
                    };
                    p.text(cell.center(), egui::Align2::CENTER_CENTER, *label, ty.font(), ink);
                    if enabled {
                        w::hand(ui, &resp);
                        if resp.clicked() {
                            go = Some(*pg);
                        }
                        resp.on_hover_text(format!("Touche {}", i + 1));
                    }
                }
            }
        },
    );
    if let Some(btn) = menu_btn {
        let id = egui::Id::unique("project_menu");
        let open: bool = ctx.data(|d| d.get_temp(id)).unwrap_or(false);
        ctx.data_mut(|d| d.insert_temp(id, !open));
        ctx.data_mut(|d| d.insert_temp(id.with("at"), btn.left_bottom()));
    }
    project_menu(app, &ctx);
    if home {
        app.go(if app.current.is_some() { Page::Overview } else { Page::Pair });
    }
    if let Some(p) = go {
        app.go(p);
    }
    if open_palette {
        toggle_palette(app);
    }
    if open_update {
        app.install_update();
    }
}

/// Le menu du projet ouvert : les projets appairés, puis « Tous les projets » et « Ajouter ».
fn project_menu(app: &mut App, ctx: &egui::Context) {
    let id = egui::Id::unique("project_menu");
    if !ctx.data(|d| d.get_temp::<bool>(id)).unwrap_or(false) {
        return;
    }
    let at: egui::Pos2 = ctx.data(|d| d.get_temp(id.with("at"))).unwrap_or_default();
    let profiles: Vec<_> = app.profiles.iter().map(|p| (p.device_id.clone(), p.label().to_owned(), p.status)).collect();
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
                .show(ui, |ui| {
                    ui.set_width(280.0);
                    ui.spacing_mut().item_spacing.y = 0.0;
                    let row = |ui: &mut egui::Ui, mark: Option<Color32>, icon: Option<Icon>, label: &str, on: bool| {
                        let (r, resp) = ui.allocate_exact_size(Vec2::new(280.0, 34.0), egui::Sense::click());
                        let t = w::hover_t(ui, resp.id, resp.hovered());
                        if t > 0.01 || on {
                            ui.painter().rect_filled(
                                r,
                                theme::r(theme::R_MD),
                                if on {
                                    theme::PRIMARY.gamma_multiply(0.14)
                                } else {
                                    theme::HOVER_ROW.gamma_multiply(t)
                                },
                            );
                        }
                        let c = egui::pos2(r.left() + 16.0, r.center().y);
                        if let Some(m) = mark {
                            ui.painter().rect_filled(egui::Rect::from_center_size(c, Vec2::splat(7.0)), 0.0, m);
                        }
                        if let Some(i) = icon {
                            icons::paint(
                                ui.painter(),
                                i,
                                egui::Rect::from_center_size(c, Vec2::splat(14.0)),
                                theme::SUB,
                            );
                        }
                        ui.painter().text(
                            egui::pos2(r.left() + 34.0, r.center().y),
                            egui::Align2::LEFT_CENTER,
                            label,
                            theme::T_13.font(),
                            if on { theme::TEXT } else { theme::lerp(theme::SUB2, theme::TEXT, t) },
                        );
                        if on {
                            icons::paint(
                                ui.painter(),
                                Icon::Check,
                                egui::Rect::from_center_size(
                                    r.right_center() - Vec2::new(16.0, 0.0),
                                    Vec2::splat(12.0),
                                ),
                                theme::PRIMARY,
                            );
                        }
                        w::hand(ui, &resp);
                        resp.clicked()
                    };
                    let (hr, _) = ui.allocate_exact_size(Vec2::new(280.0, 26.0), egui::Sense::hover());
                    ui.painter().text(
                        egui::pos2(hr.left() + 10.0, hr.center().y),
                        egui::Align2::LEFT_CENTER,
                        "PROJETS",
                        theme::T_2XS.font(),
                        theme::SUB,
                    );
                    for (pid, name, st) in &profiles {
                        if row(ui, Some(status_dot(*st).0), None, name, current.as_deref() == Some(pid.as_str())) {
                            select = Some(pid.clone());
                        }
                    }
                    ui.add_space(4.0);
                    theme::divide_h(
                        ui.painter(),
                        egui::Rangef::new(ui.cursor().left(), ui.cursor().left() + 280.0),
                        ui.cursor().top(),
                    );
                    ui.add_space(4.0);
                    if row(ui, None, Some(Icon::Server), "Tous les projets", false) {
                        go = Some(Page::Projects);
                    }
                    if row(ui, None, Some(Icon::Plus), "Ajouter un projet", false) {
                        go = Some(Page::Pair);
                    }
                });
        });
    let close = select.is_some()
        || go.is_some()
        || ctx.input(|i| i.key_pressed(egui::Key::Escape))
        || (ctx.input(|i| i.pointer.any_pressed())
            && !ctx.input(|i| i.pointer.interact_pos()).is_some_and(|p| area.response.rect.contains(p))
            && ctx.cumulative_frame_nr() > 0
            && !ctx
                .input(|i| i.pointer.interact_pos())
                .is_some_and(|p| p.y < at.y && p.x >= at.x - 2.0 && p.x <= at.x + 400.0));
    if close {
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

/// Réduire, agrandir ou restaurer, fermer : trois gouttes rondes à droite de la barre. Rend la
/// place qu'elles prennent.
fn window_buttons(ui: &mut egui::Ui, bar: egui::Rect) -> f32 {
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
            gel::surface(ui, rect, gel::Style::Wash, f32::from(theme::R_MD), tone.gamma_multiply(t), t, 0.0);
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

const fn status_dot(st: DeviceStatus) -> (Color32, &'static str) {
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
            label: "Historique".into(),
            hint: "Page".into(),
            icon: Icon::History,
            key: "3",
            cmd: Cmd::Go(Page::History),
        },
        Entry {
            label: "Intrusions".into(),
            hint: "Page".into(),
            icon: Icon::Shield,
            key: "4",
            cmd: Cmd::Go(Page::Intrusions),
        },
        Entry {
            label: "Tous les projets".into(),
            hint: "Page".into(),
            icon: Icon::Server,
            key: "5",
            cmd: Cmd::Go(Page::Projects),
        },
        Entry {
            label: "Ajouter un projet".into(),
            hint: "Page".into(),
            icon: Icon::Plus,
            key: "",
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
        v.retain(|e| !matches!(e.cmd, Cmd::Go(Page::Overview | Page::Findings | Page::History | Page::Intrusions)));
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
            ui.painter().rect_filled(rect, 0, Color32::from_black_alpha(160));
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
                .inner_margin(egui::Margin::same(num::i8_of(theme::S2)))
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
        }
    }
    if close {
        app.palette.open = false;
    }
}
