//! Tous les projets : un projet est un cluster Argonis appairé (un principal). Le titre dit
//! lequel demande quelque chose ; chaque carte dit ce qu'il demande, en une phrase, les plus
//! pressants d'abord. Un clic ouvre le projet, et on peut le renommer.

use std::collections::HashMap;

use argonis_client::Profile;
use argonis_client::model::{DeviceStatus, Plan, Summary};
use eframe::egui;

use crate::app::need::{Need, plural};
use crate::app::{App, Page};
use crate::common::time;
use crate::ui::icons::Icon;
use crate::ui::widgets::{self as w, ButtonKind};
use crate::ui::{atlas, theme};

enum Act {
    Open(String),
    Rename(String, String),
    StartRename(String, String),
    CancelRename,
}

/// Un projet et ce qu'on en sait
struct Project {
    p: Profile,
    summary: Option<Summary>,
    plan: Option<Plan>,
    need: Need,
    error: Option<String>,
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let mut projects: Vec<Project> = app
        .profiles
        .clone()
        .into_iter()
        .map(|p| {
            let v = app.view(&p.device_id);
            let need = Need::of(&p, v);
            // L'échec de transport d'abord : c'est lui qui rend le projet injoignable
            let error = v.unreachable.clone().or_else(|| v.plan_error.clone()).or_else(|| v.error.clone());
            Project { summary: v.summary.clone(), plan: v.plan.clone(), error, need, p }
        })
        .collect();
    // Les projets qui demandent quelque chose en premier, du plus pressant au plus calme
    projects.sort_by_key(|r| r.need);
    let renaming = app.renaming.clone();
    let mut act: Option<Act> = None;
    let mut buffer = renaming.as_ref().map(|(_, b)| b.clone());
    let mut add = false;

    w::page(ui, |ui| {
        let sub = match projects.len() {
            0 => "Aucun projet".to_owned(),
            n => format!("{n} {}", plural(n, "projet", "projets")),
        };
        w::page_header(ui, "Projets", &title(&projects), &sub, |ui| {
            if w::button_ex(ui, Some(Icon::Plus), "Ajouter un projet", ButtonKind::Primary, true).clicked() {
                add = true;
            }
        });
        if projects.is_empty() {
            w::empty_state(
                ui,
                Icon::Server,
                "Aucun projet",
                "Un projet est un cluster Argonis (un principal). Appairez-en autant que vous voulez.",
            );
            return;
        }
        if let Some(id) = archipelago(ui, &projects) {
            act = Some(Act::Open(id));
        }
        ui.add_space(theme::GAP);
        w::grid(ui, (360.0, 3), theme::GAP, projects.len(), |ui, n, _| {
            if let Some(r) = projects.get(n) {
                let renaming = renaming.as_ref().is_some_and(|(id, _)| *id == r.p.device_id);
                if let Some(a) = project_card(ui, r, renaming, &mut buffer) {
                    act = Some(a);
                }
            }
        });
    });

    if let (Some((id, _)), Some(b)) = (&app.renaming, buffer)
        && !matches!(act, Some(Act::Rename(..) | Act::CancelRename | Act::StartRename(..)))
    {
        app.renaming = Some((id.clone(), b));
    }
    if add {
        app.go(Page::Pair);
    }
    if let Some(act) = act {
        apply(app, act);
    }
}

fn apply(app: &mut App, act: Act) {
    match act {
        Act::Open(id) => {
            app.select(&id);
            app.go(Page::Overview);
        }
        Act::StartRename(id, text) => app.renaming = Some((id, text)),
        Act::Rename(id, text) => {
            app.rename_project(&id, &text);
            app.renaming = None;
        }
        Act::CancelRename => app.renaming = None,
    }
}

/// Le titre : lequel demande quelque chose, ou que rien n'attend nulle part
fn title(projects: &[Project]) -> String {
    let asking: Vec<&Project> = projects.iter().filter(|r| r.need.asks()).collect();
    match asking.as_slice() {
        [] if projects.is_empty() => "Tous vos clusters".to_owned(),
        [] => "Rien à faire nulle part".to_owned(),
        [one] if projects.len() == 1 => one.need.sentence(),
        [one] => {
            let what = one.need.sentence();
            let mut c = what.chars();
            let what: String = c.next().map(|f| f.to_lowercase().chain(c).collect()).unwrap_or_default();
            format!("{} : {what}", one.p.label())
        }
        many => format!("{} projets demandent quelque chose", many.len()),
    }
}

/// L'archipel : une île par projet, une case par cible, de la couleur de ce qu'il y a à y
/// faire. Rend le projet cliqué.
fn archipelago(ui: &mut egui::Ui, projects: &[Project]) -> Option<String> {
    let islands: Vec<atlas::Island> = projects.iter().map(island).collect();
    let mut open = None;
    w::card(ui, |ui| {
        if let Some((i, _)) = atlas::island_map(ui, &islands, None) {
            open = projects.get(i).map(|r| r.p.device_id.clone());
        }
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = theme::S4;
            for st in [Tile::Now, Tile::Todo, Tile::Upkeep, Tile::Nothing] {
                w::dot_label(ui, st.fill(), st.label(), theme::T_XS, theme::SUB);
            }
        });
    });
    open
}

/// Ce qu'une case de l'archipel dit de sa cible
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tile {
    Nothing,
    Upkeep,
    Todo,
    Now,
}

impl Tile {
    const fn fill(self) -> egui::Color32 {
        match self {
            // la rampe éteinte des cases : le rouge reste la seule couleur vive
            Self::Now => theme::MAP_CRIT,
            Self::Todo => theme::MAP_MOY,
            Self::Upkeep => theme::MAP_BASSE,
            Self::Nothing => theme::MAP_RANG,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Now => "urgent",
            Self::Todo => "à faire",
            Self::Upkeep => "entretien",
            Self::Nothing => "rien à faire",
        }
    }
}

fn island(r: &Project) -> atlas::Island {
    let mut state: HashMap<&str, Tile> = HashMap::new();
    // Un geste décidé (en cours, reporté, accepté) ne colore pas sa cible : rien à faire maintenant
    for a in r.plan.iter().flat_map(|p| &p.actions).filter(|a| !a.decided()) {
        let st = if a.is_urgent() {
            Tile::Now
        } else if a.useful() {
            Tile::Todo
        } else {
            Tile::Upkeep
        };
        for t in &a.targets {
            let e = state.entry(t.id.as_str()).or_insert(Tile::Nothing);
            *e = (*e).max(st);
        }
    }
    let mut tiles: Vec<(Tile, atlas::Tile)> = r
        .summary
        .iter()
        .flat_map(|s| &s.targets)
        .map(|t| {
            let st = state.get(t.id.as_str()).copied().unwrap_or(Tile::Nothing);
            (st, atlas::Tile { fill: st.fill(), tip: format!("{}  ·  {}", t.display_name(), st.label()) })
        })
        .collect();
    tiles.sort_by_key(|(st, _)| std::cmp::Reverse(*st));
    let mut tiles: Vec<atlas::Tile> = tiles.into_iter().map(|(_, t)| t).collect();
    if tiles.is_empty() {
        tiles.push(atlas::Tile { fill: theme::STONE, tip: "Pas encore d'inventaire".into() });
    }
    atlas::Island { title: r.p.label().to_owned(), tiles }
}

/// La carte d'un projet : son état, ses chiffres, et le renommage
fn project_card(ui: &mut egui::Ui, r: &Project, renaming: bool, buffer: &mut Option<String>) -> Option<Act> {
    let p = &r.p;
    let mut act = None;
    let (resp, ()) = w::click_card(ui, ("project", &p.device_id), false, None, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.horizontal(|ui| {
            act = title_line(ui, r, renaming, buffer);
        });
        status_lines(ui, r);
        if !renaming {
            ui.add_space(theme::S1);
            ui.horizontal(|ui| {
                if w::button(ui, "Renommer", ButtonKind::Ghost).clicked() {
                    act = Some(Act::StartRename(p.device_id.clone(), p.label().to_owned()));
                }
            });
        }
    });
    if resp.clicked() && !renaming && act.is_none() {
        act = Some(Act::Open(p.device_id.clone()));
    }
    act
}

/// L'état de l'appareil, puis le nom (ou le champ qui le renomme)
fn title_line(ui: &mut egui::Ui, r: &Project, renaming: bool, buffer: &mut Option<String>) -> Option<Act> {
    let p = &r.p;
    w::dot(ui, r.need.color());
    if renaming {
        return rename_field(ui, &p.device_id, buffer);
    }
    ui.label(theme::T_BASE.strong().rich(p.label(), theme::TEXT));
    let label = match p.status {
        DeviceStatus::Approved => "",
        DeviceStatus::Pending => "en attente",
        DeviceStatus::Rejected => "refusé",
        DeviceStatus::Revoked => "révoqué",
    };
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.label(theme::T_XS.rich(label, theme::SUB));
    });
    None
}

/// Le champ de renommage : Entrée ou le bouton enregistrent, Échap annule
fn rename_field(ui: &mut egui::Ui, id: &str, buffer: &mut Option<String>) -> Option<Act> {
    let mut act = None;
    if let Some(b) = buffer.as_mut() {
        let r = w::text_field(ui, b, "Nom du projet", 190.0);
        r.request_focus();
        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            act = Some(Act::Rename(id.to_owned(), b.clone()));
        }
        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            act = Some(Act::CancelRename);
        }
    }
    if w::icon_button(ui, Icon::Check, "Enregistrer").clicked()
        && let Some(b) = buffer.as_ref()
    {
        act = Some(Act::Rename(id.to_owned(), b.clone()));
    }
    act
}

/// Ce que le projet demande, en une phrase ; puis, en petit, d'où vient l'information
fn status_lines(ui: &mut egui::Ui, r: &Project) {
    let ink = match r.need {
        Need::Urgent(_) => theme::ROSE,
        Need::Outdated(n) if n > 0 => theme::ROSE,
        Need::Nothing | Need::Unknown => theme::SUB2,
        Need::Unreachable | Need::PlanFailed | Need::Outdated(_) | Need::Silent(_) | Need::Todo(_) | Need::Pending => {
            theme::TEXT
        }
    };
    ui.add_space(theme::S1);
    ui.label(theme::F_MD.rich(r.need.sentence(), ink));
    let detail = match (&r.summary, &r.error) {
        (_, Some(e)) if matches!(r.need, Need::Unreachable | Need::PlanFailed) => e.clone(),
        // Un accès limité à un dossier ne voit ni machines ni analyses : ne pas dire « jamais analysé »
        (Some(s), _) if let Some(f) = s.limited_to() => {
            let t = s.targets.len();
            format!("dossier {f}, en lecture seule  ·  {t} {}", plural(t, "cible", "cibles"))
        }
        (Some(s), _) => {
            let scan = s.last_scan.as_ref().map_or_else(
                || "pas encore analysé".to_owned(),
                |ls| format!("analysé {}", time::ago(&ls.finished_at)),
            );
            let (m, t) = (s.nodes.len(), s.targets.len());
            format!("{m} {}  ·  {t} {}  ·  {scan}", plural(m, "machine", "machines"), plural(t, "cible", "cibles"))
        }
        _ if r.p.status == DeviceStatus::Pending => "Confirmez ce poste dans le dashboard du serveur.".to_owned(),
        _ => r.p.url.clone(),
    };
    ui.add(egui::Label::new(theme::T_XS.rich(detail, theme::SUB)).truncate());
}
