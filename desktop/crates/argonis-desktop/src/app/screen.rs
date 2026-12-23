//! L'écran d'un tableau, le même pour chaque vue : la question, la réponse en une phrase, les
//! tuiles, la barre de filtres, la grille, le panneau de la ligne ouverte et le bouton flottant.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use eframe::egui::{self, Vec2};

use crate::common::{text, time};
use crate::table::layout::{Prefs, Preset};
use crate::table::query::{Haystack, Query, project};
use crate::table::{Cell, Rows, Schema, Tone};
use crate::ui::arm::Armed;
use crate::ui::fab::{self, FabState};
use crate::ui::filterbar::{self, Bar, Tab};
use crate::ui::grid::{self, Grid, GridState};
use crate::ui::icons::Icon;
use crate::ui::sheet::{self, SheetState};
use crate::ui::{cell, facets, states, theme};
use crate::views::{Act, Detail, Facet, Intent, ViewId};

const SHEET_W: f32 = 420.0;
/// Au-dessous, le panneau prend toute la largeur
const SPLIT_FROM: f32 = 900.0;

/// L'état d'un tableau, gardé d'une image à l'autre
pub struct TableState {
    pub grid: GridState,
    pub query: Query,
    /// Les lignes montrées, dans l'ordre
    order: Vec<u32>,
    hay: Haystack,
    /// Le nombre de lignes de chaque preset
    counts: Vec<usize>,
    /// Ce pour quoi `order` vaut : version des données et question posée
    cached: Option<(u64, Query)>,
    counted: Option<u64>,
    sheet: SheetState,
    fab: FabState,
    armed: Armed,
    /// Le serveur auquel appartiennent la sélection et la ligne ouverte
    server: String,
    /// L'empreinte de la liste sur laquelle porte la sélection
    basis: u64,
    /// Heure d'arrivée des premières données
    since: f64,
    /// (captures) le rang affiché de la ligne à ouvrir
    pub open_nth: Option<usize>,
}

impl TableState {
    /// La vue s'ouvre sur son premier preset
    pub fn new(view: ViewId) -> Self {
        let first = view.presets().into_iter().next();
        let query =
            first.map_or_else(Query::default, |p| Query { filter: p.filter, search: String::new(), sort: p.sort });
        Self {
            grid: GridState::default(),
            query,
            order: Vec::new(),
            hay: Haystack::default(),
            counts: Vec::new(),
            cached: None,
            counted: None,
            sheet: SheetState::default(),
            fab: FabState::default(),
            armed: Armed::default(),
            server: String::new(),
            basis: 0,
            since: f64::NEG_INFINITY,
            open_nth: None,
        }
    }

    /// Pose ce filtre et ce tri, comme un preset
    pub fn apply(&mut self, preset: Preset) {
        self.query = Query { filter: preset.filter, search: String::new(), sort: preset.sort };
        self.grid.selected.clear();
        self.grid.open = None;
    }

    /// (captures) montre le menu du bouton flottant
    /// Un autre serveur : la sélection, la ligne ouverte, la raison saisie et le geste armé
    /// appartenaient au précédent
    pub fn follow_server(&mut self, id: &str) {
        if !self.server.is_empty() && self.server != id {
            self.drop_selection();
            self.grid.open = None;
            self.grid.cursor = None;
            self.sheet = SheetState::default();
        }
        id.clone_into(&mut self.server);
    }

    /// La liste à valider a changé depuis que la sélection a été faite : elle ne vaut plus
    pub fn follow_basis(&mut self, basis: u64) {
        if self.basis != basis {
            self.drop_selection();
            self.basis = basis;
        }
    }

    fn drop_selection(&mut self) {
        self.grid.selected.clear();
        self.fab = FabState::default();
        self.armed = Armed::default();
    }

    pub const fn show_actions(&mut self) {
        self.fab.force_open();
    }

    /// Les données viennent d'arriver
    pub const fn arrive(&mut self, now: f64) {
        self.since = now;
    }

    /// La liste, les comptes et la recherche repartent des données
    fn update(&mut self, rows: &dyn Rows, schema: &Schema, version: u64, presets: &[Preset]) {
        let stale = self.cached.as_ref().is_none_or(|(v, q)| *v != version || *q != self.query);
        let now = time::now_secs();
        if self.cached.as_ref().is_some_and(|(v, _)| *v != version) {
            self.hay.clear();
        }
        if stale {
            self.order = project(rows, schema, &self.query, &mut self.hay, now);
            self.cached = Some((version, self.query.clone()));
        }
        if self.counted != Some(version) || self.counts.len() != presets.len() {
            self.counts = presets
                .iter()
                .map(|p| {
                    let q = Query { filter: p.filter.clone(), search: String::new(), sort: Vec::new() };
                    project(rows, schema, &q, &mut self.hay, now).len()
                })
                .collect();
            self.counted = Some(version);
        }
    }
}

/// Ce qu'une vue donne à montrer
pub struct Screen<'a> {
    pub view: ViewId,
    pub rows: &'a dyn Rows,
    /// Change quand les données changent
    pub version: u64,
    /// La réponse à la question de la vue
    pub headline: (String, Tone),
    pub facets: Vec<Facet>,
    pub banners: Vec<(Tone, String)>,
    /// Ce qu'on dit quand il n'y a aucune ligne : (titre, explication)
    pub empty: (String, String),
    pub selection_acts: &'a dyn Fn(&[usize]) -> Vec<Act>,
    pub detail: &'a dyn Fn(usize) -> Option<Detail>,
    /// La fiche de la ligne ouverte arrive
    pub sheet_loading: bool,
}

#[derive(Default)]
pub struct Out {
    /// Ce qu'on a demandé, avec la raison saisie
    pub intents: Vec<(Intent, String)>,
    /// Le rang de la ligne ouverte
    pub open_row: Option<usize>,
    pub prefs_changed: bool,
}

/// La question de la vue, et sa réponse
pub fn heading(ui: &mut egui::Ui, view: ViewId, (answer, tone): &(String, Tone)) {
    ui.label(theme::T_XS.rich(view.question(), theme::SUB));
    let ink = if *tone == Tone::Neutral { theme::TEXT } else { cell::color(*tone) };
    ui.add(egui::Label::new(theme::F_MD.rich(text::line(answer), ink)).truncate());
}

/// Ce qui alerte, en bandeaux ; ce qui informe, en une ligne discrète : le tableau reste haut
fn notices(ui: &mut egui::Ui, banners: &[(Tone, String)]) {
    let quiet: Vec<&str> = banners.iter().filter(|(t, _)| *t == Tone::Muted).map(|(_, m)| m.as_str()).collect();
    if !quiet.is_empty() {
        let line = theme::T_XS.rich(text::clean(&quiet.join("  ")), theme::SUB);
        ui.add(egui::Label::new(line).wrap());
    }
    ui.spacing_mut().item_spacing.y = theme::S1;
    for (tone, message) in banners.iter().filter(|(t, _)| *t != Tone::Muted) {
        states::banner(ui, *tone, message, None);
    }
}

fn presets_of(view: ViewId, prefs: &Prefs) -> (Vec<Preset>, usize) {
    let mut presets = view.presets();
    let provided = presets.len();
    presets.extend(prefs.presets.iter().cloned());
    (presets, provided)
}

pub fn show(ui: &mut egui::Ui, screen: &Screen<'_>, t: &mut TableState, prefs: &mut Prefs) -> Out {
    let mut out = Out::default();
    let schema = screen.view.schema();
    let (presets, provided) = presets_of(screen.view, prefs);
    t.update(screen.rows, schema, screen.version, &presets);
    if let Some(&row) = t.open_nth.and_then(|n| t.order.get(n)) {
        t.grid.open = Some(screen.rows.key(row as usize));
        t.open_nth = None;
    }
    let row_of = |key: u64| (0..screen.rows.len()).find(|&r| screen.rows.key(r) == key);
    let open = t.grid.open.and_then(row_of);
    let detail = open.and_then(|r| (screen.detail)(r));
    if detail.is_none() {
        t.grid.open = None;
    }
    out.open_row = open;
    let narrow = ui.available_width() < SPLIT_FROM;
    if let Some(d) = &detail {
        t.sheet.follow(t.grid.open.unwrap_or_default());
        let panel = egui::Panel::right("sheet").resizable(false).show_separator_line(false).frame(egui::Frame::new());
        let width = if narrow { ui.available_width() } else { SHEET_W };
        panel.exact_size(width).show(ui, |ui| match sheet::show(ui, d, &mut t.sheet, screen.sheet_loading) {
            Some(sheet::Outcome::Close) => t.grid.open = None,
            Some(sheet::Outcome::Run(intent, note)) => out.intents.push((intent, note)),
            None => {}
        });
        if narrow {
            return out;
        }
    }
    egui::CentralPanel::default().frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(20, 14))).show(
        ui,
        |ui| {
            // Le coin du tableau, pris avant qu'un contenu trop large n'élargisse la zone
            let corner = ui.max_rect().right_bottom() - Vec2::splat(4.0);
            body(ui, screen, t, (prefs, &presets, provided), &mut out);
            floating(ui, screen, t, (corner, &mut out));
        },
    );
    out
}

fn body(
    ui: &mut egui::Ui,
    screen: &Screen<'_>,
    t: &mut TableState,
    (prefs, presets, provided): (&mut Prefs, &[Preset], usize),
    out: &mut Out,
) {
    heading(ui, screen.view, &screen.headline);
    notices(ui, &screen.banners);
    ui.add_space(theme::S3);
    if screen.rows.len() == 0 {
        let (title, hint) = &screen.empty;
        if states::empty(ui, screen.view.icon(), (title, hint), &["Actualiser"]).is_some() {
            out.intents.push((Intent::Refresh, String::new()));
        }
        return;
    }
    tiles(ui, screen, t, out);
    filters(ui, screen, t, (prefs, presets, provided), out);
    ui.add_space(theme::S3);
    if t.order.is_empty() {
        no_match(ui, screen, t, presets);
        return;
    }
    let area = ui.available_rect_before_wrap();
    let grid = Grid { schema: screen.view.schema(), rows: screen.rows, order: &t.order };
    let done = grid.show(ui, &mut t.grid, prefs, &mut t.query);
    states::reveal(ui, area, t.since);
    out.prefs_changed |= done.layout_changed;
    // La liste et le panneau se recalculent à l'image suivante
    if done.query_changed || done.open.is_some() {
        ui.ctx().request_repaint();
    }
    if let Some(row) = done.switch
        && let Some(detail) = (screen.detail)(row)
        && let Some(act) = detail.acts.into_iter().next()
    {
        out.intents.push((act.intent, String::new()));
    }
}

fn tiles(ui: &mut egui::Ui, screen: &Screen<'_>, t: &mut TableState, out: &mut Out) {
    if screen.facets.is_empty() {
        return;
    }
    let tiles = unread_first(screen, t);
    let on = |rule: &crate::table::filter::Rule| {
        t.query.filter.nodes.contains(&crate::table::filter::Node::Rule(rule.clone()))
    };
    let click = facets::show(ui, &tiles, &on, &mut t.armed);
    match click {
        Some(facets::Click::Toggle(rule)) => {
            let node = crate::table::filter::Node::Rule(rule.clone());
            if let Some(at) = t.query.filter.nodes.iter().position(|n| *n == node) {
                t.query.filter.nodes.remove(at);
            } else {
                // Une seule tuile à la fois : la précédente du même champ laisse la place
                t.query
                    .filter
                    .nodes
                    .retain(|n| !matches!(n, crate::table::filter::Node::Rule(r) if r.field == rule.field));
                t.query.filter.and(rule);
            }
        }
        Some(facets::Click::Run(intent)) => out.intents.push((intent, String::new())),
        None => {}
    }
    ui.add_space(theme::S3);
}

/// Une tuile ne valide que ce qui est affiché : sinon son bouton montre d'abord les éléments
fn unread_first<'a>(screen: &'a Screen<'_>, t: &TableState) -> Cow<'a, [Facet]> {
    let unseen = |f: &Facet| {
        f.review.as_ref().is_some_and(|(keys, _)| {
            let shown: HashSet<u64> = t.order.iter().map(|&r| screen.rows.key(r as usize)).collect();
            !keys.iter().all(|k| shown.contains(k))
        })
    };
    if !screen.facets.iter().any(unseen) {
        return Cow::Borrowed(&screen.facets);
    }
    let mut facets = screen.facets.clone();
    for f in &mut facets {
        if unseen(f)
            && let Some((keys, preset)) = &f.review
        {
            let act =
                Act::new(format!("Relire les {} d'abord", keys.len()), Icon::Findings, Intent::Review(preset.clone()));
            f.act = Some(act.then("Affiche les éléments ; la validation se propose ensuite."));
        }
    }
    Cow::Owned(facets)
}

fn filters(
    ui: &mut egui::Ui,
    screen: &Screen<'_>,
    t: &mut TableState,
    (prefs, presets, provided): (&mut Prefs, &[Preset], usize),
    out: &mut Out,
) {
    let tabs: Vec<Tab> = presets
        .iter()
        .zip(&t.counts)
        .enumerate()
        .map(|(i, (p, &count))| Tab { name: p.name.clone(), count, own: i >= provided })
        .collect();
    let active = presets.iter().position(|p| filterbar::matches_preset(&t.query, p));
    let bar = Bar { schema: screen.view.schema(), tabs: &tabs, active, shown: (t.order.len(), screen.rows.len()) };
    let done = bar.show(ui, &mut t.query, prefs);
    out.prefs_changed |= done.layout_changed;
    if let Some(p) = done.preset.and_then(|i| presets.get(i)) {
        t.apply(p.clone());
    }
    if let Some(name) = done.save {
        prefs.presets.retain(|p| p.name != name);
        prefs.presets.push(Preset::new(&name, t.query.filter.clone(), t.query.sort.clone()));
        t.counted = None;
        out.prefs_changed = true;
    }
    if let Some(i) = done.delete.and_then(|i| i.checked_sub(provided))
        && i < prefs.presets.len()
    {
        prefs.presets.remove(i);
        t.counted = None;
        out.prefs_changed = true;
    }
}

/// Des lignes existent, aucune ne passe le filtre : un preset vide le dit à sa façon
fn no_match(ui: &mut egui::Ui, screen: &Screen<'_>, t: &mut TableState, presets: &[Preset]) {
    let preset = presets.iter().position(|p| filterbar::matches_preset(&t.query, p));
    let total = screen.rows.len();
    let (title, hint) = preset.and_then(|i| presets.get(i)).map_or_else(
        || ("Rien ne correspond au filtre".to_owned(), format!("Aucune des {total} lignes ne passe le filtre.")),
        |p| (format!("Rien dans « {} »", p.name), format!("Il y a {total} lignes en tout, rangées ailleurs.")),
    );
    if states::empty(ui, Icon::Search, (&title, &hint), &["Tout voir"]).is_some() {
        match presets.iter().find(|p| p.filter.is_empty()) {
            Some(all) => t.apply(all.clone()),
            None => t.apply(Preset::new("", crate::table::filter::Group::default(), Vec::new())),
        }
    }
}

/// Les lignes cochées, affichées d'abord, et combien le filtre en masque
fn chosen(screen: &Screen<'_>, t: &TableState) -> (Vec<usize>, usize) {
    if t.grid.selected.is_empty() {
        return (Vec::new(), 0);
    }
    let picked = |r: &usize| t.grid.selected.contains(&screen.rows.key(*r));
    let mut all: Vec<usize> = t.order.iter().map(|&r| r as usize).filter(picked).collect();
    let shown = all.len();
    let rest: Vec<usize> = (0..screen.rows.len()).filter(|r| picked(r) && !all.contains(r)).collect();
    all.extend(rest);
    let hidden = all.len() - shown;
    (all, hidden)
}

/// Le bouton flottant : actualiser, et ce qu'on peut faire de la sélection
fn floating(ui: &egui::Ui, screen: &Screen<'_>, t: &mut TableState, (corner, out): (egui::Pos2, &mut Out)) {
    let mut acts = Vec::new();
    let (selected, hidden) = chosen(screen, t);
    if !selected.is_empty() {
        acts.extend((screen.selection_acts)(&selected));
        let n = selected.len();
        let lines = copy_rows(screen, &selected);
        acts.push(
            Act::new(format!("Copier {n} lignes"), Icon::Command, Intent::Copy(lines))
                .then("Copie les colonnes montrées, séparées par des tabulations"),
        );
        // Un filtre masque sans décocher : le bouton le dit, pour que rien ne parte à l'insu
        if hidden > 0 {
            for act in &mut acts {
                act.label = format!("{} (dont {hidden} hors filtre)", act.label);
            }
        }
    }
    acts.push(Act::new("Actualiser", Icon::Refresh, Intent::Refresh).then("Relit le serveur  (F5)"));
    if let Some(intent) = fab::show(ui.ctx(), corner, &acts, &mut t.fab) {
        out.intents.push((intent, String::new()));
    }
}

/// Les lignes choisies, en texte à coller dans un tableur
fn copy_rows(screen: &Screen<'_>, rows: &[usize]) -> String {
    let schema = screen.view.schema();
    let line = |row: usize| {
        schema.columns.iter().map(|c| cell_text(&screen.rows.cell(row, c.field))).collect::<Vec<_>>().join("\t")
    };
    let head = schema.columns.iter().filter_map(|c| schema.fields.get(c.field)).map(|f| f.label).collect::<Vec<_>>();
    let mut out = head.join("\t");
    for &row in rows {
        out.push('\n');
        out.push_str(&line(row));
    }
    out
}

fn cell_text(cell: &Cell<'_>) -> String {
    let s = match cell {
        Cell::Empty => String::new(),
        Cell::Text(a, _) | Cell::Mono(a, _) | Cell::Badge(a, _) | Cell::Dot(a, _) => a.to_string(),
        Cell::Lines(a, b, _) => format!("{a} — {b}"),
        Cell::Score(n, _) => n.to_string(),
        Cell::Marks(m) => m.iter().map(|(l, _)| *l).collect::<Vec<_>>().join(" "),
        Cell::Switch(on) => (if *on { "oui" } else { "non" }).to_owned(),
    };
    let s = text::line(&s).into_owned();
    // Une cellule qu'un tableur lirait comme une formule est écrite comme du texte
    if s.starts_with(['=', '+', '-', '@', '"']) { format!("'{s}") } else { s }
}

/// L'écran d'une vue dont les données arrivent : la question, puis le squelette de son tableau
pub fn loading(ui: &mut egui::Ui, view: ViewId, tables: &BTreeMap<String, Prefs>) {
    egui::CentralPanel::default().frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(20, 14))).show(
        ui,
        |ui| {
            heading(ui, view, &("Lecture en cours…".to_owned(), Tone::Muted));
            ui.add_space(theme::S3);
            // La barre de filtres garde sa place : deux rangées de la même hauteur
            ui.allocate_space(Vec2::new(ui.available_width(), 30.0 + theme::S2 + 32.0));
            ui.add_space(theme::S3);
            let prefs = tables.get(view.schema().id).cloned().unwrap_or_default();
            grid::skeleton(ui, view.schema(), &prefs);
        },
    );
}
