//! Ce que chaque vue met dans l'écran commun : ses lignes, la réponse à sa question, ses
//! bandeaux et le détail d'une ligne. Et ce qu'elle montre tant qu'elle n'a rien à montrer.

use std::time::SystemTime;

use argonis_client::model::{History, IntrusionReport, Plan, Summary};
use eframe::egui;

use super::data::{Resource, ServerData};
use super::need::plural;
use super::screen::{self, Out, Screen, TableState};
use super::{App, setup};
use crate::common::{intrusion, time};
use crate::table::Tone;
use crate::table::layout::Prefs;
use crate::ui::icons::Icon;
use crate::ui::states;
use crate::views::actions::{self, Actions};
use crate::views::intrusions::{self, Intrusions};
use crate::views::journal::{self, Clock, Journal};
use crate::views::machines::{self, Machines};
use crate::views::{Act, Detail, ViewId, findings, words};

const LIMITED_BODY: &str = "Cet appareil a été appairé pour lire un seul dossier : ses failles et son plan d'action. Ce qui nomme le reste de la flotte et toute modification demandent un accès complet.";

/// Ce qui empêche de montrer le tableau d'une vue
enum Missing<'a> {
    Loading,
    Failed(&'a str),
    Old,
    Limited(&'a str),
}

/// La donnée d'une vue, ou ce qui en tient lieu
fn ready<'a, T>(data: &'a ServerData, res: &'a Resource<T>) -> Result<&'a T, Missing<'a>> {
    if let Some(x) = &res.data {
        return Ok(x);
    }
    if res.unsupported() {
        return Err(Missing::Old);
    }
    let session = || data.error.as_deref().filter(|_| data.conn.is_none());
    res.error.as_deref().or_else(session).map_or(Err(Missing::Loading), |e| Err(Missing::Failed(e)))
}

/// L'écran sans données : squelette, erreur avec « Réessayer », ou ce qui manque et pourquoi
fn missing(
    ui: &mut egui::Ui,
    view: ViewId,
    what: &Missing<'_>,
    prefs: &std::collections::BTreeMap<String, Prefs>,
) -> bool {
    let (answer, tone, icon, title, hint, button) = match what {
        Missing::Loading => {
            screen::loading(ui, view, prefs);
            return false;
        }
        Missing::Failed(e) => (
            "Pas de réponse à donner pour l'instant".to_owned(),
            Tone::Warn,
            Icon::Warning,
            "La lecture a échoué".to_owned(),
            (*e).to_owned(),
            Some("Réessayer"),
        ),
        Missing::Old => (
            "Ce serveur ne sait pas le dire".to_owned(),
            Tone::Muted,
            Icon::Server,
            "Serveur Argonis trop ancien".to_owned(),
            "Mettez à jour le serveur pour voir cette vue.".to_owned(),
            Some("Réessayer"),
        ),
        Missing::Limited(folder) => (
            words::limited_sentence(folder),
            Tone::Muted,
            Icon::Lock,
            "Cette vue couvre toute la flotte".to_owned(),
            LIMITED_BODY.to_owned(),
            None,
        ),
    };
    let mut retry = false;
    egui::CentralPanel::default().frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(20, 14))).show(
        ui,
        |ui| {
            screen::heading(ui, view, &(answer, tone));
            let buttons: Vec<&str> = button.into_iter().collect();
            retry = states::empty(ui, icon, (&title, &hint), &buttons).is_some();
        },
    );
    retry
}

/// Ce qui est commun aux bandeaux de toutes les vues d'un serveur
fn common_banners(data: &ServerData, error: Option<&String>) -> Vec<(Tone, String)> {
    let mut out = Vec::new();
    if let Some(e) = data.unreachable.as_ref().or(error) {
        out.push((Tone::Warn, format!("Données affichées peut-être anciennes. {e}")));
    }
    if let Some(folder) = &data.limited {
        out.push((Tone::Muted, format!("{}.", words::limited_sentence(folder))));
    }
    out
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    if app.view == ViewId::Settings {
        setup::show(app, ui);
        return;
    }
    let Some(id) = super::pair::gate(app, ui) else { return };
    let view = app.view;
    let Some(data) = app.servers.get(&id) else { return };
    let table = app.tables.entry(view).or_insert_with(|| TableState::new(view));
    // Après un « Oublier », le serveur change sans passer par `select`
    table.follow_server(&id);
    let prefs = app.settings.tables.entry(view.schema().id.to_owned()).or_default();
    let now = ui.input(|i| i.time);
    let shown = match view {
        ViewId::Actions => actions_screen(ui, data, table, prefs, now),
        ViewId::Findings => findings_screen(ui, data, table, prefs, now),
        ViewId::Journal => journal_screen(ui, data, table, prefs, now),
        ViewId::Intrusions => intrusions_screen(ui, data, table, prefs, now),
        ViewId::Machines => machines_screen(ui, data, table, prefs, now),
        ViewId::Settings => return,
    };
    match shown {
        Ok(out) => app.after_screen(&id, out),
        Err(what) => {
            // Les squelettes gardent les préférences de colonnes
            if missing(ui, view, &what, &app.settings.tables) {
                app.retry(&id);
            }
        }
    }
}

/// Les premières données viennent d'arriver : la grille se révèle
const fn arrival(table: &mut TableState, fresh: bool, now: f64) {
    if fresh {
        table.arrive(now);
    }
}

const fn no_selection(_: &[usize]) -> Vec<Act> {
    Vec::new()
}

type Shown<'a> = Result<Out, Missing<'a>>;

// ---- À faire

fn actions_headline(plan: &Plan) -> (String, Tone) {
    let urgent = plan.urgent_count();
    let useful = plan.useful();
    if urgent > 0 {
        (format!("{urgent} {} à faire", plural(urgent, "geste urgent", "gestes urgents")), Tone::Danger)
    } else if useful > 0 {
        (format!("Rien d'urgent : {useful} {} à faire", plural(useful, "geste", "gestes")), Tone::Neutral)
    } else {
        ("Rien à faire qui vous concerne".to_owned(), Tone::Ok)
    }
}

fn plan_banners(data: &ServerData, plan: &Plan) -> Vec<(Tone, String)> {
    let mut out = common_banners(data, data.plan.error.as_ref());
    if let Some(b) = data.intrusion.data.as_ref().and_then(intrusion::breach) {
        out.push((Tone::Danger, format!("{} : voyez la vue Intrusions.", b.title)));
    }
    if let Some(s) = &data.summary.data {
        out.extend(silent(s));
    }
    out.extend(words::kernel_line(plan).map(|l| (Tone::High, l)));
    out.extend(words::unread_line(plan).map(|l| (Tone::Warn, l)));
    if plan.waiting > 0 {
        let n = plan.waiting as usize;
        let exploited = match plan.waiting_exploited {
            0 => String::new(),
            e => format!(", dont {e} exploitée{} en vrai", if e > 1 { "s" } else { "" }),
        };
        let line = format!("{n} {} un correctif{exploited}.", plural(n, "faille attend", "failles attendent"));
        out.push((Tone::Muted, line));
    }
    out.extend(words::never_line(plan).map(|l| (Tone::Muted, l)));
    out
}

fn silent(s: &Summary) -> impl Iterator<Item = (Tone, String)> {
    s.nodes.iter().filter(|n| n.silent && !n.revoked).map(|n| (Tone::Warn, words::silent_text(n)))
}

fn actions_screen<'a>(
    ui: &mut egui::Ui,
    data: &'a ServerData,
    table: &mut TableState,
    prefs: &mut Prefs,
    now: f64,
) -> Shown<'a> {
    let plan = ready(data, &data.plan)?;
    arrival(table, data.plan.fresh, now);
    let rows = Actions(plan);
    let detail = |row| actions::detail(plan, row).map(|d| read_only(d, data));
    let screen = Screen {
        view: ViewId::Actions,
        rows: &rows,
        version: data.plan.version,
        headline: actions_headline(plan),
        facets: Vec::new(),
        banners: plan_banners(data, plan),
        empty: ("Rien à faire".to_owned(), "Aucun geste : aucune faille corrigeable n'attend.".to_owned()),
        selection_acts: &no_selection,
        detail: &detail,
        sheet_loading: false,
    };
    Ok(screen::show(ui, &screen, table, prefs))
}

/// Un appareil limité à un dossier lit : les décisions ne lui sont pas proposées
fn read_only(mut d: Detail, data: &ServerData) -> Detail {
    if data.is_limited() {
        d.acts.retain(|a| {
            !matches!(
                a.intent,
                crate::views::Intent::Decide { .. }
                    | crate::views::Intent::Triage { .. }
                    | crate::views::Intent::Validate { .. }
            )
        });
    }
    d
}

// ---- Failles

fn findings_headline(data: &findings::Data) -> (String, Tone) {
    let shown = data.list.get(..data.dismissed_from).unwrap_or_default();
    let relevant = shown.iter().filter(|f| f.relevance.is_empty() || f.relevance == "relevant");
    let (total, urgent) = relevant.fold((0_usize, 0_usize), |(t, u), f| (t + 1, u + usize::from(f.priority >= 70)));
    let noise = shown.len() - total;
    let tail = match noise {
        0 => String::new(),
        n => format!(" · {n} {} comme bruit", plural(n, "masquée", "masquées")),
    };
    if total == 0 {
        (format!("Aucune faille pertinente{tail}"), Tone::Ok)
    } else {
        let head = format!("{total} {}", plural(total, "faille pertinente", "failles pertinentes"));
        if urgent > 0 {
            (format!("{head}, dont {urgent} {}{tail}", plural(urgent, "urgente", "urgentes")), Tone::Danger)
        } else {
            (format!("{head}, aucune urgente{tail}"), Tone::Neutral)
        }
    }
}

fn findings_screen<'a>(
    ui: &mut egui::Ui,
    data: &'a ServerData,
    table: &mut TableState,
    prefs: &mut Prefs,
    now: f64,
) -> Shown<'a> {
    let list = ready(data, &data.findings)?;
    arrival(table, data.findings.fresh, now);
    let mut banners = common_banners(data, data.findings.error.as_ref());
    if list.truncated {
        let line = format!("Le serveur en a davantage : seules les {} premières sont chargées.", list.list.len());
        banners.push((Tone::Warn, line));
    }
    let sheet_of = |row: usize| list.list.get(row).and_then(|f| data.sheets.get(&f.vuln_id));
    let detail = |row| findings::detail(list, row, sheet_of(row)).map(|d| read_only(d, data));
    let loading = data.sheet_pending.is_some();
    let screen = Screen {
        view: ViewId::Findings,
        rows: list,
        version: data.findings.version,
        headline: findings_headline(list),
        facets: Vec::new(),
        banners,
        empty: ("Aucune faille".to_owned(), "La dernière analyse n'a rien trouvé à signaler.".to_owned()),
        selection_acts: &no_selection,
        detail: &detail,
        sheet_loading: loading,
    };
    Ok(screen::show(ui, &screen, table, prefs))
}

// ---- Journal

fn journal_headline(h: &History) -> (String, Tone) {
    let (resolved, new) = (h.week.resolved, h.week.new);
    let text = format!(
        "Cette semaine : {resolved} {} et {new} {}",
        plural(resolved as usize, "traitée", "traitées"),
        plural(new as usize, "apparue", "apparues"),
    );
    (text, if resolved >= new { Tone::Neutral } else { Tone::High })
}

fn journal_screen<'a>(
    ui: &mut egui::Ui,
    data: &'a ServerData,
    table: &mut TableState,
    prefs: &mut Prefs,
    now: f64,
) -> Shown<'a> {
    if let Some(folder) = &data.limited {
        return Err(Missing::Limited(folder));
    }
    let history = ready(data, &data.history)?;
    arrival(table, data.history.fresh, now);
    let journal = Journal { history, clock: Clock::new(history.utc_offset_minutes, time::now_secs()) };
    let mut banners = common_banners(data, data.history.error.as_ref());
    if history.more {
        let line =
            format!("Journal coupé : seuls les {} événements les plus récents sont chargés.", history.events.len());
        banners.push((Tone::Muted, line));
    }
    let detail = |row| journal::detail(&journal, row);
    let screen = Screen {
        view: ViewId::Journal,
        rows: &journal,
        version: data.history.version,
        headline: journal_headline(history),
        facets: Vec::new(),
        banners,
        empty: ("Rien à raconter".to_owned(), "Le journal commence à la première analyse suivie.".to_owned()),
        selection_acts: &no_selection,
        detail: &detail,
        sheet_loading: false,
    };
    Ok(screen::show(ui, &screen, table, prefs))
}

// ---- Intrusions

fn intrusion_headline(r: &IntrusionReport) -> (String, Tone) {
    let now = SystemTime::now();
    let open = r.signals.iter().filter(|g| !g.closed).count();
    let unverified = r.nodes.iter().filter(|n| intrusion::unverified(n, now).is_some()).count();
    match (open, unverified) {
        (0, 0) if r.nodes.is_empty() => ("Pas encore de contrôle".to_owned(), Tone::Muted),
        (0, 0) => ("Rien d'anormal".to_owned(), Tone::Ok),
        (0, u) => (format!("{u} {} à vérifier", plural(u, "machine", "machines")), Tone::Warn),
        (n, 0) => (format!("{n} {} à examiner", plural(n, "signal", "signaux")), Tone::Danger),
        (n, u) => (
            format!(
                "{n} {} à examiner, {u} {} à vérifier",
                plural(n, "signal", "signaux"),
                plural(u, "machine", "machines")
            ),
            Tone::Danger,
        ),
    }
}

fn intrusions_screen<'a>(
    ui: &mut egui::Ui,
    data: &'a ServerData,
    table: &mut TableState,
    prefs: &mut Prefs,
    now: f64,
) -> Shown<'a> {
    if let Some(folder) = &data.limited {
        return Err(Missing::Limited(folder));
    }
    let report = ready(data, &data.intrusion)?;
    arrival(table, data.intrusion.fresh, now);
    let rows = Intrusions::new(report);
    let mut banners = common_banners(data, data.intrusion.error.as_ref());
    let clock = SystemTime::now();
    for n in &report.nodes {
        if let Some(why) = intrusion::unverified(n, clock) {
            banners.push((Tone::Warn, format!("{} n'est pas vérifiée : {why}.", n.node)));
        }
    }
    let detail = |row| intrusions::detail(&rows, row);
    table.follow_basis(intrusions::basis(report));
    let selection = |selected: &[usize]| intrusions::selection_acts(&rows, selected);
    let screen = Screen {
        view: ViewId::Intrusions,
        rows: &rows,
        version: data.intrusion.version,
        headline: intrusion_headline(report),
        facets: intrusions::facets(report),
        banners,
        empty: (
            "Rien à signaler".to_owned(),
            "Le collecteur contrôle les machines une fois par jour : aucun signal ni élément à relire.".to_owned(),
        ),
        selection_acts: &selection,
        detail: &detail,
        sheet_loading: data.intrusion.busy(),
    };
    Ok(screen::show(ui, &screen, table, prefs))
}

// ---- Machines

fn machines_headline(s: &Summary) -> (String, Tone) {
    let targets = s.targets.len();
    let nodes = s.nodes.iter().filter(|n| !n.revoked).count();
    let silent = s.nodes.iter().filter(|n| n.silent && !n.revoked).count();
    let head = format!(
        "{targets} {} sur {nodes} {}",
        plural(targets, "cible", "cibles"),
        plural(nodes, "machine", "machines")
    );
    if silent > 0 {
        (format!("{head}, dont {silent} {}", plural(silent, "muette", "muettes")), Tone::High)
    } else {
        (format!("{head}, toutes les machines répondent"), Tone::Ok)
    }
}

fn machines_screen<'a>(
    ui: &mut egui::Ui,
    data: &'a ServerData,
    table: &mut TableState,
    prefs: &mut Prefs,
    now: f64,
) -> Shown<'a> {
    let summary = ready(data, &data.summary)?;
    arrival(table, data.summary.fresh, now);
    let rows = Machines(summary);
    let mut banners = common_banners(data, data.summary.error.as_ref());
    banners.extend(silent(summary));
    match &summary.last_scan {
        Some(scan) if scan.status == "error" => {
            let line = format!("La dernière analyse a échoué {} : {}", time::ago(&scan.finished_at), scan.message);
            banners.push((Tone::Warn, line));
        }
        Some(scan) => banners.push((Tone::Muted, format!("Dernière analyse {}.", time::ago(&scan.finished_at)))),
        None => {}
    }
    let detail = |row| machines::detail(summary, row);
    let screen = Screen {
        view: ViewId::Machines,
        rows: &rows,
        version: data.summary.version,
        headline: machines_headline(summary),
        facets: machines::facets(summary),
        banners,
        empty: ("Aucune cible".to_owned(), "Le collecteur n'a encore rien inventorié.".to_owned()),
        selection_acts: &no_selection,
        detail: &detail,
        sheet_loading: false,
    };
    Ok(screen::show(ui, &screen, table, prefs))
}
