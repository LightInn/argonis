//! Les contrôles d'intrusion : l'état de chaque machine (dernier passage, référence à valider,
//! contrôles impossibles) et les signaux, du plus grave au moins grave. Une machine n'est dite
//! propre que si son dernier passage est complet, récent et sans contrôle impossible. Valider une
//! référence est un geste d'humain : la liste de ce qu'elle contient est sous les yeux.

use crate::common::num;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::time::SystemTime;

use argonis_client::Selection;
use argonis_client::model::{IntrusionEntry, IntrusionLot, IntrusionNode, IntrusionReport, IntrusionSignal};
use eframe::egui;

use super::server;
use crate::app::App;
use crate::common::{intrusion, time};
use crate::ui::icons::Icon;
use crate::ui::theme;
use crate::ui::widgets::{self as w, ButtonKind};

enum Act {
    Triage(i64, &'static str, String),
    Validate(String, String),
    ValidateLot(String, IntrusionLot),
    /// Une sélection dans la liste relue (v0.20) : machine, `pending_digest`, sélection
    ValidateSelection(String, String, Selection),
    Refresh,
}

fn severity_color(s: &str) -> egui::Color32 {
    match s {
        "critique" => theme::ROSE,
        "haute" => theme::ORANGE,
        "moyenne" => theme::GOLD,
        _ => theme::SAGE,
    }
}

fn severity_label(s: &str) -> &'static str {
    match s {
        "critique" => "Critique",
        "haute" => "Haute",
        "moyenne" => "Moyenne",
        _ => "Basse",
    }
}

fn rank(s: &str) -> u8 {
    match s {
        "critique" => 0,
        "haute" => 1,
        "moyenne" => 2,
        _ => 3,
    }
}

fn change_label(c: &str) -> &'static str {
    match c {
        "rule" => "Règle absolue",
        "added" => "Ajouté",
        "modified" => "Modifié",
        "removed" => "Retiré",
        _ => "Écart",
    }
}

fn status_label(s: &str) -> &'static str {
    match s {
        "in_progress" => "En cours",
        "accepted" => "Risque accepté",
        "false_positive" => "Faux positif",
        _ => "À traiter",
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let Some(id) = server::gate(app, ui) else { return };
    let (report, unsupported, busy, error) = {
        let v = app.view(&id);
        (v.intrusion.clone(), v.intrusion_unsupported, v.intrusion_busy || v.loading > 0, v.error.clone())
    };
    if let Some(folder) = app.view(&id).limited.clone() {
        server::limited_page(
            ui,
            "Intrusions",
            &folder,
            "Les contrôles d'intrusion couvrent les machines de toute la flotte",
        );
        return;
    }
    if report.is_none() && !unsupported && !busy {
        app.refresh_intrusion(&id);
    }
    let mut act: Option<Act> = None;
    w::page(ui, |ui| {
        let (title, sub) = report.as_ref().map_or_else(|| ("Intrusions".to_owned(), String::new()), heading);
        w::page_header(ui, "Intrusions", &title, &sub, |ui| {
            if w::button_ex(ui, Some(Icon::Refresh), "Actualiser", ButtonKind::Secondary, !busy).clicked() {
                act = Some(Act::Refresh);
            }
        });
        if unsupported {
            w::empty_state(
                ui,
                Icon::Shield,
                "Ce serveur n'a pas les contrôles d'intrusion",
                "Mettez le serveur Argonis à jour (Réglages → Mises à jour du serveur) pour les activer.",
            );
            return;
        }
        let Some(report) = &report else {
            match error {
                Some(e) => {
                    if w::error_banner(ui, &e, Some("Réessayer")) {
                        act = Some(Act::Refresh);
                    }
                }
                None => w::skeleton_card(ui, 3),
            }
            return;
        };
        body(ui, report, &mut act);
    });
    match act {
        Some(Act::Refresh) => app.refresh_intrusion(&id),
        Some(Act::Triage(sid, status, note)) => app.intrusion_triage(&id, sid, status, &note),
        Some(Act::Validate(node, digest)) => app.intrusion_validate(&id, &node, &digest),
        Some(Act::ValidateLot(node, lot)) => app.intrusion_validate_lot(&id, &node, lot),
        Some(Act::ValidateSelection(node, digest, sel)) => app.intrusion_validate_selection(&id, &node, &digest, sel),
        None => {}
    }
}

/// Le titre (ce qu'il y a à examiner) et le sous-titre (ce qui a été contrôlé)
fn heading(r: &IntrusionReport) -> (String, String) {
    let now = SystemTime::now();
    let open = r.signals.iter().filter(|g| !g.closed).count();
    let unverified = r.nodes.iter().filter(|n| intrusion::unverified(n, now).is_some()).count();
    let title = match (open, unverified) {
        (0, 0) if r.nodes.is_empty() => "Pas encore de contrôle".to_owned(),
        (0, 0) => "Rien d'anormal".to_owned(),
        (0, u) => format!("{u} {} à vérifier", if u > 1 { "machines" } else { "machine" }),
        (n, _) => format!("{n} {} à examiner", if n > 1 { "signaux" } else { "signal" }),
    };
    let m = r.nodes.len();
    let mut sub =
        format!("{m} {}", if m > 1 { "machines contrôlées chaque jour" } else { "machine contrôlée chaque jour" });
    if open > 0 && unverified > 0 {
        let _ = write!(sub, ", dont {unverified} non {}", if unverified > 1 { "vérifiées" } else { "vérifiée" });
    }
    // Ce qui attend la relecture : surveillée en partie (v0.17), ou référence encore à valider
    let waiting = r.nodes.iter().filter(|n| !n.validated && n.baseline);
    let (monitored, pending): (Vec<&IntrusionNode>, Vec<&IntrusionNode>) = waiting.partition(|n| n.monitored);
    if !monitored.is_empty() {
        let m = monitored.len();
        let _ = write!(sub, " · {m} {}, reste à relire", if m > 1 { "surveillées" } else { "surveillée" });
    }
    if !pending.is_empty() {
        let p = pending.len();
        let _ = write!(sub, " · {p} {} à valider", if p > 1 { "références" } else { "référence" });
    }
    (title, sub)
}

fn body(ui: &mut egui::Ui, report: &IntrusionReport, act: &mut Option<Act>) {
    let now = SystemTime::now();
    // Ce qu'il y a à examiner d'abord : les signaux, puis les machines
    let mut signals: Vec<&IntrusionSignal> = report.signals.iter().filter(|g| !g.closed).collect();
    signals.sort_by_key(|g| (rank(&g.severity), g.id));
    if !signals.is_empty() {
        w::section_title(ui, "Signaux", "");
        ui.add_space(theme::S2);
        for g in signals {
            signal_card(ui, g, act);
            ui.add_space(theme::S2);
        }
        ui.add_space(theme::S3);
    }
    w::section_title(ui, "Machines", "");
    ui.add_space(theme::S2);
    if report.nodes.is_empty() {
        w::empty_state(ui, Icon::Shield, "Aucun passage", "Le collecteur contrôle les machines une fois par jour.");
    }
    // Les machines qui demandent quelque chose en carte, les autres en une ligne ; une machine
    // qui a un signal ouvert n'est jamais dite propre
    let open = |n: &IntrusionNode| report.signals.iter().filter(|g| !g.closed && g.node == n.node).count();
    let (calm, busy): (Vec<&IntrusionNode>, Vec<&IntrusionNode>) =
        report.nodes.iter().partition(|n| n.validated && intrusion::unverified(n, now).is_none() && open(n) == 0);
    for n in busy {
        node_card(ui, n, open(n), now, act);
        ui.add_space(theme::S2);
    }
    for n in calm {
        calm_line(ui, n);
    }
}

/// Une machine propre au dernier passage : une ligne, le détail du passage au survol
fn calm_line(ui: &mut egui::Ui, n: &IntrusionNode) {
    let r = ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = theme::S2;
        w::dot(ui, theme::SAGE);
        ui.label(theme::T_SM.rich(&n.node, theme::TEXT));
        let when = n.last_run.as_ref().map_or_else(String::new, |r| format!(", {}", time::ago(&r.at)));
        ui.label(theme::T_SM.rich(format!("propre au dernier passage{when}"), theme::SUB));
        if let Some(t) = unavailable_text(n) {
            ui.label(theme::T_SM.rich(format!("·  {t}"), theme::SUB)).on_hover_text(why_unavailable(n));
        }
    });
    if let Some(run) = &n.last_run {
        r.response.on_hover_text(run_text(run));
    }
}

/// Le détail d'un passage : durée, fichiers, octets, CPU
fn why_unavailable(n: &IntrusionNode) -> String {
    n.unavailable.iter().map(|(c, why)| format!("{c} : {why}")).collect::<Vec<_>>().join("\n")
}

fn run_text(r: &argonis_client::model::IntrusionRun) -> String {
    format!(
        "Dernier passage {} · {:.0} s · {} fichiers · {} Mo lus · {:.1} s de CPU",
        time::ago(&r.at),
        num::f64_of_u64(r.duration_ms) / 1000.0,
        r.files,
        r.bytes >> 20,
        num::f64_of_u64(r.cpu_ms) / 1000.0
    )
}

fn node_card(ui: &mut egui::Ui, n: &IntrusionNode, open: usize, now: SystemTime, act: &mut Option<Act>) {
    let unverified = intrusion::unverified(n, now);
    w::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(theme::T_BASE.rich(&n.node, theme::TEXT));
            if open > 0 {
                w::chip(ui, &signal_chip(open), theme::ROSE);
            }
            if unverified.is_some() {
                w::chip(ui, "Non vérifié", theme::WARNING);
            } else if open == 0 {
                w::chip(ui, "Propre au dernier passage", theme::SAGE);
            }
            if !n.validated {
                w::chip(
                    ui,
                    if n.monitored { "Surveillée, reste à relire" } else { "Référence à valider" },
                    theme::PRIMARY,
                );
            }
        });
        if let Some(why) = unverified.as_ref().filter(|_| n.unreadable.is_empty()) {
            ui.add(egui::Label::new(theme::T_SM.rich(why, theme::WARNING)).wrap());
        }
        if let Some(r) = &n.last_run {
            ui.label(theme::T_XS.rich(format!("Dernier passage {}", time::ago(&r.at)), theme::SUB))
                .on_hover_text(run_text(r));
        }
        for (check, why) in &n.unreadable {
            ui.label(theme::T_XS.rich(format!("Contrôle impossible : {check} ({why})"), theme::WARNING));
        }
        if let Some(t) = unavailable_text(n) {
            ui.label(theme::T_XS.rich(t, theme::SUB)).on_hover_text(why_unavailable(n));
        }
        if !n.validated && n.baseline {
            baseline_review(ui, n, unverified.is_none(), act);
        }
    });
}

/// La référence à relire : ce que contient la machine, et le bouton qui la valide
fn baseline_review(ui: &mut egui::Ui, n: &IntrusionNode, complete: bool, act: &mut Option<Act>) {
    ui.add_space(theme::S2);
    w::rule(ui);
    ui.add_space(theme::S2);
    let (review, expected) = review_counts(n);
    ui.label(theme::T_SM.rich(review_head(review, expected, complete), theme::SUB2))
        .on_hover_text("Tant que la référence n'est pas validée, seules les règles absolues produisent un signal.");
    ui.add_space(theme::S2);
    let mut aside = Aside::load(ui, n);
    if !n.pending_lots.is_empty() {
        lots_review(ui, n, &mut aside, act);
        aside.store(ui, n);
        return;
    }
    // Ce qui mérite un regard d'abord ; l'origine démontrée, repliée
    for e in n.pending_entries.iter().filter(|e| !e.expected) {
        entry_row(ui, e, Some(&mut aside));
    }
    if expected > 0 {
        let head = format!("{expected} {}", if expected > 1 { "attendus" } else { "attendu" });
        egui::CollapsingHeader::new(theme::T_XS.rich(head, theme::SUB)).id_salt(("expected", &n.node)).show(ui, |ui| {
            for e in n.pending_entries.iter().filter(|e| e.expected) {
                entry_row(ui, e, Some(&mut aside));
            }
        });
    }
    ui.add_space(theme::S2);
    // La validation porte sur la liste entière, repliée comprise, moins ce qui est mis de côté :
    // le bouton le dit
    let total = n.pending_entries.len().max(n.pending as usize);
    let (label, enabled) = whole_button(total, aside.keys.len());
    if !n.pending_digest.is_empty()
        && w::button_ex(ui, Some(Icon::Check), &label, ButtonKind::Primary, enabled).clicked()
    {
        *act = Some(if aside.keys.is_empty() {
            Act::Validate(n.node.clone(), n.pending_digest.clone())
        } else {
            Act::ValidateSelection(
                n.node.clone(),
                n.pending_digest.clone(),
                Selection::Except(aside.keys.iter().cloned().collect()),
            )
        });
    }
    aside.store(ui, n);
}

/// Les éléments qu'une personne laisse de côté avant de valider (v0.20) : ils attendent et
/// signalent s'ils changent. Gardés le temps de la relecture, sans ce qui a quitté la liste.
struct Aside {
    keys: BTreeSet<String>,
}

impl Aside {
    fn id(n: &IntrusionNode) -> egui::Id {
        egui::Id::unique("intrusion-aside").with(&n.node)
    }

    fn load(ui: &egui::Ui, n: &IntrusionNode) -> Self {
        let mut keys: BTreeSet<String> = ui.data(|d| d.get_temp(Self::id(n))).unwrap_or_default();
        keys.retain(|k| n.pending_entries.iter().any(|e| &e.key == k));
        Self { keys }
    }

    fn store(self, ui: &egui::Ui, n: &IntrusionNode) {
        ui.data_mut(|d| d.insert_temp(Self::id(n), self.keys));
    }

    /// Les clés d'un lot qui seront validées
    fn kept(&self, l: &IntrusionLot) -> Vec<String> {
        l.keys.iter().filter(|k| !self.keys.contains(*k)).cloned().collect()
    }
}

/// Le bouton de la liste entière : « J'ai relu : valider les 5 éléments », ou « … valider 3,
/// laisser 2 de côté » ; éteint si tout est de côté
fn whole_button(total: usize, aside: usize) -> (String, bool) {
    match aside {
        0 => (format!("J'ai relu : valider les {total} éléments"), true),
        a if a >= total => ("Tout est de côté : rien à valider".to_owned(), false),
        a => (format!("J'ai relu : valider {}, laisser {a} de côté", total - a), true),
    }
}

/// La référence d'un serveur rempli, rangée en lots : chacun se relit et se valide à part, ce
/// qui donne un accès (clé SSH, sudoers, compte…) un par un. Jamais toute la machine d'un clic :
/// le reste attend, la machine est surveillée dès le premier lot.
fn lots_review(ui: &mut egui::Ui, n: &IntrusionNode, aside: &mut Aside, act: &mut Option<Act>) {
    // Ce qui se relit seul d'abord, puis les familles
    let (singles, families): (Vec<&IntrusionLot>, Vec<&IntrusionLot>) = n.pending_lots.iter().partition(|l| l.single);
    for l in singles.into_iter().chain(families) {
        let entries: Vec<&IntrusionEntry> = n.pending_entries.iter().filter(|e| e.lot == l.id).collect();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = theme::S2;
            let r = ui.label(theme::T_13.rich(&l.title, theme::TEXT));
            if !l.command.is_empty() {
                r.on_hover_text(format!("Sur la machine : {}", l.command));
            }
            if !l.contains.is_empty() {
                ui.label(theme::T_XS.rich(&l.contains, theme::SUB));
            }
            // Un lot dont des éléments sont de côté se valide par sélection : exactement les autres,
            // sur la liste entière relue
            let kept = aside.kept(l);
            let set_aside = l.keys.len() - kept.len();
            let ready =
                if set_aside == 0 { !l.digest.is_empty() } else { !kept.is_empty() && !n.pending_digest.is_empty() };
            if w::button_ex(ui, Some(Icon::Check), &lot_button(l, set_aside), ButtonKind::Secondary, ready).clicked() {
                *act = Some(if set_aside == 0 {
                    Act::ValidateLot(n.node.clone(), l.clone())
                } else {
                    Act::ValidateSelection(n.node.clone(), n.pending_digest.clone(), Selection::Only(kept))
                });
            }
        });
        if l.single {
            // Un port seul : le programme qui l'écoute, à côté de ce qu'il faut faire s'il n'est pas à vous
            if let Some(p) = program_line(&l.program) {
                ui.add(egui::Label::new(theme::T_XS.rich(p, theme::SUB)).wrap());
            }
            for e in entries.iter().filter_map(|e| (!e.if_not_mine.is_empty()).then_some(&e.if_not_mine)) {
                ui.add(egui::Label::new(theme::T_XS.rich(format!("Pas à vous : {e}"), theme::SUB)).wrap());
            }
        } else if !entries.is_empty() {
            let head = format!("{} {}", entries.len(), if entries.len() > 1 { "éléments" } else { "élément" });
            egui::CollapsingHeader::new(theme::T_XS.rich(head, theme::SUB)).id_salt(("lot", &n.node, &l.id)).show(
                ui,
                |ui| {
                    for e in &entries {
                        entry_row(ui, e, Some(&mut *aside));
                    }
                },
            );
        }
        ui.add_space(theme::S1);
    }
}

/// « C'est à moi » pour un élément seul, « Valider les 14 » pour un lot, « Valider les 12
/// (2 de côté) » quand des éléments sont laissés de côté
fn lot_button(l: &IntrusionLot, aside: usize) -> String {
    match l.count as usize {
        _ if l.single => "C'est à moi".to_owned(),
        c if aside > 0 => match c.saturating_sub(aside) {
            0 => "Tout est de côté".to_owned(),
            1 => format!("Valider 1 ({aside} de côté)"),
            k => format!("Valider les {k} ({aside} de côté)"),
        },
        0 | 1 => "Valider".to_owned(),
        c => format!("Valider les {c}"),
    }
}

/// (à regarder, attendus) : les compteurs du serveur, sinon la liste ; un serveur qui ne classe
/// pas encore met tout « à regarder »
fn review_counts(n: &IntrusionNode) -> (usize, usize) {
    if n.pending_review + n.pending_expected > 0 {
        return (n.pending_review as usize, n.pending_expected as usize);
    }
    let expected = n.pending_entries.iter().filter(|e| e.expected).count();
    (n.pending_entries.len() - expected, expected)
}

/// « 1 signal ouvert », « 2 signaux ouverts »
fn signal_chip(open: usize) -> String {
    if open > 1 { format!("{open} signaux ouverts") } else { "1 signal ouvert".to_owned() }
}

/// « À relire : 2 à regarder, 3 attendus. » Sur une machine non vérifiée, la liste peut manquer
/// d'éléments : « rien d'inhabituel » n'y est jamais affirmé.
fn review_head(review: usize, expected: usize, complete: bool) -> String {
    match (review, expected) {
        (0, e) => format!(
            "À relire : {e} {}, {}.",
            if e > 1 { "éléments attendus" } else { "élément attendu" },
            if complete { "rien d'inhabituel" } else { "liste peut-être incomplète" }
        ),
        (r, 0) => format!("À relire : {r} {}.", if r > 1 { "éléments à regarder" } else { "élément à regarder" }),
        (r, e) => format!("À relire : {r} à regarder, {e} {}.", if e > 1 { "attendus" } else { "attendu" }),
    }
}

/// Un élément de la référence : son contrôle, son nom, pourquoi (le fichier au survol) ;
/// avec `aside`, un interrupteur qui le laisse de côté (allumé : il sera validé)
fn entry_row(ui: &mut egui::Ui, e: &IntrusionEntry, aside: Option<&mut Aside>) {
    let r = ui.horizontal(|ui| {
        if let Some(aside) = aside {
            let mut kept = !aside.keys.contains(&e.key);
            let hint = "Éteint : cet élément est laissé de côté. Il n'est pas validé, il attend et signale s'il change (serveur v0.20).";
            if w::switch(ui, &mut kept).on_hover_text(hint).changed() {
                if kept {
                    aside.keys.remove(&e.key);
                } else {
                    aside.keys.insert(e.key.clone());
                }
            }
        }
        ui.label(theme::T_2XS.rich(&e.check, theme::SUB));
        ui.label(theme::T_13.rich(&e.title, theme::TEXT));
        if !e.reason.is_empty() {
            ui.label(theme::T_XS.rich(&e.reason, theme::SUB));
        } else if !e.path.is_empty() {
            ui.label(theme::T_XS.mono().rich(&e.path, theme::SUB));
        }
    });
    if !e.path.is_empty() && !e.reason.is_empty() {
        r.response.on_hover_text(&e.path);
    }
    if let Some(p) = program_line(&e.program) {
        ui.add(egui::Label::new(theme::T_XS.rich(p, theme::SUB)).wrap());
    }
}

/// « Programme : sshd, unité ssh.service… » sous un port de la liste à relire (serveur v0.21)
fn program_line(program: &str) -> Option<String> {
    let p = program.trim();
    (!p.is_empty()).then(|| format!("Programme : {p}"))
}

/// La ligne d'un signal : machine, genre d'écart, ancienneté, suivi, et pour un port le
/// programme qui l'écoute
fn signal_meta(g: &IntrusionSignal) -> String {
    let mut s = format!(
        "{} · {} · vu {} · {}",
        g.node,
        change_label(&g.change),
        time::ago(&g.first_seen),
        status_label(&g.status)
    );
    if !g.program.trim().is_empty() {
        s.push_str(" · programme ");
        s.push_str(g.program.trim());
    }
    s
}

/// « journal-ssh indisponible ici » : la machine n'offre rien à lire pour ces contrôles ; elle
/// peut rester saine, mais on le dit
fn unavailable_text(n: &IntrusionNode) -> Option<String> {
    let checks: Vec<&str> = n.unavailable.keys().map(String::as_str).collect();
    (!checks.is_empty()).then(|| format!("{} indisponible ici", checks.join(", ")))
}

/// Ce qu'implique « Accepter le risque » pour un signal de ce genre ; rien pour une règle absolue
fn accept_note(change: &str) -> Option<&'static str> {
    (change != "rule").then_some("Accepter l'intègre à la référence de la machine et clôt le signal.")
}

fn signal_card(ui: &mut egui::Ui, g: &IntrusionSignal, act: &mut Option<Act>) {
    w::card(ui, |ui| {
        ui.horizontal(|ui| {
            w::chip(ui, severity_label(&g.severity), severity_color(&g.severity));
            ui.label(theme::T_BASE.rich(&g.title, theme::TEXT));
        });
        ui.add(egui::Label::new(theme::T_XS.rich(signal_meta(g), theme::SUB)).wrap())
            .on_hover_text(format!("Contrôle : {}", g.check));
        if !g.detail.is_empty() {
            ui.add(egui::Label::new(theme::T_SM.rich(&g.detail, theme::SUB2)).wrap());
        }
        if !g.status_note.is_empty() {
            ui.label(theme::T_XS.rich(format!("Note : {}", g.status_note), theme::SUB));
        }
        ui.add_space(theme::S2);
        let note_id = ui.scope_id().with(("intrusion-note", g.id));
        let mut note: String = ui.data(|d| d.get_temp(note_id)).unwrap_or_default();
        ui.horizontal(|ui| {
            if g.status != "in_progress" && w::button(ui, "En cours", ButtonKind::Secondary).clicked() {
                *act = Some(Act::Triage(g.id, "in_progress", note.trim().to_owned()));
            }
            if w::text_field(ui, &mut note, "Justification (obligatoire)", 300.0)
                .on_hover_text("Obligatoire pour accepter le risque ou déclarer un faux positif")
                .changed()
            {
                ui.data_mut(|d| d.insert_temp(note_id, note.clone()));
            }
            let ready = !note.trim().is_empty();
            if w::button_ex(ui, None, "Accepter le risque", ButtonKind::Secondary, ready).clicked() {
                *act = Some(Act::Triage(g.id, "accepted", note.trim().to_owned()));
            }
            if w::button_ex(ui, None, "Faux positif", ButtonKind::Secondary, ready).clicked() {
                *act = Some(Act::Triage(g.id, "false_positive", note.trim().to_owned()));
            }
        });
        // Accepter un écart engage : la conséquence se lit sans survol
        if let Some(text) = accept_note(&g.change) {
            ui.label(theme::T_XS.rich(text, theme::SUB));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_names_the_program_that_listens_to_it() {
        assert_eq!(program_line("  "), None, "serveur antérieur ou programme illisible : rien");
        assert_eq!(
            program_line("docker-proxy, conteneur web1 (image nginx:1.27)").as_deref(),
            Some("Programme : docker-proxy, conteneur web1 (image nginx:1.27)")
        );
        let mut g = IntrusionSignal {
            node: "srv-a".into(),
            change: "added".into(),
            status: "open".into(),
            ..IntrusionSignal::default()
        };
        assert!(!signal_meta(&g).contains("programme"));
        g.program = "nc, exécutable /tmp/x/nc, hors paquet".into();
        assert!(signal_meta(&g).ends_with(" · programme nc, exécutable /tmp/x/nc, hors paquet"), "{}", signal_meta(&g));
    }

    #[test]
    fn the_heading_says_what_awaits_review() {
        let node = |validated, monitored| IntrusionNode { baseline: true, validated, monitored, ..Default::default() };
        let r = IntrusionReport {
            nodes: vec![node(true, true), node(false, true), node(false, false)],
            ..Default::default()
        };
        let (_, sub) = heading(&r);
        assert!(sub.ends_with(" · 1 surveillée, reste à relire · 1 référence à valider"), "{sub}");
        let r = IntrusionReport { nodes: vec![node(true, false)], ..Default::default() };
        assert_eq!(heading(&r).1, "1 machine contrôlée chaque jour");
    }

    #[test]
    fn baseline_review_counts_what_to_look_at() {
        let entry = |expected| IntrusionEntry { expected, ..Default::default() };
        let mut n =
            IntrusionNode { pending_entries: vec![entry(false), entry(true), entry(true)], ..Default::default() };
        // Sans compteurs du serveur : la liste ; un serveur qui ne classe pas met tout « à regarder »
        assert_eq!(review_counts(&n), (1, 2));
        n.pending_review = 4;
        n.pending_expected = 9;
        assert_eq!(review_counts(&n), (4, 9));
        assert_eq!(review_head(2, 3, true), "À relire : 2 à regarder, 3 attendus.");
        assert_eq!(review_head(0, 1, true), "À relire : 1 élément attendu, rien d'inhabituel.");
        assert_eq!(review_head(0, 2, false), "À relire : 2 éléments attendus, liste peut-être incomplète.");
        assert_eq!(review_head(2, 0, true), "À relire : 2 éléments à regarder.");
        assert_eq!(signal_chip(1), "1 signal ouvert");
        assert_eq!(signal_chip(3), "3 signaux ouverts");
        n.unavailable.insert("journal-ssh".into(), "aucun journal".into());
        assert_eq!(unavailable_text(&n).as_deref(), Some("journal-ssh indisponible ici"));
    }

    #[test]
    fn a_lot_button_says_what_it_validates() {
        let l = |count, single| IntrusionLot { count, single, ..Default::default() };
        assert_eq!(lot_button(&l(14, false), 0), "Valider les 14");
        assert_eq!(lot_button(&l(1, false), 0), "Valider");
        assert_eq!(lot_button(&l(1, true), 0), "C'est à moi");
        // v0.20 : des éléments laissés de côté
        assert_eq!(lot_button(&l(14, false), 2), "Valider les 12 (2 de côté)");
        assert_eq!(lot_button(&l(3, false), 2), "Valider 1 (2 de côté)");
        assert_eq!(lot_button(&l(2, false), 2), "Tout est de côté");
        assert_eq!(whole_button(5, 0), ("J'ai relu : valider les 5 éléments".to_owned(), true));
        assert_eq!(whole_button(5, 2), ("J'ai relu : valider 3, laisser 2 de côté".to_owned(), true));
        assert!(!whole_button(2, 2).1, "tout de côté : rien à valider");
    }

    #[test]
    fn accepting_a_deviation_says_what_it_does() {
        assert!(accept_note("added").is_some_and(|t| t.contains("référence")));
        assert_eq!(accept_note("rule"), None);
    }
}
