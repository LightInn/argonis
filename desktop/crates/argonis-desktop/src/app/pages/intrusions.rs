//! Les contrôles d'intrusion : l'état de chaque machine (dernier passage, référence à valider,
//! contrôles impossibles) et les signaux, du plus grave au moins grave. Une machine n'est dite
//! propre que si son dernier passage est complet, récent et sans contrôle impossible. Valider une
//! référence est un geste d'humain : la liste de ce qu'elle contient est sous les yeux.

use crate::common::num;
use std::time::SystemTime;

use argonis_client::model::{IntrusionNode, IntrusionReport, IntrusionSignal};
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
    if report.is_none() && !unsupported && !busy {
        app.refresh_intrusion(&id);
    }
    let mut act: Option<Act> = None;
    w::page(ui, |ui| {
        let sub = match &report {
            Some(r) => {
                let open = r.signals.iter().filter(|g| !g.closed).count();
                format!("{} machine(s) · {open} signal(aux) ouvert(s)", r.nodes.len())
            }
            None => String::new(),
        };
        w::page_header(ui, "Sécurité", "Intrusions", &sub, |ui| {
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
        None => {}
    }
}

fn body(ui: &mut egui::Ui, report: &IntrusionReport, act: &mut Option<Act>) {
    let now = SystemTime::now();
    w::section_title(ui, "MACHINES", "");
    for n in &report.nodes {
        node_card(ui, n, now, act);
        ui.add_space(theme::S2);
    }
    if report.nodes.is_empty() {
        w::empty_state(ui, Icon::Shield, "Aucun passage", "Le collecteur contrôle les machines une fois par jour.");
    }
    let mut signals: Vec<&IntrusionSignal> = report.signals.iter().filter(|g| !g.closed).collect();
    signals.sort_by_key(|g| (rank(&g.severity), g.id));
    ui.add_space(theme::S3);
    w::section_title(ui, "SIGNAUX", "");
    if signals.is_empty() {
        let unverified = report.nodes.iter().any(|n| intrusion::unverified(n, now).is_some());
        let (title, text) = if unverified {
            (
                "Aucun signal, mais tout n'a pas pu être vérifié",
                "Une machine au moins n'a pas eu de contrôle complet : voir ci-dessus.",
            )
        } else {
            ("Aucun signal ouvert", "Les contrôles du jour n'ont rien trouvé d'anormal.")
        };
        w::empty_state(ui, Icon::Shield, title, text);
    }
    for g in signals {
        signal_card(ui, g, act);
        ui.add_space(theme::S2);
    }
}

fn node_card(ui: &mut egui::Ui, n: &IntrusionNode, now: SystemTime, act: &mut Option<Act>) {
    w::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(theme::T_BASE.rich(&n.node, theme::TEXT));
            match intrusion::unverified(n, now) {
                None => {
                    w::chip(ui, "Propre au dernier passage", theme::SAGE);
                }
                Some(_) => {
                    w::chip(ui, "Non vérifié", theme::WARNING);
                }
            }
            if !n.validated {
                w::chip(ui, "Référence à valider", theme::PRIMARY);
            }
        });
        if let Some(why) = intrusion::unverified(n, now).filter(|_| n.unreadable.is_empty()) {
            ui.add(egui::Label::new(theme::T_SM.rich(why, theme::WARNING)).wrap());
        }
        if let Some(r) = &n.last_run {
            ui.label(theme::T_XS.rich(
                format!(
                    "Dernier passage {} · {:.0} s · {} fichiers · {} Mo lus · {:.1} s de CPU",
                    time::ago(&r.at),
                    num::f64_of_u64(r.duration_ms) / 1000.0,
                    r.files,
                    r.bytes >> 20,
                    num::f64_of_u64(r.cpu_ms) / 1000.0
                ),
                theme::SUB,
            ));
        }
        for (check, why) in &n.unreadable {
            ui.label(theme::T_XS.rich(format!("Contrôle impossible : {check} ({why})"), theme::WARNING));
        }
        if !n.validated && n.baseline {
            ui.add_space(theme::S2);
            w::rule(ui);
            ui.add_space(theme::S2);
            ui.label(theme::T_SM.rich(
                format!(
                    "Le premier passage dresse ce que la machine contient ({} éléments). Tant que vous ne l'avez pas relu, \
                     seules les règles absolues produisent un signal.",
                    n.pending
                ),
                theme::SUB2,
            ));
            ui.add_space(theme::S2);
            for e in &n.pending_entries {
                ui.horizontal(|ui| {
                    ui.label(theme::T_2XS.rich(&e.check, theme::SUB));
                    ui.label(theme::T_13.rich(&e.title, theme::TEXT));
                    if !e.path.is_empty() {
                        ui.label(theme::T_XS.mono().rich(&e.path, theme::SUB));
                    }
                });
            }
            ui.add_space(theme::S2);
            if !n.pending_digest.is_empty()
                && w::button_ex(ui, Some(Icon::Check), "J'ai relu : valider la référence", ButtonKind::Primary, true)
                    .clicked()
            {
                *act = Some(Act::Validate(n.node.clone(), n.pending_digest.clone()));
            }
        }
    });
}

fn signal_card(ui: &mut egui::Ui, g: &IntrusionSignal, act: &mut Option<Act>) {
    w::card(ui, |ui| {
        ui.horizontal(|ui| {
            w::chip(ui, severity_label(&g.severity), severity_color(&g.severity));
            ui.label(theme::T_BASE.rich(&g.title, theme::TEXT));
        });
        ui.label(theme::T_XS.rich(
            format!(
                "{} · {} · {} · vu {} · {}",
                g.node,
                g.check,
                change_label(&g.change),
                time::ago(&g.first_seen),
                status_label(&g.status)
            ),
            theme::SUB,
        ));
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
            if w::text_field(ui, &mut note, "Justification (obligatoire pour accepter ou écarter)", 360.0).changed() {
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
        if g.change != "rule" {
            ui.label(
                theme::T_XS
                    .rich("Accepter un écart l'intègre à la référence de la machine et clôt le signal.", theme::SUB),
            );
        }
    });
}
