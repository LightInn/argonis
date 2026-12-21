//! Le panneau d'une faille : résumé, applications concernées, texte de l'avis, références.

use crate::common::num;
use argonis_client::model::{Finding, Vuln};
use eframe::egui;

use super::findings::priority_text;
use crate::app::App;
use crate::common::time;
use crate::ui::icons::Icon;
use crate::ui::widgets as w;
use crate::ui::{atlas, theme};

pub fn show(app: &mut App, ui: &mut egui::Ui, id: &str) {
    let v = app.view(id);
    let loading = v.vuln_loading;
    let vuln = v.vuln.clone();
    let mut close = false;
    ui.horizontal(|ui| {
        ui.label(theme::T_CARD_HEAD.rich("FAILLE", theme::SUB));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if w::icon_button(ui, Icon::Close, "Fermer").clicked() {
                close = true;
            }
        });
    });
    ui.add_space(theme::S2);
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match &vuln {
        Some(x) => body(ui, x),
        None => {
            if loading {
                w::skeleton_card(ui, 5);
            }
        }
    });
    if close {
        let v = app.view(id);
        v.vuln = None;
        v.vuln_loading = false;
    }
}

fn body(ui: &mut egui::Ui, x: &Vuln) {
    ui.horizontal(|ui| {
        w::severity_chip(ui, &x.severity);
        if x.score > 0.0 {
            ui.label(theme::F_SM.rich(format!("CVSS {:.1}", x.score), theme::TEXT));
        }
    });
    ui.add_space(theme::S2);
    ui.add(egui::Label::new(theme::Type { size: 22.0, line: 28.0, ..theme::T_MONO }.rich(&x.id, theme::TEXT)).wrap());
    if !x.cves.is_empty() {
        ui.label(theme::T_XS.rich(x.cves.join(", "), theme::SUB));
    }
    ui.add_space(theme::S2);
    ui.add(egui::Label::new(theme::T_SM.strong().rich(&x.summary, theme::TEXT)).wrap());
    ui.label(theme::T_XS.rich(
        format!("publiée le {}  ·  modifiée le {}", time::date(&x.published), time::date(&x.modified)),
        theme::SUB,
    ));

    if let Some(top) = x.findings.iter().max_by_key(|f| f.priority) {
        ui.add_space(theme::S4);
        w::section_title(ui, "PRIORITÉ", "");
        ui.add_space(theme::S1);
        ui.horizontal(|ui| {
            ui.label(theme::F_XL.rich(top.priority.to_string(), theme::TEXT));
            ui.label(theme::T_XS.rich("/ 100", theme::SUB));
            if !top.priority_level.is_empty() {
                ui.add_space(theme::S2);
                w::chip(ui, &top.priority_level, theme::priority(&top.priority_level));
            }
        });
        ui.add_space(theme::S2);
        atlas::stack(ui, &priority_parts(top), 100.0, 26.0);
        if top.criticality == "faible" {
            ui.label(theme::T_XS.rich("Cible déclarée faible : −15", theme::SUB));
        }
    }

    ui.add_space(theme::S4);
    w::section_title(ui, "CONCERNÉ", &x.findings.len().to_string());
    for f in &x.findings {
        w::card_with(ui, theme::CARD, theme::BORDER, theme::S3, |ui| affected(ui, f));
        ui.add_space(theme::S2);
    }

    if !x.details.is_empty() {
        ui.add_space(theme::S3);
        w::section_title(ui, "DÉTAILS", "");
        // Texte externe non fiable : affiché comme texte brut, jamais interprété.
        ui.add(egui::Label::new(theme::T_SM.rich(x.details.as_str(), theme::SUB2)).wrap());
    }

    if !x.references.is_empty() {
        ui.add_space(theme::S4);
        w::section_title(ui, "RÉFÉRENCES", "");
        for r in &x.references {
            // Seuls les liens https sont cliquables.
            if r.starts_with("https://") {
                ui.hyperlink_to(theme::T_XS.rich(r, theme::PRIMARY), r);
            } else {
                ui.add(egui::Label::new(theme::T_XS.rich(r, theme::SUB)).wrap());
            }
        }
    }
    ui.add_space(theme::S5);
}

fn affected(ui: &mut egui::Ui, f: &Finding) {
    ui.set_width(ui.available_width());
    let name = if f.coolify_name.is_empty() { &f.target_name } else { &f.coolify_name };
    ui.horizontal_wrapped(|ui| {
        ui.label(theme::T_SM.strong().rich(name, theme::TEXT));
        ui.label(theme::T_XS.rich(format!("sur {}", f.node), theme::SUB));
    });
    ui.label(theme::T_XS.mono().rich(format!("{} {}  ({})", f.package_label(), f.version, f.ecosystem), theme::SUB2));
    if !f.priority_level.is_empty() {
        let (head, second) = priority_text(f);
        ui.horizontal(|ui| {
            ui.label(theme::T_XS.strong().rich(head, theme::priority(&f.priority_level)));
            if !second.is_empty() {
                ui.label(theme::T_XS.rich(second, theme::SUB));
            }
        });
    }
    let status = argonis_client::model::status_label(&f.status);
    if !status.is_empty() {
        let mut t = format!("Suivi : {status}");
        if !f.postponed_until.is_empty() {
            t = format!("{t} jusqu'au {}", time::date(&f.postponed_until));
        }
        ui.label(theme::T_XS.rich(t, theme::PRIMARY));
        if !f.status_note.is_empty() {
            ui.add(egui::Label::new(theme::T_XS.rich(format!("« {} »", f.status_note), theme::SUB)).wrap());
        }
    }
    if f.criticality == "critique" {
        ui.label(theme::T_XS.rich("Cible déclarée critique", theme::WARNING));
    }
    if f.fixed.is_empty() {
        ui.label(theme::T_XS.rich("Pas encore de version corrigée", theme::WARNING));
    } else {
        ui.label(theme::T_XS.rich(format!("Mettre à jour vers {}", f.fixed), theme::GREEN));
    }
}

/// Les parts de la priorité, comme le collecteur la calcule (`priorityExpr` côté serveur) :
/// gravité CVSS × 4, +30 pour KEV, jusqu'à +20 selon EPSS, +10 si exposée, +10 si critique.
pub fn priority_parts(f: &Finding) -> Vec<atlas::Part> {
    let base = if f.score > 0.0 {
        f.score
    } else {
        match f.severity.as_str() {
            "CRITICAL" => 9.5,
            "HIGH" => 7.5,
            "MEDIUM" => 5.0,
            "LOW" => 2.5,
            _ => 4.0,
        }
    };
    let part = |label: &str, value: f64, fill| atlas::Part { label: label.into(), value: num::f32_of_f64(value), fill };
    let mut v = vec![part(&format!("CVSS {:.0}", base * 4.0), base * 4.0, theme::severity(&f.severity))];
    if f.kev {
        v.push(part("KEV 30", 30.0, theme::ROSE_SOFT));
    }
    let epss = 20.0 * (f.epss / 0.5).min(1.0);
    if epss >= 0.5 {
        v.push(part(&format!("EPSS {epss:.0}"), epss, theme::ORANGE));
    }
    if f.exposed {
        // Supposée (port publié, aucune adresse publique lue) : le bonus compte, à vérifier
        v.push(part(if f.exposure_unsure { "EXPO 10 ?" } else { "EXPO 10" }, 10.0, theme::GOLD));
    }
    if f.criticality == "critique" {
        v.push(part("CRIT 10", 10.0, theme::SAGE));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exposure_share_says_when_it_is_supposed() {
        let labels = |f: &Finding| priority_parts(f).into_iter().map(|p| p.label).collect::<Vec<_>>();
        let mut f = Finding { score: 7.5, exposed: true, ..Finding::default() };
        assert!(labels(&f).iter().any(|l| l == "EXPO 10"));
        f.exposure_unsure = true;
        assert!(labels(&f).iter().any(|l| l == "EXPO 10 ?"), "{:?}", labels(&f));
        f.exposed = false;
        assert!(!labels(&f).iter().any(|l| l.starts_with("EXPO")), "pas exposée, pas de part");
    }
}
