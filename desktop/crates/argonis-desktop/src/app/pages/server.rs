//! Ce qu'on voit d'un serveur qui n'est pas (encore) lisible : en attente de confirmation,
//! refusé ou révoqué, session en cours d'ouverture.

use argonis_client::Profile;
use argonis_client::model::DeviceStatus;
use argonis_client::pairing::format_verification;
use eframe::egui;

use crate::app::App;
use crate::ui::icons::Icon;
use crate::ui::theme;
use crate::ui::widgets::{self as w, ButtonKind};

/// Prépare l'affichage d'un serveur : renvoie son identifiant quand ses données sont là. Sinon
/// peint l'état qui en tient lieu et renvoie None.
pub fn gate(app: &mut App, ui: &mut egui::Ui) -> Option<String> {
    let Some(id) = app.current.clone() else {
        w::page(ui, |ui| {
            w::empty_state(
                ui,
                Icon::Server,
                "Aucun serveur",
                "Appairez un principal Argonis pour consulter ses failles.",
            );
            ui.vertical_centered(|ui| {
                if w::button(ui, "Appairer un serveur", ButtonKind::Primary).clicked() {
                    app.go(crate::app::Page::Pair);
                }
            });
        });
        return None;
    };
    let Some(p) = app.profile(&id).cloned() else {
        app.go(crate::app::Page::Pair);
        return None;
    };
    match p.status {
        DeviceStatus::Pending => {
            w::page(ui, |ui| pending(ui, &p));
            None
        }
        DeviceStatus::Rejected | DeviceStatus::Revoked => {
            w::page(ui, |ui| refused(app, ui, &p));
            None
        }
        DeviceStatus::Approved => {
            if app.view(&id).summary.is_none() {
                connecting(app, ui, &p, &id);
                None
            } else {
                Some(id)
            }
        }
    }
}

/// Pas encore de résumé : la session s'ouvre, ou n'a pas pu s'ouvrir
fn connecting(app: &mut App, ui: &mut egui::Ui, p: &Profile, id: &str) {
    let err = app.view(id).error.clone();
    w::page(ui, |ui| {
        w::page_header(ui, "Serveur", p.label(), &p.url, |_| {});
        let Some(e) = err else {
            w::loading(ui, "Ouverture de la session (défi age)…");
            ui.add_space(theme::S3);
            w::skeleton_card(ui, 3);
            return;
        };
        if w::error_banner(ui, &e, Some("Réessayer")) {
            app.view(id).error = None;
            app.connect(id);
        }
    });
}

fn pending(ui: &mut egui::Ui, p: &Profile) {
    w::page_header(ui, "Appairage", p.label(), &p.url, |_| {});
    ui.vertical_centered(|ui| {
        ui.set_max_width(560.0);
        w::card(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(theme::S2);
                ui.label(theme::T_BASE.rich("Confirmez ce poste dans le dashboard", theme::TEXT));
                ui.add_space(theme::S2);
                ui.label(theme::T_SM.rich("Même code ? Confirmez. Sinon, refusez.", theme::SUB)).on_hover_text(
                    "Un code différent veut dire que quelqu'un s'est interposé entre ce poste et le serveur.",
                );
                ui.add_space(theme::S4);
                // Le code, en grand, sur un fond en creux
                w::inset_box(ui, egui::Margin::symmetric(32, 16), theme::R_LG, |ui| {
                    ui.label(theme::F_XL.rich(format_verification(&p.verification), theme::PRIMARY));
                });
                ui.add_space(theme::S4);
                ui.scope(|ui| w::loading(ui, "En attente de confirmation…"))
                    .response
                    .on_hover_text(format!("Ce poste s'appelle « {} » dans le dashboard", p.device_name));
                ui.add_space(theme::S2);
            });
        });
    });
}

fn refused(app: &mut App, ui: &mut egui::Ui, p: &Profile) {
    w::page_header(ui, "Appairage", p.label(), &p.url, |_| {});
    let title =
        if p.status == DeviceStatus::Rejected { "L'appairage a été refusé" } else { "Ce poste a été révoqué" };
    w::empty_state(ui, Icon::Warning, title, "Le serveur n'accepte plus la clé de ce poste.");
    ui.vertical_centered(|ui| {
        ui.horizontal(|ui| {
            // Un seul geste : oublier ce serveur et repartir sur l'appairage
            if w::button(ui, "Appairer à nouveau", ButtonKind::Primary).clicked() {
                app.pair_again(&p.device_id);
            }
            if w::button(ui, "Oublier ce serveur", ButtonKind::Secondary).clicked() {
                app.forget(&p.device_id);
            }
        });
    });
}

/// Une page de toute la flotte, ouverte depuis un appareil limité à un dossier (v0.19) : ce
/// n'est ni une panne ni un serveur injoignable, c'est l'accès qui est ainsi.
pub fn limited_page(ui: &mut egui::Ui, page: &str, folder: &str, what: &str) {
    w::page(ui, |ui| {
        w::page_header(ui, page, &crate::app::limited_sentence(folder), "", |_| {});
        w::empty_state(ui, Icon::Lock, what, LIMITED_BODY);
    });
}

/// Ce que lit un appareil limité à un dossier, et ce qu'il ne lit pas
pub const LIMITED_BODY: &str = "Cet appareil a été appairé pour lire un seul dossier : ses failles et son plan d'action. Ce qui nomme le reste de la flotte (machines, analyses, historique, intrusions) et toute modification demandent un accès complet.";
