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
                let err = app.view(&id).error.clone();
                w::page(ui, |ui| {
                    w::page_header(ui, "Serveur", &p.name, &p.url, |_| {});
                    match err {
                        Some(e) => {
                            if w::error_banner(ui, &e, Some("Réessayer")) {
                                app.view(&id).error = None;
                                app.connect(&id);
                            }
                        }
                        None => {
                            w::loading(ui, "Ouverture de la session (défi age)…");
                            ui.add_space(theme::S3);
                            w::skeleton_card(ui, 3);
                        }
                    }
                });
                None
            } else {
                Some(id)
            }
        }
    }
}

fn pending(ui: &mut egui::Ui, p: &Profile) {
    w::page_header(ui, "Appairage", &p.name, &p.url, |_| {});
    ui.vertical_centered(|ui| {
        ui.set_max_width(560.0);
        w::card(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(theme::S2);
                ui.label(theme::T_BASE.rich("Confirmez ce poste dans le dashboard", theme::TEXT));
                ui.add_space(theme::S2);
                ui.add(
                    egui::Label::new(theme::T_SM.rich(
                        "Vérifiez que le dashboard affiche exactement le même code, puis cliquez sur « Confirmer ».",
                        theme::SUB,
                    ))
                    .wrap(),
                );
                ui.add_space(theme::S4);
                // Le code, en grand, sur un fond en creux
                egui::Frame::new()
                    .fill(theme::INSET)
                    .corner_radius(theme::r(theme::R_LG))
                    .inner_margin(egui::Margin::symmetric(28, 14))
                    .show(ui, |ui| {
                        ui.label(theme::F_XL.rich(format_verification(&p.verification), theme::PRIMARY));
                    });
                ui.add_space(theme::S4);
                w::loading(ui, "En attente de confirmation…");
                ui.add_space(theme::S2);
                ui.label(theme::T_XS.rich(format!("Poste « {} »", p.device_name), theme::SUB));
                ui.add(
                    egui::Label::new(theme::T_XS.rich(
                        "Si les codes diffèrent, refusez dans le dashboard : quelqu'un s'est interposé.",
                        theme::SUB,
                    ))
                    .wrap(),
                );
                ui.add_space(theme::S2);
            });
        });
    });
}

fn refused(app: &mut App, ui: &mut egui::Ui, p: &Profile) {
    w::page_header(ui, "Appairage", &p.name, &p.url, |_| {});
    let title =
        if p.status == DeviceStatus::Rejected { "L'appairage a été refusé" } else { "Ce poste a été révoqué" };
    w::empty_state(
        ui,
        Icon::Warning,
        title,
        "Le serveur n'acceptera plus la clé de ce poste. Supprimez-le puis appairez-le à nouveau si besoin.",
    );
    ui.vertical_centered(|ui| {
        if w::button(ui, "Supprimer de la liste", ButtonKind::Danger).clicked() {
            app.forget(&p.device_id);
        }
    });
}
