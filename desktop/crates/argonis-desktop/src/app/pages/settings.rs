//! Les réglages : apparence, rafraîchissement, mises à jour, installation sur le poste.

use eframe::egui;

use crate::app::{App, InstallState};
use crate::common::settings::Refresh;
use crate::common::version;
use crate::platform::install;
use crate::platform::update::{self, Status, Why};
use crate::ui::icons::Icon;
use crate::ui::motion;
use crate::ui::theme;
use crate::ui::widgets::{self as w, ButtonKind};

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    w::page(ui, |ui| {
        w::page_header(ui, "Application", "Réglages", "", |_| {});
        let mut block = 0;
        let mut next = || {
            block += 1;
            block - 1
        };
        w::enter_block(ui, next(), |ui| display(app, ui));
        ui.add_space(theme::S4);
        w::enter_block(ui, next(), |ui| data(app, ui));
        ui.add_space(theme::S4);
        w::enter_block(ui, next(), |ui| updates(app, ui));
        ui.add_space(theme::S4);
        w::enter_block(ui, next(), |ui| installation(app, ui));
        ui.add_space(theme::S4);
        w::enter_block(ui, next(), |ui| assistant(app, ui));
        ui.add_space(theme::S4);
        w::enter_block(ui, next(), about);
    });
}

/// Affichage : mode sobre, animations, paysage
fn display(app: &mut App, ui: &mut egui::Ui) {
    w::section_title(ui, "AFFICHAGE", "");
    w::card(ui, |ui| {
        if w::switch_row(
            ui,
            &mut app.settings.sober,
            "Mode sobre",
            "Ni paysage ni animation. La navigation reste en haut de la fenêtre.",
        ) {
            motion::set_enabled(!app.settings.reduce_motion && !app.settings.sober);
            app.settings.save();
        }
        theme::divide_h(ui.painter(), ui.max_rect().x_range(), ui.cursor().top() + 4.0);
        ui.add_space(theme::S3);
        if w::switch_row(
            ui,
            &mut app.settings.reduce_motion,
            "Réduire les animations",
            "Chaque élément apparaît dans son état final ; seules les couleurs se fondent.",
        ) {
            motion::set_enabled(!app.settings.reduce_motion);
            app.settings.save();
        }
        theme::divide_h(ui.painter(), ui.max_rect().x_range(), ui.cursor().top() + 4.0);
        ui.add_space(theme::S3);
        if w::switch_row(
            ui,
            &mut app.settings.landscape,
            "Paysage",
            "Le bandeau de la vue d'ensemble : une lanterne par faille critique.",
        ) {
            app.settings.save();
        }
    });
}

/// Données : l'actualisation automatique
fn data(app: &mut App, ui: &mut egui::Ui) {
    w::section_title(ui, "DONNÉES", "");
    w::card(ui, |ui| {
        let mut chosen = app.settings.refresh;
        w::setting_row(
            ui,
            "Actualisation automatique",
            "Tous les serveurs appairés, tant que le programme est ouvert.",
            |ui| {
                let opts: Vec<(Refresh, String)> = Refresh::ALL.iter().map(|r| (*r, r.label().to_owned())).collect();
                w::select(ui, "refresh", &mut chosen, &opts, 220.0);
            },
        );
        if chosen != app.settings.refresh {
            app.settings.refresh = chosen;
            app.settings.save();
        }
        theme::divide_h(ui.painter(), ui.max_rect().x_range(), ui.cursor().top() + 4.0);
        ui.add_space(theme::S3);
        if w::switch_row(
            ui,
            &mut app.settings.notifications,
            "Notifications",
            "Une par geste urgent nouveau, discrète la nuit. Un clic ouvre le geste.",
        ) {
            app.settings.save();
        }
    });
}

fn updates(app: &mut App, ui: &mut egui::Ui) {
    w::section_title(ui, "MISES À JOUR", "");
    w::card(ui, |ui| {
        if w::switch_row(
            ui,
            &mut app.settings.auto_update,
            "Mises à jour automatiques",
            "Cherche une version plus récente et la télécharge ; l'installation attend votre clic.",
        ) {
            app.updater.set_paused(!app.settings.auto_update);
            app.settings.save();
        }
        w::rule(ui);
        let status = app.updater.status();
        let (text, color) = if !app.updater.follows() {
            let why = match app.updater.why_not {
                Some(Why::NotReleased) | None => "Compilation locale : aucune mise à jour n'est cherchée.",
                Some(Why::NoPlatform) => "Aucune version n'est publiée pour ce système.",
                Some(Why::ReadOnly) => "Le dossier du programme est en lecture seule : mise à jour impossible ici.",
            };
            (why.to_owned(), theme::SUB)
        } else if !app.settings.auto_update {
            ("Mises à jour en pause.".to_owned(), theme::SUB)
        } else {
            match &status {
                Status::Idle => ("Recherche en cours…".to_owned(), theme::SUB),
                Status::UpToDate => ("Vous avez la dernière version.".to_owned(), theme::GREEN),
                Status::Downloading(v) => {
                    (format!("Téléchargement de la version {}…", update::short(v)), theme::PRIMARY)
                }
                Status::Ready(v) => (format!("La version {} est prête.", update::short(v)), theme::PRIMARY),
                Status::Failed(e) => (format!("Dernière recherche échouée : {e}"), theme::WARNING),
            }
        };
        let mut install_now = false;
        let mut check = false;
        w::setting_row(ui, "État", &text, |ui| {
            if matches!(status, Status::Ready(_)) {
                if w::button_ex(ui, Some(Icon::Download), "Installer et relancer", ButtonKind::Primary, true).clicked()
                {
                    install_now = true;
                }
            } else if app.updater.follows()
                && app.settings.auto_update
                && w::button_ex(ui, Some(Icon::Refresh), "Vérifier", ButtonKind::Secondary, true).clicked()
            {
                check = true;
            }
        });
        let _ = color;
        if install_now {
            app.install_update();
        }
        if check {
            app.updater.check_now();
        }
    });
}

fn installation(app: &mut App, ui: &mut egui::Ui) {
    let Some(places) = install::Places::of_this_pc() else { return };
    let Ok(exe) = std::env::current_exe() else { return };
    w::section_title(ui, "SUR CE POSTE", "");
    w::card(ui, |ui| {
        let st = install::state(&places, &exe);
        let hint = if st.at_home {
            "Argonis Desktop est installé : programme, icône et raccourcis dans votre dossier utilisateur."
        } else {
            "Ce programme tourne depuis son dossier de téléchargement."
        };
        let busy = app.install == InstallState::Working;
        let mut do_install = None;
        w::setting_row(ui, if st.at_home { "Installé" } else { "Installer" }, hint, |ui| {
            let label = if st.at_home { "Réparer les raccourcis" } else { "Installer sur ce poste" };
            if w::button_ex(ui, Some(Icon::Download), label, ButtonKind::Secondary, !busy).clicked() {
                do_install = Some((true, st.desktop || !st.at_home));
            }
        });
        if let Some((menu, desktop)) = do_install {
            app.start_install(menu, desktop);
        }
    });
}

/// Le serveur MCP : brancher Claude sur les failles des serveurs appairés, en un clic.
fn assistant(app: &mut App, ui: &mut egui::Ui) {
    if app.mcp.clients.is_none() && !app.mcp.busy && !app.is_screenshot() {
        app.mcp_refresh();
    }
    w::section_title(ui, "ASSISTANT IA", "");
    w::card(ui, |ui| {
        let clients = app.mcp.clients.clone().unwrap_or_default();
        let present: Vec<_> = clients.iter().filter(|c| c.registered.is_some()).collect();
        let on = !present.is_empty() && present.iter().all(|c| c.registered == Some(true));
        let hint = if app.mcp.clients.is_none() {
            "Recherche des assistants du poste…".to_owned()
        } else if present.is_empty() {
            "Ni Claude Code ni Claude Desktop n'est installé sur ce poste.".to_owned()
        } else if on {
            let names: Vec<&str> = present.iter().map(|c| c.name).collect();
            format!("Branché sur {}. Dans une session : « utilise le MCP d'Argonis ».", names.join(" et "))
        } else {
            "Donne à Claude l'accès aux synthèses, aux failles et au suivi des serveurs appairés.".to_owned()
        };
        let mut action = None;
        w::setting_row(ui, "Serveur MCP Argonis", &hint, |ui| {
            let busy = app.mcp.busy || present.is_empty();
            if on {
                if w::button_ex(ui, Some(Icon::Refresh), "Réinscrire", ButtonKind::Secondary, !busy).clicked() {
                    action = Some(true);
                }
            } else if w::button_ex(ui, Some(Icon::Download), "Brancher Claude", ButtonKind::Primary, !busy).clicked() {
                action = Some(true);
            }
        });
        if let Some((ok, text)) = &app.mcp.report {
            ui.add_space(theme::S2);
            ui.label(theme::T_XS.mono().rich(text, if *ok { theme::SUB2 } else { theme::WARNING }));
        }
        if on {
            ui.add_space(theme::S2);
            if ui.link(theme::T_XS.rich("Débrancher", theme::SUB)).clicked() {
                action = Some(false);
            }
        }
        if let Some(on) = action {
            app.mcp_register(on);
        }
    });
}

fn about(ui: &mut egui::Ui) {
    w::section_title(ui, "À PROPOS", "");
    w::card(ui, |ui| {
        w::key_value(ui, "Version", |ui| {
            ui.label(theme::T_SM.rich(version::VERSION, theme::TEXT));
        });
        w::key_value(ui, "Révision", |ui| {
            ui.label(theme::T_SM.mono().rich(version::GIT_SHA, theme::SUB2));
        });
        w::key_value(ui, "Configuration", |ui| {
            let dir = crate::common::settings::dir().map_or_else(|| "—".into(), |d| d.display().to_string());
            ui.label(theme::T_XS.mono().rich(dir, theme::SUB));
        });
        ui.add_space(theme::S2);
        ui.hyperlink_to(theme::T_XS.rich("Notes de version", theme::PRIMARY), version::notes_url());
    });
}
