//! Ce qu'un clic demande : aller quelque part, copier, régler, décider, valider.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use argonis_client::Connection;
use argonis_client::api::Selection;
use argonis_client::error::Error;
use eframe::egui;

use super::screen::{Out, TableState};
use super::{App, Msg, Reload};
use crate::common::text;
use crate::table::filter::Group;
use crate::table::layout::Preset;
use crate::table::query::SortKey;
use crate::views::actions::Actions;
use crate::views::settings::Change;
use crate::views::{Intent, Validation, ViewId, findings};

/// « Sélection validée sur srv-a : 2 éléments attendent encore. »
fn selection_done(node: &str, out: &serde_json::Value) -> String {
    match out.get("pending").and_then(serde_json::Value::as_u64) {
        Some(0) | None => format!("Sélection validée sur {node}."),
        Some(1) => format!("Sélection validée sur {node} : 1 élément attend encore."),
        Some(p) => format!("Sélection validée sur {node} : {p} éléments attendent encore."),
    }
}

impl App {
    /// Ce qu'un écran a produit : ses demandes, sa disposition, sa ligne ouverte
    pub(super) fn after_screen(&mut self, id: &str, out: Out) {
        if out.prefs_changed {
            self.settings.save();
        }
        if self.view == ViewId::Findings
            && let Some(row) = out.open_row
        {
            self.want_sheet(id, row);
        }
        for (intent, note) in out.intents {
            self.run_intent(id, intent, note);
        }
    }

    /// La fiche de la faille ouverte, si on ne l'a pas
    fn want_sheet(&mut self, id: &str, row: usize) {
        let v = self.server(id);
        let Some(vuln) = v.findings.data.as_ref().and_then(|d| d.list.get(row)).map(|f| f.vuln_id.clone()) else {
            return;
        };
        if v.sheets.contains_key(&vuln) || v.sheet_pending.as_deref() == Some(vuln.as_str()) {
            return;
        }
        let Some(conn) = v.conn.clone() else { return };
        v.sheet_pending = Some(vuln.clone());
        let id = id.to_owned();
        self.spawn(move || {
            let r = conn.vuln(&vuln);
            Msg::Vuln(id, vuln, r)
        });
    }

    pub(super) fn run_intent(&mut self, id: &str, intent: Intent, note: String) {
        match intent {
            Intent::Decide { action, status, days, reason } => {
                let note = if note.trim().is_empty() { reason.to_owned() } else { note };
                self.decide(id, action, status, (note, days));
            }
            Intent::Triage { signal, status } => self.write(id, Reload::Intrusion, move |c| {
                c.intrusion_triage(signal, status, &note).map(|_| "Décision enregistrée.".to_owned())
            }),
            Intent::Validate { node, digest, what } => self.validate(id, node, digest, what),
            Intent::Copy(s) => self.copy(s),
            Intent::Review(preset) => {
                if let Some(t) = self.tables.get_mut(&self.view) {
                    t.apply(preset);
                }
            }
            Intent::OpenUrl(url) => self.open_url(url),
            Intent::OpenVuln(vuln) => {
                let filter = Group::all(vec![findings::of_vuln(&vuln)]);
                self.show_findings(Preset::new("", filter, vec![SortKey::desc("priority")]));
            }
            Intent::ShowFindings(preset) => self.show_findings(preset),
            Intent::OpenGesture(action) => self.open_gesture(id, &action),
            Intent::Refresh => self.refresh_current(),
            Intent::Server(server) => self.select(&server),
            Intent::RenameServer(server) => self.rename_server(&server, note.trim()),
            Intent::ForgetServer(server) => self.forget(&server),
            Intent::Pair => self.pairing = true,
            Intent::Setting(change) => self.apply(change),
        }
    }

    /// Rien d'invisible ne part dans le presse-papiers : il pourrait finir dans un terminal
    fn copy(&mut self, s: String) {
        if text::suspicious(&s) {
            self.warn("Rien n'est copié : ce texte porte des caractères invisibles.");
        } else {
            self.ctx.copy_text(s);
            self.notify("Copié.");
        }
    }

    /// Une adresse `https`, et rien d'autre : elle vient du serveur
    fn open_url(&mut self, url: String) {
        if url.starts_with("https://") && !text::suspicious(&url) {
            self.ctx.open_url(egui::OpenUrl::new_tab(url));
        } else {
            self.warn("Adresse refusée : seules les adresses https sont ouvertes.");
        }
    }

    pub(super) fn show_findings(&mut self, preset: Preset) {
        self.tables.entry(ViewId::Findings).or_insert_with(|| TableState::new(ViewId::Findings)).apply(preset);
        self.go(ViewId::Findings);
    }

    /// Ouvre le détail d'un geste dans « À faire »
    pub(super) fn open_gesture(&mut self, id: &str, action: &str) {
        let key = self.server(id).plan.data.as_ref().and_then(|p| {
            let rows = Actions(p);
            rows.row_of(action).map(|r| crate::table::Rows::key(&rows, r))
        });
        let table = self.tables.entry(ViewId::Actions).or_insert_with(|| TableState::new(ViewId::Actions));
        // Un geste décidé ou d'entretien n'est pas dans le preset d'ouverture : on montre tout
        table.apply(Preset::new("", Group::default(), vec![SortKey::asc("part"), SortKey::desc("priority")]));
        table.grid.open = key;
        table.grid.cursor = key;
        self.go(ViewId::Actions);
    }

    fn apply(&mut self, change: Change) {
        match change {
            Change::ReduceMotion(on) => self.settings.reduce_motion = on,
            Change::Notifications(on) => self.settings.notifications = on,
            Change::AutoUpdate(on) => {
                self.settings.auto_update = on;
                self.updater.set_paused(!on);
            }
            Change::Refresh(every) => self.settings.refresh = every,
            Change::CheckUpdate => self.updater.check_now(),
            Change::InstallUpdate => self.install_update(),
            Change::Install => self.start_install(true, true),
            Change::Mcp(on) => self.mcp_register(on),
        }
        self.settings.save();
    }

    /// Une écriture en tâche de fond, avec ce qu'il faudra relire
    fn write(
        &mut self,
        id: &str,
        reload: Reload,
        send: impl FnOnce(&Connection) -> Result<String, Error> + Send + 'static,
    ) {
        let Some(conn) = self.server(id).conn.clone() else {
            self.warn("Rien n'est envoyé : la session avec ce serveur n'est pas ouverte.");
            return;
        };
        let id = id.to_owned();
        let conn = Arc::clone(&conn);
        self.spawn(move || Msg::Written(id, reload, send(&conn)));
    }

    /// Décide d'un geste entier (en cours, reporté, risque accepté, ou retirer la décision)
    fn decide(&mut self, id: &str, action: String, status: &'static str, (note, days): (String, u32)) {
        let until = if status == "postponed" {
            let days = u64::from(days.clamp(1, 3650));
            argonis_client::model::rfc3339(SystemTime::now() + Duration::from_secs(days * 86_400))
        } else {
            String::new()
        };
        let said = if status == "open" {
            "Décision retirée : le geste est de nouveau à faire."
        } else {
            "Décision enregistrée : le geste revient de lui-même s'il change ou presse davantage."
        };
        self.write(id, Reload::Plan, move |c| c.decide_action(&action, status, &note, &until).map(|_| said.to_owned()));
    }

    /// Valide la référence d'une machine, telle que la personne l'a relue (`digest`)
    fn validate(&mut self, id: &str, node: String, digest: String, what: Validation) {
        self.write(id, Reload::Intrusion, move |c| match what {
            Validation::All => c.intrusion_validate(&node, &digest).map(|_| format!("Référence de {node} validée.")),
            Validation::Lot(lot) => c
                .intrusion_validate_lot(&node, &lot.keys, &lot.digest)
                .map(|_| format!("{} : validé sur {node}.", lot.title)),
            Validation::Only(keys) => c
                .intrusion_validate_selection(&node, &digest, &Selection::Only(keys))
                .map(|out| selection_done(&node, &out)),
            Validation::Except(keys) => c
                .intrusion_validate_selection(&node, &digest, &Selection::Except(keys))
                .map(|out| selection_done(&node, &out)),
        });
    }
}
