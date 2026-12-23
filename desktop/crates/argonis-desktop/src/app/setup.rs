//! La vue Réglages : les serveurs appairés et les choix de la personne, un par ligne.

use argonis_client::Profile;
use argonis_client::model::DeviceStatus;
use eframe::egui;

use super::need::Need;
use super::screen::{self, Screen, TableState};
use super::{App, InstallState};
use crate::common::settings::{Refresh, Settings};
use crate::common::version;
use crate::platform::install;
use crate::platform::update::{self, Status, Why};
use crate::table::{Rows as _, Tone};
use crate::ui::icons::Icon;
use crate::views::settings::{Change, Control, SettingRow, SettingRows};
use crate::views::{Act, Intent, ViewId};

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    if app.mcp.clients.is_none() && !app.mcp.busy && !app.is_screenshot() {
        app.mcp_refresh();
    }
    let rows = SettingRows(rows(app));
    // Les lignes sont peu nombreuses : leur empreinte suffit à dire qu'elles ont changé
    let stamp =
        rows.0.iter().enumerate().fold(0_u64, |a, (i, r)| {
            a.rotate_left(7) ^ rows.key(i) ^ crate::table::key_of(&[&format!("{:?}", r.control)])
        });
    let detail = |row| crate::views::settings::detail(&rows, row);
    let screen = Screen {
        view: ViewId::Settings,
        rows: &rows,
        version: stamp,
        headline: (format!("Argonis Desktop {}", version::VERSION), Tone::Neutral),
        facets: Vec::new(),
        banners: Vec::new(),
        empty: (String::new(), String::new()),
        selection_acts: &|_| Vec::new(),
        detail: &detail,
        sheet_loading: false,
    };
    let table = app.tables.entry(ViewId::Settings).or_insert_with(|| TableState::new(ViewId::Settings));
    let prefs = app.settings.tables.entry("settings".to_owned()).or_default();
    let out = screen::show(ui, &screen, table, prefs);
    app.after_screen("", out);
}

fn row(id: &str, group: &'static str, name: &str, hint: impl Into<String>, control: Control) -> SettingRow {
    SettingRow { id: id.to_owned(), group, name: name.to_owned(), hint: hint.into(), control, acts: Vec::new() }
}

fn switch(id: &str, group: &'static str, name: &str, hint: &str, (on, change): (bool, Change)) -> SettingRow {
    let label = if on { "Désactiver" } else { "Activer" };
    let mut r = row(id, group, name, hint, Control::Switch(on, change));
    r.acts = vec![Act::new(label, Icon::Check, Intent::Setting(change)).then(hint)];
    r
}

fn value(s: impl Into<String>, tone: Tone) -> Control {
    Control::Value(s.into(), tone)
}

fn rows(app: &App) -> Vec<SettingRow> {
    let mut out: Vec<SettingRow> = app.profiles.iter().map(|p| server(app, p)).collect();
    let mut pair =
        row("pair", "servers", "Appairer un serveur", "Avec le QR code du dashboard", value("", Tone::Muted));
    pair.acts = vec![Act::new("Appairer", Icon::Plus, Intent::Pair).then("Ouvre l'écran d'appairage")];
    out.push(pair);
    preferences(&app.settings, &mut out);
    updates(app, &mut out);
    out.extend(installation(app));
    out.push(assistant(app));
    about(&mut out);
    out
}

fn server(app: &App, p: &Profile) -> SettingRow {
    let need = app.servers.get(&p.device_id).map_or_else(
        || if p.status == DeviceStatus::Approved { Need::Unknown } else { Need::Pending },
        |d| Need::of(p, d),
    );
    let current = app.current.as_deref() == Some(p.device_id.as_str());
    let shown = if current { format!("Ouvert · {}", need.short()) } else { need.short() };
    let mut r = row(&p.device_id, "servers", p.label(), p.url.clone(), value(shown, need.tone()));
    let id = || p.device_id.clone();
    r.acts = vec![
        Act::new("Ouvrir", Icon::Server, Intent::Server(id())).then("Montre les données de ce serveur"),
        Act::new("Renommer", Icon::Settings, Intent::RenameServer(id()))
            .then("Ce nom ne change qu'ici, sur ce poste")
            .needs_note(),
        Act::new("Oublier", Icon::Close, Intent::ForgetServer(id()))
            .then("Révoque ce poste sur le serveur et supprime sa clé d'ici. Ne se défait pas.")
            .tone(Tone::Danger)
            .confirm(),
    ];
    r
}

fn preferences(s: &Settings, out: &mut Vec<SettingRow>) {
    out.push(switch(
        "motion",
        "display",
        "Réduire les animations",
        "Ni mouvement ni effet de trame : chaque élément montre son état final.",
        (s.reduce_motion, Change::ReduceMotion(!s.reduce_motion)),
    ));
    let mut refresh = row(
        "refresh",
        "data",
        "Actualisation automatique",
        "Tous les serveurs appairés, tant que le programme est ouvert.",
        value(s.refresh.label(), Tone::Neutral),
    );
    refresh.acts = Refresh::ALL
        .into_iter()
        .filter(|&r| r != s.refresh)
        .map(|r| Act::new(r.label(), Icon::Refresh, Intent::Setting(Change::Refresh(r))).then("Change le rythme"))
        .collect();
    out.push(refresh);
    out.push(switch(
        "notifications",
        "data",
        "Notifications",
        "Une par geste urgent nouveau, discrète la nuit. Un clic ouvre le geste.",
        (s.notifications, Change::Notifications(!s.notifications)),
    ));
}

fn update_state(app: &App) -> (String, Tone) {
    if !app.updater.follows() {
        let why = match app.updater.why_not {
            Some(Why::NotReleased) | None => "Compilation locale : rien n'est cherché",
            Some(Why::NoPlatform) => "Aucune version publiée pour ce système",
            Some(Why::ReadOnly) => "Dossier du programme en lecture seule",
        };
        return (why.to_owned(), Tone::Muted);
    }
    if !app.settings.auto_update {
        return ("En pause".to_owned(), Tone::Muted);
    }
    match app.updater.status() {
        Status::Idle => ("Recherche en cours…".to_owned(), Tone::Muted),
        Status::UpToDate => ("Dernière version".to_owned(), Tone::Ok),
        Status::Downloading(v) => (format!("Téléchargement de {}…", update::short(&v)), Tone::Accent),
        Status::Ready(v) => (format!("{} prête à installer", update::short(&v)), Tone::Accent),
        Status::Failed(e) => (format!("Échec : {e}"), Tone::Warn),
    }
}

fn updates(app: &App, out: &mut Vec<SettingRow>) {
    let auto = app.settings.auto_update;
    out.push(switch(
        "auto-update",
        "app",
        "Mises à jour automatiques",
        "Cherche et télécharge les nouvelles versions ; l'installation attend votre clic.",
        (auto, Change::AutoUpdate(!auto)),
    ));
    let (text, tone) = update_state(app);
    let mut r = row("update", "app", "Mise à jour", text.clone(), value(text, tone));
    if matches!(app.updater.status(), Status::Ready(_)) {
        r.acts = vec![
            Act::new("Installer et relancer", Icon::Download, Intent::Setting(Change::InstallUpdate))
                .then("Remplace le programme et le redémarre"),
        ];
    } else if app.updater.follows() && auto {
        r.acts =
            vec![Act::new("Vérifier", Icon::Refresh, Intent::Setting(Change::CheckUpdate)).then("Cherche maintenant")];
    }
    out.push(r);
}

fn installation(app: &App) -> Option<SettingRow> {
    let places = install::Places::of_this_pc()?;
    let exe = std::env::current_exe().ok()?;
    let at_home = install::state(&places, &exe).at_home;
    let working = app.install == InstallState::Working;
    let (state, tone) = if working {
        ("Installation en cours…", Tone::Muted)
    } else if at_home {
        ("Installé", Tone::Ok)
    } else {
        ("Non installé", Tone::Muted)
    };
    let hint = "Programme, icône et raccourcis dans votre dossier utilisateur.";
    let mut r = row("install", "app", "Installation sur ce poste", hint, value(state, tone));
    if !working {
        let label = if at_home { "Réparer les raccourcis" } else { "Installer sur ce poste" };
        r.acts = vec![Act::new(label, Icon::Download, Intent::Setting(Change::Install)).then(hint)];
    }
    Some(r)
}

fn assistant(app: &App) -> SettingRow {
    let clients = app.mcp.clients.as_deref().unwrap_or_default();
    let present: Vec<_> = clients.iter().filter(|c| c.registered.is_some()).collect();
    let on = !present.is_empty() && present.iter().all(|c| c.registered == Some(true));
    let (state, tone) = if app.mcp.clients.is_none() || app.mcp.busy {
        ("Recherche…".to_owned(), Tone::Muted)
    } else if present.is_empty() {
        ("Aucun assistant trouvé".to_owned(), Tone::Muted)
    } else if on {
        let names: Vec<&str> = present.iter().map(|c| c.name).collect();
        (format!("Branché : {}", names.join(", ")), Tone::Ok)
    } else {
        ("Non branché".to_owned(), Tone::Muted)
    };
    let report = app.mcp.report.as_ref().map_or_else(String::new, |(_, t)| format!("\n{t}"));
    let hint = format!("Donne à Claude l'accès aux failles et au suivi des serveurs appairés.{report}");
    let mut r = row("mcp", "app", "Assistant IA (serveur MCP)", hint, value(state, tone));
    if !present.is_empty() && !app.mcp.busy {
        let label = if on { "Réinscrire" } else { "Brancher Claude" };
        r.acts = vec![
            Act::new(label, Icon::Download, Intent::Setting(Change::Mcp(true)))
                .then("Inscrit ce programme auprès des assistants du poste"),
        ];
        if on {
            r.acts.push(
                Act::new("Débrancher", Icon::Close, Intent::Setting(Change::Mcp(false)))
                    .then("Retire l'inscription auprès des assistants"),
            );
        }
    }
    r
}

fn about(out: &mut Vec<SettingRow>) {
    let mut v = row("version", "about", "Version", version::GIT_SHA, value(version::VERSION, Tone::Neutral));
    v.acts = vec![
        Act::new("Notes de version", Icon::Link, Intent::OpenUrl(version::notes_url())).then("Ouvre le navigateur"),
    ];
    out.push(v);
    let dir = crate::common::settings::dir().map_or_else(|| "—".into(), |d| d.display().to_string());
    let mut c = row("config", "about", "Dossier de configuration", dir.clone(), value("", Tone::Muted));
    c.acts = vec![Act::new("Copier le chemin", Icon::Command, Intent::Copy(dir)).then("Dans le presse-papiers")];
    out.push(c);
}
