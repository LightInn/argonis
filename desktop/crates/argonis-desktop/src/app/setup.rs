//! La vue Réglages : les serveurs appairés et les choix de la personne, un par ligne.

use argonis_client::Profile;
use argonis_client::model::DeviceStatus;
use eframe::egui;

use super::need::{Need, plural};
use super::screen::{self, Screen, TableState};
use super::{App, InstallState};
use crate::common::settings::{Refresh, Settings};
use crate::common::version;
use crate::platform::install;
use crate::platform::update::{self, Status, Why};
use crate::table::{Rows as _, Tone};
use crate::ui::icons::Icon;
use crate::views::settings::{Change, SettingRow, SettingRows};
use crate::views::{Act, Intent, ViewId};

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    if app.mcp.clients.is_none() && !app.mcp.busy && !app.is_screenshot() {
        app.mcp_refresh();
    }
    let rows = SettingRows(rows(app));
    // Les lignes sont peu nombreuses : leur empreinte suffit à dire qu'elles ont changé
    let stamp = rows
        .0
        .iter()
        .enumerate()
        .fold(0_u64, |a, (i, r)| a.rotate_left(7) ^ rows.key(i) ^ crate::table::key_of(&[&r.state.0]));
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

fn row(id: &str, group: &'static str, name: &str, hint: impl Into<String>, state: (String, Tone)) -> SettingRow {
    SettingRow { id: id.to_owned(), group, name: name.to_owned(), hint: hint.into(), state, acts: Vec::new() }
}

fn state(s: impl Into<String>, tone: Tone) -> (String, Tone) {
    (s.into(), tone)
}

/// Une case : sa valeur, ce qu'elle change, et ce que fera le bouton pour l'activer puis pour la
/// désactiver
type Positions = (bool, fn(bool) -> Change, [&'static str; 2]);

/// Un réglage à deux positions : un seul bouton, vers l'autre, et ce qu'il fera
fn toggle(id: &str, group: &'static str, name: &str, hint: &str, (on, change, then): Positions) -> SettingRow {
    let [enable, disable] = then;
    let (now, label, then) = if on {
        (state("Activé", Tone::Ok), "Désactiver", disable)
    } else {
        (state("Désactivé", Tone::Muted), "Activer", enable)
    };
    let mut r = row(id, group, name, hint, now);
    r.acts = vec![Act::new(label, Icon::Check, Intent::Setting(change(!on))).then(then)];
    r
}

fn rows(app: &App) -> Vec<SettingRow> {
    let mut out: Vec<SettingRow> = app.profiles.iter().map(|p| server(app, p)).collect();
    out.push(pairing(app.profiles.len()));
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
    let mut r = row(&p.device_id, "servers", p.label(), p.url.clone(), state(shown, need.tone()));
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

fn pairing(paired: usize) -> SettingRow {
    let now = match paired {
        0 => "Aucun serveur".to_owned(),
        n => format!("{n} {}", plural(n, "serveur appairé", "serveurs appairés")),
    };
    let hint = "Avec le QR code du dashboard";
    let mut r = row("pair", "servers", "Appairer un serveur", hint, state(now, Tone::Muted));
    r.acts = vec![Act::new("Appairer", Icon::Plus, Intent::Pair).then("Ouvre l'écran d'appairage")];
    r
}

/// Ce que fera le choix d'un rythme
const fn rhythm(every: Refresh) -> &'static str {
    match every {
        Refresh::Minute => "Relit tous les serveurs chaque minute.",
        Refresh::FiveMinutes => "Relit tous les serveurs toutes les 5 minutes.",
        Refresh::QuarterHour => "Relit tous les serveurs tous les quarts d'heure.",
        Refresh::Never => "Plus de relecture automatique : F5 ou « Actualiser ».",
    }
}

fn preferences(s: &Settings, out: &mut Vec<SettingRow>) {
    out.push(toggle(
        "motion",
        "display",
        "Réduire les animations",
        "Ni mouvement ni effet de trame : chaque élément montre son état final.",
        (
            s.reduce_motion,
            Change::ReduceMotion,
            ["Coupe les mouvements et les effets de trame.", "Les mouvements et les effets reviennent."],
        ),
    ));
    let mut refresh = row(
        "refresh",
        "data",
        "Actualisation automatique",
        "Tous les serveurs appairés, tant que le programme est ouvert.",
        state(s.refresh.label(), Tone::Neutral),
    );
    refresh.acts = Refresh::ALL
        .into_iter()
        .filter(|&r| r != s.refresh)
        .map(|r| Act::new(r.label(), Icon::Refresh, Intent::Setting(Change::Refresh(r))).then(rhythm(r)))
        .collect();
    out.push(refresh);
    out.push(toggle(
        "notifications",
        "data",
        "Notifications",
        "Une par geste urgent nouveau, discrète la nuit. Un clic ouvre le geste.",
        (
            s.notifications,
            Change::Notifications,
            ["Le système vous prévient de chaque geste urgent nouveau.", "Plus aucune notification du système."],
        ),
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
    out.push(toggle(
        "auto-update",
        "app",
        "Mises à jour automatiques",
        "Cherche et télécharge les nouvelles versions ; l'installation attend votre clic.",
        (
            auto,
            Change::AutoUpdate,
            [
                "Cherche et télécharge les nouvelles versions, sans les installer.",
                "Plus aucune version n'est cherchée ni téléchargée.",
            ],
        ),
    ));
    let (text, tone) = update_state(app);
    let hint = "La version de ce programme, comparée aux versions publiées.";
    let mut r = row("update", "app", "Mise à jour", hint, state(text, tone));
    if matches!(app.updater.status(), Status::Ready(_)) {
        r.acts = vec![
            Act::new("Installer et relancer", Icon::Download, Intent::Setting(Change::InstallUpdate))
                .then("Remplace le programme et le redémarre. Se clique deux fois.")
                .confirm(),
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
    let (now, tone) = if working {
        ("Installation en cours…", Tone::Muted)
    } else if at_home {
        ("Installé", Tone::Ok)
    } else {
        ("Non installé", Tone::Muted)
    };
    let hint = "Programme, icône et raccourcis dans votre dossier utilisateur.";
    let mut r = row("install", "app", "Installation sur ce poste", hint, state(now, tone));
    if !working {
        let (label, then) = if at_home {
            ("Réparer les raccourcis", "Recrée l'icône et les raccourcis.")
        } else {
            ("Installer sur ce poste", "Copie le programme et crée ses raccourcis ; il peut redémarrer.")
        };
        r.acts = vec![Act::new(label, Icon::Download, Intent::Setting(Change::Install)).then(then)];
    }
    Some(r)
}

fn assistant(app: &App) -> SettingRow {
    let clients = app.mcp.clients.as_deref().unwrap_or_default();
    let present: Vec<_> = clients.iter().filter(|c| c.registered.is_some()).collect();
    let on = !present.is_empty() && present.iter().all(|c| c.registered == Some(true));
    let (now, tone) = if app.mcp.clients.is_none() || app.mcp.busy {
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
    let mut r = row("mcp", "app", "Assistant IA (serveur MCP)", hint, state(now, tone));
    if !present.is_empty() && !app.mcp.busy {
        let label = if on { "Réinscrire" } else { "Brancher Claude" };
        r.acts = vec![
            Act::new(label, Icon::Download, Intent::Setting(Change::Mcp(true)))
                .then("Inscrit ce programme auprès des assistants du poste"),
        ];
        if on {
            r.acts.push(
                Act::new("Débrancher", Icon::Close, Intent::Setting(Change::Mcp(false)))
                    .then("Retire l'inscription auprès des assistants. Se clique deux fois.")
                    .confirm(),
            );
        }
    }
    r
}

fn about(out: &mut Vec<SettingRow>) {
    let revision = format!("Révision {}", version::GIT_SHA);
    let mut v = row("version", "about", "Version", revision, state(version::VERSION, Tone::Neutral));
    v.acts = vec![
        Act::new("Notes de version", Icon::Link, Intent::OpenUrl(version::notes_url())).then("Ouvre le navigateur"),
    ];
    out.push(v);
    let dir = crate::common::settings::dir().map_or_else(|| "—".into(), |d| d.display().to_string());
    let hint = "Les serveurs appairés et vos choix y sont gardés.";
    let mut c = row("config", "about", "Dossier de configuration", hint, state(dir.clone(), Tone::Muted));
    c.acts = vec![Act::new("Copier le chemin", Icon::Command, Intent::Copy(dir)).then("Dans le presse-papiers")];
    out.push(c);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::views::Block;
    use crate::views::settings::detail;

    fn rows_of(s: &Settings) -> SettingRows {
        let mut out = vec![pairing(2)];
        preferences(s, &mut out);
        about(&mut out);
        SettingRows(out)
    }

    #[test]
    fn every_setting_states_its_value_and_offers_its_control_in_the_panel() {
        let rows = rows_of(&Settings::default());
        for (i, r) in rows.0.iter().enumerate() {
            assert!(!r.state.0.is_empty(), "{} : sans état", r.id);
            let d = detail(&rows, i).unwrap();
            assert!(matches!(&d.blocks[0], Block::Facts(f) if f[0].1 == r.state.0), "{}", r.id);
            assert!(!d.acts.is_empty() && d.acts.iter().all(|a| !a.consequence.is_empty()), "{}", r.id);
        }
    }

    #[test]
    fn a_two_position_setting_offers_the_other_one() {
        let off = Settings { reduce_motion: false, notifications: false, ..Settings::default() };
        let on = Settings { reduce_motion: true, notifications: true, ..Settings::default() };
        for (s, now, label, target) in [(off, "Désactivé", "Activer", true), (on, "Activé", "Désactiver", false)] {
            let rows = rows_of(&s);
            let of = |id: &str| rows.0.iter().find(|r| r.id == id).unwrap();
            for (id, change) in
                [("motion", Change::ReduceMotion(target)), ("notifications", Change::Notifications(target))]
            {
                let r = of(id);
                assert_eq!((r.state.0.as_str(), r.acts.len()), (now, 1), "{id}");
                assert_eq!((r.acts[0].label.as_str(), &r.acts[0].intent), (label, &Intent::Setting(change)), "{id}");
            }
        }
    }
}
