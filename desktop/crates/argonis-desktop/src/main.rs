//! Argonis Desktop : consulter les synthèses d'un principal Argonis sans passer par le
//! dashboard web, à travers un lien appairé par QR code et une clé age post-quantique.
//!
//! * `app/` : l'état, les travaux de fond, le cadre (rail, palette) et une page par fichier ;
//! * `ui/` : le design system (jetons, mouvement, composants) ;
//! * `platform/` : mises à jour automatiques et installation sur le poste ;
//! * `common/` : réglages, version, dates, QR code ;
//! * `mcp/` : le serveur MCP local (`argonis-desktop mcp`) pour un assistant IA.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")] // pas de console sous Windows

mod app;
mod common;
mod mcp;
mod platform;
mod ui;

use crate::common::cli;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use argonis_client::ProfileStore;
use eframe::egui;

use crate::app::RunMode;
use crate::common::{settings, version};

const HELP: &str = "Argonis Desktop

Usage : argonis-desktop [--demo] [--profiles <fichier>]

  --demo                 démarre un faux serveur local avec des données d'exemple,
                         pour essayer l'application sans principal Argonis
  --profiles <fichier>   fichier des serveurs appairés (par défaut, dans le dossier
                         de configuration de l'utilisateur)
  --screenshot <png>     (vérification) enregistre une capture de la fenêtre puis quitte
                         (ARGONIS_PAGE=overview|findings|pair|settings choisit la page,
                         ARGONIS_SOBER=1 le mode sobre)
  --install              installe le programme et son raccourci (macOS : ~/Applications/Argonis.app)
  --uninstall            retire les raccourcis et le programme installés (réglages gardés)
  --version              affiche la version

Assistant IA (MCP) :
  mcp                    serveur MCP sur l'entrée et la sortie standard : un assistant
                         (Claude…) lit et traite les failles des serveurs appairés
  mcp install            l'inscrit auprès de Claude Code et de Claude Desktop
  mcp uninstall          l'en retire
  mcp status             où il est inscrit
  mcp --demo             sur le faux serveur de démonstration
";

/// `argonis-desktop mcp …`
fn mcp_main(args: &[String]) -> i32 {
    let mut demo = false;
    let mut profiles: Option<PathBuf> = None;
    let mut action = "serve";
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--demo" => demo = true,
            "--profiles" => profiles = it.next().map(PathBuf::from),
            "install" | "uninstall" | "status" | "serve" => action = a.as_str(),
            _ => {
                cli::err(HELP.trim_end());
                return 2;
            }
        }
    }
    let print = |lines: Vec<Result<String, String>>| {
        let (ok, text) = mcp::setup::report(&lines);
        cli::out(text);
        i32::from(!ok)
    };
    match action {
        "install" => {
            let code = print(mcp::setup::register());
            if code == 0 {
                cli::out(format_args!("\nDans une session : « utilise le MCP d'Argonis »."));
            }
            code
        }
        "uninstall" => print(mcp::setup::unregister()),
        "status" => {
            cli::out(format_args!("programme : {}", mcp::setup::program().display()));
            for c in mcp::setup::status() {
                let state = match c.registered {
                    Some(true) => "inscrit",
                    Some(false) => "non inscrit",
                    None => "absent",
                };
                cli::out(format_args!("{} : {state} ({})", c.name, c.detail));
            }
            0
        }
        _ => mcp::run(ProfileStore::new(profiles.unwrap_or_else(settings::profiles_path)), demo),
    }
}

/// Un plantage laisse `crash.log` dans le dossier de configuration : sous Windows il n'y a pas de
/// console où lire le message.
fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(dir) = settings::dir() {
            let _ = std::fs::create_dir_all(&dir);
            let text = format!(
                "Argonis Desktop {}\n{info}\n{}\n",
                version::VERSION,
                std::backtrace::Backtrace::force_capture()
            );
            let _ = std::fs::write(dir.join("crash.log"), text);
        }
        default(info);
    }));
}

fn main() -> eframe::Result {
    install_panic_hook();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().is_some_and(|a| a == "mcp") {
        std::process::exit(mcp_main(&argv[1..]));
    }
    let mut demo = false;
    let mut profiles: Option<PathBuf> = None;
    let mut shot: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--demo" => demo = true,
            "--profiles" => profiles = args.next().map(PathBuf::from),
            "--screenshot" => shot = args.next().map(PathBuf::from),
            "--install" => {
                let code = platform::install::install_cli();
                std::process::exit(code);
            }
            "--uninstall" => {
                let code = platform::install::uninstall();
                settings::forget_install();
                std::process::exit(code);
            }
            "--version" | "-V" => {
                cli::out(format_args!("argonis-desktop {}", version::VERSION));
                return Ok(());
            }
            _ => {
                cli::out(HELP.trim_end());
                return Ok(());
            }
        }
    }
    let quiet = shot.is_some();
    if !quiet {
        // Ce programme vient peut-être d'une mise à jour : l'ancien se retire, le système apprend la version
        platform::update::settle();
        platform::install::refresh();
    }

    let store = ProfileStore::new(profiles.unwrap_or_else(|| {
        if demo || quiet {
            // La démonstration ne touche pas aux vrais serveurs appairés.
            std::env::temp_dir().join(format!("argonis-desktop-demo-{}.json", std::process::id()))
        } else {
            settings::profiles_path()
        }
    }));

    let demo = if demo || quiet {
        match argonis_client::mock::MockServer::start("Démo Argonis") {
            Ok(s) => Some(s),
            Err(e) => {
                cli::err(format_args!("démonstration impossible : {e}"));
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let (mut loaded, _salvaged) =
        if quiet { (settings::Settings::default(), false) } else { settings::Settings::load() };
    // ARGONIS_SOBER=1 impose le mode sobre (poste d'entreprise, captures de vérification)
    if std::env::var("ARGONIS_SOBER").is_ok_and(|v| v == "1" || v == "true") {
        loaded.sober = true;
    }
    let run = match shot {
        Some(path) => RunMode::Screenshot { path, frames: 0, done: Arc::new(AtomicBool::new(false)) },
        None => RunMode::Normal,
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Argonis")
        .with_app_id("argonis-desktop")
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size([720.0, 520.0])
        // La barre de titre est celle d'Argonis (voir `app/shell.rs`), la fenêtre a des coins arrondis
        .with_decorations(false)
        .with_transparent(true);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon/argonis.png")) {
        viewport = viewport.with_icon(Arc::new(icon));
    }
    let options = eframe::NativeOptions { viewport, persist_window: !quiet, ..Default::default() };
    eframe::run_native(
        "Argonis",
        options,
        Box::new(move |cc| {
            egui_extras::install_image_loaders(&cc.egui_ctx);
            ui::theme::apply(&cc.egui_ctx);
            Ok(Box::new(app::App::new(cc, store, demo, run, loaded)))
        }),
    )
}
