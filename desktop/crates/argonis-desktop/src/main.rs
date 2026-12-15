//! Argonis Desktop : consulter les synthèses d'un principal Argonis sans passer par le
//! dashboard web, à travers un lien appairé par QR code et une clé age post-quantique.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")] // pas de console sous Windows

mod app;
mod qr;
mod theme;
mod time;
mod views;

use std::path::PathBuf;

use argonis_client::ProfileStore;

const HELP: &str = "Argonis Desktop

Usage : argonis-desktop [--demo] [--profiles <fichier>]

  --demo                 démarre un faux serveur local avec des données d'exemple,
                         pour essayer l'application sans principal Argonis
  --profiles <fichier>   fichier des serveurs appairés (par défaut, dans le dossier
                         de configuration de l'utilisateur)
";

fn main() -> eframe::Result {
    let mut demo = false;
    let mut profiles: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--demo" => demo = true,
            "--profiles" => profiles = args.next().map(PathBuf::from),
            "--version" | "-V" => {
                println!("argonis-desktop {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            _ => {
                print!("{HELP}");
                return Ok(());
            }
        }
    }

    let store = ProfileStore::new(profiles.unwrap_or_else(|| {
        if demo {
            // La démonstration ne touche pas aux vrais serveurs appairés.
            std::env::temp_dir().join(format!("argonis-desktop-demo-{}.json", std::process::id()))
        } else {
            default_profiles_path()
        }
    }));

    let demo = if demo {
        match argonis_client::mock::MockServer::start("Démo Argonis") {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("démonstration impossible : {e}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Argonis")
            .with_app_id("argonis-desktop")
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([900.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Argonis",
        options,
        Box::new(move |cc| {
            theme::apply(&cc.egui_ctx);
            Ok(Box::new(app::App::new(cc.egui_ctx.clone(), store, demo)))
        }),
    )
}

fn default_profiles_path() -> PathBuf {
    directories::ProjectDirs::from("org", "Argonis", "argonis-desktop")
        .map(|d| d.config_dir().join("profiles.json"))
        .unwrap_or_else(|| PathBuf::from("argonis-profiles.json"))
}
