//! Les choix de la personne, enregistrés dans `settings.json` du dossier de configuration de
//! l'utilisateur : jamais celui du programme, pour qu'ils survivent à une mise à jour, à une autre
//! version lancée entre-temps ou au programme retiré puis remis un autre jour.
//!
//! Ce qui les protège :
//! * un fichier est remplacé d'un bloc (`write_whole`) : une écriture coupée ne laisse jamais un
//!   demi-fichier ;
//! * une valeur que ce binaire ne sait pas lire (celle d'une autre version) ne coûte que cette
//!   valeur, jamais tout le fichier (`Settings::salvage`) ;
//! * un fichier qui n'est plus du JSON laisse place à la copie du dernier bon démarrage
//!   (`settings.bak.json`) et est lui-même mis de côté (`settings.broken.json`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Le dossier de configuration (`~/.config/argonis-desktop`, `%APPDATA%\Argonis\argonis-desktop\config`).
pub fn dir() -> Option<PathBuf> {
    directories::ProjectDirs::from("org", "Argonis", "argonis-desktop").map(|d| d.config_dir().to_path_buf())
}

/// Le fichier des serveurs appairés.
pub fn profiles_path() -> PathBuf {
    dir().map(|d| d.join("profiles.json")).unwrap_or_else(|| PathBuf::from("argonis-profiles.json"))
}

/// Périodicité du rafraîchissement automatique d'un serveur ouvert.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum Refresh {
    Minute,
    #[default]
    FiveMinutes,
    QuarterHour,
    Never,
}

impl Refresh {
    pub const ALL: [Refresh; 4] = [Refresh::Minute, Refresh::FiveMinutes, Refresh::QuarterHour, Refresh::Never];

    pub fn every(self) -> Option<std::time::Duration> {
        match self {
            Refresh::Minute => Some(std::time::Duration::from_secs(60)),
            Refresh::FiveMinutes => Some(std::time::Duration::from_secs(300)),
            Refresh::QuarterHour => Some(std::time::Duration::from_secs(900)),
            Refresh::Never => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Refresh::Minute => "Chaque minute",
            Refresh::FiveMinutes => "Toutes les 5 minutes",
            Refresh::QuarterHour => "Tous les quarts d'heure",
            Refresh::Never => "À la demande",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    /// Moins de mouvement : tout montre son état final, seules les couleurs se fondent.
    pub reduce_motion: bool,
    /// Chercher, télécharger et proposer les nouvelles versions.
    pub auto_update: bool,
    pub refresh: Refresh,
    /// L'installation a déjà été proposée (une seule fois).
    pub install_asked: bool,
    /// Le serveur ouvert à la fermeture.
    pub last_server: String,
    /// Le paysage en bandeau de la vue d'ensemble (une lanterne par faille critique).
    pub landscape: bool,
    /// Mode sobre : ni paysage, ni animation, ni graphique décoratif, ni dock flottant.
    /// L'interface devient prévisible et discrète, pour un poste de travail d'entreprise.
    pub sober: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            reduce_motion: false,
            auto_update: true,
            refresh: Refresh::default(),
            install_asked: false,
            last_server: String::new(),
            landscape: true,
            sober: false,
        }
    }
}

impl Settings {
    /// Lit les réglages : les valeurs lisibles sont gardées une à une.
    /// Le second champ dit si le fichier était abîmé et a été remplacé.
    pub fn load() -> (Settings, bool) {
        match dir() {
            Some(d) => Self::load_from(&d),
            None => (Settings::default(), false),
        }
    }

    pub fn load_from(dir: &Path) -> (Settings, bool) {
        let file = dir.join("settings.json");
        let backup = dir.join("settings.bak.json");
        let text = match std::fs::read_to_string(&file) {
            Ok(t) => t,
            Err(_) => return (Settings::default(), false),
        };
        match serde_json::from_str::<Value>(&text) {
            Ok(v) => {
                let s = Self::salvage(&v);
                // Copie du dernier bon démarrage
                let _ = write_whole(&backup, text.as_bytes());
                (s, false)
            }
            Err(_) => {
                let _ = std::fs::rename(&file, dir.join("settings.broken.json"));
                let s = std::fs::read_to_string(&backup)
                    .ok()
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                    .map(|v| Self::salvage(&v))
                    .unwrap_or_default();
                (s, true)
            }
        }
    }

    /// Champ par champ : une valeur illisible redevient celle par défaut sans emporter les autres.
    fn salvage(v: &Value) -> Settings {
        let default = serde_json::to_value(Settings::default()).unwrap_or_default();
        let (Some(src), Some(mut out)) = (v.as_object(), default.as_object().cloned()) else {
            return Settings::default();
        };
        for (k, got) in src {
            if !out.contains_key(k) {
                continue;
            }
            let mut trial: Map<String, Value> = out.clone();
            trial.insert(k.clone(), got.clone());
            if serde_json::from_value::<Settings>(Value::Object(trial.clone())).is_ok() {
                out = trial;
            }
        }
        serde_json::from_value(Value::Object(out)).unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(d) = dir() else { return };
        self.save_to(&d);
    }

    pub fn save_to(&self, dir: &Path) {
        if std::fs::create_dir_all(dir).is_err() {
            return;
        }
        if let Ok(text) = serde_json::to_string_pretty(self) {
            let _ = write_whole(&dir.join("settings.json"), text.as_bytes());
        }
    }
}

/// Le fichier remplacé d'un bloc : écrit à côté, puis renommé.
pub fn write_whole(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// L'installation sera reproposée par un prochain démarrage (après une désinstallation).
pub fn forget_install() {
    let (mut s, _) = Settings::load();
    s.install_asked = false;
    s.save();
}

/// L'installation est faite : elle n'est plus proposée.
pub fn mark_install_asked() {
    let (mut s, _) = Settings::load();
    s.install_asked = true;
    s.save();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("argonis-settings-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn what_is_saved_is_read_back() {
        let d = folder("roundtrip");
        let s = Settings {
            reduce_motion: true,
            refresh: Refresh::QuarterHour,
            last_server: "abc".into(),
            ..Default::default()
        };
        s.save_to(&d);
        assert_eq!(Settings::load_from(&d), (s, false));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_value_from_another_version_costs_only_itself() {
        let d = folder("salvage");
        std::fs::write(
            d.join("settings.json"),
            r#"{"reduce_motion": true, "refresh": "EveryDecade", "auto_update": "yes", "from_the_future": 1}"#,
        )
        .unwrap();
        let (s, broken) = Settings::load_from(&d);
        assert!(!broken);
        assert!(s.reduce_motion, "the readable value stays");
        assert_eq!(s.refresh, Refresh::FiveMinutes, "the unknown choice falls back");
        assert!(s.auto_update, "a value of the wrong type falls back");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_broken_file_gives_way_to_the_last_good_copy() {
        let d = folder("broken");
        Settings { reduce_motion: true, ..Default::default() }.save_to(&d);
        assert!(Settings::load_from(&d).0.reduce_motion); // writes the .bak
        std::fs::write(d.join("settings.json"), "{ not json").unwrap();
        let (s, broken) = Settings::load_from(&d);
        assert!(broken && s.reduce_motion);
        assert!(d.join("settings.broken.json").exists() && !d.join("settings.json").exists());
        let _ = std::fs::remove_dir_all(d);
    }
}
