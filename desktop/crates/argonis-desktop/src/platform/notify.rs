//! Notifications du système : une par geste urgent nouveau, jamais une par faille.
//!
//! Sous Linux, `notify-send` (libnotify) : un clic sur la notification la ferme et rouvre le
//! geste (action « default », attendue avec `--wait`). La nuit, la notification est discrète
//! (urgence basse, sans son) ; le serveur de notifications du bureau en fait ce qu'il sait faire,
//! et « Ne pas déranger » reste son affaire. Sous macOS, `osascript` : le clic n'y revient pas au
//! programme. Ailleurs, rien n'est affiché : la vue d'ensemble et la marque des projets le disent.

use std::process::{Command, Stdio};

/// Une notification : un titre court, le geste en une ligne.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub title: String,
    pub body: String,
    /// La nuit : sans son, urgence basse
    pub quiet: bool,
}

/// Affiche la notification sans bloquer ; `on_click` est appelé si l'on clique dessus (là où le
/// système le permet).
pub fn send(note: Note, on_click: impl FnOnce() + Send + 'static) {
    std::thread::spawn(move || {
        if show(&note) {
            on_click();
        }
    });
}

/// Affiche, attend la fermeture ; vrai si l'on a cliqué la notification.
#[cfg(target_os = "linux")]
fn show(note: &Note) -> bool {
    let run =
        |args: &[String]| Command::new("notify-send").args(args).stdin(Stdio::null()).stderr(Stdio::null()).output();
    match run(&linux_args(note, true)) {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim() == "default",
        // Un libnotify d'avant les actions (0.7.9) refuse --action : sans clic, mais affichée
        Ok(_) => {
            let _ = run(&linux_args(note, false));
            false
        }
        Err(_) => false,
    }
}

#[cfg(target_os = "macos")]
fn show(note: &Note) -> bool {
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let sound = if note.quiet { "" } else { " sound name \"default\"" };
    let script = format!("display notification \"{}\" with title \"{}\"{sound}", quote(&note.body), quote(&note.title));
    let _ = Command::new("osascript").args(["-e", &script]).stdin(Stdio::null()).output();
    false
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const fn show(_note: &Note) -> bool {
    false
}

/// Les arguments de `notify-send` ; `click` : attendre le clic sur la notification.
#[cfg_attr(not(any(target_os = "linux", test)), expect(dead_code, reason = "notify-send n'existe que sous Linux"))]
fn linux_args(note: &Note, click: bool) -> Vec<String> {
    let mut a = vec!["--app-name=Argonis".to_owned(), "--category=security".to_owned()];
    if note.quiet {
        a.push("--urgency=low".into());
        a.push("--hint=boolean:suppress-sound:true".into());
    }
    if click {
        a.push("--action=default=Voir le geste".into());
        a.push("--wait".into());
    }
    a.push(note.title.clone());
    a.push(note.body.clone());
    a
}

/// La nuit, entre 22 h et 7 h, heure du poste (celle du ciel du paysage).
pub fn night() -> bool {
    let h = crate::ui::landscape::local_hour();
    !(7.0..22.0).contains(&h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn night_notes_are_quiet_and_a_click_opens_the_gesture() {
        let note = Note { title: "Argonis · Prod".into(), body: "Reconstruire l'image de API".into(), quiet: true };
        let a = linux_args(&note, true);
        assert!(
            a.contains(&"--urgency=low".to_owned()) && a.contains(&"--hint=boolean:suppress-sound:true".to_owned())
        );
        assert!(a.contains(&"--wait".to_owned()) && a.iter().any(|x| x.starts_with("--action=default=")));
        // Le titre et le corps en derniers, tels quels : jamais interprétés par un shell
        assert_eq!(a[a.len() - 2..], ["Argonis · Prod".to_owned(), "Reconstruire l'image de API".to_owned()]);
        let day = linux_args(&Note { quiet: false, ..note }, false);
        assert!(!day.iter().any(|x| x.contains("urgency") || x.contains("wait") || x.contains("action")));
    }
}
