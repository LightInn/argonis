//! Notifications du système : une par geste urgent nouveau, jamais une par faille.
//!
//! Sous Linux, `notify-send` (libnotify) : un clic sur la notification la ferme et rouvre le
//! geste (action « default », attendue avec `--wait`). La nuit, la notification est discrète
//! (urgence basse, sans son) ; le serveur de notifications du bureau en fait ce qu'il sait faire,
//! et « Ne pas déranger » reste son affaire. Sous macOS, `osascript` : le clic n'y revient pas au
//! programme. Ailleurs, rien n'est affiché : la vue d'ensemble et la marque des projets le disent.

use std::process::{Command, Stdio};

use crate::common::{text, time};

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
pub fn send(note: &Note, on_click: impl FnOnce() + Send + 'static) {
    // Le titre et le texte viennent du serveur : une ligne chacun, sans caractère de contrôle
    let clean = |s: &str| text::line(s).into_owned();
    let note = Note { title: clean(&note.title), body: clean(&note.body), quiet: note.quiet };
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
    // Après `--`, un titre qui commence par un tiret reste un titre et non une option ; le texte
    // est lu comme du balisage par la plupart des bureaux, il est donc échappé
    a.push("--".into());
    a.push(note.title.clone());
    a.push(markup_free(&note.body));
    a
}

#[cfg_attr(not(any(target_os = "linux", test)), expect(dead_code, reason = "notify-send n'existe que sous Linux"))]
fn markup_free(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// La nuit, entre 22 h et 7 h, heure du poste.
pub fn night() -> bool {
    !(7..22).contains(&time::local_hour())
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

    #[test]
    fn server_text_is_never_an_option_nor_markup() {
        let note = Note { title: "--icon=/etc/passwd".into(), body: "<a href=x>clic</a> & co".into(), quiet: false };
        let a = linux_args(&note, false);
        assert_eq!(a[a.len() - 3..], ["--", "--icon=/etc/passwd", "&lt;a href=x&gt;clic&lt;/a&gt; &amp; co"]);
    }
}
