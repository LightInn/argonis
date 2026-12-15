//! Quel Argonis Desktop est-ce : la version fabriquée par build.rs (`ARGONIS_DESKTOP_VERSION`) et
//! l'endroit où vivent ses notes de version sur GitHub.
//!
//! * la CI fixe `ARGONIS_DESKTOP_VERSION` : `0.2.0` (stable), `0.2.0-beta.1` (bêta) ;
//! * une compilation locale : `0.2.0-dev+abc1234` (voir `version_scheme.rs`).

// Le build script seul s'en sert ; les tests ci-dessous vérifient le même code.
#[cfg(test)]
include!("version_scheme.rs");

/// La version complète de ce binaire, affichée dans les réglages et dans les rapports.
pub const VERSION: &str = env!("ARGONIS_DESKTOP_VERSION");

/// Le commit dont ce binaire sort (vide hors d'un dépôt git).
pub const GIT_SHA: &str = match option_env!("ARGONIS_GIT_SHA") {
    Some(s) => s,
    None => "",
};

/// Toutes les versions publiées, la plus récente d'abord.
pub const RELEASES_URL: &str = "https://github.com/LightInn/argonis/releases";

/// Où un Argonis Desktop en marche cherche ses mises à jour (`platform/update.rs`) : l'adresse
/// publique d'un bucket lisible sans compte (le dépôt GitHub est privé). Fixée à la compilation
/// par la CI ; vide, aucune mise à jour n'est cherchée. Pas de `/` final.
pub const UPDATES_URL: &str = env!("ARGONIS_DESKTOP_UPDATES_URL");

/// Le tag git d'une version publiée (`0.2.0` → `desktop-v0.2.0`) ; None pour une compilation
/// locale, qui n'a pas de page de version.
pub fn release_tag(version: &str) -> Option<String> {
    let (core, pre) = match version.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (version, None),
    };
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let nums: Vec<&str> = core.split('.').collect();
    if nums.len() != 3 || !nums.iter().all(|n| numeric(n)) {
        return None;
    }
    match pre {
        None => Some(format!("desktop-v{version}")),
        Some(p) if p.strip_prefix("beta.").is_some_and(numeric) => Some(format!("desktop-v{version}")),
        Some(_) => None,
    }
}

/// La page des notes d'une version : sa publication si elle en a une, sinon la liste.
pub fn notes_url_for(version: &str) -> String {
    match release_tag(version) {
        Some(tag) => format!("{RELEASES_URL}/tag/{tag}"),
        None => RELEASES_URL.to_string(),
    }
}

/// Les notes de ce binaire.
pub fn notes_url() -> String {
    notes_url_for(VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_released_versions_have_a_tag() {
        assert_eq!(release_tag("0.2.0").as_deref(), Some("desktop-v0.2.0"));
        assert_eq!(release_tag("1.10.3").as_deref(), Some("desktop-v1.10.3"));
        assert_eq!(release_tag("0.2.0-beta.12").as_deref(), Some("desktop-v0.2.0-beta.12"));
        for no in ["0.2.0-dev", "0.2.0-dev+abc1234", "0.2.0-beta.", "0.2.0-beta.x", "0.2", "0.2.0.1", "v0.2.0", ""] {
            assert_eq!(release_tag(no), None, "{no}");
        }
    }

    #[test]
    fn notes_open_the_release_or_the_list() {
        assert_eq!(notes_url_for("0.2.0"), "https://github.com/LightInn/argonis/releases/tag/desktop-v0.2.0");
        assert_eq!(notes_url_for("0.2.0-dev+abc1234"), "https://github.com/LightInn/argonis/releases");
    }

    #[test]
    fn local_builds_say_dev_unless_on_their_own_tag() {
        assert_eq!(dev_version("0.2.0", None, Some("abc1234")), "0.2.0-dev+abc1234");
        assert_eq!(dev_version("0.2.0", None, None), "0.2.0-dev");
        assert_eq!(dev_version("0.2.0", Some("desktop-v0.2.0\n"), Some("abc1234")), "0.2.0");
        assert_eq!(dev_version("0.2.0", Some("desktop-v0.2.0-beta.3"), Some("abc1234")), "0.2.0-beta.3");
        // Le tag d'une autre version (un vieux checkout dont Cargo a bougé) n'est pas ce binaire
        assert_eq!(dev_version("0.3.0", Some("desktop-v0.2.0"), Some("abc1234")), "0.3.0-dev+abc1234");
        assert_eq!(dev_version("0.2.0", Some("v0.2.0"), Some("abc1234")), "0.2.0-dev+abc1234");
    }

    #[test]
    fn windows_file_version_is_numeric() {
        assert_eq!(file_version("0.2.0"), "0.2.0.0");
        assert_eq!(file_version("0.2.0-beta.1"), "0.2.0.0");
        assert_eq!(file_version("junk"), "0.0.0.0");
    }

    #[test]
    fn this_build_has_a_version() {
        assert!(!VERSION.trim().is_empty() && !VERSION.contains(char::is_whitespace), "{VERSION:?}");
    }
}
