// Partagé par build.rs (`include!`) et src/common/version.rs : comment une compilation hors CI
// nomme sa version. Des fonctions seules, rien du crate, pour que le script de build puisse
// les compiler à part.

/// La version d'une compilation faite sans `ARGONIS_DESKTOP_VERSION` (une compilation locale).
/// * `exact_tag` : `git describe --tags --exact-match --match "desktop-v*"`, quand HEAD porte un tag ;
/// * `sha7` : `git rev-parse --short=7 HEAD`.
///
/// Sur le tag de cette version même (`desktop-v0.2.0`, ou `desktop-v0.2.0-beta.3` avec Cargo à
/// 0.2.0), la compilation est cette version ; ailleurs elle vaut `<cargo>-dev+<sha7>`, ou
/// `<cargo>-dev` sans git.
pub fn dev_version(cargo: &str, exact_tag: Option<&str>, sha7: Option<&str>) -> String {
    if let Some(v) = exact_tag.map(str::trim).and_then(|t| t.strip_prefix("desktop-v")) {
        let beta = v
            .strip_prefix(cargo)
            .and_then(|r| r.strip_prefix("-beta."))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if v == cargo || beta {
            return v.to_owned();
        }
    }
    match sha7.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sha) => format!("{cargo}-dev+{sha}"),
        None => format!("{cargo}-dev"),
    }
}

/// `X.Y.Z.0` pour le `FileVersion` numérique de Windows, depuis le `X.Y.Z` d'une version
/// (`0.2.0-beta.1` → `0.2.0.0`) ; une partie manquante vaut 0.
#[must_use]
pub fn file_version(version: &str) -> String {
    let core = version.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.').map(|p| p.parse::<u16>().unwrap_or(0));
    let (a, b, c) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    format!("{a}.{b}.{c}.0")
}
