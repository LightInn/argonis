//! Le texte venu d'un serveur, avant de l'afficher, de le copier ou de le notifier.
//!
//! Un nom de paquet, un résumé d'avis ou une commande peuvent porter des caractères invisibles :
//! des renversements bidirectionnels, qui font lire autre chose que ce qui sera collé dans un
//! terminal, ou des caractères de contrôle. Ils sont rendus visibles.

use std::borrow::Cow;

/// Un caractère qui agit sans se voir
const fn hidden(c: char) -> bool {
    matches!(c,
        '\u{0}'..='\u{8}'
        | '\u{b}'..='\u{1f}'
        | '\u{7f}'..='\u{9f}'
        | '\u{ad}'
        | '\u{61c}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}'
        | '\u{feff}'
        | '\u{e0000}'..='\u{e007f}')
}

/// Y a-t-il dans ce texte un caractère qui agit sans se voir ?
pub fn suspicious(s: &str) -> bool {
    s.chars().any(hidden)
}

/// Le texte, ses caractères invisibles remplacés par « � » ; les retours à la ligne et les
/// tabulations sont gardés.
pub fn clean(s: &str) -> Cow<'_, str> {
    if suspicious(s) {
        Cow::Owned(s.chars().map(|c| if hidden(c) { '\u{fffd}' } else { c }).collect())
    } else {
        Cow::Borrowed(s)
    }
}

/// Le même, sur une seule ligne : pour une cellule, un titre, une notification
pub fn line(s: &str) -> Cow<'_, str> {
    if suspicious(s) || s.contains(['\n', '\t']) {
        Cow::Owned(clean(s).replace(['\n', '\t'], " "))
    } else {
        Cow::Borrowed(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invisible_characters_are_shown() {
        assert!(matches!(clean("openssl 3.0\nsuite"), Cow::Borrowed(_)));
        assert_eq!(clean("rm -rf /\u{202e}gpj.x"), "rm -rf /\u{fffd}gpj.x");
        assert_eq!(clean("a\u{1b}[31mb\u{200b}c\r"), "a\u{fffd}[31mb\u{fffd}c\u{fffd}");
        assert_eq!(line("un\ndeux\tTrois"), "un deux Trois");
        assert!(suspicious("apt\u{2066}") && !suspicious("Élévation « critique » — 100 %"));
    }
}
