//! La sortie de la ligne de commande (`--help`, `--version`, `mcp`, `install`) : écrire sur la
//! sortie standard ou d'erreur sans paniquer quand le tube est fermé (`| head`).

use std::fmt::Display;
use std::io::Write as _;

/// Écrit une ligne sur la sortie standard
pub fn out(text: impl Display) {
    let _ = writeln!(std::io::stdout(), "{text}");
}

/// Écrit une ligne sur la sortie d'erreur
pub fn err(text: impl Display) {
    let _ = writeln!(std::io::stderr(), "{text}");
}
