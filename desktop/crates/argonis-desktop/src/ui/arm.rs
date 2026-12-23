//! Un geste qui ne se défait pas se clique deux fois, et les deux clics doivent viser exactement
//! le même : mêmes libellé et demande (cible, éléments, empreinte de la liste relue). Ce qui
//! change entre les deux (actualisation, autre sélection, autre serveur) désarme.

use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use crate::views::Act;

/// Au-delà, le premier clic est oublié
const WINDOW: f64 = 5.0;
/// En deçà, c'est un double-clic, pas une confirmation
const DELAY: f64 = 0.4;

/// Le geste armé, s'il y en a un, et l'heure de son premier clic
#[derive(Clone, Copy, Debug, Default)]
pub struct Armed(Option<(u64, f64)>);

fn identity(act: &Act) -> u64 {
    let mut h = DefaultHasher::new();
    act.label.hash(&mut h);
    format!("{:?}", act.intent).hash(&mut h);
    h.finish()
}

impl Armed {
    /// Ce geste attend-il sa confirmation ?
    pub fn holds(self, act: &Act, now: f64) -> bool {
        self.0.is_some_and(|(key, at)| key == identity(act) && now - at < WINDOW)
    }

    /// Un clic sur ce geste ; rend vrai s'il doit partir
    pub fn press(&mut self, act: &Act, now: f64) -> bool {
        if !act.confirm {
            self.0 = None;
            return true;
        }
        let key = identity(act);
        match self.0 {
            Some((armed, at)) if armed == key && now - at < DELAY => false,
            Some((armed, at)) if armed == key && now - at < WINDOW => {
                self.0 = None;
                true
            }
            _ => {
                self.0 = Some((key, now));
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::icons::Icon;
    use crate::views::Intent;

    fn act(url: &str) -> Act {
        Act::new("Valider", Icon::Check, Intent::OpenUrl(url.to_owned())).confirm()
    }

    #[test]
    fn only_the_same_gesture_confirmed_in_time_goes() {
        let mut armed = Armed::default();
        assert!(!armed.press(&act("a"), 10.0) && armed.holds(&act("a"), 11.0));
        // Un double-clic n'est pas une confirmation
        assert!(!armed.press(&act("a"), 10.1));
        assert!(armed.press(&act("a"), 11.0));
        // Le même libellé sur une autre demande réarme
        assert!(!armed.press(&act("a"), 20.0));
        assert!(!armed.press(&act("b"), 21.0));
        assert!(!armed.holds(&act("a"), 21.0));
        // Trop tard : réarme
        assert!(!armed.press(&act("b"), 30.0));
        assert!(armed.press(&Act::new("Actualiser", Icon::Refresh, Intent::Refresh), 31.0));
    }
}
