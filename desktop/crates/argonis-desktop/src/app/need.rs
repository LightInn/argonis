//! Ce qu'un serveur demande, en un mot : la même réponse dans la vue d'ensemble, la page des
//! projets et le menu des serveurs, pour qu'on voie d'un regard lequel attend quelque chose.

use argonis_client::Profile;
use argonis_client::model::{DeviceStatus, Plan, Summary};
use eframe::egui::Color32;

use super::ServerView;
use crate::ui::theme;

/// Ce qu'un serveur demande, du plus pressant au plus calme (l'ordre sert au tri).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Need {
    /// Des gestes urgents à faire
    Urgent(usize),
    /// Le serveur ne répond pas, ou refuse ce poste
    Unreachable,
    /// Des machines se taisent : leurs failles ne sont plus suivies
    Silent(usize),
    /// Des gestes à faire, rien d'urgent
    Todo(usize),
    /// Ce poste attend d'être confirmé dans le dashboard
    Pending,
    /// Pas encore de réponse
    Unknown,
    /// Rien à faire qui vous concerne
    Nothing,
}

impl Need {
    /// Ce que demande le serveur `p`, d'après ce qu'on en a reçu
    pub fn of(p: &Profile, v: &ServerView) -> Self {
        match p.status {
            DeviceStatus::Pending => return Self::Pending,
            DeviceStatus::Rejected | DeviceStatus::Revoked => return Self::Unreachable,
            DeviceStatus::Approved => {}
        }
        if v.error.is_some() && v.summary.is_none() {
            return Self::Unreachable;
        }
        let Some(s) = &v.summary else { return Self::Unknown };
        Self::from_data(s, v.plan.as_ref())
    }

    /// D'après le résumé et le plan (absent : serveur trop ancien ou plan pas encore reçu)
    pub fn from_data(s: &Summary, plan: Option<&Plan>) -> Self {
        let (urgent, useful) = plan.map_or_else(
            || {
                let u = if s.urgent_relevant > 0 { s.urgent_relevant } else { s.urgent };
                (u as usize, 0)
            },
            |p| (p.urgent_count(), p.useful()),
        );
        let silent = s.nodes.iter().filter(|n| n.silent && !n.revoked).count();
        if urgent > 0 {
            Self::Urgent(urgent)
        } else if silent > 0 {
            Self::Silent(silent)
        } else if useful > 0 {
            Self::Todo(useful)
        } else {
            Self::Nothing
        }
    }

    /// La couleur de sa marque : le rouge pour l'urgence seulement
    pub const fn color(self) -> Color32 {
        match self {
            Self::Urgent(_) => theme::ROSE,
            Self::Unreachable | Self::Silent(_) => theme::ORANGE,
            Self::Todo(_) | Self::Pending => theme::GOLD,
            Self::Unknown => theme::MUTED,
            Self::Nothing => theme::GREEN,
        }
    }

    /// En deux ou trois mots, pour un menu : « 2 urgents », « rien à faire »
    pub fn short(self) -> String {
        match self {
            Self::Urgent(n) => format!("{n} {}", plural(n, "urgent", "urgents")),
            Self::Unreachable => "injoignable".into(),
            Self::Silent(n) => format!("{n} {}", plural(n, "machine muette", "machines muettes")),
            Self::Todo(n) => format!("{n} à faire"),
            Self::Pending => "à confirmer".into(),
            Self::Unknown => "…".into(),
            Self::Nothing => "rien à faire".into(),
        }
    }

    /// Une phrase : « 2 gestes urgents à faire »
    pub fn sentence(self) -> String {
        match self {
            Self::Urgent(n) => format!("{n} {} à faire", plural(n, "geste urgent", "gestes urgents")),
            Self::Unreachable => "Injoignable".into(),
            Self::Silent(n) => format!("{n} {} sans nouvelles", plural(n, "machine", "machines")),
            Self::Todo(n) => format!("{n} {} à faire, rien d'urgent", plural(n, "geste", "gestes")),
            Self::Pending => "Ce poste attend d'être confirmé".into(),
            Self::Unknown => "Chargement…".into(),
            Self::Nothing => "Rien à faire".into(),
        }
    }

    /// Le serveur attend quelque chose de vous
    pub const fn asks(self) -> bool {
        matches!(self, Self::Urgent(_) | Self::Unreachable | Self::Silent(_) | Self::Todo(_) | Self::Pending)
    }
}

pub const fn plural<'a>(n: usize, one: &'a str, many: &'a str) -> &'a str {
    if n > 1 { many } else { one }
}

#[cfg(test)]
mod tests {
    use super::*;
    use argonis_client::model::{Action, Node};

    fn plan(actions: Vec<Action>) -> Plan {
        Plan { actions, ..Default::default() }
    }

    #[test]
    fn urgent_first_then_useful_then_upkeep() {
        let s = Summary::default();
        let urgent = Action { urgent: true, relevant: Some(1), ..Default::default() };
        let useful = Action { relevant: Some(2), ..Default::default() };
        let upkeep = Action { relevant: Some(0), ..Default::default() };
        assert_eq!(Need::from_data(&s, Some(&plan(vec![urgent, useful.clone(), upkeep.clone()]))), Need::Urgent(1));
        assert_eq!(Need::from_data(&s, Some(&plan(vec![useful, upkeep.clone()]))), Need::Todo(1));
        // L'entretien seul ne demande rien
        assert_eq!(Need::from_data(&s, Some(&plan(vec![upkeep]))), Need::Nothing);
        assert_eq!(Need::Nothing.sentence(), "Rien à faire");
        assert_eq!(Need::Urgent(2).sentence(), "2 gestes urgents à faire");
        assert_eq!(Need::Todo(1).sentence(), "1 geste à faire, rien d'urgent");
    }

    #[test]
    fn old_server_without_relevant_counts_as_useful() {
        // Un serveur d'avant la v0.11 n'envoie pas `relevant` : ses gestes ne sont pas de l'entretien
        let a: Action = serde_json::from_str(r#"{"title":"x","fixes":3}"#).unwrap();
        assert!(a.useful());
        assert_eq!(Need::from_data(&Summary::default(), Some(&plan(vec![a]))), Need::Todo(1));
    }

    #[test]
    fn silent_machine_asks_before_routine_work() {
        let s = Summary { nodes: vec![Node { silent: true, ..Default::default() }], ..Default::default() };
        let useful = Action { relevant: Some(1), ..Default::default() };
        assert_eq!(Need::from_data(&s, Some(&plan(vec![useful]))), Need::Silent(1));
        assert!(Need::Urgent(1) < Need::Silent(1) && Need::Todo(1) < Need::Nothing);
    }
}
