//! Ce qu'un serveur demande, en un mot : la même réponse dans la vue d'ensemble, la page des
//! projets et le menu des serveurs, pour qu'on voie d'un regard lequel attend quelque chose.

use argonis_client::Profile;
use argonis_client::model::{DeviceStatus, Summary};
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
    /// Le plan d'action a échoué côté serveur : on ne sait pas ce qu'il y a à faire
    PlanFailed,
    /// Serveur trop ancien pour le plan d'action : ses failles urgentes, faute de gestes
    Outdated(usize),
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
        Self::of_view(p.status, v)
    }

    /// Ce que demande un serveur dans l'état `status`, d'après sa vue
    fn of_view(status: DeviceStatus, v: &ServerView) -> Self {
        match status {
            DeviceStatus::Pending => return Self::Pending,
            DeviceStatus::Rejected | DeviceStatus::Revoked => return Self::Unreachable,
            DeviceStatus::Approved => {}
        }
        // Un serveur qui ne répond plus le dit, même avec un résumé ancien en mémoire
        if v.unreachable.is_some() || (v.error.is_some() && v.summary.is_none()) {
            return Self::Unreachable;
        }
        let Some(s) = &v.summary else { return Self::Unknown };
        let plan = match (&v.plan, v.plan_unsupported) {
            (Some(p), _) => Plan::Received(p),
            (None, true) => Plan::Unsupported,
            (None, false) if v.plan_error.is_some() => return Self::PlanFailed,
            // Le résumé arrive avant le plan : rien à conclure encore
            (None, false) => return Self::Unknown,
        };
        Self::from_data(s, plan)
    }

    /// D'après le résumé et le plan
    fn from_data(s: &Summary, plan: Plan<'_>) -> Self {
        let silent = s.nodes.iter().filter(|n| n.silent && !n.revoked).count();
        let (urgent, useful) = match plan {
            Plan::Received(p) => (p.urgent_count(), p.useful()),
            // Sans plan, ni geste ni « rien à faire » : les failles urgentes, sinon « à voir »
            Plan::Unsupported => {
                let u = if s.urgent_relevant > 0 { s.urgent_relevant } else { s.urgent };
                return if silent > 0 && u == 0 { Self::Silent(silent) } else { Self::Outdated(u as usize) };
            }
        };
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
            Self::Outdated(n) if n > 0 => theme::ROSE,
            Self::Unreachable | Self::PlanFailed | Self::Silent(_) => theme::ORANGE,
            Self::Outdated(_) | Self::Todo(_) | Self::Pending => theme::GOLD,
            Self::Unknown => theme::MUTED,
            Self::Nothing => theme::GREEN,
        }
    }

    /// En deux ou trois mots, pour un menu : « 2 urgents », « rien à faire »
    pub fn short(self) -> String {
        match self {
            Self::Urgent(n) => format!("{n} {}", plural(n, "urgent", "urgents")),
            Self::Unreachable => "injoignable".into(),
            Self::PlanFailed => "plan en erreur".into(),
            Self::Outdated(0) => "à voir".into(),
            Self::Outdated(n) => format!("{n} {}", plural(n, "faille urgente", "failles urgentes")),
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
            Self::PlanFailed => "Plan d'action en erreur".into(),
            Self::Outdated(0) => "À voir : serveur trop ancien pour le plan d'action".into(),
            Self::Outdated(n) => format!("{n} {}", plural(n, "faille urgente", "failles urgentes")),
            Self::Silent(n) => format!("{n} {} sans nouvelles", plural(n, "machine", "machines")),
            Self::Todo(n) => format!("{n} {} à faire, rien d'urgent", plural(n, "geste", "gestes")),
            Self::Pending => "Ce poste attend d'être confirmé".into(),
            Self::Unknown => "Chargement…".into(),
            Self::Nothing => "Rien à faire".into(),
        }
    }

    /// Le serveur attend quelque chose de vous
    pub const fn asks(self) -> bool {
        matches!(
            self,
            Self::Urgent(_)
                | Self::Unreachable
                | Self::PlanFailed
                | Self::Outdated(_)
                | Self::Silent(_)
                | Self::Todo(_)
                | Self::Pending
        )
    }

    /// Presse au point d'être signalé depuis un autre serveur : une urgence, ou un serveur
    /// qu'on ne peut plus lire
    pub const fn presses(self) -> bool {
        matches!(self, Self::Urgent(_) | Self::Unreachable | Self::PlanFailed)
            || matches!(self, Self::Outdated(n) if n > 0)
    }
}

/// Le plan d'un serveur, quand on a sa réponse
#[derive(Clone, Copy)]
enum Plan<'a> {
    Received(&'a argonis_client::model::Plan),
    /// Le serveur est trop ancien pour `/api/v1/actions`
    Unsupported,
}

pub const fn plural<'a>(n: usize, one: &'a str, many: &'a str) -> &'a str {
    if n > 1 { many } else { one }
}

#[cfg(test)]
mod tests {
    use super::*;
    use argonis_client::model::{Action, Node};

    type ApiPlan = argonis_client::model::Plan;

    fn plan(actions: Vec<Action>) -> ApiPlan {
        ApiPlan { actions, ..Default::default() }
    }

    fn need(s: &Summary, p: &ApiPlan) -> Need {
        Need::from_data(s, Plan::Received(p))
    }

    #[test]
    fn urgent_first_then_useful_then_upkeep() {
        let s = Summary::default();
        let urgent = Action { urgent: true, relevant: Some(1), ..Default::default() };
        let useful = Action { relevant: Some(2), ..Default::default() };
        let upkeep = Action { relevant: Some(0), ..Default::default() };
        assert_eq!(need(&s, &plan(vec![urgent, useful.clone(), upkeep.clone()])), Need::Urgent(1));
        assert_eq!(need(&s, &plan(vec![useful, upkeep.clone()])), Need::Todo(1));
        // L'entretien seul ne demande rien
        assert_eq!(need(&s, &plan(vec![upkeep])), Need::Nothing);
        assert_eq!(Need::Nothing.sentence(), "Rien à faire");
        assert_eq!(Need::Urgent(2).sentence(), "2 gestes urgents à faire");
        assert_eq!(Need::Todo(1).sentence(), "1 geste à faire, rien d'urgent");
    }

    #[test]
    fn old_server_without_relevant_counts_as_useful() {
        // Un serveur d'avant la v0.12 n'envoie pas `relevant` : ses gestes ne sont pas de l'entretien
        let a: Action = serde_json::from_str(r#"{"title":"x","fixes":3}"#).unwrap();
        assert!(a.useful());
        assert_eq!(need(&Summary::default(), &plan(vec![a])), Need::Todo(1));
    }

    #[test]
    fn silent_machine_asks_before_routine_work() {
        let s = Summary { nodes: vec![Node { silent: true, ..Default::default() }], ..Default::default() };
        let useful = Action { relevant: Some(1), ..Default::default() };
        assert_eq!(need(&s, &plan(vec![useful])), Need::Silent(1));
        assert!(Need::Urgent(1) < Need::Silent(1) && Need::Todo(1) < Need::Nothing);
    }

    #[test]
    fn unreachable_even_with_an_old_summary() {
        // B répondait (résumé et plan « rien à faire » en mémoire), puis tombe
        let mut v = ServerView { summary: Some(Summary::default()), plan: Some(plan(vec![])), ..Default::default() };
        assert_eq!(Need::of_view(DeviceStatus::Approved, &v), Need::Nothing);
        v.unreachable = Some("connexion impossible : délai dépassé".into());
        assert_eq!(Need::of_view(DeviceStatus::Approved, &v), Need::Unreachable);
        assert!(Need::Unreachable.asks());
    }

    #[test]
    fn plan_error_is_shown_and_old_urgent_server_presses() {
        let mut v = ServerView { summary: Some(Summary::default()), ..Default::default() };
        v.plan_error = Some("erreur interne du serveur".into());
        let n = Need::of_view(DeviceStatus::Approved, &v);
        assert_eq!(n, Need::PlanFailed);
        assert!(n.asks() && n.presses() && n.color() != theme::MUTED);
        assert!(Need::Outdated(2).presses() && !Need::Outdated(0).presses() && !Need::Todo(3).presses());
    }

    #[test]
    fn no_plan_is_never_nothing_to_do() {
        let s = Summary { urgent_relevant: 0, urgent: 0, ..Default::default() };
        // Plan pas encore reçu : rien à conclure
        let mut v = ServerView { summary: Some(s), ..Default::default() };
        assert_eq!(Need::of_view(DeviceStatus::Approved, &v), Need::Unknown);
        // Serveur trop ancien pour le plan : « à voir », jamais « rien à faire » en vert
        v.plan_unsupported = true;
        let n = Need::of_view(DeviceStatus::Approved, &v);
        assert_eq!(n, Need::Outdated(0));
        assert!(n.asks() && n.color() != theme::GREEN);
        v.summary = Some(Summary { urgent_relevant: 2, ..Default::default() });
        assert_eq!(Need::of_view(DeviceStatus::Approved, &v), Need::Outdated(2));
        assert_eq!(Need::Outdated(2).sentence(), "2 failles urgentes");
    }
}
