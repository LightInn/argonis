//! Lire un état d'intrusion sans le flatter : une machine n'est « propre » que si son dernier
//! passage est complet, récent et sans contrôle impossible.

use std::time::{Duration, SystemTime};

use argonis_client::model::{IntrusionNode, IntrusionReport, IntrusionSignal};

use super::time;

/// Au-delà, le passage est trop ancien pour dire quoi que ce soit (le contrôle tourne chaque jour)
const STALE: Duration = Duration::from_hours(36);

/// Pourquoi on ne peut pas dire que cette machine est propre ; None quand on le peut
pub fn unverified(node: &IntrusionNode, now: SystemTime) -> Option<String> {
    // Un secondaire dont aucun passage n'est arrivé : le serveur dit pourquoi (v0.20)
    if !node.uncontrolled.is_empty() {
        return Some(format!("non contrôlée : {}", node.uncontrolled));
    }
    let Some(run) = &node.last_run else { return Some("aucun passage".into()) };
    if !run.ok {
        return Some(if run.message.is_empty() { "dernier passage en échec".into() } else { run.message.clone() });
    }
    if run.incomplete {
        return Some(format!("passage incomplet (à refaire : {})", node.skipped.join(", ")));
    }
    if let Some((check, why)) = node.unreadable.iter().next() {
        return Some(format!("contrôle impossible : {check} ({why})"));
    }
    match time::parse(&run.at).and_then(|t| now.duration_since(t).ok()) {
        Some(age) if age <= STALE => None,
        _ => Some("dernier passage vieux de plus de 36 h".into()),
    }
}

/// Le signal qui prend le titre de la vue d'ensemble, comme l'Aperçu du dashboard : le plus
/// grave des signaux critiques ou hauts encore ouverts (personne ne s'en occupe ; pris en main,
/// il rend le titre).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breach {
    /// Identifiant du signal
    pub id: i64,
    /// « Une clé SSH inconnue sur root de srv-a »
    pub title: String,
    /// Ce qui le distingue, sinon son libellé
    pub detail: String,
    /// Autres signaux critiques ou hauts encore ouverts
    pub more: usize,
}

/// Une gravité qui prend la tête de la vue d'ensemble
fn grave(severity: &str) -> bool {
    matches!(severity, "critique" | "haute")
}

/// Le signal grave ouvert le plus pressant (critique d'abord, puis dans l'ordre du serveur :
/// les plus récents d'abord), None s'il n'y en a pas
#[must_use]
pub fn breach(r: &IntrusionReport) -> Option<Breach> {
    let open: Vec<&IntrusionSignal> =
        r.signals.iter().filter(|g| !g.closed && g.status == "open" && grave(&g.severity)).collect();
    let top = open.iter().find(|g| g.severity == "critique").or_else(|| open.first())?;
    let detail = if top.detail.is_empty() { top.title.clone() } else { top.detail.clone() };
    Some(Breach { id: top.id, title: breach_title(top), detail, more: open.len() - 1 })
}

/// Le signal en une phrase, sans jargon : ce qui est arrivé, sur quoi, où (`breachTitle` du
/// dashboard)
fn breach_title(g: &IntrusionSignal) -> String {
    // Un élément qu'un contrôle ne peut pas lire (lien en boucle, fichier trop gros) : un signal
    // comme un autre (v0.19), dont le contrôle n'est pas le sujet
    if g.key.starts_with("illisible:") {
        return format!("Un fichier que le contrôle ne peut pas lire sur {}", g.node);
    }
    let added = g.change == "added";
    let name = g.key.split_once(':').map_or(g.key.as_str(), |(_, n)| n);
    let node = &g.node;
    match g.check.as_str() {
        "cles-ssh" => {
            let user = name.split_once(':').map_or(name, |(u, _)| u);
            if added {
                format!("Une clé SSH inconnue sur {user} {}", de_node(node))
            } else {
                format!("Une clé SSH sur le compte de service {user} {}", de_node(node))
            }
        }
        "comptes" if g.key.starts_with("uid0:") => format!("Un second compte root ({name}) sur {node}"),
        "comptes" if added && g.key.starts_with("user:") => format!("Un nouveau compte {name} sur {node}"),
        "sudoers" => format!("Les droits root ont changé sur {node}"),
        "cron" if added => format!("Une nouvelle tâche planifiée sur {node}"),
        "systemd" if added => format!("Un nouveau service sur {node}"),
        "ports" if added => format!("Un nouveau port ouvert sur {node}"),
        _ => format!("Un signal d'intrusion {} sur {node}", g.severity),
    }
}

/// « de srv-a », mais « d'infra-1 » : l'élision devant une voyelle
fn de_node(name: &str) -> String {
    if name.starts_with(|c: char| "aeiouyàâäéèêëîïôöùûüAEIOUYÀÂÉÈÊÎÔÛ".contains(c)) {
        format!("d'{name}")
    } else {
        format!("de {name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use argonis_client::model::IntrusionRun;

    fn signal(check: &str, key: &str, change: &str, severity: &str) -> IntrusionSignal {
        IntrusionSignal {
            id: 1,
            node: "srv-a".into(),
            check: check.into(),
            key: key.into(),
            change: change.into(),
            severity: severity.into(),
            title: "libellé".into(),
            status: "open".into(),
            ..Default::default()
        }
    }

    #[test]
    fn a_grave_open_signal_takes_the_title() {
        let key = signal("cles-ssh", "key:root:SHA256:abc", "added", "critique");
        assert_eq!(breach_title(&key), "Une clé SSH inconnue sur root de srv-a");
        let on_infra = IntrusionSignal { node: "infra-1".into(), ..key.clone() };
        assert_eq!(breach_title(&on_infra), "Une clé SSH inconnue sur root d'infra-1");
        assert_eq!(
            breach_title(&signal("comptes", "uid0:toor", "rule", "critique")),
            "Un second compte root (toor) sur srv-a"
        );
        assert_eq!(
            breach_title(&signal("comptes", "user:alice", "added", "haute")),
            "Un nouveau compte alice sur srv-a"
        );
        assert_eq!(
            breach_title(&signal("ports", "port:tcp:4444", "added", "haute")),
            "Un nouveau port ouvert sur srv-a"
        );
        assert_eq!(
            breach_title(&signal("ports", "port:tcp:4444", "removed", "haute")),
            "Un signal d'intrusion haute sur srv-a"
        );
        // v0.19 : un fichier illisible (lien en boucle, plus d'un Mo) est une règle haute ; son
        // titre ne dit pas que les droits root ont changé
        let unread = signal("sudoers", "illisible:/etc/sudoers.d/boucle", "rule", "haute");
        assert_eq!(breach_title(&unread), "Un fichier que le contrôle ne peut pas lire sur srv-a");
        let only = IntrusionReport { signals: vec![unread], ..Default::default() };
        assert_eq!(
            breach(&only).map(|b| b.title).as_deref(),
            Some("Un fichier que le contrôle ne peut pas lire sur srv-a")
        );

        let low = signal("cron", "cron:/etc/cron.d/x", "added", "moyenne");
        let mut taken = signal("sudoers", "sudoers:/etc/sudoers", "modified", "critique");
        taken.status = "in_progress".into();
        // Une gravité moyenne, ou un signal pris en main, ne prend pas le titre
        let quiet = IntrusionReport { signals: vec![low.clone(), taken], ..Default::default() };
        assert_eq!(breach(&quiet), None);
        let high = IntrusionSignal { id: 2, ..signal("ports", "port:tcp:4444", "added", "haute") };
        let report =
            IntrusionReport { signals: vec![low, high, IntrusionSignal { id: 3, ..key }], ..Default::default() };
        let b = breach(&report).unwrap();
        assert_eq!((b.id, b.more, b.detail.as_str()), (3, 1, "libellé"), "le critique d'abord");
    }

    fn node(at: &str, ok: bool) -> IntrusionNode {
        IntrusionNode {
            node: "n".into(),
            last_run: Some(IntrusionRun { at: at.into(), ok, ..Default::default() }),
            ..Default::default()
        }
    }

    #[test]
    fn only_a_recent_complete_pass_is_clean() {
        let now = time::parse("2026-12-16T12:00:00Z").unwrap();
        assert_eq!(unverified(&node("2026-12-16T09:00:00Z", true), now), None);
        assert!(unverified(&node("2026-12-14T09:00:00Z", true), now).unwrap().contains("36 h"));
        assert!(unverified(&node("2026-12-16T09:00:00Z", false), now).is_some());
        let mut n = node("2026-12-16T09:00:00Z", true);
        n.incomplete_for_test();
        assert!(unverified(&n, now).unwrap().contains("incomplet"));
        let mut n = node("2026-12-16T09:00:00Z", true);
        n.unreadable.insert("journal-ssh".into(), "absent".into());
        assert!(unverified(&n, now).unwrap().contains("journal-ssh"));
        assert!(unverified(&IntrusionNode::default(), now).is_some());
        // v0.20 : un secondaire jamais contrôlé dit pourquoi, même avec un vieux passage
        let n = IntrusionNode {
            uncontrolled: "secondaire plus ancien que le principal".into(),
            ..node("2026-12-16T09:00:00Z", true)
        };
        assert_eq!(unverified(&n, now).as_deref(), Some("non contrôlée : secondaire plus ancien que le principal"));
    }

    trait Incomplete {
        fn incomplete_for_test(&mut self);
    }
    impl Incomplete for IntrusionNode {
        fn incomplete_for_test(&mut self) {
            self.last_run.as_mut().unwrap().incomplete = true;
        }
    }
}
