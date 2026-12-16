//! Lire un état d'intrusion sans le flatter : une machine n'est « propre » que si son dernier
//! passage est complet, récent et sans contrôle impossible.

use std::time::{Duration, SystemTime};

use argonis_client::model::IntrusionNode;

use super::time;

/// Au-delà, le passage est trop ancien pour dire quoi que ce soit (le contrôle tourne chaque jour)
const STALE: Duration = Duration::from_secs(36 * 3600);

/// Pourquoi on ne peut pas dire que cette machine est propre ; None quand on le peut
pub fn unverified(node: &IntrusionNode, now: SystemTime) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use argonis_client::model::IntrusionRun;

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
