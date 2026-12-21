//! Tests de bout en bout du client contre le faux serveur.

use std::collections::BTreeSet;
use std::time::Duration;

use super::{MockServer, rfc3339};
use crate::error::{ApiCode, Error};
use crate::model::{Action, DeviceStatus, FindingFilter, priority_rank};
use crate::{Client, Connection, PairingLink};

fn pair(srv: &MockServer) -> crate::Profile {
    Client::pair(&srv.pairing_link().unwrap(), "poste de test", "2026-12-15T00:00:00Z").unwrap()
}

#[test]
fn rfc3339_known_dates() {
    assert_eq!(rfc3339(std::time::UNIX_EPOCH), "1970-01-01T00:00:00Z");
    assert_eq!(rfc3339(std::time::UNIX_EPOCH + Duration::from_secs(1_797_313_641)), "2026-12-15T05:47:21Z");
}

/// Un appareil appairé et confirmé, avec sa session.
fn approved(srv: &MockServer) -> (crate::Profile, Connection) {
    let profile = pair(srv);
    srv.approve(&profile.device_id);
    let conn = Connection::open(&profile).unwrap();
    (profile, conn)
}

#[test]
fn pairing_waits_for_approval() {
    let srv = MockServer::start("test").unwrap();
    let profile = pair(&srv);
    assert_eq!(profile.status, DeviceStatus::Pending);
    assert!(profile.recipient.starts_with("age1pq1"));
    assert_eq!(srv.device_name(&profile.device_id).as_deref(), Some("poste de test"));

    // En attente : pas de session.
    let refused = Connection::open(&profile).err().unwrap();
    assert_eq!(refused.api_code(), Some(&ApiCode::Pending));
    let client = Client::new(&profile.url, &profile.pin).unwrap();
    assert_eq!(client.status(&profile.device_id).unwrap(), DeviceStatus::Pending);

    srv.approve(&profile.device_id);
    assert_eq!(client.status(&profile.device_id).unwrap(), DeviceStatus::Approved);
    let summary = Connection::open(&profile).unwrap().summary().unwrap();
    assert_eq!(summary.instance, "test");
    assert_eq!(summary.nodes.len(), 2);
    assert!(summary.counts.critical >= 1);
}

#[test]
fn findings_are_sorted_and_filtered() {
    let srv = MockServer::start("test").unwrap();
    let (_, mut conn) = approved(&srv);
    let summary = conn.summary().unwrap();
    let everything = FindingFilter { relevance: "all".into(), ..Default::default() };
    let all = conn.findings(&everything).unwrap();
    assert_eq!(all[0].severity, "CRITICAL");
    assert!(all.windows(2).all(|w| w[0].priority >= w[1].priority));
    assert_eq!(all[0].priority_level, "urgent");
    assert!(summary.urgent >= 1 && summary.exploited >= 1);
    let kev = conn.findings(&FindingFilter { kev_only: true, ..Default::default() }).unwrap();
    assert!(!kev.is_empty() && kev.iter().all(|f| f.kev));
    let dismissed = conn.findings(&FindingFilter { dismissed: true, ..everything.clone() }).unwrap();
    assert_eq!(u32::try_from(dismissed.len()).unwrap(), summary.dismissed);
    assert!(dismissed.iter().all(|f| f.status == "false_positive" || f.status == "postponed"));
    assert!(all.iter().all(|f| f.status == "open" || f.status == "in_progress"));
    assert_eq!(u32::try_from(all.len()).unwrap(), summary.counts.total());
    // Par défaut, le bruit est masqué ; il reste consultable
    let relevant = conn.findings(&FindingFilter::default()).unwrap();
    let noise = conn.findings(&FindingFilter { relevance: "noise".into(), ..Default::default() }).unwrap();
    assert!(!noise.is_empty() && noise.iter().all(|f| f.relevance != "relevant"));
    assert_eq!(relevant.len() + noise.len(), all.len());
    let high = conn.findings(&FindingFilter { priority: "haute".into(), ..Default::default() }).unwrap();
    assert!(high.iter().all(|f| priority_rank(&f.priority_level) <= 1));
    let crit = conn.findings(&FindingFilter { severity: "CRITICAL".into(), ..Default::default() }).unwrap();
    assert!(crit.iter().all(|f| f.severity == "CRITICAL"));
    let found = conn.findings(&FindingFilter { query: "session-guard".into(), ..Default::default() }).unwrap();
    assert_eq!(found.len(), 1);
    let fixable = conn.findings(&FindingFilter { fixable_only: true, ..Default::default() }).unwrap();
    assert!(fixable.iter().all(|f| !f.fixed.is_empty()));
}

#[test]
fn plan_and_vuln() {
    let srv = MockServer::start("test").unwrap();
    let (_, mut conn) = approved(&srv);
    // Le plan : des gestes, urgents d'abord, qui corrigent les failles à correctif publié
    let plan = conn.actions().unwrap();
    assert!(!plan.actions.is_empty() && plan.actions[0].urgent);
    assert!(plan.fixable > 0 && plan.waiting > 0 && plan.fixable + plan.waiting == plan.open);
    // Chaque geste corrige quelque chose, sauf ceux qui n'ont pas de faille à corriger : la
    // migration d'un service plus maintenu, une exposition à vérifier, un redémarrage en attente,
    // l'entretien (Argonis en retard, base sans sauvegarde, source non lue) et un système en fin
    // de support
    let (fixing, other): (Vec<&Action>, Vec<&Action>) = plan.actions.iter().partition(|a| a.fixes > 0);
    assert!(fixing.iter().all(|a| a.after + a.fixes == a.before && !a.targets.is_empty()));
    let kinds: BTreeSet<&str> = other.iter().map(|a| a.kind.as_str()).collect();
    assert_eq!(kinds, ["argonis", "backup", "expose", "os_eol", "restart", "service", "unread"].into());
    assert!(
        other.iter().filter(|a| a.maintenance()).all(|a| !a.is_urgent() && !a.useful()),
        "l'entretien n'est jamais urgent"
    );
    let eol = other.iter().find(|a| a.kind == "os_eol").unwrap();
    assert!(eol.os.as_ref().is_some_and(|o| o.phase == "ended" && o.waiting > 0));
    // Ses failles n'auront jamais de correctif : comptées parmi celles qui attendent
    assert!(plan.waiting_never > 0 && plan.waiting_never <= plan.waiting);
    assert_eq!(
        plan.waiting_followed,
        Some(plan.waiting - plan.waiting_never),
        "v0.18 : le reste, sans recouvrement ici"
    );
    // Une source entière non lue : nommée, ses failles inconnues, pas absentes
    assert_eq!(plan.unread_sources(), ["Kubernetes du cluster dev non lu"]);
    assert_eq!(plan.unread_targets(), 0);
    assert!(other.iter().filter(|a| a.kind == "service").all(|a| a.service.as_ref().is_some_and(|s| s.migrate)));
    let check = other.iter().find(|a| a.kind == "expose").unwrap();
    assert!(check.to_check && !check.urgent && !check.verify.is_empty(), "à vérifier, pas urgent");
    // Les mises à jour automatiques d'une machine qui ne passent plus, dites par son geste
    assert!(plan.actions.iter().any(|a| a.auto.as_ref().is_some_and(|x| x.state == "stalled")));
    // Un geste décidé : hors des urgents, compté à part, en dernier
    assert_eq!(plan.decided, Some(1));
    assert!(plan.actions.last().is_some_and(|a| a.decided() && !a.urgent && !a.useful()));
    // Ce que l'API a gagné en v0.11 et v0.12, présent dans la démonstration
    assert!(plan.no_repo);
    assert!(plan.actions.iter().any(|a| !a.notes.is_empty() && a.notes.iter().all(|n| a.steps.contains(n))));
    // Un geste d'entretien (il ne corrige que du bruit), rangé après les gestes utiles
    let upkeep = plan.actions.iter().position(|a| a.relevant == Some(0)).expect("un geste d'entretien");
    assert!(plan.actions[..upkeep].iter().all(Action::useful) && !plan.actions[upkeep].useful());
    let vuln = conn.vuln("DEMO-2026-0001").unwrap();
    assert_eq!(vuln.findings.len(), 2);
    assert!(MockServer::start_quiet("calme").is_ok());
    assert_eq!(conn.vuln("inconnue").err().unwrap().api_code(), Some(&ApiCode::NotFound));
}

#[test]
fn a_whole_gesture_is_decided_then_reopened() {
    let srv = MockServer::start("test").unwrap();
    let (_, mut conn) = approved(&srv);
    let plan = conn.actions().unwrap();
    let urgent = plan.actions.iter().find(|a| a.urgent).unwrap().id.clone();
    // Un risque accepté demande sa raison ; un geste ne se déclare pas faux positif
    assert!(conn.decide_action(&urgent, "accepted", "", "").is_err());
    assert!(conn.decide_action(&urgent, "false_positive", "non", "").is_err());
    assert!(conn.decide_action("image|inconnue", "in_progress", "", "").is_err());
    conn.decide_action(&urgent, "in_progress", "PR ouverte", "").unwrap();
    let plan = conn.actions().unwrap();
    let a = plan.actions.iter().find(|a| a.id == urgent).unwrap();
    assert!(a.decided() && !a.urgent, "sorti des urgents");
    assert_eq!(a.decision.as_ref().map(|d| d.note.as_str()), Some("PR ouverte"));
    assert_eq!(plan.decided, Some(2));
    // Retirer la décision : le geste est de nouveau urgent
    conn.decide_action(&urgent, "open", "", "").unwrap();
    let plan = conn.actions().unwrap();
    assert!(plan.actions.iter().find(|a| a.id == urgent).is_some_and(|a| a.urgent && a.decision.is_none()));
}

#[test]
fn session_renews_then_revocation_ends_it() {
    let srv = MockServer::start("test").unwrap();
    let (profile, mut conn) = approved(&srv);
    // Jeton expiré : nouveau défi automatique.
    srv.expire_sessions();
    assert!(conn.summary().is_ok());
    let challenges = srv.requests().iter().filter(|r| *r == "POST /api/v1/session/challenge").count();
    assert_eq!(challenges, 2, "ouverture + renouvellement");

    conn.logout().unwrap();
    // Après déconnexion, le prochain appel rouvre une session.
    assert!(conn.summary().is_ok());

    // Révocation par le dashboard : plus de session possible.
    srv.revoke(&profile.device_id);
    let revoked = conn.summary().err().unwrap();
    assert_eq!(revoked.api_code(), Some(&ApiCode::Revoked));
}

#[test]
fn a_folder_device_reads_its_folder_and_is_refused_the_fleet() {
    let srv = MockServer::start("test").unwrap();
    let (profile, mut conn) = approved(&srv);
    srv.limit_device(&profile.device_id, "clients");
    let s = conn.summary().unwrap();
    assert_eq!(s.limited_to(), Some("clients"));
    assert!(s.nodes.is_empty() && s.last_scan.is_none(), "la synthèse tait la flotte");
    assert!(conn.actions().is_ok() && conn.findings(&FindingFilter::default()).is_ok());
    let e = conn.intrusion(false).err().unwrap();
    assert_eq!(e.api_code(), Some(&ApiCode::Forbidden));
    assert_eq!(e.limited_folder().as_deref(), Some("clients"));
    assert!(conn.decide_action("x", "open", "", "").err().unwrap().limited_folder().is_some());
    // Ni nouveau défi ni déconnexion : la session tient
    assert!(conn.summary().is_ok());
    let challenges = srv.requests().iter().filter(|r| *r == "POST /api/v1/session/challenge").count();
    assert_eq!(challenges, 1);
}

#[test]
fn a_selection_is_validated_only_by_a_server_that_knows_it() {
    use crate::Selection;
    let srv = MockServer::start("Démo").unwrap();
    let (_, mut conn) = approved(&srv);
    let node =
        |c: &mut Connection| c.intrusion(false).unwrap().nodes.into_iter().find(|n| n.node == "k3s-dev").unwrap();
    let before = node(&mut conn);
    let cron = vec!["cron:/etc/cron.d/backup".to_owned()];
    // Une clé absente de la liste, ou une sélection qui ne laisse rien : refusées, rien n'est validé
    let absent = conn.intrusion_validate_selection(
        "k3s-dev",
        &before.pending_digest,
        &Selection::Only(vec!["user:nobody".into()]),
    );
    assert_eq!(absent.unwrap_err().api_code(), Some(&ApiCode::InvalidRequest));
    let all: Vec<String> = before.pending_entries.iter().map(|e| e.key.clone()).collect();
    let nothing = conn.intrusion_validate_selection("k3s-dev", &before.pending_digest, &Selection::Except(all));
    assert_eq!(nothing.unwrap_err().api_code(), Some(&ApiCode::InvalidRequest));
    // Tout sauf la tâche planifiée : elle attend, seule ; la machine est surveillée
    let out =
        conn.intrusion_validate_selection("k3s-dev", &before.pending_digest, &Selection::Except(cron.clone())).unwrap();
    assert_eq!((out["validated"].as_bool(), out["pending"].as_u64()), (Some(false), Some(1)));
    let after = node(&mut conn);
    assert_eq!(after.pending_entries.iter().map(|e| &e.key).collect::<Vec<_>>(), vec![&cron[0]]);
    assert!(after.monitored && !after.validated);
    // L'ancienne liste ne vaut plus rien
    let stale = conn.intrusion_validate_selection("k3s-dev", &before.pending_digest, &Selection::Only(cron.clone()));
    assert!(matches!(stale, Err(Error::Api { status: 409, .. })));

    // Un serveur d'avant la v0.20 validerait toute la liste : rien ne lui est envoyé
    let old = MockServer::start("Ancien").unwrap();
    old.before_selection();
    let (_, mut conn) = approved(&old);
    let before = node(&mut conn);
    // Sans machine, l'ancien serveur répondrait 400 lui aussi : la sonde n'est pas envoyée
    let blank = conn.validates_selection(" ");
    assert_eq!(blank.unwrap_err().api_code(), Some(&ApiCode::InvalidRequest));
    // Un lot sans clé validerait toute la liste sur ce serveur : il ne part pas non plus
    for keys in [vec![], vec![String::new()], vec![" ".to_owned()]] {
        let empty = conn.intrusion_validate_lot("k3s-dev", &keys, &before.pending_digest);
        assert_eq!(empty.unwrap_err().api_code(), Some(&ApiCode::InvalidRequest), "{keys:?}");
    }
    assert!(!old.requests().iter().any(|r| r.contains("validate")), "rien n'est parti");
    let refused = conn.intrusion_validate_selection("k3s-dev", &before.pending_digest, &Selection::Except(cron));
    assert!(matches!(refused, Err(Error::Unsupported(_))), "{refused:?}");
    assert_eq!(node(&mut conn).pending_entries.len(), before.pending_entries.len(), "rien n'est validé");
}

#[test]
fn forget_revokes_device() {
    let srv = MockServer::start("test").unwrap();
    srv.set_auto_approve(true);
    let p = pair(&srv);
    let c = Connection::open(&p).unwrap();
    c.forget().unwrap();
    assert_eq!(srv.device_status(&p.device_id), Some(DeviceStatus::Revoked));
}

#[test]
fn code_is_single_use() {
    let srv = MockServer::start("test").unwrap();
    let link = srv.pairing_link().unwrap();
    Client::pair(&link, "a", "").unwrap();
    let e = Client::pair(&link, "b", "").err().unwrap();
    assert_eq!(e.api_code(), Some(&ApiCode::InvalidCode));
}

#[test]
fn wrong_pin_is_refused() {
    let srv = MockServer::start("test").unwrap();
    let mut link = srv.pairing_link().unwrap();
    link.pin = "ab".repeat(32);
    match Client::pair(&link, "a", "") {
        Err(Error::Transport(m)) => assert!(m.contains("empreinte"), "{m}"),
        other => panic!("attendu : refus TLS, obtenu {other:?}"),
    }
    // Rien n'a atteint le serveur au-delà de la poignée de main.
    assert_eq!(srv.requests(), Vec::<String>::new());
}

#[test]
fn tampered_verification_is_detected() {
    let srv = MockServer::start("test").unwrap();
    srv.set_tamper_verification(true);
    match Client::pair(&srv.pairing_link().unwrap(), "a", "") {
        Err(Error::VerificationMismatch { theirs, .. }) => assert_eq!(theirs, "000000"),
        other => panic!("attendu : code différent, obtenu {other:?}"),
    }
}

#[test]
fn other_device_key_cannot_answer() {
    let srv = MockServer::start("test").unwrap();
    srv.set_auto_approve(true);
    let a = pair(&srv);
    let b = pair(&srv);
    // Profil volé sans la bonne clé : on remplace la clé de b par celle de a.
    let mut forged: serde_json::Value = serde_json::to_value(&b).unwrap();
    forged["device_id"] = a.device_id.into();
    let forged: crate::Profile = serde_json::from_value(forged).unwrap();
    match Connection::open(&forged) {
        Err(Error::Challenge(_)) => {}
        other => panic!("attendu : défi indéchiffrable, obtenu {:?}", other.err()),
    }
}

#[test]
fn link_round_trips_through_text() {
    let srv = MockServer::start("démo").unwrap();
    let l = srv.pairing_link().unwrap();
    assert_eq!(PairingLink::parse(&l.to_link()).unwrap(), l);
}
