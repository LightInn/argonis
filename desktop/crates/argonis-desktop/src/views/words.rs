//! Les phrases de l'application : ce que corrige un geste, où il se fait, ce qui n'a pas été
//! lu… Elles viennent du dashboard et disent la même chose que lui.

use argonis_client::model::{Action, ActionAuto, ActionDecision, ActionService, Node, Plan};

use crate::app::need::plural;
use crate::common::time;
use crate::table::Tone;

/// « Cet accès ne voit que le dossier X » : un appareil limité à un dossier
pub fn limited_sentence(folder: &str) -> String {
    if folder.is_empty() {
        "Cet accès ne voit qu'un dossier".to_owned()
    } else {
        format!("Cet accès ne voit que le dossier {folder}")
    }
}

/// « 3 failles corrigées, dont 1 exploitée », ou « jusqu'à 12 failles corrigées » ; un geste
/// qui ne corrige aucune faille dit ce qu'il fait, comme le dashboard. Fermer un accès ou
/// réduire l'exposition contient les failles sans les corriger.
pub fn gain(a: &Action) -> String {
    if a.fixes == 0 {
        return match a.kind.as_str() {
            "expose" if a.to_check => "accès à vérifier",
            "expose" => "accès à fermer",
            "harden" => "réglage à corriger",
            "restart" => "redémarrage en attente",
            // k3s ou RKE2 dont une version manque : rien n'est évalué (v0.20)
            "service" if a.version_check == "unknown" => "geste non évalué",
            "service" if a.service.as_ref().is_some_and(|s| s.migrate) => "sans correctif à venir",
            "version" => return version_gain(a),
            "os_eol" => return eol_gain(a),
            "argonis" => "mise à jour d'Argonis",
            "backup" => "sauvegarde à mettre en place",
            "coverage" => "nœuds sans Argonis",
            "unread" => return unread_gain(a),
            _ => "aucune faille connue",
        }
        .to_owned();
    }
    let (one, many) = if matches!(a.kind.as_str(), "mitigate" | "expose" | "harden") {
        ("faille contenue", "failles contenues")
    } else {
        ("faille corrigée", "failles corrigées")
    };
    let exploited = match a.exploited {
        0 => String::new(),
        e => format!(", dont {e} {}", plural(e as usize, "exploitée", "exploitées")),
    };
    format!("{}{} {}{exploited}", if a.up_to { "jusqu'à " } else { "" }, a.fixes, plural(a.fixes as usize, one, many))
}

/// Une version non déterminée (v0.20) : ses failles ne sont pas évaluées, ni dans un sens ni
/// dans l'autre ; les exploitées le sont ailleurs, rien ne dit qu'elles touchent celle-ci
pub fn version_gain(a: &Action) -> String {
    let Some(v) = a.version.as_ref().filter(|v| v.vulns > 0) else { return "failles non évaluées".to_owned() };
    let exploited = match v.exploited {
        0 => String::new(),
        e => format!(", dont {e} {} ailleurs", plural(e as usize, "exploitée", "exploitées")),
    };
    format!("{} {}{exploited}", v.vulns, plural(v.vulns as usize, "faille non évaluée", "failles non évaluées"))
}

/// Un système en fin de support sans reconstruction fondue : ses failles n'auront plus de
/// correctif, c'est ce qu'il y a à savoir
pub fn eol_gain(a: &Action) -> String {
    let pro = a.os.as_ref().is_some_and(|o| o.phase == "pro");
    match a.os.as_ref().map_or(0, |o| o.waiting) {
        0 if pro => "correctifs avec Ubuntu Pro seulement".to_owned(),
        // Aucune faille en attente n'est pas aucune faille : elles ne sont plus publiées (v0.19)
        0 => "système plus suivi, ses failles ne sont plus publiées".to_owned(),
        n if pro => format!("{n} {} sans correctif gratuit", plural(n as usize, "faille", "failles")),
        n => format!("{n} {} sans correctif à venir", plural(n as usize, "faille", "failles")),
    }
}

/// Ce que dit un geste `unread` : une source entière, ou des cibles, dont les failles sont
/// inconnues
pub fn unread_gain(a: &Action) -> String {
    match a.unread.as_ref().and_then(|u| u.source.as_ref()) {
        Some(s) if s.partial() => {
            format!("{} {}", s.unread, plural(s.unread as usize, "instance non lue", "instances non lues"))
        }
        // Présente mais coupée par la configuration (v0.19) : la commande la rallume
        Some(s) if s.off() && s.kind == "coolify" => "projets Coolify non reliés".to_owned(),
        Some(s) if s.off() => "source présente, coupée par la configuration".to_owned(),
        Some(_) => "source non lue".to_owned(),
        None => {
            let n = a.targets.len().max(1);
            format!("{n} {}", plural(n, "cible non lue", "cibles non lues"))
        }
    }
}

/// Où se fait le geste, en peu de mots : les projets d'une reconstruction regroupée, le
/// cluster de k3s, ou les cibles (trois au plus) avec le nombre de nœuds d'un réplica. Rien
/// quand le titre nomme déjà la seule cible.
pub fn place(a: &Action) -> Option<String> {
    fn few(names: &[&str]) -> String {
        match names {
            [a, b, c, _, ..] => format!("{a}, {b}, {c} +{}", names.len() - 3),
            _ => names.join(", "),
        }
    }
    if a.projects.len() > 1 {
        let names: Vec<&str> = a.projects.iter().map(String::as_str).collect();
        return Some(format!("{} projets : {}", names.len(), few(&names)));
    }
    let names: Vec<String> = a
        .targets
        .iter()
        .map(|t| match t.nodes.len() {
            0 | 1 => t.name.clone(),
            n => format!("{} ({n} nœuds)", t.name),
        })
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let k3s = a.service.as_ref().is_some_and(|s| s.name == "k3s") && !a.project.is_empty();
    if k3s && !a.title.contains(&a.project) {
        return Some(format!("cluster {} : {}", a.project, few(&names)));
    }
    match names.as_slice() {
        [] => None,
        [only] if a.title.contains(only) => None,
        _ => Some(few(&names)),
    }
}

/// La décision sur le geste, en une ligne : ce qui a été décidé et pourquoi, ou qu'elle est
/// tombée et pourquoi (le geste est alors de nouveau à faire)
pub fn decision_note(d: &ActionDecision) -> (String, Tone) {
    let label = if d.status_label.is_empty() { d.status.as_str() } else { d.status_label.as_str() };
    if d.lapsed {
        let why = if d.why.is_empty() { String::new() } else { format!(" : {}", d.why) };
        return (format!("Décision « {label} » tombée{why}"), Tone::Warn);
    }
    let mut text = label.to_owned();
    if d.status == "postponed" && !d.until.is_empty() {
        text = format!("{text} jusqu'au {}", time::date(&d.until));
    }
    if !d.note.is_empty() {
        text = format!("{text}  ·  {}", d.note);
    }
    (text, Tone::Accent)
}

/// Les mises à jour automatiques qui ne passent plus : depuis quand. Rien quand elles
/// installeront seules les correctifs (le titre le dit).
pub fn auto_note(auto: &ActionAuto) -> Option<String> {
    (auto.state == "stalled").then(|| {
        if auto.last_run.is_empty() {
            "dernier passage inconnu".to_owned()
        } else {
            format!("dernier passage il y a {}", time::since(&auto.last_run))
        }
    })
}

/// Ce qui compte d'un service pour décider : fin de support, joignabilité (sauf pour un geste
/// d'exposition, dont le titre dit déjà le port), arrêt. « En public » seulement quand il est
/// ouvert sur Internet (`reach`) : sur une machine sans adresse publique, c'est à vérifier.
pub fn service_note(s: &ActionService, expose: bool) -> Option<String> {
    let mut parts = Vec::new();
    if s.ended {
        let since = day(&s.eol).map_or_else(String::new, |d| format!(" depuis le {d}"));
        parts.push(format!("branche {} plus maintenue{since}", s.branch));
    }
    let reach = match s.reach() {
        "internet" => Some("écoute en public"),
        "check" => Some("écoute sur toutes les interfaces (à vérifier)"),
        _ => None,
    };
    if let Some(reach) = reach.filter(|_| !expose) {
        parts.push(if s.ports.is_empty() { reach.to_owned() } else { format!("{reach} sur {}", s.ports.join(", ")) });
    }
    if s.state == "stopped" {
        parts.push("arrêté".to_owned());
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// « 31/10/2024 » depuis « 2024-10-31 »
pub fn day(iso: &str) -> Option<String> {
    let mut it = iso.splitn(3, '-');
    let (y, m, d) = (it.next()?, it.next()?, it.next()?);
    (y.len() == 4 && m.len() == 2 && d.len() == 2).then(|| format!("{d}/{m}/{y}"))
}

/// La réserve du verdict : ce qu'Argonis n'a pas pu lire, nommé, comme l'Aperçu du dashboard
pub fn unread_line(p: &Plan) -> Option<String> {
    let mut named = p.unread_sources();
    let n = p.unread_targets();
    if n > 0 {
        named.push(format!("{n} {}", plural(n, "cible non lue", "cibles non lues")));
    }
    let its = if named.len() == 1 && n <= 1 { "ses" } else { "leurs" };
    (!named.is_empty()).then(|| format!("{} : {its} failles sont inconnues, pas absentes.", named.join(", ")))
}

/// Parmi les failles en attente, celles d'un système en fin de support n'auront jamais de
/// correctif là : la migration est le seul geste. Depuis v0.18, une faille qui attend aussi sur
/// un système suivi y compte (`waiting_followed` dit alors s'il reste de quoi attendre).
pub fn never_line(p: &Plan) -> Option<String> {
    let n = p.waiting_never.min(p.waiting) as usize;
    let paid = if p.waiting_never_paid { " (hors support payant)" } else { "" };
    let all = p.waiting_followed.map_or(n == p.waiting as usize, |f| f == 0);
    (n > 0).then(|| match n {
        1 if all => format!("Elle n'en aura jamais : son système n'est plus suivi{paid}."),
        _ if all => format!("Aucune n'en aura jamais : leur système n'est plus suivi{paid}."),
        1 => format!("1 d'entre elles n'en aura jamais là où son système n'est plus suivi{paid}."),
        _ => format!("{n} d'entre elles n'en auront jamais là où leur système n'est plus suivi{paid}."),
    })
}

/// Le noyau d'une machine dont une faille exploitée n'a pas de correctif publié : rien à
/// installer, mais à savoir (le reste des failles en attente tient dans la phrase commune)
pub fn kernel_line(p: &Plan) -> Option<String> {
    let hit: Vec<String> = p
        .kernels
        .iter()
        .filter(|k| k.state == "waiting" && !k.exploited.is_empty())
        .map(|k| match k.os_ended.as_str() {
            "" => format!("{} ({})", k.name, k.exploited.join(", ")),
            os => format!("{} ({} ; {os} plus suivi, aucun noyau ne viendra)", k.name, k.exploited.join(", ")),
        })
        .collect();
    (!hit.is_empty()).then(|| format!("Noyau sans correctif publié, faille exploitée en vrai : {}.", hit.join(", ")))
}

/// « La machine vps2 n'a rien envoyé depuis 3 j. » suivi de la raison connue
pub fn silent_text(n: &Node) -> String {
    let never = n.last_seen.is_empty() || n.last_seen.starts_with("0001-");
    let mut text = if never {
        format!("La machine {} n'a encore envoyé aucun inventaire.", n.name)
    } else {
        format!("La machine {} n'a rien envoyé depuis {}.", n.name, time::since(&n.last_seen))
    };
    // La raison signalée par la machine, sinon ce que le principal en sait
    let why = if n.last_error.is_empty() { &n.hint } else { &n.last_error };
    if !why.is_empty() {
        text.push(' ');
        text.push_str(why);
    }
    text
}

/// « log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar) : »
pub fn package_line(p: &argonis_client::model::ActionPackage) -> String {
    let at = if p.r#where.is_empty() { String::new() } else { format!(" (dans {})", p.r#where) };
    format!("{} {} → {}{at} :", p.name, p.from, p.to)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_says_what_helps_decide() {
        let mut svc = ActionService {
            branch: "5.0".into(),
            eol: "2024-10-31".into(),
            ended: true,
            public: true,
            ports: vec!["27017".into()],
            ..Default::default()
        };
        assert_eq!(
            service_note(&svc, false).as_deref(),
            Some("branche 5.0 plus maintenue depuis le 31/10/2024 · écoute en public sur 27017")
        );
        svc.ended = false;
        // Toutes les interfaces d'une machine sans adresse publique : pas « en public »
        svc.reach = "check".into();
        assert_eq!(
            service_note(&svc, false).as_deref(),
            Some("écoute sur toutes les interfaces (à vérifier) sur 27017")
        );
        svc.reach = "local".into();
        assert_eq!(service_note(&svc, false), None, "public sans être ouvert sur Internet : rien à en dire");
        svc.reach.clear();
        svc.public = false;
        assert_eq!(service_note(&svc, false), None, "rien d'utile à dire : rien d'affiché");
        let migration = Action { fixes: 0, ..Default::default() };
        assert_eq!(gain(&migration), "aucune faille connue");
    }

    #[test]
    fn a_gesture_without_fix_says_what_it_does() {
        let a = |kind: &str| Action { kind: kind.into(), ..Default::default() };
        assert_eq!(gain(&a("expose")), "accès à fermer");
        assert_eq!(gain(&Action { to_check: true, ..a("expose") }), "accès à vérifier");
        assert_eq!(gain(&a("restart")), "redémarrage en attente");
        assert_eq!(gain(&a("harden")), "réglage à corriger");
        // v0.20 : version non déterminée, et k3s dont une version manque
        let ver = Action {
            version: Some(argonis_client::model::ActionVersion { vulns: 12, exploited: 3, ..Default::default() }),
            ..a("version")
        };
        assert_eq!(gain(&ver), "12 failles non évaluées, dont 3 exploitées ailleurs");
        assert_eq!(gain(&a("version")), "failles non évaluées");
        assert_eq!(gain(&Action { version_check: "unknown".into(), ..a("service") }), "geste non évalué");
        // Fermer un accès contient les failles, sans les corriger
        assert_eq!(gain(&Action { fixes: 2, ..a("expose") }), "2 failles contenues");
        assert_eq!(gain(&Action { fixes: 1, ..a("kernel") }), "1 faille corrigée");
        // L'entretien dit ce qu'il fait ; un système en fin de support, ce qui n'aura pas de correctif
        assert_eq!(gain(&a("argonis")), "mise à jour d'Argonis");
        assert_eq!(gain(&a("backup")), "sauvegarde à mettre en place");
        assert_eq!(gain(&a("coverage")), "nœuds sans Argonis");
        assert_eq!(gain(&a("os_eol")), "système plus suivi, ses failles ne sont plus publiées");
        let os = argonis_client::model::ActionOs { phase: "ended".into(), waiting: 4, ..Default::default() };
        assert_eq!(gain(&Action { os: Some(os), ..a("os_eol") }), "4 failles sans correctif à venir");
        // Ubuntu après sa maintenance standard : les correctifs viennent, mais payants
        let pro = argonis_client::model::ActionOs { phase: "pro".into(), waiting: 2, ..Default::default() };
        assert_eq!(gain(&Action { os: Some(pro), ..a("os_eol") }), "2 failles sans correctif gratuit");
    }

    #[test]
    fn what_was_not_read_is_named() {
        let source = |failures, unread| Action {
            kind: "unread".into(),
            unread: Some(argonis_client::model::ActionUnread {
                cause: "source".into(),
                source: Some(argonis_client::model::UnreadSource {
                    label: "Kubernetes du cluster prod".into(),
                    failures,
                    unread,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(gain(&source(2, 0)), "source non lue");
        assert_eq!(gain(&source(0, 3)), "3 instances non lues");
        let targets = Action {
            kind: "unread".into(),
            targets: vec![argonis_client::model::ActionTarget::default(); 2],
            unread: Some(argonis_client::model::ActionUnread { cause: "denied".into(), ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(gain(&targets), "2 cibles non lues");
        let p = Plan { actions: vec![source(2, 0), targets], ..Default::default() };
        assert!(p.unread());
        assert_eq!(
            unread_line(&p).as_deref(),
            Some("Kubernetes du cluster prod non lu, 2 cibles non lues : leurs failles sont inconnues, pas absentes.")
        );
        assert_eq!(unread_line(&Plan::default()), None);
        let one = Plan { actions: vec![source(1, 0)], ..Default::default() };
        assert_eq!(
            unread_line(&one).as_deref(),
            Some("Kubernetes du cluster prod non lu : ses failles sont inconnues, pas absentes.")
        );
        // v0.19 : présente mais coupée par la configuration (ni échec ni instance non lue)
        assert_eq!(gain(&source(0, 0)), "source présente, coupée par la configuration");
        let off = Plan { actions: vec![source(0, 0)], ..Default::default() };
        assert_eq!(
            unread_line(&off).as_deref(),
            Some("Kubernetes du cluster prod non lu : ses failles sont inconnues, pas absentes.")
        );
    }

    #[test]
    fn a_system_out_of_support_without_waiting_flaws_is_not_said_clean() {
        let eol = |waiting| Action {
            kind: "os_eol".into(),
            os: Some(argonis_client::model::ActionOs { phase: "ended".into(), waiting, ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(gain(&eol(0)), "système plus suivi, ses failles ne sont plus publiées");
        assert_eq!(gain(&eol(3)), "3 failles sans correctif à venir");
    }

    #[test]
    fn a_dependency_package_names_its_target_version_and_file() {
        let p = argonis_client::model::ActionPackage {
            name: "log4j-core".into(),
            from: "2.14.1".into(),
            to: "2.25.4".into(),
            r#where: "/app/lib/log4j-core-2.14.1.jar".into(),
            ..Default::default()
        };
        assert_eq!(package_line(&p), "log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar) :");
        let declared = argonis_client::model::ActionPackage { r#where: String::new(), ..p };
        assert_eq!(package_line(&declared), "log4j-core 2.14.1 → 2.25.4 :");
    }

    #[test]
    fn an_exposure_to_check_stays_to_do_as_on_the_dashboard() {
        let a = Action { kind: "expose".into(), to_check: true, relevant: Some(0), ..Default::default() };
        assert!(a.useful() && !a.upkeep());
    }

    #[test]
    fn upkeep_is_never_urgent_whatever_the_server_says() {
        let a = |kind: &str| Action { kind: kind.into(), urgent: true, relevant: Some(3), ..Default::default() };
        for k in ["argonis", "backup", "coverage", "unread", "version"] {
            assert!(!a(k).is_urgent() && !a(k).useful() && a(k).upkeep(), "{k}");
        }
        assert!(a("os_eol").is_urgent(), "une reconstruction urgente fondue reste urgente");
        let p = Plan { actions: vec![a("backup"), a("image")], ..Default::default() };
        assert_eq!(p.urgent_count(), 1);
    }

    #[test]
    fn flaws_that_will_never_get_a_fix_are_said() {
        let p = |waiting, never, paid| Plan {
            waiting,
            waiting_never: never,
            waiting_never_paid: paid,
            ..Default::default()
        };
        assert_eq!(never_line(&p(5, 0, false)), None);
        assert_eq!(
            never_line(&p(5, 2, false)).as_deref(),
            Some("2 d'entre elles n'en auront jamais là où leur système n'est plus suivi.")
        );
        // v0.18 : une faille peut attendre aussi sur un système suivi ; seul waiting_followed dit
        // qu'il ne reste rien à attendre
        let followed = |waiting, never, f| Plan { waiting_followed: Some(f), ..p(waiting, never, false) };
        assert_eq!(
            never_line(&followed(3, 3, 1)).as_deref(),
            Some("3 d'entre elles n'en auront jamais là où leur système n'est plus suivi.")
        );
        assert_eq!(
            never_line(&followed(3, 2, 0)).as_deref(),
            Some("Aucune n'en aura jamais : leur système n'est plus suivi.")
        );
        assert_eq!(
            never_line(&p(3, 3, true)).as_deref(),
            Some("Aucune n'en aura jamais : leur système n'est plus suivi (hors support payant).")
        );
        assert_eq!(
            never_line(&p(1, 1, false)).as_deref(),
            Some("Elle n'en aura jamais : son système n'est plus suivi.")
        );
    }

    #[test]
    fn a_gesture_says_where_in_few_words() {
        use argonis_client::model::ActionTarget;
        let t = |name: &str, nodes: usize| ActionTarget {
            name: name.into(),
            nodes: (0..nodes).map(|i| format!("n{i}")).collect(),
            ..Default::default()
        };
        let grouped = Action {
            projects: ["blog", "boutique", "notes", "wiki", "api"].map(String::from).to_vec(),
            targets: vec![t("blog", 0)],
            ..Default::default()
        };
        assert_eq!(place(&grouped).as_deref(), Some("5 projets : blog, boutique, notes +2"));
        let one = Action { title: "Mettre à jour vps1".into(), targets: vec![t("vps1", 0)], ..Default::default() };
        assert_eq!(place(&one), None, "le titre le dit déjà");
        let replicas = Action { targets: vec![t("web", 3)], ..Default::default() };
        assert_eq!(place(&replicas).as_deref(), Some("web (3 nœuds)"));
        let k3s = Action {
            project: "lab".into(),
            title: "Mettre à jour k3s".into(),
            targets: vec![t("n1", 0), t("n2", 0)],
            service: Some(ActionService { name: "k3s".into(), ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(place(&k3s).as_deref(), Some("cluster lab : n1, n2"));
    }

    #[test]
    fn a_decision_says_what_and_why_or_that_it_lapsed() {
        let d = ActionDecision {
            status: "postponed".into(),
            status_label: "Reporté".into(),
            until: "2027-01-11T08:00:00Z".into(),
            note: "fenêtre de maintenance".into(),
            ..Default::default()
        };
        assert_eq!(decision_note(&d).0, "Reporté jusqu'au 11/01/2027  ·  fenêtre de maintenance");
        let lapsed = ActionDecision { lapsed: true, why: "une faille exploitée y est entrée".into(), ..d };
        assert_eq!(decision_note(&lapsed).0, "Décision « Reporté » tombée : une faille exploitée y est entrée");
        // Une décision tombée remet le geste à faire ; une qui tient le range à part
        let a = Action { relevant: Some(1), decision: Some(lapsed), ..Default::default() };
        assert!(a.useful() && !a.decided());
        // Un serveur d'avant la décision sur un geste n'envoie pas `decided` : rien à proposer
        let old: Plan = serde_json::from_str(r#"{"actions": []}"#).unwrap();
        let new: Plan = serde_json::from_str(r#"{"actions": [], "decided": 0}"#).unwrap();
        assert!(!old.decisions() && new.decisions());
        let stalled = ActionAuto { state: "stalled".into(), ..Default::default() };
        assert_eq!(auto_note(&stalled).as_deref(), Some("dernier passage inconnu"));
        assert_eq!(auto_note(&ActionAuto { state: "pending".into(), ..Default::default() }), None);
    }

    #[test]
    fn only_an_exploited_kernel_flaw_without_fix_is_said() {
        use argonis_client::model::Kernel;
        let k = |state: &str, exploited: &[&str]| Kernel {
            name: "vps2".into(),
            state: state.into(),
            exploited: exploited.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        };
        let mut p = Plan { kernels: vec![k("waiting", &[]), k("update", &["CVE-1"])], ..Default::default() };
        assert_eq!(kernel_line(&p), None, "rien à faire, ou un geste le dit déjà");
        p.kernels.push(k("waiting", &["CVE-2"]));
        assert_eq!(
            kernel_line(&p).as_deref(),
            Some("Noyau sans correctif publié, faille exploitée en vrai : vps2 (CVE-2).")
        );
        // Sur un système en fin de support, aucun noyau ne viendra
        p.kernels[2].os_ended = "Debian 11".into();
        assert_eq!(
            kernel_line(&p).as_deref(),
            Some(
                "Noyau sans correctif publié, faille exploitée en vrai : vps2 (CVE-2 ; Debian 11 plus suivi, aucun noyau ne viendra)."
            )
        );
    }

    #[test]
    fn silent_machine_says_since_when() {
        let at = argonis_client::model::rfc3339(std::time::SystemTime::now() - std::time::Duration::from_hours(75));
        let n = Node { name: "vps2".into(), last_seen: at, hint: "Relancez argonis.".into(), ..Default::default() };
        assert_eq!(silent_text(&n), "La machine vps2 n'a rien envoyé depuis 3 j. Relancez argonis.");
    }
}
