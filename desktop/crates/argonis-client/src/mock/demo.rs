//! Le jeu de démonstration : deux VPS d'un cluster Coolify, leurs failles, un mois
//! d'historique et deux machines contrôlées contre l'intrusion. Les données sont dans
//! `demo.json` ; ce module n'en tire que ce qu'un vrai serveur calculerait (priorités,
//! compteurs, plan d'action). Les identifiants de failles sont fictifs (préfixe DEMO) pour ne
//! pas être confondus avec de vrais avis.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::model::{
    Action, ActionAuto, ActionDecision, ActionLink, ActionService, ActionTarget, Counts, Finding, History, HistoryDay,
    HistoryEvent, HistoryQuery, HistoryTotals, IntrusionNode, IntrusionReport, IntrusionRun, IntrusionSignal, LastScan,
    Node, Plan, Summary, Target, Vuln, rfc3339,
};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DemoFile {
    targets: Vec<Target>,
    nodes: Vec<DemoNode>,
    vulns: Vec<DemoVuln>,
    decisions: Vec<Decision>,
    gestures: Vec<Action>,
    autos: Vec<DemoAuto>,
    gesture_decisions: Vec<GestureDecision>,
    history: Vec<DemoEvent>,
    intrusion: DemoIntrusion,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DemoNode {
    name: String,
    role: String,
    version: String,
    targets: u32,
    seen_minutes_ago: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DemoVuln {
    id: String,
    severity: String,
    score: f64,
    summary: String,
    details: String,
    days_ago: u64,
    kev: bool,
    epss: f64,
    relevance: String,
    findings: Vec<DemoFinding>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DemoFinding {
    target: String,
    ecosystem: String,
    package: String,
    binaries: Vec<String>,
    version: String,
    fixed: String,
}

/// Une décision de suivi prise dans le dashboard ; `target` vide : toutes les cibles.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Decision {
    vuln: String,
    target: String,
    status: String,
    note: String,
    postponed_hours: u64,
}

/// Les mises à jour automatiques d'une machine, appliquées à son geste `host`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DemoAuto {
    target: String,
    tool: String,
    state: String,
    last_run_hours_ago: u64,
}

/// Une décision prise sur un geste entier, datée en jours.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GestureDecision {
    action: String,
    status: String,
    note: String,
    days_ago: u64,
    until_days: u64,
}

/// Ce que le plan de démonstration ajoute aux gestes qu'il calcule : les gestes sans faille
/// corrigée (exposition à vérifier, redémarrage), les mises à jour automatiques des machines
/// et les décisions sur des gestes entiers (que `POST /api/v1/actions/decision` modifie).
#[derive(Debug, Default)]
pub(super) struct Extra {
    gestures: Vec<Action>,
    autos: Vec<(String, ActionAuto)>,
    pub(super) decisions: BTreeMap<String, ActionDecision>,
}

/// Les ajouts au plan ; aucun pour un serveur calme, qui ne demande rien.
pub(super) fn extra(quiet: bool) -> Extra {
    if quiet {
        return Extra::default();
    }
    let file = load();
    let autos = file
        .autos
        .into_iter()
        .map(|a| {
            let last_run = ago(a.last_run_hours_ago * 3600);
            (a.target, ActionAuto { tool: a.tool, state: a.state, last_run })
        })
        .collect();
    let decisions = file
        .gesture_decisions
        .into_iter()
        .map(|d| {
            let decision = ActionDecision {
                status_label: status_label(&d.status).into(),
                until: if d.until_days > 0 {
                    rfc3339(SystemTime::now() + Duration::from_secs(d.until_days * 86_400))
                } else {
                    String::new()
                },
                decided_at: ago(d.days_ago * 86_400),
                status: d.status,
                note: d.note,
                ..Default::default()
            };
            (d.action, decision)
        })
        .collect();
    Extra { gestures: file.gestures, autos, decisions }
}

/// Le statut d'une décision en toutes lettres, comme le serveur
pub(super) fn status_label(status: &str) -> &'static str {
    match status {
        "in_progress" => "En cours",
        "postponed" => "Reporté",
        "accepted" => "Risque accepté",
        "false_positive" => "Faux positif",
        _ => "À traiter",
    }
}

/// Un événement de l'historique, daté en jours avant aujourd'hui et heure du jour.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DemoEvent {
    days_ago: u64,
    hour: u64,
    kind: String,
    vuln: String,
    target: String,
    target_name: String,
    project: String,
    package: String,
    version: String,
    to_version: String,
    severity: String,
    priority: u32,
    relevance: String,
    open_days: u32,
    /// Une décision sur un geste entier : son identifiant, son titre, son statut et sa raison
    action: String,
    action_title: String,
    status: String,
    note: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DemoIntrusion {
    nodes: Vec<DemoIntrusionNode>,
    signals: Vec<IntrusionSignal>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DemoIntrusionNode {
    #[serde(flatten)]
    node: IntrusionNode,
    run_hours_ago: u64,
}

/// Les données de `demo.json`. Un fichier illisible donne un serveur vide : les tests le
/// voient tout de suite.
fn load() -> DemoFile {
    serde_json::from_str(include_str!("demo.json")).unwrap_or_default()
}

/// Un compte en `u32`, comme les champs de l'API.
fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Un instant il y a `secs` secondes, en RFC 3339.
fn ago(secs: u64) -> String {
    rfc3339(SystemTime::now() - Duration::from_secs(secs))
}

const fn priority_level(priority: u32) -> &'static str {
    match priority {
        70.. => "urgent",
        50.. => "haute",
        30.. => "moyenne",
        _ => "basse",
    }
}

fn is_dismissed(f: &Finding) -> bool {
    matches!(f.status.as_str(), "accepted" | "false_positive" | "postponed")
}

/// La synthèse et les failles de la démonstration.
/// `quiet` : un serveur calme, qui ne garde que le bruit (rien ne vous y concerne), pour voir
/// côte à côte un serveur qui demande quelque chose et un qui ne demande rien.
pub(super) fn data(instance: &str, quiet: bool) -> (Summary, Vec<Vuln>) {
    let file = load();
    let mut vulns: Vec<Vuln> = file.vulns.iter().map(|v| vuln(v, &file.targets)).collect();
    if quiet {
        for v in &mut vulns {
            v.findings.retain(|f| !matches!(f.relevance.as_str(), "" | "relevant"));
        }
        vulns.retain(|v| !v.findings.is_empty());
    }
    apply_decisions(&mut vulns, &file.decisions);
    let mut targets = file.targets;
    let counts = count_by_target(&mut targets, &vulns);
    let all = || vulns.iter().flat_map(|v| v.findings.iter());
    let summary = Summary {
        instance: instance.into(),
        generated_at: String::new(),
        counts,
        last_scan: Some(LastScan {
            kind: "match".into(),
            status: "ok".into(),
            finished_at: ago(12 * 60),
            message: String::new(),
        }),
        nodes: file.nodes.iter().map(node).collect(),
        targets,
        urgent: count(all().filter(|f| f.priority_level == "urgent").count()),
        exploited: count(all().filter(|f| f.kev).count()),
        dismissed: count(all().filter(|f| is_dismissed(f)).count()),
        noise: count(all().filter(|f| f.relevance != "relevant").count()),
        urgent_relevant: count(all().filter(|f| f.relevance == "relevant" && f.priority_level == "urgent").count()),
        // Un accès complet : le dossier n'est dit qu'à un appareil limité (routes::folder_route)
        folder: String::new(),
    };
    (summary, vulns)
}

fn node(n: &DemoNode) -> Node {
    Node {
        name: n.name.clone(),
        role: n.role.clone(),
        last_seen: ago(n.seen_minutes_ago * 60),
        version: n.version.clone(),
        targets: n.targets,
        ..Default::default()
    }
}

fn vuln(v: &DemoVuln, targets: &[Target]) -> Vuln {
    let days = v.days_ago * 86_400;
    let findings = v
        .findings
        .iter()
        .filter_map(|f| Some((f, targets.iter().find(|t| t.id == f.target)?)))
        .map(|(f, t)| finding(v, f, t))
        .collect();
    Vuln {
        id: v.id.clone(),
        summary: v.summary.clone(),
        details: v.details.clone(),
        severity: v.severity.clone(),
        score: v.score,
        cves: vec![],
        published: ago(days + 600 * 60),
        modified: ago(days),
        references: vec![format!("https://osv.dev/vulnerability/{}", v.id)],
        findings,
    }
}

fn finding(v: &DemoVuln, f: &DemoFinding, t: &Target) -> Finding {
    let exposed = !t.public_ports.is_empty() || t.coolify.as_ref().is_some_and(|c| !c.fqdn.is_empty());
    let priority = priority(v, exposed);
    Finding {
        target_id: t.id.clone(),
        node: t.node.clone(),
        target_name: t.name.clone(),
        coolify_name: t.coolify.as_ref().map(|c| c.name.clone()).unwrap_or_default(),
        coolify_project: t.project().to_owned(),
        ecosystem: f.ecosystem.clone(),
        package: f.package.clone(),
        binaries: f.binaries.clone(),
        version: f.version.clone(),
        fixed: f.fixed.clone(),
        vuln_id: v.id.clone(),
        severity: v.severity.clone(),
        score: v.score,
        summary: v.summary.clone(),
        first_seen: ago(v.days_ago * 86_400 + 17 * 60),
        priority,
        priority_level: priority_level(priority).into(),
        kev: v.kev,
        epss: v.epss,
        exposed,
        stage: if f.fixed.is_empty() { "exposed" } else { "available" }.into(),
        // Du bruit, comme sur un vrai serveur : masqué par défaut, jamais supprimé
        relevance: v.relevance.clone(),
        status: "open".into(),
        criticality: if t.id == "vps2:c:shop" { "critique" } else { "normale" }.into(),
        ..Default::default()
    }
}

/// Comme le principal : CVSS × 4, +30 si KEV, jusqu'à +20 selon EPSS, +10 si exposé.
fn priority(v: &DemoVuln, exposed: bool) -> u32 {
    let p = v.score * 4.0
        + if v.kev { 30.0 } else { 0.0 }
        + (v.epss / 0.5).min(1.0) * 20.0
        + if exposed { 10.0 } else { 0.0 };
    to_percent(p)
}

/// Un nombre arrondi et ramené entre 0 et 100.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "la valeur est arrondie et bornée à 0..=100 juste avant la conversion"
)]
const fn to_percent(x: f64) -> u32 {
    x.round().clamp(0.0, 100.0) as u32
}

/// Suivi : quelques décisions prises dans le dashboard.
fn apply_decisions(vulns: &mut [Vuln], decisions: &[Decision]) {
    for vu in vulns {
        for fd in &mut vu.findings {
            let Some(d) =
                decisions.iter().find(|d| d.vuln == vu.id && (d.target.is_empty() || d.target == fd.target_id))
            else {
                continue;
            };
            fd.status.clone_from(&d.status);
            fd.status_note.clone_from(&d.note);
            if d.postponed_hours > 0 {
                fd.postponed_until = rfc3339(SystemTime::now() + Duration::from_hours(d.postponed_hours));
            }
        }
    }
}

/// Les compteurs de chaque cible, et leur total : une faille non écartée compte une fois par cible.
fn count_by_target(targets: &mut [Target], vulns: &[Vuln]) -> Counts {
    let mut total = Counts::default();
    for tg in targets {
        for vu in vulns {
            if let Some(fd) = vu.findings.iter().find(|fd| fd.target_id == tg.id && !is_dismissed(fd)) {
                add(&mut tg.counts, &vu.severity, !fd.fixed.is_empty());
                add(&mut total, &vu.severity, !fd.fixed.is_empty());
            }
        }
    }
    total
}

fn add(c: &mut Counts, severity: &str, fixable: bool) {
    match severity {
        "CRITICAL" => c.critical += 1,
        "HIGH" => c.high += 1,
        "MEDIUM" => c.medium += 1,
        "LOW" => c.low += 1,
        _ => c.unknown += 1,
    }
    if fixable {
        c.fixable += 1;
    }
}

fn distinct(fs: &[&Finding]) -> u32 {
    count(fs.iter().map(|f| f.vuln_id.as_str()).collect::<BTreeSet<_>>().len())
}

/// Le plan d'action de la démonstration, déduit des constats comme le ferait le serveur (en
/// plus simple) : un geste par cible, qui corrige ses failles à correctif publié. Celui qui ne
/// corrige que du bruit est de l'entretien (`relevant` à zéro) et passe après les autres.
pub(super) fn plan(summary: &Summary, vulns: &[Vuln], extra: &Extra) -> Plan {
    let all: Vec<&Finding> = vulns.iter().flat_map(|v| v.findings.iter()).filter(|f| !is_dismissed(f)).collect();
    let open: Vec<&Finding> = all.iter().copied().filter(|f| is_relevant(f)).collect();
    let mut by_target: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in &all {
        by_target.entry(f.target_id.as_str()).or_default().push(f);
    }
    let fixable: Vec<&Finding> = open.iter().copied().filter(|f| !f.fixed.is_empty()).collect();
    let waiting_exploited: Vec<&Finding> = open.iter().copied().filter(|f| f.fixed.is_empty() && f.kev).collect();
    let mut actions: Vec<Action> = by_target
        .into_iter()
        .filter_map(|(tid, fs)| Some(action(summary.targets.iter().find(|t| t.id == tid)?, &fs)))
        .flatten()
        .chain(summary.targets.iter().flat_map(migrations))
        .chain(extra.gestures.iter().cloned())
        .collect();
    for a in &mut actions {
        if let Some((_, auto)) =
            extra.autos.iter().find(|(t, _)| a.kind == "host" && a.targets.iter().any(|x| &x.id == t))
        {
            with_auto(a, auto);
        }
        // Une décision qui tient sort le geste des urgents ; il passe après les autres
        if let Some(d) = extra.decisions.get(&a.id) {
            a.decision = Some(d.clone());
            a.urgent = false;
        }
    }
    actions.sort_by(|a, b| {
        a.decided()
            .cmp(&b.decided())
            .then(b.is_urgent().cmp(&a.is_urgent()))
            .then(b.useful().cmp(&a.useful()))
            .then(b.priority.cmp(&a.priority))
            .then(b.fixes.cmp(&a.fixes))
    });
    let waiting = distinct(&open) - distinct(&fixable);
    // Les failles d'un système en fin de support n'auront jamais de correctif
    let never = actions.iter().filter_map(|a| a.os.as_ref()).filter(|o| o.phase == "ended").map(|o| o.waiting).sum();
    Plan {
        urgent: count(actions.iter().filter(|a| a.is_urgent()).count()),
        decided: Some(count(actions.iter().filter(|a| a.decided()).count())),
        open: distinct(&open),
        fixable: distinct(&fixable),
        waiting,
        waiting_exploited: distinct(&waiting_exploited),
        waiting_never: waiting.min(never),
        waiting_never_paid: false,
        // Aucune faille de la démonstration n'attend à la fois sur un système suivi et non suivi
        waiting_followed: Some(waiting - waiting.min(never)),
        ready: 0,
        // La démonstration n'a aucun dépôt d'infrastructure connecté : la page le dit une fois
        no_repo: true,
        kernels: Vec::new(),
        actions,
    }
}

/// Le geste `host` d'une machine qui installe seule ses correctifs : le titre et la première
/// étape, comme le serveur
fn with_auto(a: &mut Action, auto: &ActionAuto) {
    let target = a.targets.first().map(|t| t.name.clone()).unwrap_or_default();
    if auto.state == "pending" {
        a.title = format!("Les correctifs de sécurité de {target} s'installeront seuls cette nuit");
        a.steps.insert(0, format!("{} les installera à son prochain passage : rien à faire.", auto.tool));
    } else {
        a.title = format!("{} ne passe plus sur {target}", auto.tool);
        a.steps.insert(
            0,
            format!(
                "{} est actif sur {target} mais des correctifs de sécurité attendent depuis plus de 48 h.",
                auto.tool
            ),
        );
        a.steps.insert(1, "Voir pourquoi : systemctl status apt-daily-upgrade.timer, puis /var/log/unattended-upgrades/unattended-upgrades.log.".into());
    }
    a.auto = Some(auto.clone());
}

/// Un service de l'éditeur dont la branche n'est plus maintenue : un geste sans faille connue,
/// la migration (comme le serveur, sans commande : elle se prépare)
fn migrations(t: &Target) -> impl Iterator<Item = Action> + '_ {
    t.services.iter().filter(|s| s.vendor && s.ended).map(move |s| Action {
        id: format!("service|{}|{}", t.id, s.name),
        kind: "service".into(),
        title: format!("Migrer {} {} (plus maintenu) sur {}", s.label, s.branch, t.node),
        project: t.node.clone(),
        targets: vec![ActionTarget {
            id: t.id.clone(),
            name: t.display_name().to_owned(),
            node: t.node.clone(),
            ..Default::default()
        }],
        package: s.package.clone(),
        from: s.version.clone(),
        relevant: Some(0),
        priority_level: "basse".into(),
        steps: vec![
            "Sauvegarder les bases".into(),
            format!("Migrer vers une branche maintenue de {}, en suivant le guide de l'éditeur", s.label),
        ],
        service: Some(ActionService {
            name: s.name.clone(),
            label: s.label.clone(),
            version: s.version.clone(),
            branch: s.branch.clone(),
            latest: s.latest.clone(),
            eol: s.eol.clone(),
            ended: true,
            migrate: true,
            vendor: true,
            public: s.public,
            reach: s.reach().to_owned(),
            state: s.state.clone(),
            ports: s.listen.iter().filter_map(|l| l.rsplit(':').next()).map(str::to_owned).collect(),
        }),
        ..Default::default()
    })
}

fn is_relevant(f: &Finding) -> bool {
    matches!(f.relevance.as_str(), "" | "relevant")
}

/// Le geste qui corrige les failles de la cible `t` à correctif publié ; aucun s'il n'y en a pas.
fn action(t: &Target, fs: &[&Finding]) -> Option<Action> {
    let fix: Vec<&Finding> = fs.iter().copied().filter(|f| !f.fixed.is_empty()).collect();
    if fix.is_empty() {
        return None;
    }
    let name = t.display_name().to_owned();
    let project = if t.project().is_empty() { t.node.clone() } else { t.project().to_owned() };
    let (kind, title, steps, command) = gesture(t, &name);
    let mut vs: Vec<String> = fix.iter().map(|f| f.vuln_id.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    vs.truncate(30);
    let fixes = count(vs.len());
    let before = distinct(fs);
    let useful: Vec<&Finding> = fix.iter().copied().filter(|f| is_relevant(f)).collect();
    let priority = useful.iter().chain(&fix).map(|f| f.priority).max().unwrap_or(0);
    let exploited: Vec<&Finding> = useful.iter().copied().filter(|f| f.kev).collect();
    Some(Action {
        id: format!("{kind}|{}", t.id),
        kind: kind.into(),
        title,
        project,
        targets: vec![ActionTarget { id: t.id.clone(), name, node: t.node.clone(), ..Default::default() }],
        vulns: vs,
        fixes,
        relevant: Some(distinct(&useful)),
        before,
        after: before - fixes,
        exploited: distinct(&exploited),
        urgent: useful.iter().any(|f| f.priority_level == "urgent" || f.kev),
        priority,
        priority_level: match priority_level(priority) {
            "basse" => "moyenne",
            level => level,
        }
        .into(),
        notes: steps.iter().filter(|s| *s == REBUILD_NOTE).cloned().collect(),
        steps,
        command,
        links: t
            .coolify
            .as_ref()
            .map(|_| {
                vec![ActionLink { label: "Ouvrir dans Coolify".into(), url: "https://coolify.example.org".into() }]
            })
            .unwrap_or_default(),
        ..Default::default()
    })
}

/// La remarque commune à toutes les reconstructions, que le serveur range aussi dans `notes`
const REBUILD_NOTE: &str = "Le nombre de failles corrigées dépend de ce que la nouvelle base embarque.";

/// Genre, titre, étapes et commande du geste qui corrige une cible.
fn gesture(t: &Target, name: &str) -> (&'static str, String, Vec<String>, String) {
    if t.kind == "host" {
        (
            "host",
            format!("Mettre à jour les paquets système de {}", t.node),
            vec![
                "Se connecter à la machine".to_owned(),
                "Installer les mises à jour, puis redémarrer les services touchés".into(),
            ],
            "sudo apt update && sudo apt upgrade".to_owned(),
        )
    } else {
        (
            "rebuild",
            format!("Reconstruire l'image de {name} sur une base à jour"),
            vec![
                "Mettre à jour l'image de base du Dockerfile (FROM)".to_owned(),
                "Redéployer l'application depuis Coolify".into(),
                REBUILD_NOTE.into(),
            ],
            String::new(),
        )
    }
}

/// L'horloge de l'historique : les jours se découpent à minuit UTC.
struct Clock {
    now: u64,
    midnight: u64,
}

impl Clock {
    fn new() -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        Self { now, midnight: now - now % 86_400 }
    }

    /// Il y a `days` jours à `hour` heures, jamais dans le futur.
    fn at(&self, days: u64, hour: u64) -> u64 {
        (self.midnight - days * 86_400 + hour * 3600).min(self.now)
    }

    /// Le jour (AAAA-MM-JJ) il y a `days` jours.
    fn day(&self, days: u64) -> String {
        day_of(&ts(self.midnight - days * 86_400)).to_owned()
    }
}

fn ts(secs: u64) -> String {
    rfc3339(UNIX_EPOCH + Duration::from_secs(secs))
}

/// Le jour (AAAA-MM-JJ) d'une date RFC 3339.
fn day_of(at: &str) -> &str {
    at.get(..10).unwrap_or(at)
}

fn event(e: &DemoEvent, clock: &Clock) -> HistoryEvent {
    let t = clock.at(e.days_ago, e.hour);
    let triage = e.kind == "triage";
    HistoryEvent {
        at: ts(t),
        kind: e.kind.clone(),
        label: match e.kind.as_str() {
            "new" => "nouvelle",
            "fixed" => "corrigée",
            "removed" => "paquet retiré",
            "gone" => "cible retirée",
            "withdrawn" => "avis révisé",
            _ => "décision",
        }
        .into(),
        target_id: e.target.clone(),
        target_name: e.target_name.clone(),
        project: e.project.clone(),
        vuln_id: e.vuln.clone(),
        package: e.package.clone(),
        version: e.version.clone(),
        to_version: e.to_version.clone(),
        severity: e.severity.clone(),
        priority: e.priority,
        priority_level: if triage { "" } else { priority_level(e.priority) }.into(),
        relevance: e.relevance.clone(),
        kev: e.vuln == "DEMO-2026-0001",
        opened_at: if triage { String::new() } else { ts(t - u64::from(e.open_days) * 86_400) },
        open_hours: if e.kind != "new" && !triage { f64::from(e.open_days * 24) } else { 0.0 },
        action_id: e.action.clone(),
        action_title: e.action_title.clone(),
        status: match (triage, e.vuln.as_str()) {
            _ if !e.status.is_empty() => e.status.as_str(),
            (true, "DEMO-2026-0006") => "false_positive",
            (true, _) => "in_progress",
            _ => "",
        }
        .into(),
        note: match (triage, e.vuln.as_str()) {
            _ if !e.note.is_empty() => e.note.as_str(),
            (true, "DEMO-2026-0006") => "Redis n'est joignable que depuis le réseau interne.",
            (true, _) => "Mise à jour prévue avec la prochaine version de l'API.",
            _ => "",
        }
        .into(),
    }
}

/// Les compteurs des événements depuis `since` (date RFC 3339).
fn totals(events: &[HistoryEvent], since: &str) -> HistoryTotals {
    let mut t = HistoryTotals::default();
    for e in events.iter().filter(|e| e.at.as_str() >= since) {
        match e.kind.as_str() {
            "triage" => t.triaged += 1,
            _ if e.relevance != "relevant" => {}
            "new" => t.new += 1,
            kind => {
                t.resolved += 1;
                if kind == "gone" {
                    t.gone += 1;
                } else {
                    t.fixed += 1;
                }
                if e.priority >= 70 || e.kev {
                    t.urgent += 1;
                }
            }
        }
    }
    t
}

fn severity_rank(s: &str) -> usize {
    ["CRITICAL", "HIGH", "MEDIUM", "LOW"].iter().position(|x| *x == s).unwrap_or(9)
}

/// Une journée de l'historique, il y a `days` jours.
fn history_day(events: &[HistoryEvent], clock: &Clock, days: u32) -> HistoryDay {
    let day = clock.day(u64::from(days));
    let mut d = HistoryDay { day, open: 6 + i64::from(days % 4), urgent: 2, ..Default::default() };
    for e in events.iter().filter(|e| day_of(&e.at) == d.day) {
        match e.kind.as_str() {
            "triage" => d.triaged += 1,
            _ if e.relevance != "relevant" => {}
            "new" => {
                d.new += 1;
                if d.new_severity.is_empty() || severity_rank(&e.severity) < severity_rank(&d.new_severity) {
                    d.new_severity.clone_from(&e.severity);
                }
            }
            _ => d.resolved += 1,
        }
    }
    d
}

/// Le journal filtré comme le serveur le fait.
fn journal(events: &[HistoryEvent], clock: &Clock, q: &HistoryQuery) -> Vec<HistoryEvent> {
    let since = if q.day.is_empty() {
        match q.period.as_str() {
            "all" => String::new(),
            "1" => clock.day(0),
            "30" => clock.day(29),
            _ => clock.day(6),
        }
    } else {
        q.day.clone()
    };
    let in_period = |e: &HistoryEvent| {
        let d = day_of(&e.at);
        if q.day.is_empty() { d >= since.as_str() } else { d == since }
    };
    let of_kind = |e: &HistoryEvent| match q.kind.as_str() {
        "resolved" => e.resolves(),
        "new" | "triage" => e.kind == q.kind,
        _ => true,
    };
    let mut out: Vec<HistoryEvent> = events
        .iter()
        .filter(|e| in_period(e) && of_kind(e))
        .filter(|e| q.noise || e.kind == "triage" || e.relevance == "relevant")
        .filter(|e| q.target.is_empty() || e.target_id == q.target)
        .cloned()
        .collect();
    let off = usize::try_from(q.offset).unwrap_or(usize::MAX).min(out.len());
    out.drain(..off);
    if q.limit > 0 {
        out.truncate(usize::try_from(q.limit).unwrap_or(usize::MAX));
    }
    out
}

/// L'historique de la démo : un mois de suivi, des failles traitées et d'autres apparues,
/// quelques décisions. Les compteurs sont tirés des événements, comme sur un vrai serveur.
pub(super) fn history(q: &HistoryQuery) -> History {
    let clock = Clock::new();
    let mut events: Vec<HistoryEvent> = load().history.iter().map(|e| event(e, &clock)).collect();
    events.sort_by(|a, b| b.at.cmp(&a.at));
    let mut ages: Vec<f64> =
        events.iter().filter(|e| e.relevance == "relevant" && e.resolves()).map(|e| e.open_hours).collect();
    ages.sort_by(f64::total_cmp);
    History {
        since: ts(clock.midnight - 40 * 86_400),
        today: totals(&events, &ts(clock.midnight)),
        week: totals(&events, &ts(clock.midnight - 6 * 86_400)),
        month: totals(&events, &ts(clock.midnight - 29 * 86_400)),
        open: 7,
        urgent: 2,
        median_fix_hours: ages.get(ages.len() / 2).copied().unwrap_or(0.0),
        opened_this_week: 4,
        resolved_all_time: count(ages.len()),
        more: q.limit > 0
            && journal(&events, &clock, &HistoryQuery { limit: 0, ..q.clone() }).len()
                > usize::try_from(q.limit).unwrap_or(usize::MAX),
        days: (0..30).rev().map(|days| history_day(&events, &clock, days)).collect(),
        events: journal(&events, &clock, q),
        utc_offset_minutes: 0,
    }
}

/// Deux machines : une hôte validée avec deux signaux, une instance dont la référence attend la relecture.
pub(super) fn intrusion() -> IntrusionReport {
    let file = load().intrusion;
    let hours = |h: u64| ago(h * 3600);
    IntrusionReport {
        nodes: file
            .nodes
            .into_iter()
            .map(|n| IntrusionNode {
                last_run: Some(IntrusionRun {
                    at: hours(n.run_hours_ago),
                    duration_ms: 41_200,
                    ok: true,
                    incomplete: false,
                    files: 18_432,
                    bytes: 96 << 20,
                    cpu_ms: 3_900,
                    message: String::new(),
                }),
                ..n.node
            })
            .collect(),
        signals: file
            .signals
            .into_iter()
            .map(|g| IntrusionSignal {
                // La clé du serveur (« uid0:support ») quand la démonstration la donne
                key: if g.key.is_empty() { format!("demo-{}", g.id) } else { g.key.clone() },
                status: "open".into(),
                first_seen: hours(30),
                last_seen: hours(2),
                ..g
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_file_is_complete() {
        let f = load();
        assert_eq!(f.targets.len(), 7);
        assert_eq!(f.vulns.len(), 7);
        assert_eq!(f.history.len(), 23);
        assert_eq!((f.gestures.len(), f.autos.len(), f.gesture_decisions.len()), (6, 1, 1));
        // Les ajouts au plan visent des cibles de la démonstration
        assert!(f.gestures.iter().flat_map(|a| &a.targets).all(|x| f.targets.iter().any(|t| t.id == x.id)));
        assert!(f.autos.iter().all(|a| f.targets.iter().any(|t| t.id == a.target)));
        assert_eq!(f.intrusion.nodes.len(), 2);
        assert!(f.vulns.iter().flat_map(|v| &v.findings).all(|x| f.targets.iter().any(|t| t.id == x.target)));
    }
}
