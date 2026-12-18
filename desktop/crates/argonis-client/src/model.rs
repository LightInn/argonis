//! Réponses de l'API de lecture. Les champs inconnus sont ignorés et les champs absents
//! prennent une valeur par défaut, pour que l'application supporte les ajouts du serveur.

use serde::{Deserialize, Serialize};

/// Nom français d'un statut de suivi.
#[must_use]
pub fn status_label(status: &str) -> &'static str {
    match status {
        "in_progress" => "en cours",
        "postponed" => "reporté",
        "accepted" => "risque accepté",
        "false_positive" => "faux positif",
        _ => "",
    }
}

/// Niveaux de priorité, du plus pressant au moins pressant.
pub const PRIORITY_LEVELS: [&str; 4] = ["urgent", "haute", "moyenne", "basse"];

/// Rang d'un niveau de priorité (0 = urgent) ; inconnu en dernier.
#[must_use]
pub fn priority_rank(level: &str) -> usize {
    PRIORITY_LEVELS.iter().position(|x| *x == level).unwrap_or(PRIORITY_LEVELS.len())
}

/// Sévérités, de la plus grave à la moins grave.
pub const SEVERITIES: [&str; 5] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub unknown: u32,
    pub fixable: u32,
}

impl Counts {
    #[must_use]
    pub const fn total(&self) -> u32 {
        self.critical + self.high + self.medium + self.low + self.unknown
    }

    /// Nombre pour une sévérité donnée.
    #[must_use]
    pub fn get(&self, severity: &str) -> u32 {
        match severity {
            "CRITICAL" => self.critical,
            "HIGH" => self.high,
            "MEDIUM" => self.medium,
            "LOW" => self.low,
            _ => self.unknown,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LastScan {
    pub kind: String,
    pub status: String,
    pub finished_at: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Node {
    pub name: String,
    pub role: String,
    pub last_seen: String,
    pub silent: bool,
    pub revoked: bool,
    pub version: String,
    pub targets: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Coolify {
    pub name: String,
    pub kind: String,
    pub project: String,
    pub fqdn: String,
    pub git: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Target {
    pub id: String,
    pub node: String,
    pub kind: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub public_ports: Vec<String>,
    pub packages: u32,
    pub counts: Counts,
    pub coolify: Option<Coolify>,
}

impl Target {
    /// Nom affiché : l'application Coolify si elle est connue, sinon le conteneur ou l'hôte.
    #[must_use]
    pub fn display_name(&self) -> &str {
        match &self.coolify {
            Some(c) if !c.name.is_empty() => &c.name,
            _ => &self.name,
        }
    }

    /// Projet Coolify, ou chaîne vide.
    #[must_use]
    pub fn project(&self) -> &str {
        self.coolify.as_ref().map_or("", |c| c.project.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub instance: String,
    pub generated_at: String,
    pub counts: Counts,
    pub last_scan: Option<LastScan>,
    pub nodes: Vec<Node>,
    pub targets: Vec<Target>,
    /// Constats de priorité « urgent » (v0.2).
    pub urgent: u32,
    /// Constats dont la faille est exploitée (catalogue KEV, v0.2).
    pub exploited: u32,
    /// Constats écartés (faux positif, risque accepté, report non échu), exclus des compteurs.
    pub dismissed: u32,
    /// Failles masquées comme bruit (v0.3) : probablement non atteignables ou non utilisées.
    pub noise: u32,
    /// Constats urgents parmi les pertinents seulement (v0.3).
    pub urgent_relevant: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Finding {
    pub target_id: String,
    pub node: String,
    pub target_name: String,
    pub coolify_name: String,
    pub coolify_project: String,
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    pub vuln_id: String,
    pub cves: Vec<String>,
    pub summary: String,
    pub severity: String,
    pub score: f64,
    pub fixed: String,
    pub first_seen: String,
    /// Priorité de 0 à 100 (v0.2) : CVSS, KEV, EPSS, exposition.
    pub priority: u32,
    /// urgent, haute, moyenne ou basse (vide sur un serveur plus ancien).
    pub priority_level: String,
    pub kev: bool,
    pub ransomware: bool,
    pub epss: f64,
    pub exposed: bool,
    /// Suivi décidé dans le dashboard : open, `in_progress`, postponed, accepted, `false_positive`.
    pub status: String,
    pub status_note: String,
    pub postponed_until: String,
    /// Criticité déclarée de la cible : critique, normale, faible.
    pub criticality: String,
    /// relevant, unlikely ou unused (v0.3 ; vide sur un serveur plus ancien : pertinente).
    pub relevance: String,
    /// Projet de la cible (v0.5).
    pub project: String,
    /// exposed, upstream ou available (v0.5) : y a-t-il quelque chose à faire ?
    pub stage: String,
    /// RCE, TAKEOVER, CLIENT, DB, LEAK, CORRUPTION, BLACKOUT ou VULN (v0.4).
    pub impact: String,
}

/// `GET /api/v1/history` : ce qui a changé d'une analyse à l'autre (failles traitées,
/// apparues, décisions), les compteurs des derniers jours et le journal.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct History {
    /// Début du suivi (vide : aucune analyse suivie encore)
    pub since: String,
    pub today: HistoryTotals,
    pub week: HistoryTotals,
    pub month: HistoryTotals,
    /// Les 30 derniers jours, du plus ancien au plus récent
    pub days: Vec<HistoryDay>,
    pub open: u32,
    pub urgent: u32,
    pub median_fix_hours: f64,
    pub opened_this_week: u32,
    pub resolved_all_time: u32,
    pub events: Vec<HistoryEvent>,
    pub more: bool,
    /// Le décalage de l'heure du serveur, qui découpe les jours
    pub utc_offset_minutes: i32,
}

/// Les événements d'une période (failles pertinentes) ; `resolved` = `fixed` + `gone`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryTotals {
    pub new: u32,
    pub resolved: u32,
    pub fixed: u32,
    pub gone: u32,
    pub triaged: u32,
    pub urgent: u32,
}

/// Une journée de l'historique (heure du serveur).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryDay {
    /// AAAA-MM-JJ
    pub day: String,
    pub new: u32,
    pub new_severity: String,
    pub resolved: u32,
    pub triaged: u32,
    /// -1 : pas de relevé ce jour-là
    pub open: i64,
    pub urgent: i64,
}

/// Une ligne du journal. `kind` : new, fixed, removed, gone, withdrawn, triage.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryEvent {
    pub at: String,
    pub kind: String,
    pub label: String,
    pub target_id: String,
    pub target_name: String,
    pub project: String,
    pub vuln_id: String,
    pub package: String,
    pub version: String,
    pub to_version: String,
    pub severity: String,
    pub priority: u32,
    pub priority_level: String,
    pub relevance: String,
    pub kev: bool,
    pub opened_at: String,
    pub open_hours: f64,
    pub status: String,
    pub note: String,
}

impl HistoryEvent {
    /// La faille disparaît (corrigée, paquet ou cible retirés, avis révisé)
    #[must_use]
    pub fn resolves(&self) -> bool {
        matches!(self.kind.as_str(), "fixed" | "removed" | "gone" | "withdrawn")
    }
}

/// Les filtres du journal (`kind` : "", resolved, new, triage ; `period` : 1, 7, 30, all ;
/// `day` : AAAA-MM-JJ, qui l'emporte sur la période).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryQuery {
    pub kind: String,
    pub period: String,
    pub day: String,
    pub noise: bool,
    pub target: String,
    pub offset: u32,
}

impl HistoryQuery {
    #[must_use]
    pub fn to_query(&self) -> Vec<(&'static str, String)> {
        let mut q = Vec::new();
        for (k, v) in [("kind", &self.kind), ("target", &self.target)] {
            if !v.is_empty() {
                q.push((k, v.clone()));
            }
        }
        if !self.day.is_empty() {
            q.push(("day", self.day.clone()));
        } else if !self.period.is_empty() {
            q.push(("period", self.period.clone()));
        }
        if self.noise {
            q.push(("noise", "1".into()));
        }
        if self.offset > 0 {
            q.push(("offset", self.offset.to_string()));
        }
        q
    }
}

/// `GET /api/v1/actions` (v0.6) : ce que l'on peut faire, plutôt que la liste des failles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Plan {
    pub actions: Vec<Action>,
    /// Actions urgentes
    pub urgent: u32,
    /// Failles distinctes à traiter
    pub open: u32,
    /// Dont corrigées par une action
    pub fixable: u32,
    /// Sans correctif publié : rien à faire pour l'instant
    pub waiting: u32,
    pub waiting_exploited: u32,
    /// Actions dont une PR est prête à fusionner (en tête de `actions`)
    pub ready: u32,
}

/// Un geste et ce qu'il corrige.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Action {
    pub id: String,
    /// host, image, rebuild, dep, deps, mitigate
    pub kind: String,
    pub title: String,
    pub project: String,
    pub targets: Vec<ActionTarget>,
    pub ecosystem: String,
    pub package: String,
    pub from: String,
    pub to: String,
    pub via: Vec<String>,
    pub vulns: Vec<String>,
    pub fixes: u32,
    pub before: u32,
    pub after: u32,
    pub up_to: bool,
    pub exploited: u32,
    pub urgent: bool,
    pub priority: u32,
    pub priority_level: String,
    pub steps: Vec<String>,
    pub command: String,
    pub links: Vec<ActionLink>,
    /// Une déclaration n'a aucune PR : Argonis peut en ouvrir une (`argonis_open_pr`)
    pub can_open_pr: bool,
    /// Une PR ouverte, au CI vert et sans conflit, attend d'être fusionnée
    pub ready_to_merge: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionTarget {
    pub id: String,
    pub name: String,
    pub node: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionLink {
    pub label: String,
    pub url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Findings {
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Vuln {
    pub id: String,
    pub summary: String,
    pub details: String,
    pub severity: String,
    pub score: f64,
    pub cves: Vec<String>,
    pub published: String,
    pub modified: String,
    pub references: Vec<String>,
    pub findings: Vec<Finding>,
}

/// Filtre de `GET /api/v1/findings`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingFilter {
    pub target: String,
    pub severity: String,
    pub query: String,
    pub fixable_only: bool,
    /// Seulement les failles exploitées (KEV).
    pub kev_only: bool,
    /// Niveau de priorité minimal : urgent, haute, moyenne (vide : tous).
    pub priority: String,
    /// Seulement les constats écartés (faux positif, risque accepté, report non échu).
    pub dismissed: bool,
    /// Vide : les pertinentes seulement (le bruit est masqué) ; `noise` ou `all` pour le voir.
    pub relevance: String,
    pub limit: u32,
}

impl FindingFilter {
    pub(crate) fn to_query(&self) -> Vec<(&'static str, String)> {
        let mut q = Vec::new();
        if !self.target.is_empty() {
            q.push(("target", self.target.clone()));
        }
        if !self.severity.is_empty() {
            q.push(("severity", self.severity.clone()));
        }
        if !self.query.trim().is_empty() {
            q.push(("q", self.query.trim().to_owned()));
        }
        if self.fixable_only {
            q.push(("fixable", "1".to_owned()));
        }
        if self.kev_only {
            q.push(("kev", "1".to_owned()));
        }
        if self.dismissed {
            q.push(("dismissed", "1".to_owned()));
        }
        if !self.priority.is_empty() {
            q.push(("priority", self.priority.clone()));
        }
        q.push(("relevance", if self.relevance.is_empty() { "relevant".to_owned() } else { self.relevance.clone() }));
        if self.limit > 0 {
            q.push(("limit", self.limit.to_string()));
        }
        q
    }
}

/// État d'un appareil côté serveur.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceStatus {
    Pending,
    Approved,
    Rejected,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairRequest {
    pub code: String,
    pub device_name: String,
    pub recipient: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairResponse {
    pub device_id: String,
    pub verification: String,
    pub status: DeviceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResponse {
    pub status: DeviceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeRequest {
    pub device_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRequest {
    pub device_id: String,
    pub challenge_id: String,
    pub response: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionResponse {
    pub token: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiError {
    pub error: String,
    pub code: String,
}

/// Date RFC 3339 en UTC, sans dépendance de calendrier.
#[must_use]
pub fn rfc3339(t: std::time::SystemTime) -> String {
    let secs = t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Algorithme de Howard Hinnant (civil_from_days).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tolerant_decoding() {
        let s: Summary = serde_json::from_str(
            r#"{"instance":"perso","counts":{"critical":2,"high":1,"kev":3},"targets":[{"id":"t1","name":"web","coolify":null,"priority":9}],"future":true}"#,
        )
        .unwrap();
        assert_eq!(s.counts.total(), 3);
        assert_eq!(s.targets[0].display_name(), "web");
        assert!(s.nodes.is_empty());
    }
}

/// `GET /api/v1/intrusion` : l'état des contrôles d'intrusion de chaque machine et les signaux
/// ouverts. Aucun secret : des noms de comptes, des empreintes, des adresses, des chemins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntrusionReport {
    pub nodes: Vec<IntrusionNode>,
    pub signals: Vec<IntrusionSignal>,
}

/// Le dernier passage d'une machine et ce qu'il a coûté.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntrusionRun {
    /// Fin du passage, RFC 3339
    pub at: String,
    pub duration_ms: u64,
    pub ok: bool,
    /// Budget de temps épuisé : les contrôles de `skipped` sont refaits au passage suivant
    pub incomplete: bool,
    pub files: u64,
    pub bytes: u64,
    pub cpu_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntrusionNode {
    pub node: String,
    pub last_run: Option<IntrusionRun>,
    /// Une référence existe
    pub baseline: bool,
    /// Elle est validée en entier
    pub validated: bool,
    /// Éléments qui attendent la validation
    pub pending: u32,
    /// Contrôles impossibles et leur motif : jamais « propres »
    pub unreadable: std::collections::BTreeMap<String, String>,
    pub skipped: Vec<String>,
    /// Ce que valider la référence validerait : à relire avant de valider
    pub pending_entries: Vec<IntrusionEntry>,
    /// À renvoyer tel quel à la validation
    pub pending_digest: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntrusionEntry {
    pub check: String,
    pub key: String,
    pub title: String,
    pub path: String,
}

/// Un signe d'intrusion. `change` : rule, added, modified ou removed ; `severity` : critique,
/// haute, moyenne ou basse ; `status` : open, `in_progress`, accepted ou `false_positive`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntrusionSignal {
    pub id: i64,
    pub node: String,
    pub check: String,
    pub key: String,
    pub change: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub status: String,
    pub status_note: String,
    pub first_seen: String,
    pub last_seen: String,
    pub closed: bool,
}
