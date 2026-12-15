//! Réponses de l'API de lecture. Les champs inconnus sont ignorés et les champs absents
//! prennent une valeur par défaut, pour que l'application supporte les ajouts du serveur.

use serde::{Deserialize, Serialize};

/// Nom français d'un statut de suivi.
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
pub fn priority_rank(level: &str) -> usize {
    PRIORITY_LEVELS.iter().position(|x| *x == level).unwrap_or(PRIORITY_LEVELS.len())
}

/// Sévérités, de la plus grave à la moins grave.
pub const SEVERITIES: [&str; 5] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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
    pub fn total(&self) -> u32 {
        self.critical + self.high + self.medium + self.low + self.unknown
    }

    /// Nombre pour une sévérité donnée.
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

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LastScan {
    pub kind: String,
    pub status: String,
    pub finished_at: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Coolify {
    pub name: String,
    pub kind: String,
    pub project: String,
    pub fqdn: String,
    pub git: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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
    pub fn display_name(&self) -> &str {
        match &self.coolify {
            Some(c) if !c.name.is_empty() => &c.name,
            _ => &self.name,
        }
    }

    /// Projet Coolify, ou chaîne vide.
    pub fn project(&self) -> &str {
        self.coolify.as_ref().map(|c| c.project.as_str()).unwrap_or("")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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
    /// Suivi décidé dans le dashboard : open, in_progress, postponed, accepted, false_positive.
    pub status: String,
    pub status_note: String,
    pub postponed_until: String,
    /// Criticité déclarée de la cible : critique, normale, faible.
    pub criticality: String,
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
#[derive(Debug, Clone, Default, PartialEq)]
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
pub fn rfc3339(t: std::time::SystemTime) -> String {
    let secs = t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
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
