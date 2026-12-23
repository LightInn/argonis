//! Réponses de l'API de lecture. Les champs inconnus sont ignorés et les champs absents
//! prennent une valeur par défaut, pour que l'application supporte les ajouts du serveur.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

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

/// Nombre de constats par sévérité.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    /// Critiques
    pub critical: u32,
    /// Hautes
    pub high: u32,
    /// Moyennes
    pub medium: u32,
    /// Basses
    pub low: u32,
    /// Sans sévérité connue
    pub unknown: u32,
    /// Dont une version corrigée est publiée
    pub fixable: u32,
}

impl Counts {
    /// Tous les constats, quelle que soit leur sévérité.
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

/// La dernière analyse du serveur.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LastScan {
    /// Type d'analyse (complète, rapide…)
    pub kind: String,
    /// Issue : ok ou error
    pub status: String,
    /// Fin, RFC 3339
    pub finished_at: String,
    /// Message d'erreur ou résumé
    pub message: String,
}

/// Une machine (principal ou secondaire) qui envoie ses inventaires.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Node {
    /// Nom de la machine
    pub name: String,
    /// primary ou secondary
    pub role: String,
    /// Dernier inventaire reçu, RFC 3339
    pub last_seen: String,
    /// Plus d'inventaire depuis trop longtemps
    pub silent: bool,
    /// Jeton révoqué dans le dashboard
    pub revoked: bool,
    /// Version d'Argonis qui y tourne
    pub version: String,
    /// Cibles analysées sur cette machine
    pub targets: u32,
    /// Avertissements du dernier envoi, ou raison du dernier échec signalé (machine muette)
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    /// Secondaire muet sans raison signalée : ce que le principal en sait, et quoi faire
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

/// L'application Coolify d'une cible.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Coolify {
    /// Nom de l'application
    pub name: String,
    /// application, service ou database
    pub kind: String,
    /// Projet Coolify
    pub project: String,
    /// Domaines publics
    pub fqdn: String,
    /// Dépôt git, quand Coolify le connaît
    pub git: String,
}

/// Une cible analysée : l'hôte, un conteneur ou un pod.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Target {
    /// Identifiant stable
    pub id: String,
    /// Machine qui la porte
    pub node: String,
    /// host, container ou pod
    pub kind: String,
    /// Nom du conteneur, du pod ou de l'hôte
    pub name: String,
    /// Image (vide pour un hôte)
    pub image: String,
    /// running, exited…
    pub state: String,
    /// Ports publiés hors boucle locale
    pub public_ports: Vec<String>,
    /// Paquets inventoriés
    pub packages: u32,
    /// Constats par sévérité
    pub counts: Counts,
    /// Application Coolify, si la cible en vient
    pub coolify: Option<Coolify>,
    /// Services installés directement sur une machine (cible `host`, v0.12) : base de données,
    /// serveur web, cache… avec leur exposition et leur fin de support.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<HostService>,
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

/// `GET /api/v1/summary` : la vue d'ensemble du serveur.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    /// Nom de l'instance Argonis
    pub instance: String,
    /// Calcul de la synthèse, RFC 3339
    pub generated_at: String,
    /// Constats par sévérité (gravité brute)
    pub counts: Counts,
    /// Dernière analyse, si une a eu lieu
    pub last_scan: Option<LastScan>,
    /// Machines reliées
    pub nodes: Vec<Node>,
    /// Cibles analysées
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
    /// Le dossier auquel la réponse est restreinte (v0.19). Ce client ne le demande jamais : non
    /// vide, c'est un appareil limité à ce dossier (`nodes` et `last_scan` sont alors tus).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub folder: String,
}

impl Summary {
    /// Le dossier auquel cet appareil est limité (v0.19), None pour un accès complet
    #[must_use]
    pub fn limited_to(&self) -> Option<&str> {
        (!self.folder.is_empty()).then_some(self.folder.as_str())
    }
}

/// Un constat : un paquet vulnérable sur une cible.
#[expect(clippy::struct_excessive_bools, reason = "miroir de la réponse JSON : chaque drapeau est un champ de l'API")]
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Finding {
    /// Cible
    pub target_id: String,
    /// Machine de la cible
    pub node: String,
    /// Nom de la cible
    pub target_name: String,
    /// Application Coolify (vide sinon)
    pub coolify_name: String,
    /// Projet Coolify (vide sinon)
    pub coolify_project: String,
    /// Écosystème du paquet (Debian, npm, Go…)
    pub ecosystem: String,
    /// Paquet vulnérable
    pub package: String,
    /// Version installée
    pub version: String,
    /// Identifiant de l'avis (OSV, GHSA…)
    pub vuln_id: String,
    /// CVE de l'avis
    pub cves: Vec<String>,
    /// Résumé de l'avis
    pub summary: String,
    /// CRITICAL, HIGH, MEDIUM, LOW ou UNKNOWN
    pub severity: String,
    /// Score CVSS
    pub score: f64,
    /// Première version corrigée (vide : aucune)
    pub fixed: String,
    /// Première détection, RFC 3339
    pub first_seen: String,
    /// Priorité de 0 à 100 (v0.2) : CVSS, KEV, EPSS, exposition.
    pub priority: u32,
    /// urgent, haute, moyenne ou basse (vide sur un serveur plus ancien).
    pub priority_level: String,
    /// Exploitée (catalogue KEV de la CISA)
    pub kev: bool,
    /// Utilisée par des rançongiciels (KEV)
    pub ransomware: bool,
    /// Probabilité d'exploitation EPSS (0 à 1 ; 0 : inconnue)
    pub epss: f64,
    /// La cible est exposée (port public, domaine)
    pub exposed: bool,
    /// L'exposition est supposée, pas constatée : port publié sur une machine sans adresse
    /// publique lue (v0.20 ; absent, donc faux, sur un serveur antérieur)
    pub exposure_unsure: bool,
    /// Suivi décidé dans le dashboard : open, `in_progress`, postponed, accepted, `false_positive`.
    pub status: String,
    /// Justification du suivi
    pub status_note: String,
    /// Fin du report, RFC 3339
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
    /// Paquets binaires réellement installés pour le paquet source `package` (paquets système,
    /// v0.12 ; vide si inconnu) : « qemu » quand seul « qemu-utils » l'est.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub binaries: Vec<String>,
}

impl Finding {
    /// Le paquet tel qu'on le reconnaît sur la machine : « qemu (installé : qemu-utils) » quand
    /// les paquets installés ne sont pas le paquet source lui-même.
    #[must_use]
    pub fn package_label(&self) -> String {
        match self.binaries.as_slice() {
            [] => self.package.clone(),
            [only] if *only == self.package => self.package.clone(),
            bins => format!("{} (installé : {})", self.package, bins.join(", ")),
        }
    }
}

/// Un service installé directement sur une machine, hors conteneur (v0.12).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostService {
    /// postgresql, mariadb, redis, nginx, openssh…
    pub name: String,
    /// Nom affiché
    pub label: String,
    /// db, cache, web, proxy, ssh
    pub category: String,
    /// Version amont installée (vide : serveur installé hors paquets)
    pub version: String,
    /// Paquet binaire du serveur
    pub package: String,
    /// running, stopped ou vide (inconnu)
    pub state: String,
    /// Adresses TCP en écoute
    pub listen: Vec<String>,
    /// Écoute sur toutes les interfaces ou une adresse publique ; à lire par `reach`
    pub public: bool,
    /// Joignabilité (v0.18) : internet, check, local ; vide s'il n'écoute pas, ou serveur plus ancien
    pub reach: String,
    /// Paquet du dépôt de l'éditeur, hors distribution
    pub vendor: bool,
    /// Branche (« 15 », « 7.0 »)
    pub branch: String,
    /// Dernière version publiée de la branche (endoflife.date)
    pub latest: String,
    /// Fin de support de la branche, AAAA-MM-JJ
    pub eol: String,
    /// La branche n'est plus maintenue par l'éditeur
    pub ended: bool,
}

/// `GET /api/v1/history` : ce qui a changé d'une analyse à l'autre (failles traitées,
/// apparues, décisions), les compteurs des derniers jours et le journal.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct History {
    /// Début du suivi (vide : aucune analyse suivie encore)
    pub since: String,
    /// Aujourd'hui
    pub today: HistoryTotals,
    /// Les 7 derniers jours
    pub week: HistoryTotals,
    /// Les 30 derniers jours
    pub month: HistoryTotals,
    /// Les 30 derniers jours, du plus ancien au plus récent
    pub days: Vec<HistoryDay>,
    /// Failles pertinentes ouvertes au dernier relevé
    pub open: u32,
    /// Dont urgentes
    pub urgent: u32,
    /// Délai médian entre apparition et disparition, en heures
    pub median_fix_hours: f64,
    /// Apparues cette semaine
    pub opened_this_week: u32,
    /// Disparues depuis le début du suivi
    pub resolved_all_time: u32,
    /// Le journal, le plus récent d'abord
    #[serde(deserialize_with = "capped")]
    pub events: Vec<HistoryEvent>,
    /// Il reste des événements après cette page
    pub more: bool,
    /// Le décalage de l'heure du serveur, qui découpe les jours
    pub utc_offset_minutes: i32,
}

/// Les événements d'une période (failles pertinentes) ; `resolved` = `fixed` + `gone`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryTotals {
    /// Apparues
    pub new: u32,
    /// Disparues
    pub resolved: u32,
    /// Corrigées (mise à jour, paquet retiré, avis révisé)
    pub fixed: u32,
    /// Cible retirée
    pub gone: u32,
    /// Décisions de suivi
    pub triaged: u32,
    /// Urgentes ou exploitées disparues
    pub urgent: u32,
}

/// Une journée de l'historique (heure du serveur).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryDay {
    /// AAAA-MM-JJ
    pub day: String,
    /// Apparues
    pub new: u32,
    /// La plus grave des nouvelles
    pub new_severity: String,
    /// Disparues
    pub resolved: u32,
    /// Décisions de suivi
    pub triaged: u32,
    /// -1 : pas de relevé ce jour-là
    pub open: i64,
    /// Urgentes ouvertes (-1 : pas de relevé)
    pub urgent: i64,
}

/// Une ligne du journal. `kind` : new, fixed, removed, gone, withdrawn, triage.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryEvent {
    /// Moment de l'événement, RFC 3339
    pub at: String,
    /// new, fixed, removed, gone, withdrawn ou triage
    pub kind: String,
    /// Libellé français
    pub label: String,
    /// Cible
    pub target_id: String,
    /// Nom de la cible
    pub target_name: String,
    /// Projet de la cible
    pub project: String,
    /// Identifiant de l'avis
    pub vuln_id: String,
    /// Paquet
    pub package: String,
    /// Version au moment de l'événement
    pub version: String,
    /// Version installée maintenant (fixed)
    pub to_version: String,
    /// Sévérité
    pub severity: String,
    /// Priorité de 0 à 100
    pub priority: u32,
    /// urgent, haute, moyenne ou basse
    pub priority_level: String,
    /// relevant, unlikely ou unused
    pub relevance: String,
    /// Exploitée (KEV)
    pub kev: bool,
    /// Apparition de la faille, RFC 3339
    pub opened_at: String,
    /// Depuis combien d'heures la faille était là
    pub open_hours: f64,
    /// Décision de suivi (triage)
    pub status: String,
    /// Justification de la décision
    pub note: String,
    /// Décision sur un geste entier (v0.15) : son identifiant, sans cible ni faille
    #[serde(skip_serializing_if = "String::is_empty")]
    pub action_id: String,
    /// Et son titre
    #[serde(skip_serializing_if = "String::is_empty")]
    pub action_title: String,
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
    /// "", resolved, new ou triage
    pub kind: String,
    /// 1, 7, 30 ou all
    pub period: String,
    /// AAAA-MM-JJ, qui l'emporte sur la période
    pub day: String,
    /// Bruit compris
    pub noise: bool,
    /// Une seule cible
    pub target: String,
    /// Pagination
    pub offset: u32,
    /// Événements par réponse (0 : défaut du serveur)
    pub limit: u32,
}

impl HistoryQuery {
    /// Les paramètres de `GET /api/v1/history`.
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
        if self.limit > 0 {
            q.push(("limit", self.limit.to_string()));
        }
        q
    }
}

/// `GET /api/v1/actions` (v0.6) : ce que l'on peut faire, plutôt que la liste des failles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Plan {
    /// Les gestes, prêts à fusionner puis urgents d'abord
    pub actions: Vec<Action>,
    /// Actions urgentes
    pub urgent: u32,
    /// Failles distinctes à traiter
    pub open: u32,
    /// Dont corrigées par une action
    pub fixable: u32,
    /// Sans correctif publié : rien à faire pour l'instant
    pub waiting: u32,
    /// Dont exploitées en vrai
    pub waiting_exploited: u32,
    /// Dont celles qui attendent sur un système en fin de support : là, aucun correctif ne
    /// viendra (v0.17 ; jusqu'en v0.17, seulement celles qui n'attendaient que là)
    pub waiting_never: u32,
    /// L'un de ces systèmes a encore un support payant : « jamais » s'entend hors de lui (v0.17)
    pub waiting_never_paid: bool,
    /// Dont celles qui attendent sur un système encore suivi : un correctif peut venir (v0.18 ;
    /// absent avant). Une faille peut être des deux comptes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting_followed: Option<u32>,
    /// Actions dont une PR est prête à fusionner (en tête de `actions`)
    pub ready: u32,
    /// Aucun dépôt d'infrastructure connecté (v0.11) : à dire une fois, pas à chaque geste
    pub no_repo: bool,
    /// Gestes décidés (en cours, reportés, risque accepté) dont la décision tient (v0.15)
    /// Absent d'un serveur qui ne sait pas décider d'un geste (v0.14 et avant)
    pub decided: Option<u32>,
    /// Le noyau de chaque machine dont le noyau a des failles (v0.13)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kernels: Vec<Kernel>,
}

/// Le noyau d'une machine qui a des failles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Kernel {
    /// Cible `host` de la machine
    pub target_id: String,
    /// Nom affiché
    pub name: String,
    /// Machine
    pub node: String,
    /// update, reboot ou waiting (aucun noyau publié ne corrige ses failles : rien à faire)
    pub state: String,
    /// Failles du noyau sans correctif publié
    pub waiting: u32,
    /// Failles du noyau exploitées en vrai (catalogue KEV)
    pub exploited: Vec<String>,
    /// Son système n'est plus suivi (« Debian 11 ») : aucun noyau ne viendra (v0.17)
    #[serde(skip_serializing_if = "String::is_empty")]
    pub os_ended: String,
}

/// Un geste et ce qu'il corrige.
#[expect(clippy::struct_excessive_bools, reason = "miroir de la réponse JSON : chaque drapeau est un champ de l'API")]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Action {
    /// Identifiant, pour l'ouverture de PR
    pub id: String,
    /// host, image, rebuild, dep, deps, mitigate, service, kernel, restart, expose, harden ;
    /// entretien : argonis, backup, coverage, unread (cibles ou source non lues) ; `os_eol` (v0.17)
    pub kind: String,
    /// Titre français
    pub title: String,
    /// Projet concerné
    pub project: String,
    /// Cibles touchées
    pub targets: Vec<ActionTarget>,
    /// Écosystème du paquet
    pub ecosystem: String,
    /// Paquet ou image
    pub package: String,
    /// Version actuelle
    pub from: String,
    /// Version à installer
    pub to: String,
    /// Dépendances directes qui tirent le paquet (deps)
    pub via: Vec<String>,
    /// Failles corrigées (30 identifiants au plus)
    pub vulns: Vec<String>,
    /// Failles distinctes corrigées
    pub fixes: u32,
    /// Parmi elles, celles qui concernent l'utilisateur ; zéro : geste d'entretien. Absent
    /// d'un serveur d'avant la v0.12, qui ne le calcule pas : le geste compte alors comme utile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relevant: Option<u32>,
    /// Failles de ces cibles avant le geste
    pub before: u32,
    /// Et après
    pub after: u32,
    /// « Jusqu'à » : selon ce que la nouvelle image embarque
    pub up_to: bool,
    /// Failles exploitées corrigées
    pub exploited: u32,
    /// Action urgente
    pub urgent: bool,
    /// Priorité de ce qu'elle corrige, de 0 à 100
    pub priority: u32,
    /// urgent, haute, moyenne ou basse
    pub priority_level: String,
    /// Comment faire, étape par étape
    pub steps: Vec<String>,
    /// Commande à lancer (vide quand une PR attend)
    pub command: String,
    /// Vers Coolify ou le dépôt
    pub links: Vec<ActionLink>,
    /// Une déclaration n'a aucune PR : Argonis peut en ouvrir une (`argonis_open_pr`)
    pub can_open_pr: bool,
    /// Une PR ouverte, au CI vert et sans conflit, attend d'être fusionnée
    pub ready_to_merge: bool,
    /// Parmi `steps`, les remarques générales, les mêmes d'un geste à l'autre (v0.11) : à dire
    /// une fois
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// La série de l'image n'a rien de plus récent : le seul geste est d'en changer, à
    /// préparer à part (v0.11)
    pub series_change: bool,
    /// La dernière version, toutes séries confondues (pour information)
    pub next_series: String,
    /// Pour un geste `service` : le service de la machine (v0.12)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<ActionService>,
    /// La commande qui vérifie après coup (v0.12)
    pub verify: String,
    /// Exposition à vérifier : la machine n'a aucune adresse publique, rien d'urgent (v0.15)
    pub to_check: bool,
    /// Plusieurs projets sur la même image de base, reconstruits par un seul geste (v0.15)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
    /// La machine installe seule ses correctifs (v0.15)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto: Option<ActionAuto>,
    /// La décision prise sur le geste entier (v0.15)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<ActionDecision>,
    /// Le système en fin de support d'un geste `os_eol` (v0.17)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<ActionOs>,
    /// Ce qu'Argonis n'a pas pu lire, pour un geste `unread` (v0.17 ; source entière : v0.18)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unread: Option<ActionUnread>,
    /// Les paquets qu'un geste `deps` fait monter, les plus pressants d'abord (v0.19 ; vide
    /// ailleurs, et pour un serveur plus ancien)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<ActionPackage>,
    /// Ce qu'Argonis sait de la dernière version (gestes `image`, et `service` d'une
    /// distribution k3s ou RKE2 en v0.20) : `newer`, `unknown` (non évalué) ; vide sinon
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version_check: String,
    /// Le logiciel dont la version n'a pas été déterminée, pour un geste `version` (v0.20)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<ActionVersion>,
}

/// Un geste `version` (v0.20) : un binaire Go qui ne dit pas sa version, ses failles non
/// évaluées (masquées, raison `version_unknown`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionVersion {
    /// Modules Go sans version
    pub modules: Vec<String>,
    /// Leurs binaires
    pub binaries: Vec<String>,
    /// Failles non évaluées
    pub vulns: u32,
    /// Dont exploitées en vrai ailleurs (KEV)
    pub exploited: u32,
    /// Binaire de la machine, hors d'une image
    pub host: bool,
}

/// Des cibles jamais lues, ou une source entière qui ne répond pas : leurs failles sont
/// inconnues, pas absentes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionUnread {
    /// `denied`, `missing`, `too_large`, `timeout`, `rate_limited`, `unreachable`, `other` ;
    /// `source` (v0.18)
    pub cause: String,
    /// La cause en clair
    pub cause_label: String,
    /// Le registre en cause
    pub registry: String,
    /// La machine (qui lit la source, pour une source)
    pub node: String,
    /// Images non lues
    pub images: Vec<String>,
    /// La source non lue (v0.18)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<UnreadSource>,
}

/// Un paquet qu'un geste `deps` fait monter (v0.19).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionPackage {
    /// Nom du paquet
    pub name: String,
    /// Version installée
    pub from: String,
    /// La plus haute version corrigée publiée : elle corrige toutes ses failles
    pub to: String,
    /// Le fichier à remplacer quand aucun manifeste ni lockfile ne le déclare (archive copiée
    /// dans l'image) ; vide sinon
    #[serde(skip_serializing_if = "String::is_empty")]
    pub r#where: String,
    /// Ses failles
    pub vulns: Vec<String>,
    /// Une de ses failles est exploitée
    pub exploited: bool,
}

/// Une source qui n'a pas été lue en entier à sa dernière analyse (v0.18).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UnreadSource {
    /// docker, kubernetes, incus, proxmox, coolify, conteneurs
    pub kind: String,
    /// La source en clair (« Kubernetes du cluster prod »)
    pub label: String,
    /// Pourquoi elle n'a rien donné (« 403 sur /api/v1/pods ») ; vide si elle répond
    pub cause: String,
    /// Analyses d'affilée sans la lire (0 : elle répond, des instances n'ont pas été lues)
    pub failures: u32,
    /// Instances listées dont les paquets n'ont pas pu être lus
    pub unread: u32,
}

impl UnreadSource {
    /// Présente mais coupée par la configuration (v0.19 : Docker ou k3s installés après Argonis,
    /// Coolify sans jeton) : elle répond, rien n'en a été lu (ni échec ni instance non lue)
    #[must_use]
    pub const fn off(&self) -> bool {
        self.failures == 0 && self.unread == 0
    }

    /// Rien de ce qu'elle porte n'a d'inventaire à jour. Coolify coupé n'en est pas : ses
    /// conteneurs sont lus, sans leurs projets (le dashboard ne le compte pas dans sa réserve).
    #[must_use]
    pub fn missing(&self) -> bool {
        !(self.off() && self.kind == "coolify")
    }

    /// Lue en partie : elle répond, mais des instances n'ont pas été lues
    #[must_use]
    pub const fn partial(&self) -> bool {
        self.failures == 0 && self.unread > 0
    }
}

/// Le système en fin de support d'un geste `os_eol` : seulement ce que l'écran dit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionOs {
    /// ended (plus aucun correctif gratuit) ou pro (Ubuntu : correctifs avec Ubuntu Pro)
    pub phase: String,
    /// Failles distinctes en attente de ce système sur ces cibles
    pub waiting: u32,
    /// Dont pertinentes
    pub waiting_relevant: u32,
}

/// Les mises à jour automatiques de la machine d'un geste `host`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionAuto {
    /// unattended-upgrades ou dnf-automatic
    pub tool: String,
    /// pending : il installera seul ces correctifs ; stalled : il ne passe plus
    pub state: String,
    /// Son dernier passage, RFC 3339 (vide : inconnu)
    pub last_run: String,
}

/// La décision sur un geste entier : elle le sort des urgents tant qu'elle tient.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionDecision {
    /// `in_progress`, postponed ou accepted
    pub status: String,
    /// Le statut en toutes lettres
    pub status_label: String,
    /// La raison donnée
    pub note: String,
    /// Fin du report, RFC 3339
    pub until: String,
    /// Prise le, RFC 3339
    pub decided_at: String,
    /// Des failles sont sorties du geste depuis (elle tient)
    pub changed: bool,
    /// Elle ne tient plus : le geste a changé ou presse davantage
    pub lapsed: bool,
    /// Pourquoi elle est tombée
    pub why: String,
}

/// Le service d'un geste `service`.
#[expect(clippy::struct_excessive_bools, reason = "miroir de la réponse JSON : chaque drapeau est un champ de l'API")]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionService {
    /// postgresql, mongodb…
    pub name: String,
    /// Nom affiché
    pub label: String,
    /// Version installée
    pub version: String,
    /// Branche
    pub branch: String,
    /// Dernière version de la branche
    pub latest: String,
    /// Fin de support, AAAA-MM-JJ
    pub eol: String,
    /// Branche plus maintenue
    pub ended: bool,
    /// Le geste est une migration vers une branche maintenue (pas de commande)
    pub migrate: bool,
    /// Dépôt de l'éditeur
    pub vendor: bool,
    /// Écoute sur toutes les interfaces ou une adresse publique ; à lire par `reach`
    pub public: bool,
    /// Joignabilité (v0.18) : internet, check (toutes les interfaces d'une machine sans adresse
    /// publique : à vérifier), local ; vide s'il n'écoute pas, ou serveur plus ancien
    pub reach: String,
    /// running, stopped ou vide
    pub state: String,
    /// Ports en écoute
    pub ports: Vec<String>,
}

impl HostService {
    /// La joignabilité, d'un serveur qui la dit ou retrouvée de `public` pour un plus ancien
    #[must_use]
    pub fn reach(&self) -> &str {
        match self.reach.as_str() {
            "" if self.public => "internet",
            "" if !self.listen.is_empty() => "local",
            r => r,
        }
    }
}

impl ActionService {
    /// La joignabilité, d'un serveur qui la dit ou retrouvée de `public` pour un plus ancien
    #[must_use]
    pub fn reach(&self) -> &str {
        match self.reach.as_str() {
            "" if self.public => "internet",
            r => r,
        }
    }
}

impl Action {
    /// Le geste corrige au moins une faille qui vous concerne ; sinon c'est de l'entretien
    /// (il ne corrige que du bruit). Un serveur qui ne le dit pas : utile, par prudence. Un
    /// geste décidé n'est plus à faire tant que la décision tient. Une exposition à vérifier
    /// reste à faire, même sans faille pertinente, comme dans le dashboard.
    #[must_use]
    pub fn useful(&self) -> bool {
        !self.decided() && !self.maintenance() && (self.urgent || self.to_check || self.relevant.is_none_or(|n| n > 0))
    }

    /// Un geste d'entretien par nature (Argonis en retard, base sans sauvegarde, nœud sans
    /// Argonis, cibles ou source non lues, v0.17 ; version non déterminée, v0.20) : jamais
    /// urgent, quoi que dise le champ
    #[must_use]
    pub fn maintenance(&self) -> bool {
        matches!(self.kind.as_str(), "argonis" | "backup" | "coverage" | "unread" | "version")
    }

    /// Urgent, et pas de l'entretien : ce que l'écran et les notifications comptent
    #[must_use]
    pub fn is_urgent(&self) -> bool {
        self.urgent && !self.maintenance()
    }

    /// Une décision tient sur ce geste : il attend, hors des urgents
    #[must_use]
    pub fn decided(&self) -> bool {
        self.decision.as_ref().is_some_and(|d| !d.lapsed)
    }

    /// Ni utile ni décidé : de l'entretien
    #[must_use]
    pub fn upkeep(&self) -> bool {
        !self.decided() && !self.useful()
    }

    /// La machine installera seule ces correctifs : rien à faire
    #[must_use]
    pub fn installs_itself(&self) -> bool {
        self.auto.as_ref().is_some_and(|a| a.state == "pending")
    }
}

impl Plan {
    /// Les gestes utiles (urgents compris) ; les autres sont de l'entretien
    #[must_use]
    pub fn useful(&self) -> usize {
        self.actions.iter().filter(|a| a.useful()).count()
    }

    /// Le serveur sait décider d'un geste entier (`POST /api/v1/actions/decision`)
    #[must_use]
    pub const fn decisions(&self) -> bool {
        self.decided.is_some()
    }

    /// Les gestes urgents
    #[must_use]
    pub fn urgent_count(&self) -> usize {
        self.actions.iter().filter(|a| a.is_urgent()).count()
    }

    /// Les cibles jamais lues (gestes `unread` hors source) : leurs failles sont inconnues, pas
    /// absentes
    #[must_use]
    pub fn unread_targets(&self) -> usize {
        let unread = self.actions.iter().filter(|a| a.unread.as_ref().is_some_and(|u| u.source.is_none()));
        unread.map(|a| a.targets.len().max(1)).sum()
    }

    /// Les sources pas lues en entier, en clair : « Kubernetes du cluster prod non lu » (v0.18)
    #[must_use]
    pub fn unread_sources(&self) -> Vec<String> {
        let sources = self.actions.iter().filter_map(|a| a.unread.as_ref()?.source.as_ref());
        sources
            .filter(|s| s.missing())
            .map(|s| format!("{} {}", s.label, if s.partial() { "lu en partie" } else { "non lu" }))
            .collect()
    }

    /// Ce qu'Argonis n'a pas pu lire, cibles ou sources : le verdict ne vaut que pour le reste
    #[must_use]
    pub fn unread(&self) -> bool {
        self.actions
            .iter()
            .filter_map(|a| a.unread.as_ref())
            .any(|u| u.source.as_ref().is_none_or(UnreadSource::missing))
    }
}

/// Une cible touchée par une action.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionTarget {
    /// Identifiant de la cible
    pub id: String,
    /// Nom affiché
    pub name: String,
    /// Machine
    pub node: String,
    /// Les nœuds qui portent la même charge, le même conteneur et la même image (v0.12 ; vide :
    /// un seul)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
}

/// Un lien d'une action (Coolify, dépôt).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionLink {
    /// Libellé
    pub label: String,
    /// Adresse
    pub url: String,
}

/// `GET /api/v1/findings`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Findings {
    /// Les constats, par priorité décroissante
    #[serde(deserialize_with = "capped")]
    pub findings: Vec<Finding>,
}

/// `GET /api/v1/vulns/{id}` : la fiche d'une faille et ses constats.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Vuln {
    /// Identifiant de l'avis
    pub id: String,
    /// Résumé
    pub summary: String,
    /// Description complète
    pub details: String,
    /// Sévérité
    pub severity: String,
    /// Score CVSS
    pub score: f64,
    /// CVE
    pub cves: Vec<String>,
    /// Publication, RFC 3339
    pub published: String,
    /// Dernière révision, RFC 3339
    pub modified: String,
    /// Liens de l'avis
    pub references: Vec<String>,
    /// Les constats de cette faille
    #[serde(deserialize_with = "capped")]
    pub findings: Vec<Finding>,
}

/// Filtre de `GET /api/v1/findings`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingFilter {
    /// Une seule cible
    pub target: String,
    /// Une seule sévérité
    pub severity: String,
    /// Recherche libre
    pub query: String,
    /// Seulement les corrigeables
    pub fixable_only: bool,
    /// Seulement les failles exploitées (KEV).
    pub kev_only: bool,
    /// Niveau de priorité minimal : urgent, haute, moyenne (vide : tous).
    pub priority: String,
    /// Seulement les constats écartés (faux positif, risque accepté, report non échu).
    pub dismissed: bool,
    /// Vide : les pertinentes seulement (le bruit est masqué) ; `noise` ou `all` pour le voir.
    pub relevance: String,
    /// Nombre maximal (0 : défaut du serveur)
    pub limit: u32,
    /// Constats à sauter, pour la page suivante
    pub offset: u32,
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
        if self.offset > 0 {
            q.push(("offset", self.offset.to_string()));
        }
        q
    }
}

/// État d'un appareil côté serveur.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceStatus {
    /// En attente de confirmation dans le dashboard
    Pending,
    /// Confirmé
    Approved,
    /// Refusé
    Rejected,
    /// Révoqué
    Revoked,
}

/// `POST /api/v1/pair`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairRequest {
    /// Code d'appairage du dashboard
    pub code: String,
    /// Nom de l'appareil
    pub device_name: String,
    /// Clé publique age de l'appareil
    pub recipient: String,
}

/// Réponse à l'appairage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairResponse {
    /// Identifiant de l'appareil
    pub device_id: String,
    /// Code à comparer dans le dashboard
    pub verification: String,
    /// État de l'appareil
    pub status: DeviceStatus,
}

/// `GET /api/v1/pair/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResponse {
    /// État de l'appareil
    pub status: DeviceStatus,
}

/// `POST /api/v1/challenge`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeRequest {
    /// Identifiant de l'appareil
    pub device_id: String,
}

/// Un défi chiffré pour la clé de l'appareil.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    /// Identifiant du défi
    pub challenge_id: String,
    /// Défi chiffré (age, base64)
    pub ciphertext: String,
}

/// `POST /api/v1/session` : la réponse au défi.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRequest {
    /// Identifiant de l'appareil
    pub device_id: String,
    /// Identifiant du défi
    pub challenge_id: String,
    /// Défi déchiffré
    pub response: String,
}

/// Une session ouverte.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionResponse {
    /// Jeton Bearer
    pub token: String,
    /// Expiration, RFC 3339
    pub expires_at: String,
}

/// Corps d'une réponse d'erreur.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiError {
    /// Message lisible
    pub error: String,
    /// Code stable (voir l'API)
    pub code: String,
}

/// Date RFC 3339 en UTC, sans dépendance de calendrier.
#[must_use]
pub fn rfc3339(t: std::time::SystemTime) -> String {
    let secs = t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Année, mois et jour d'un nombre de jours depuis 1970-01-01 (algorithme de Howard Hinnant).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 { march_month + 3 } else { march_month - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Au-delà, une liste n'est pas celle d'un serveur Argonis : la lire coûterait des gigaoctets,
/// le plafond des octets ne suffisant pas (un objet vide tient en trois)
const MAX_ITEMS: usize = 50_000;

fn capped<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
    struct Capped<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Capped<T> {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(formatter, "une liste d'au plus {MAX_ITEMS} éléments")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element()? {
                if out.len() == MAX_ITEMS {
                    return Err(serde::de::Error::invalid_length(MAX_ITEMS + 1, &self));
                }
                out.push(item);
            }
            Ok(out)
        }
    }

    d.deserialize_seq(Capped(PhantomData))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_no_server_would_send_is_refused() {
        let page = |n: usize| format!("{{\"findings\":[{}]}}", vec!["{}"; n].join(","));
        assert_eq!(serde_json::from_str::<Findings>(&page(3)).unwrap().findings.len(), 3);
        assert!(serde_json::from_str::<Findings>(&page(MAX_ITEMS + 1)).is_err());
    }

    #[test]
    fn tolerant_decoding() {
        let s: Summary = serde_json::from_str(
            r#"{"instance":"perso","counts":{"critical":2,"high":1,"kev":3},"targets":[{"id":"t1","name":"web","coolify":null,"priority":9}],"future":true}"#,
        )
        .unwrap();
        assert_eq!(s.counts.total(), 3);
        assert_eq!(s.targets[0].display_name(), "web");
        assert_eq!(s.nodes, Vec::<Node>::new());
    }

    #[test]
    fn reach_falls_back_on_public_for_an_older_server() {
        let svc = |json: &str| serde_json::from_str::<ActionService>(json).unwrap();
        assert_eq!(svc(r#"{"public":true,"reach":"check"}"#).reach(), "check");
        assert_eq!(svc(r#"{"public":true}"#).reach(), "internet", "v0.17 : public seul");
        assert_eq!(svc(r#"{"public":false}"#).reach(), "");
        let host = |json: &str| serde_json::from_str::<HostService>(json).unwrap();
        assert_eq!(host(r#"{"public":true,"reach":"check","listen":["0.0.0.0:5432"]}"#).reach(), "check");
        assert_eq!(host(r#"{"listen":["127.0.0.1:5432"]}"#).reach(), "local");
    }

    #[test]
    fn unread_targets_and_sources_are_told_apart() {
        // v0.17 : des cibles jamais lues, sans source ; v0.18 : une source entière
        let plan: Plan = serde_json::from_str(
            r#"{"actions":[
                {"kind":"unread","targets":[{"id":"a"},{"id":"b"}],"unread":{"cause":"denied","registry":"ghcr.io"}},
                {"kind":"unread","unread":{"cause":"source","source":{"label":"Incus de srv-a","failures":0,"unread":2}}},
                {"kind":"image","urgent":true}]}"#,
        )
        .unwrap();
        assert_eq!(plan.unread_targets(), 2);
        assert_eq!(plan.unread_sources(), ["Incus de srv-a lu en partie"]);
        assert_eq!((plan.urgent_count(), plan.useful(), plan.waiting_followed), (1, 1, None));
        assert!(plan.unread());
    }

    #[test]
    fn a_source_cut_off_by_the_configuration_is_unread_but_coolify_is_only_unlinked() {
        // v0.19 : Docker installé après Argonis (ARGONIS_DOCKER=false), Coolify sans jeton
        let plan: Plan = serde_json::from_str(
            r#"{"actions":[
                {"kind":"unread","unread":{"cause":"source","source":{"kind":"docker","label":"Docker de srv-a","failures":0,"items":21}}},
                {"kind":"unread","unread":{"cause":"source","source":{"kind":"coolify","label":"Coolify de srv-a"}}}]}"#,
        )
        .unwrap();
        assert_eq!(plan.unread_sources(), ["Docker de srv-a non lu"]);
        assert!(plan.unread());
        let coolify = Plan { actions: plan.actions[1..].to_vec(), ..Default::default() };
        assert_eq!(coolify.unread_sources(), Vec::<String>::new());
        assert!(!coolify.unread(), "ses conteneurs sont lus : le verdict tient");
    }
}

/// `GET /api/v1/intrusion` : l'état des contrôles d'intrusion de chaque machine et les signaux
/// ouverts. Aucun secret : des noms de comptes, des empreintes, des adresses, des chemins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntrusionReport {
    /// Une entrée par machine
    pub nodes: Vec<IntrusionNode>,
    /// Les signaux, ouverts (et clos sur demande)
    pub signals: Vec<IntrusionSignal>,
}

/// Le dernier passage d'une machine et ce qu'il a coûté.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntrusionRun {
    /// Fin du passage, RFC 3339
    pub at: String,
    /// Durée, en millisecondes
    pub duration_ms: u64,
    /// Le passage a abouti
    pub ok: bool,
    /// Budget de temps épuisé : les contrôles de `skipped` sont refaits au passage suivant
    pub incomplete: bool,
    /// Fichiers lus
    pub files: u64,
    /// Octets lus
    pub bytes: u64,
    /// Temps processeur, en millisecondes
    pub cpu_ms: u64,
    /// Motif d'un échec
    pub message: String,
}

/// Les contrôles d'intrusion d'une machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntrusionNode {
    /// Machine
    pub node: String,
    /// Le dernier passage
    pub last_run: Option<IntrusionRun>,
    /// Une référence existe
    pub baseline: bool,
    /// Elle est validée en entier
    pub validated: bool,
    /// Éléments qui attendent la validation
    pub pending: u32,
    /// Dont à regarder (comptes avec shell, clés SSH, tâches hors paquet…)
    pub pending_review: u32,
    /// Dont attendus : démontrablement d'origine (livrés par un paquet et non modifiés…)
    pub pending_expected: u32,
    /// Contrôles impossibles et leur motif : jamais « propres »
    pub unreadable: std::collections::BTreeMap<String, String>,
    /// Contrôles indisponibles ici (rien à lire sur cette machine) : à dire, la machine peut
    /// rester saine
    pub unavailable: std::collections::BTreeMap<String, String>,
    /// Contrôles refaits au passage suivant
    pub skipped: Vec<String>,
    /// Ce que valider la référence validerait : à relire avant de valider
    pub pending_entries: Vec<IntrusionEntry>,
    /// À renvoyer tel quel à la validation
    pub pending_digest: String,
    /// La même liste rangée en lots, chacun validé d'un coup (v0.17)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pending_lots: Vec<IntrusionLot>,
    /// Surveillée : chaque contrôle a sa référence validée, même en partie (v0.17)
    pub monitored: bool,
    /// Un secondaire dont aucun passage n'est arrivé, et pourquoi (v0.20) ; vide sinon
    #[serde(skip_serializing_if = "String::is_empty")]
    pub uncontrolled: String,
}

impl IntrusionNode {
    /// Des éléments se relisent un par un (accès : clé SSH, sudoers, compte…) : la machine ne
    /// se valide alors jamais en entier d'un geste
    #[must_use]
    pub fn singles_left(&self) -> usize {
        self.pending_lots.iter().filter(|l| l.single).count()
    }
}

/// Un lot de la référence en attente : il se valide d'un coup, avec ses `keys` et son `digest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntrusionLot {
    /// Identifiant (`ports-docker`, `ssh:alice`, `origine`…)
    pub id: String,
    /// Libellé (« 14 ports publiés par Docker, de 9 conteneurs »)
    pub title: String,
    /// Ce qu'il contient ; pour un élément seul, pourquoi le regarder
    pub contains: String,
    /// La commande qui le montre sur la machine
    pub command: String,
    /// À relire seul : il donne un accès sans être d'origine
    pub single: bool,
    /// Éléments
    pub count: u32,
    /// Clés de ses éléments, à renvoyer telles quelles
    pub keys: Vec<String>,
    /// À renvoyer tel quel à la validation du lot
    pub digest: String,
    /// Pour un port, le programme qui l'écoute (« sshd, unité ssh.service, paquet openssh-server » ;
    /// v0.21, absent s'il ne se lit pas)
    #[serde(skip_serializing_if = "String::is_empty")]
    pub program: String,
}

/// Un élément de la référence en attente de validation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntrusionEntry {
    /// Contrôle (comptes, clés SSH…)
    pub check: String,
    /// Clé stable de l'élément
    pub key: String,
    /// Libellé
    pub title: String,
    /// Fichier lu
    pub path: String,
    /// Démontrablement d'origine (livré par un paquet, non modifié…) ; sinon à regarder
    pub expected: bool,
    /// Pourquoi il est attendu, ou ce qui mérite un regard
    pub reason: String,
    /// Que faire s'il n'est pas à vous, avec sa commande (v0.17)
    #[serde(skip_serializing_if = "String::is_empty")]
    pub if_not_mine: String,
    /// Son lot dans `pending_lots` (v0.17)
    #[serde(skip_serializing_if = "String::is_empty")]
    pub lot: String,
    /// Pour un port, le programme qui l'écoute (« sshd, unité ssh.service, paquet openssh-server » ;
    /// v0.21, absent s'il ne se lit pas)
    #[serde(skip_serializing_if = "String::is_empty")]
    pub program: String,
}

/// Un signe d'intrusion. `change` : rule, added, modified ou removed ; `severity` : critique,
/// haute, moyenne ou basse ; `status` : open, `in_progress`, accepted ou `false_positive`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntrusionSignal {
    /// Identifiant
    pub id: i64,
    /// Machine
    pub node: String,
    /// Contrôle
    pub check: String,
    /// Clé de l'élément
    pub key: String,
    /// rule, added, modified ou removed
    pub change: String,
    /// critique, haute, moyenne ou basse
    pub severity: String,
    /// Libellé
    pub title: String,
    /// Détail
    pub detail: String,
    /// Suivi
    pub status: String,
    /// Justification du suivi
    pub status_note: String,
    /// Première détection, RFC 3339
    pub first_seen: String,
    /// Dernière détection, RFC 3339
    pub last_seen: String,
    /// Signal clos
    pub closed: bool,
    /// Pour un port, le programme qui l'écoute (« sshd, unité ssh.service, paquet openssh-server » ;
    /// v0.21, absent s'il ne se lit pas)
    #[serde(skip_serializing_if = "String::is_empty")]
    pub program: String,
}
