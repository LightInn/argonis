//! Ce qu'on a reçu d'un serveur. Chaque donnée porte son état : jamais de squelette sans
//! demande en cours, jamais de nouvel essai en boucle après un échec.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use argonis_client::Connection;
use argonis_client::error::Error;
use argonis_client::model::{FindingFilter, History, HistoryQuery, IntrusionReport, Plan, Summary, Vuln};

use super::describe::describe;
use crate::views::findings;

/// Constats demandés par page : le plus que le serveur donne
const FINDINGS_PAGE: u32 = 5000;
/// Au-delà, le tableau le dit plutôt que de tout charger
const FINDINGS_MAX: usize = 50_000;
/// Événements du journal par page : le plus que le serveur donne
const EVENTS_PAGE: u32 = 500;
const EVENTS_MAX: usize = 5000;
/// Fiches de failles gardées
const SHEETS_KEPT: usize = 64;

/// Un numéro que rien d'autre ne porte : les caches de projection s'y fient
fn stamp() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Où en est la demande d'une donnée
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Idle,
    Busy,
    /// Les données datent d'avant la dernière actualisation : à relire quand on les regarde
    Stale,
    /// Le serveur est trop ancien pour cette route
    Unsupported,
}

/// Une donnée demandée au serveur : sa dernière valeur, et où en est la demande
#[derive(Debug)]
pub struct Resource<T> {
    pub data: Option<T>,
    phase: Phase,
    pub error: Option<String>,
    /// Change à chaque arrivée de données
    pub version: u64,
    /// La dernière demande : une réponse plus ancienne est ignorée
    ticket: u64,
    /// Les premières données viennent d'arriver : à révéler
    pub fresh: bool,
}

impl<T> Default for Resource<T> {
    fn default() -> Self {
        Self { data: None, phase: Phase::Idle, error: None, version: 0, ticket: 0, fresh: false }
    }
}

impl<T> Resource<T> {
    #[cfg(test)]
    pub fn of(data: Option<T>) -> Self {
        Self { data, ..Self::default() }
    }

    pub fn busy(&self) -> bool {
        self.phase == Phase::Busy
    }

    pub fn unsupported(&self) -> bool {
        self.phase == Phase::Unsupported
    }

    #[cfg(test)]
    pub const fn set_unsupported(&mut self) {
        self.phase = Phase::Unsupported;
    }

    /// Une demande part ; rend son numéro
    pub fn start(&mut self) -> u64 {
        self.phase = Phase::Busy;
        self.error = None;
        self.ticket = stamp();
        self.ticket
    }

    /// Jamais demandée, ou périmée. Après un échec, seule une actualisation la redemande.
    pub fn needs_load(&self) -> bool {
        self.phase == Phase::Stale || (self.phase == Phase::Idle && self.data.is_none() && self.error.is_none())
    }

    /// Les données sont à relire ; les anciennes restent affichées en attendant
    pub const fn expire(&mut self) {
        self.phase = Phase::Stale;
    }

    /// Range la réponse ; rend l'erreur à traiter. `None` si la réponse est dépassée.
    pub fn finish(&mut self, ticket: u64, result: Result<T, Error>) -> Option<Error> {
        if ticket != self.ticket {
            return None;
        }
        self.phase = Phase::Idle;
        match result {
            Ok(x) => {
                self.fresh = self.data.is_none();
                self.data = Some(x);
                self.version = stamp();
                self.error = None;
                None
            }
            Err(Error::Api { status: 404 | 405, .. }) => {
                self.phase = Phase::Unsupported;
                None
            }
            Err(e) => {
                self.error = Some(describe(&e));
                Some(e)
            }
        }
    }
}

/// Ce qu'on affiche d'un serveur appairé
#[derive(Default)]
pub struct ServerData {
    pub conn: Option<Arc<Connection>>,
    pub connecting: bool,
    pub summary: Resource<Summary>,
    pub plan: Resource<Plan>,
    pub findings: Resource<findings::Data>,
    pub history: Resource<History>,
    pub intrusion: Resource<IntrusionReport>,
    /// Les fiches lues, pour le panneau
    pub sheets: HashMap<String, Vuln>,
    /// La fiche demandée et pas encore arrivée
    pub sheet_pending: Option<String>,
    /// La session n'a pas pu s'ouvrir, ou le serveur a répondu par une erreur
    pub error: Option<String>,
    /// Le dernier échange a échoué faute de joindre le serveur (réseau, délai, TLS) : il est
    /// injoignable, quelles que soient les données gardées. Effacé à la première réponse.
    pub unreachable: Option<String>,
    pub last_refresh: Option<Instant>,
    pub last_poll: Option<Instant>,
    /// Cet appareil ne lit qu'un dossier : son nom, vide s'il n'a pas été dit. Les fonctions de
    /// toute la flotte et l'écriture sont masquées : ce n'est ni une panne ni un serveur
    /// injoignable.
    pub limited: Option<String>,
}

impl ServerData {
    pub const fn is_limited(&self) -> bool {
        self.limited.is_some()
    }

    /// Retient le dossier d'un accès limité ; un dossier déjà connu reste si le nouveau est muet
    pub fn limit(&mut self, folder: &str) {
        if folder.is_empty() && self.limited.as_ref().is_some_and(|f| !f.is_empty()) {
            return;
        }
        self.limited = Some(folder.to_owned());
    }

    /// Une demande est en route
    pub fn busy(&self) -> bool {
        self.connecting
            || self.summary.busy()
            || self.plan.busy()
            || self.findings.busy()
            || self.history.busy()
            || self.intrusion.busy()
    }

    /// Tout est à relire, à mesure qu'on le regarde
    pub fn expire(&mut self) {
        self.summary.expire();
        self.plan.expire();
        self.findings.expire();
        self.history.expire();
        self.intrusion.expire();
        self.sheets.clear();
    }

    pub fn keep_sheet(&mut self, vuln: Vuln) {
        if self.sheets.len() >= SHEETS_KEPT {
            self.sheets.clear();
        }
        self.sheets.insert(vuln.id.clone(), vuln);
    }
}

/// Toutes les pages d'une liste de constats ; rend vrai si le serveur en a davantage
fn finding_pages(conn: &Connection, dismissed: bool) -> Result<(Vec<argonis_client::model::Finding>, bool), Error> {
    let mut all = Vec::new();
    loop {
        let filter = FindingFilter {
            relevance: "all".to_owned(),
            dismissed,
            limit: FINDINGS_PAGE,
            offset: u32::try_from(all.len()).unwrap_or(u32::MAX),
            ..Default::default()
        };
        let page = conn.findings(&filter)?;
        let full = u32::try_from(page.len()).is_ok_and(|n| n >= FINDINGS_PAGE);
        // Un serveur d'avant la pagination ignore `offset` et redonne la même page
        let repeated = !all.is_empty()
            && page.first().zip(all.first()).is_some_and(|(a, b): (_, &argonis_client::model::Finding)| {
                a.target_id == b.target_id && a.vuln_id == b.vuln_id && a.package == b.package
            });
        if repeated {
            return Ok((all, true));
        }
        all.extend(page);
        if !full || all.len() >= FINDINGS_MAX {
            return Ok((all, full));
        }
    }
}

/// Tous les constats, bruit compris, puis ceux que la personne a écartés
pub fn load_findings(conn: &Connection) -> Result<findings::Data, Error> {
    let (mut list, more) = finding_pages(conn, false)?;
    let dismissed_from = list.len();
    let (dismissed, more_dismissed) = finding_pages(conn, true)?;
    list.extend(dismissed);
    Ok(findings::Data { list, dismissed_from, truncated: more || more_dismissed })
}

/// Le journal entier, bruit compris, page après page
pub fn load_history(conn: &Connection) -> Result<History, Error> {
    let query = |offset: usize| HistoryQuery {
        period: "all".to_owned(),
        noise: true,
        limit: EVENTS_PAGE,
        offset: u32::try_from(offset).unwrap_or(u32::MAX),
        ..Default::default()
    };
    let mut out = conn.history(&query(0))?;
    while out.more && out.events.len() < EVENTS_MAX {
        let page = conn.history(&query(out.events.len()))?;
        if page.events.is_empty() {
            break;
        }
        out.more = page.more;
        out.events.extend(page.events);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use argonis_client::error::ApiCode;

    #[test]
    fn a_failure_never_leaves_a_request_to_retry_by_itself() {
        let mut r = Resource::<u32>::default();
        assert!(r.needs_load());
        let t = r.start();
        assert!(!r.needs_load());
        assert!(r.finish(t, Err(Error::Transport("délai".into()))).is_some());
        assert!(!r.needs_load() && !r.busy() && r.error.is_some());
    }

    #[test]
    fn a_late_answer_is_ignored_and_old_data_is_kept() {
        let mut r = Resource::<u32>::default();
        let old = r.start();
        let new = r.start();
        assert!(r.finish(old, Ok(1)).is_none() && r.data.is_none() && r.busy());
        r.finish(new, Ok(2));
        assert!(r.fresh && r.data == Some(2));
        let t = r.start();
        r.finish(t, Err(Error::Transport("x".into())));
        assert_eq!(r.data, Some(2), "les données déjà reçues restent affichées");
    }

    #[test]
    fn an_older_server_is_not_an_error() {
        let mut r = Resource::<u32>::default();
        let t = r.start();
        let old = Error::Api { status: 404, code: ApiCode::NotFound, message: String::new() };
        assert!(r.finish(t, Err(old)).is_none());
        assert!(r.unsupported() && r.error.is_none() && !r.needs_load());
    }

    #[test]
    fn a_silent_refusal_does_not_forget_the_folder() {
        let mut v = ServerData::default();
        v.limit("clients");
        v.limit("");
        assert_eq!(v.limited.as_deref(), Some("clients"));
    }
}
