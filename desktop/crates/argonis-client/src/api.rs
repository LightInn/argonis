//! Appels HTTP vers l'API de lecture du principal.

use std::io::Read;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::blocking::{Client as Http, RequestBuilder};
use serde::de::DeserializeOwned;
use url::Url;

use crate::error::{ApiCode, Error, Result, chain};
use crate::model::{
    ApiError, ChallengeRequest, ChallengeResponse, DeviceStatus, Finding, FindingFilter, Findings, History,
    HistoryQuery, IntrusionReport, PairRequest, PairResponse, Plan, SessionRequest, SessionResponse, StatusResponse,
    Summary, Vuln,
};
use crate::pairing::{PairingLink, verification_code};
use crate::profile::{DeviceKey, Enrollment, Profile};
use crate::tls;

const USER_AGENT: &str = concat!("argonis-desktop/", env!("CARGO_PKG_VERSION"));
/// Taille du clair d'un défi, fixée par le contrat.
const CHALLENGE_LEN: usize = 32;
/// La plus grande réponse lue. Bien au-delà de 5 000 constats : un serveur qui envoie plus est
/// défaillant ou hostile, et la mémoire du poste est protégée.
const MAX_BODY: u64 = 32 * 1024 * 1024;

/// Lit `body` jusqu'au bout, sans jamais garder plus de `max` octets.
fn read_capped(body: impl Read, max: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    body.take(max.saturating_add(1)).read_to_end(&mut out).map_err(|e| Error::transport(chain(&e)))?;
    if u64::try_from(out.len()).is_ok_and(|n| n <= max) {
        Ok(out)
    } else {
        Err(Error::transport(format!("réponse de plus de {} Mio : refusée", max / (1024 * 1024))))
    }
}

/// Client sans session : appairage, état de l'appareil, ouverture de session.
#[derive(Clone, Debug)]
pub struct Client {
    http: Http,
    base: Url,
}

impl Client {
    /// Prépare un client pour l'adresse `url`, qui n'acceptera que le certificat d'empreinte `pin`.
    ///
    /// # Errors
    ///
    /// `InvalidLink` si l'adresse n'est pas en https, `Transport` si le client HTTP ne se
    /// construit pas.
    pub fn new(url: &str, pin: &str) -> Result<Self> {
        let mut base = Url::parse(url).map_err(|e| Error::InvalidLink(e.to_string()))?;
        if base.scheme() != "https" {
            return Err(Error::InvalidLink("l'adresse doit être en https".into()));
        }
        base.set_path("/");
        base.set_query(None);
        let http = Http::builder()
            .tls_backend_preconfigured(tls::client_config(pin).map_err(Error::transport)?)
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(20))
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy() // le certificat est épinglé : un proxy TLS ne passerait de toute façon pas
            .build()
            .map_err(|e| Error::transport(chain(&e)))?;
        Ok(Self { http, base })
    }

    fn url(&self, segments: &[&str]) -> Result<Url> {
        let mut u = self.base.clone();
        u.path_segments_mut().map_err(|()| Error::InvalidLink("adresse sans chemin".into()))?.clear().extend(segments);
        Ok(u)
    }

    fn send<T: DeserializeOwned>(req: RequestBuilder) -> Result<T> {
        let resp = req.send().map_err(|e| Error::transport(chain(&e)))?;
        let status = resp.status();
        let body = read_capped(resp, MAX_BODY)?;
        if status.is_success() {
            return serde_json::from_slice(&body).map_err(|e| Error::Decode(e.to_string()));
        }
        let api: ApiError = serde_json::from_slice(&body).unwrap_or_default();
        let code = match (api.code.as_str(), status.as_u16()) {
            ("", 401) => ApiCode::Unauthorized,
            ("", 404) => ApiCode::NotFound,
            ("", 429) => ApiCode::RateLimited,
            ("", 500..) => ApiCode::Internal,
            (c, _) => ApiCode::parse(c),
        };
        let message = if api.error.is_empty() { format!("le serveur a répondu {status}") } else { api.error };
        Err(Error::Api { status: status.as_u16(), code, message })
    }

    fn send_empty(req: RequestBuilder) -> Result<()> {
        match Self::send::<serde_json::Value>(req) {
            Ok(_) | Err(Error::Decode(_)) => Ok(()), // corps vide accepté
            Err(e) => Err(e),
        }
    }

    /// Appaire l'appareil : génère sa clé, l'envoie avec le code à usage unique et vérifie
    /// que le code à 6 chiffres renvoyé est bien celui calculé ici. Le profil renvoyé est
    /// en attente de confirmation dans le dashboard ; c'est à l'appelant de l'enregistrer.
    ///
    /// # Errors
    ///
    /// `VerificationMismatch` si les codes diffèrent, ou toute erreur de transport et d'API.
    pub fn pair(link: &PairingLink, device_name: &str, now: &str) -> Result<Profile> {
        let client = Self::new(link.url.as_str(), &link.pin)?;
        let key = DeviceKey::generate();
        let recipient = key.recipient();
        let ours = verification_code(&link.code, &recipient);
        let device_name: String = device_name.trim().chars().take(64).collect();
        let resp: PairResponse =
            Self::send(client.http.post(client.url(&["api", "v1", "pair"])?).json(&PairRequest {
                code: link.code.clone(),
                device_name: device_name.clone(),
                recipient,
            }))?;
        // Le serveur peut renvoyer le code groupé pour l'affichage ("123 456").
        let theirs: String = resp.verification.chars().filter(|c| !c.is_whitespace()).collect();
        if theirs != ours {
            return Err(Error::VerificationMismatch { ours, theirs: resp.verification });
        }
        if resp.device_id.is_empty() || resp.device_id.len() > 128 {
            return Err(Error::Decode("identifiant d'appareil invalide".into()));
        }
        Ok(Profile::new(
            link,
            &key,
            Enrollment {
                device_id: resp.device_id,
                device_name,
                verification: ours,
                status: resp.status,
                paired_at: now.to_owned(),
            },
        ))
    }

    /// État de l'appareil (en attente, approuvé, refusé, révoqué).
    ///
    /// # Errors
    ///
    /// Toute erreur de transport ou d'API.
    pub fn status(&self, device_id: &str) -> Result<DeviceStatus> {
        let r: StatusResponse = Self::send(self.http.get(self.url(&["api", "v1", "pair", device_id])?))?;
        Ok(r.status)
    }

    /// Ouvre une session : demande un défi, le déchiffre avec la clé de l'appareil et renvoie
    /// le clair. Un défi expiré entre-temps est redemandé une fois.
    ///
    /// # Errors
    ///
    /// `Challenge` si le défi ne se déchiffre pas, ou toute erreur de transport et d'API.
    pub fn open_session(&self, profile: &Profile) -> Result<SessionResponse> {
        match self.try_session(profile) {
            Err(Error::Api { code: ApiCode::Expired, .. }) => self.try_session(profile),
            r => r,
        }
    }

    fn try_session(&self, profile: &Profile) -> Result<SessionResponse> {
        let key = profile.key()?;
        let ch: ChallengeResponse = Self::send(
            self.http
                .post(self.url(&["api", "v1", "session", "challenge"])?)
                .json(&ChallengeRequest { device_id: profile.device_id.clone() }),
        )?;
        let ct = B64.decode(ch.ciphertext.trim()).map_err(|e| Error::Challenge(e.to_string()))?;
        let clear = age::decrypt(&key.identity, &ct).map_err(|e| Error::Challenge(e.to_string()))?;
        if clear.len() != CHALLENGE_LEN {
            return Err(Error::Challenge(format!("{} octets au lieu de {CHALLENGE_LEN}", clear.len())));
        }
        Self::send(self.http.post(self.url(&["api", "v1", "session"])?).json(&SessionRequest {
            device_id: profile.device_id.clone(),
            challenge_id: ch.challenge_id,
            response: B64.encode(&clear),
        }))
    }
}

/// Une sélection dans la liste relue d'une machine (v0.20), des `key` de `pending_entries`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Toute la liste sauf ces éléments, qui attendent
    Except(Vec<String>),
    /// Exactement ces éléments
    Only(Vec<String>),
}

/// Après un défi refusé, le temps avant d'en retenter un
const RETRY_AFTER: Duration = Duration::from_secs(5);

/// Le jeton en cours et son expiration
struct Session {
    token: String,
    /// RFC 3339
    expires_at: String,
    /// Le dernier défi refusé
    failed: Option<Instant>,
}

/// Session ouverte sur un principal. Le jeton (15 min) est renouvelé tout seul par un
/// nouveau défi quand le serveur répond 401. Elle se partage entre plusieurs fils : les
/// lectures partent en parallèle.
///
/// Toutes les méthodes de lecture et d'écriture échouent sur une erreur de transport, une
/// réponse illisible ou une erreur de l'API (`Error::Api`, avec son code).
pub struct Connection {
    client: Client,
    profile: Profile,
    session: Mutex<Session>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("client", &self.client)
            .field("profile", &self.profile)
            .field("expires_at", &self.expires_at())
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// Ouvre une session pour ce profil.
    ///
    /// # Errors
    ///
    /// Celles de [`Client::new`] et de [`Client::open_session`].
    pub fn open(profile: &Profile) -> Result<Self> {
        let client = Client::new(&profile.url, &profile.pin)?;
        let s = client.open_session(profile)?;
        let session = Mutex::new(Session { token: s.token, expires_at: s.expires_at, failed: None });
        Ok(Self { client, profile: profile.clone(), session })
    }

    /// Le profil de la session.
    #[must_use]
    pub const fn profile(&self) -> &Profile {
        &self.profile
    }

    fn session(&self) -> MutexGuard<'_, Session> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// L'expiration du jeton en cours, RFC 3339.
    #[must_use]
    pub fn expires_at(&self) -> String {
        self.session().expires_at.clone()
    }

    fn token(&self) -> String {
        self.session().token.clone()
    }

    /// Un jeton neuf après le refus de `refused`. Un seul défi même si plusieurs requêtes
    /// parallèles ont été refusées : les suivantes trouvent le jeton déjà remplacé.
    /// `None` : un défi vient d'échouer, les requêtes qui attendaient n'en relancent pas un chacune.
    #[expect(clippy::significant_drop_tightening, reason = "le verrou couvre le défi : un seul à la fois")]
    fn reauth(&self, refused: &str) -> Result<Option<String>> {
        let mut session = self.session();
        if session.token != refused {
            return Ok(Some(session.token.clone()));
        }
        if session.failed.is_some_and(|at| at.elapsed() < RETRY_AFTER) {
            return Ok(None);
        }
        match self.client.open_session(&self.profile) {
            Ok(s) => {
                *session = Session { token: s.token, expires_at: s.expires_at, failed: None };
                Ok(Some(session.token.clone()))
            }
            Err(e) => {
                session.failed = Some(Instant::now());
                Err(e)
            }
        }
    }

    /// Envoie la requête avec le jeton, et une seconde fois après un nouveau défi si le serveur
    /// l'a refusé (jeton expiré).
    fn authed<T: DeserializeOwned>(&self, req: impl Fn(&str) -> RequestBuilder) -> Result<T> {
        let token = self.token();
        match Client::send(req(&token)) {
            Err(refused @ Error::Api { code: ApiCode::Unauthorized, .. }) => {
                self.reauth(&token)?.map_or(Err(refused), |fresh| Client::send(req(&fresh)))
            }
            r => r,
        }
    }

    fn get<T: DeserializeOwned>(&self, segments: &[&str], query: &[(&str, String)]) -> Result<T> {
        let url = self.client.url(segments)?;
        let http = self.client.http.clone();
        self.authed(|tok| http.get(url.clone()).query(query).bearer_auth(tok))
    }

    /// Une route de lecture en JSON brut, tous champs gardés (le serveur MCP les transmet tels quels).
    ///
    /// # Errors
    ///
    /// Voir [`Connection`].
    pub fn get_json(&self, segments: &[&str], query: &[(&str, String)]) -> Result<serde_json::Value> {
        self.get(segments, query)
    }

    /// Un POST JSON authentifié, en JSON brut.
    ///
    /// # Errors
    ///
    /// Voir [`Connection`].
    pub fn post_json(&self, segments: &[&str], body: &serde_json::Value) -> Result<serde_json::Value> {
        let url = self.client.url(segments)?;
        let http = self.client.http.clone();
        self.authed(|tok| http.post(url.clone()).json(body).bearer_auth(tok))
    }

    /// Un PATCH JSON authentifié, en JSON brut (réglages du serveur).
    ///
    /// # Errors
    ///
    /// Voir [`Connection`].
    pub fn patch_json(&self, segments: &[&str], body: &serde_json::Value) -> Result<serde_json::Value> {
        let url = self.client.url(segments)?;
        let http = self.client.http.clone();
        self.authed(|tok| http.patch(url.clone()).json(body).bearer_auth(tok))
    }

    /// La vue d'ensemble du serveur.
    ///
    /// # Errors
    ///
    /// Voir [`Connection`].
    pub fn summary(&self) -> Result<Summary> {
        self.get(&["api", "v1", "summary"], &[])
    }

    /// Les constats qui passent le filtre.
    ///
    /// # Errors
    ///
    /// Voir [`Connection`].
    pub fn findings(&self, f: &FindingFilter) -> Result<Vec<Finding>> {
        let q: Vec<(&str, String)> = f.to_query();
        let r: Findings = self.get(&["api", "v1", "findings"], &q)?;
        Ok(r.findings)
    }

    /// Le plan d'action (v0.6).
    ///
    /// # Errors
    ///
    /// Voir [`Connection`] ; un serveur plus ancien répond 404.
    pub fn actions(&self) -> Result<Plan> {
        self.get(&["api", "v1", "actions"], &[])
    }

    /// L'historique : failles traitées et apparues, jour par jour.
    ///
    /// # Errors
    ///
    /// Voir [`Connection`] ; un serveur plus ancien répond 404.
    pub fn history(&self, q: &HistoryQuery) -> Result<History> {
        self.get(&["api", "v1", "history"], &q.to_query())
    }

    /// L'état des contrôles d'intrusion (v0.7).
    ///
    /// # Errors
    ///
    /// Voir [`Connection`] ; un serveur plus ancien répond 404.
    pub fn intrusion(&self, closed: bool) -> Result<IntrusionReport> {
        let q: Vec<(&str, String)> = if closed { vec![("closed", "1".into())] } else { Vec::new() };
        self.get(&["api", "v1", "intrusion"], &q)
    }

    /// Valide la référence en attente de `node`, telle que l'utilisateur l'a relue (`digest` :
    /// le `pending_digest` de la liste affichée).
    ///
    /// # Errors
    ///
    /// Voir [`Connection`] ; 409 `stale` si un passage a ajouté un élément.
    pub fn intrusion_validate(&self, node: &str, digest: &str) -> Result<serde_json::Value> {
        self.post_json(&["api", "v1", "intrusion", "validate"], &serde_json::json!({"node": node, "digest": digest}))
    }

    /// Valide un lot de la référence en attente de `node` (`keys` et `digest` : ceux d'un lot de
    /// `pending_lots`) ; le reste attend, la machine passe sous surveillance.
    ///
    /// # Errors
    ///
    /// Voir [`Connection`] ; 409 `stale` si le lot a changé depuis sa lecture ; un serveur plus
    /// ancien ignore `keys` et refuse le digest (409).
    pub fn intrusion_validate_lot(&self, node: &str, keys: &[String], digest: &str) -> Result<serde_json::Value> {
        // Une liste vide validerait toute la liste sur un serveur antérieur : elle ne part pas
        if keys.iter().all(|k| k.trim().is_empty()) {
            return Err(Error::Api {
                status: 400,
                code: ApiCode::InvalidRequest,
                message: "le lot ne nomme aucun élément : rien n'a été validé".into(),
            });
        }
        self.post_json(
            &["api", "v1", "intrusion", "validate"],
            &serde_json::json!({"node": node, "keys": keys, "digest": digest}),
        )
    }

    /// Valide une sélection dans la liste relue de `node` (v0.20) : toute la liste sauf des
    /// éléments (`Selection::Except`), ou exactement ceux-là (`Selection::Only`), des `key` de
    /// `pending_entries` ; `digest` est le `pending_digest` de la liste. Le reste attend.
    ///
    /// Un serveur plus ancien ignorerait la sélection et validerait toute la liste : le serveur
    /// est d'abord sondé ([`Connection::validates_selection`]), et rien n'est envoyé s'il ne sait
    /// pas faire.
    ///
    /// # Errors
    ///
    /// Voir [`Connection`] ; [`Error::Unsupported`] pour un serveur d'avant la v0.20 ; 409 `stale`
    /// si la liste a bougé ; 400 pour une clé absente ou une sélection qui ne laisse rien.
    pub fn intrusion_validate_selection(
        &self,
        node: &str,
        digest: &str,
        selection: &Selection,
    ) -> Result<serde_json::Value> {
        if !self.validates_selection(node)? {
            return Err(Error::Unsupported(
                "ce serveur Argonis ne sait pas encore valider une sélection (v0.20) : rien n'a été validé ; \
                 mettez-le à jour, ou validez lot par lot"
                    .into(),
            ));
        }
        let (field, keys) = match selection {
            Selection::Except(k) => ("except", k),
            Selection::Only(k) => ("only", k),
        };
        let mut body = serde_json::json!({"node": node, "digest": digest});
        if let Some(o) = body.as_object_mut() {
            o.insert(field.into(), serde_json::json!(keys));
        }
        self.post_json(&["api", "v1", "intrusion", "validate"], &body)
    }

    /// Le serveur sait-il valider une sélection (v0.20) ? Une sonde qui ne peut rien valider (un
    /// digest qui n'en est pas un) : un serveur v0.20 refuse `keys` avec `only` (400), un plus
    /// ancien ignore `only` et refuse le digest (409), ou n'a pas la route (404).
    ///
    /// # Errors
    ///
    /// Voir [`Connection`] : toute autre réponse (403 d'un accès limité, panne) est remontée ;
    /// une machine vide est refusée sans rien envoyer.
    pub fn validates_selection(&self, node: &str) -> Result<bool> {
        // Sans machine, tout serveur répond 400 (« node est requis ») : la sonde ne dirait rien
        if node.trim().is_empty() {
            return Err(Error::Api {
                status: 400,
                code: ApiCode::InvalidRequest,
                message: "node est requis : la machine dont la liste a été relue".into(),
            });
        }
        let probe =
            serde_json::json!({"node": node, "digest": "sonde-selection", "keys": ["sonde"], "only": ["sonde"]});
        match self.post_json(&["api", "v1", "intrusion", "validate"], &probe) {
            Err(Error::Api { status: 400, code: ApiCode::InvalidRequest, .. }) => Ok(true),
            Ok(_) | Err(Error::Api { status: 404 | 405 | 409, .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Enregistre une décision sur un signal : open, `in_progress`, accepted ou `false_positive`.
    ///
    /// # Errors
    ///
    /// Voir [`Connection`].
    pub fn intrusion_triage(&self, id: i64, status: &str, note: &str) -> Result<serde_json::Value> {
        self.post_json(
            &["api", "v1", "intrusion", "triage"],
            &serde_json::json!({"id": id, "status": status, "note": note}),
        )
    }

    /// Décide d'un geste entier (`POST /api/v1/actions/decision`) : `in_progress`, postponed
    /// (`until` requis), accepted (`note` requise), ou open pour retirer la décision.
    ///
    /// # Errors
    ///
    /// Voir [`Connection`] ; 404 `not_found` si le geste n'est plus dans le plan.
    pub fn decide_action(&self, action: &str, status: &str, note: &str, until: &str) -> Result<serde_json::Value> {
        self.post_json(
            &["api", "v1", "actions", "decision"],
            &serde_json::json!({"action_id": action, "status": status, "note": note, "until": until}),
        )
    }

    /// La fiche d'une faille et ses constats.
    ///
    /// # Errors
    ///
    /// Voir [`Connection`].
    pub fn vuln(&self, id: &str) -> Result<Vuln> {
        self.get(&["api", "v1", "vulns", id], &[])
    }

    /// Ferme la session côté serveur.
    ///
    /// # Errors
    ///
    /// Voir [`Connection`].
    pub fn logout(&self) -> Result<()> {
        Client::send_empty(
            self.client.http.delete(self.client.url(&["api", "v1", "session"])?).bearer_auth(self.token()),
        )
    }

    /// Révoque l'appareil côté serveur (« Oublier ce serveur »). Le profil local est à supprimer ensuite.
    ///
    /// # Errors
    ///
    /// Voir [`Connection`].
    pub fn forget(&self) -> Result<()> {
        Client::send_empty(
            self.client
                .http
                .delete(self.client.url(&["api", "v1", "pair", &self.profile.device_id])?)
                .bearer_auth(self.token()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_is_never_read_past_its_bound() {
        assert_eq!(read_capped(&b"abc"[..], 3).unwrap(), b"abc");
        assert!(matches!(read_capped(&b"abcd"[..], 3), Err(Error::Transport(_))));
        // Un flux sans fin s'arrête à la borne
        assert!(read_capped(std::io::repeat(b'x'), 1024).is_err());
    }
}
