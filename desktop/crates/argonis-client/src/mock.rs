//! Faux principal Argonis, conforme au contrat de `docs/api.md`.
//!
//! Il sert aux tests de bout en bout du client et au mode démonstration de l'application
//! (`argonis-desktop --demo`). Il tient tout en mémoire, sert du TLS 1.3 avec un
//! certificat auto-signé et n'implémente que ce que le client utilise.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use url::Url;

pub use crate::model::rfc3339;
use crate::model::{
    Action, ActionLink, ActionTarget, ChallengeRequest, ChallengeResponse, Coolify, Counts, DeviceStatus, Finding,
    Findings, History, HistoryDay, HistoryEvent, HistoryQuery, HistoryTotals, IntrusionEntry, IntrusionNode,
    IntrusionReport, IntrusionRun, IntrusionSignal, LastScan, Node, PairRequest, PairResponse, Plan, SEVERITIES,
    SessionRequest, SessionResponse, StatusResponse, Summary, Target, Vuln, priority_rank,
};
use crate::pairing::{PairingLink, verification_code};
use crate::tls::fingerprint;

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("aléa du système");
    b
}

fn random_token() -> String {
    B64URL.encode(random_bytes::<24>())
}

struct Device {
    name: String,
    recipient: String,
    status: DeviceStatus,
}

#[derive(Default)]
struct State {
    codes: HashMap<String, Instant>,
    devices: HashMap<String, Device>,
    challenges: HashMap<String, (String, [u8; 32], Instant)>,
    sessions: HashMap<String, (String, Instant)>,
    auto_approve: bool,
    /// Simule un serveur qui ment sur le code de vérification (homme du milieu).
    tamper_verification: bool,
    summary: Summary,
    vulns: Vec<Vuln>,
    intrusion: IntrusionReport,
    requests: Vec<String>,
}

/// Faux serveur en cours d'exécution.
#[derive(Clone)]
pub struct MockServer {
    pub addr: SocketAddr,
    pub pin: String,
    pub instance: String,
    state: Arc<Mutex<State>>,
}

impl MockServer {
    /// Démarre sur 127.0.0.1, port libre.
    pub fn start(instance: &str) -> std::io::Result<Self> {
        Self::start_on("127.0.0.1:0", instance)
    }

    pub fn start_on(addr: &str, instance: &str) -> std::io::Result<Self> {
        let ck = rcgen::generate_simple_self_signed(vec!["argonis".into(), "localhost".into()])
            .map_err(std::io::Error::other)?;
        let der: CertificateDer<'static> = ck.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let pin = fingerprint(&der);
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(std::io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(vec![der], key)
            .map_err(std::io::Error::other)?;
        let cfg = Arc::new(cfg);
        let listener = TcpListener::bind(addr)?;
        let (summary, vulns) = demo_data(instance);
        let state = Arc::new(Mutex::new(State { summary, vulns, intrusion: demo_intrusion(), ..Default::default() }));
        let srv = Self { addr: listener.local_addr()?, pin, instance: instance.to_owned(), state };
        let s2 = srv.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (s3, cfg) = (s2.clone(), cfg.clone());
                std::thread::spawn(move || {
                    let _ = s3.serve_conn(stream, cfg);
                });
            }
        });
        Ok(srv)
    }

    /// Adresse https du serveur.
    #[must_use]
    pub fn url(&self) -> Url {
        Url::parse(&format!("https://{}", self.addr)).expect("adresse valide")
    }

    /// Crée un code à usage unique (10 min) et renvoie le lien d'appairage.
    #[must_use]
    pub fn pairing_link(&self) -> PairingLink {
        let code = random_token();
        self.state.lock().unwrap().codes.insert(code.clone(), Instant::now() + Duration::from_secs(600));
        PairingLink { url: self.url(), pin: self.pin.clone(), code, name: self.instance.clone() }
    }

    /// Approuve automatiquement les appareils (mode démonstration).
    pub fn set_auto_approve(&self, on: bool) {
        self.state.lock().unwrap().auto_approve = on;
    }

    pub fn set_tamper_verification(&self, on: bool) {
        self.state.lock().unwrap().tamper_verification = on;
    }

    fn set_status(&self, device_id: &str, st: DeviceStatus) {
        let mut s = self.state.lock().unwrap();
        if let Some(d) = s.devices.get_mut(device_id) {
            d.status = st;
        }
        if st != DeviceStatus::Approved {
            s.sessions.retain(|_, (dev, _)| dev != device_id);
        }
    }

    pub fn approve(&self, device_id: &str) {
        self.set_status(device_id, DeviceStatus::Approved);
    }

    pub fn reject(&self, device_id: &str) {
        self.set_status(device_id, DeviceStatus::Rejected);
    }

    pub fn revoke(&self, device_id: &str) {
        self.set_status(device_id, DeviceStatus::Revoked);
    }

    /// Fait expirer toutes les sessions, pour tester le renouvellement.
    pub fn expire_sessions(&self) {
        self.state.lock().unwrap().sessions.clear();
    }

    #[must_use]
    pub fn device_status(&self, device_id: &str) -> Option<DeviceStatus> {
        self.state.lock().unwrap().devices.get(device_id).map(|d| d.status)
    }

    #[must_use]
    pub fn device_name(&self, device_id: &str) -> Option<String> {
        self.state.lock().unwrap().devices.get(device_id).map(|d| d.name.clone())
    }

    /// Requêtes reçues ("MÉTHODE chemin"), pour les tests.
    #[must_use]
    pub fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().requests.clone()
    }

    fn serve_conn(&self, tcp: TcpStream, cfg: Arc<rustls::ServerConfig>) -> std::io::Result<()> {
        tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
        let conn = rustls::ServerConnection::new(cfg).map_err(std::io::Error::other)?;
        let tls = rustls::StreamOwned::new(conn, tcp);
        let mut r = BufReader::new(tls);
        loop {
            let mut line = String::new();
            if r.read_line(&mut line)? == 0 {
                return Ok(());
            }
            let mut parts = line.split_whitespace();
            let (method, target) = (parts.next().unwrap_or("").to_owned(), parts.next().unwrap_or("/").to_owned());
            let mut headers = HashMap::new();
            loop {
                let mut h = String::new();
                r.read_line(&mut h)?;
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                }
            }
            let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
            if len > 1 << 20 {
                return Ok(());
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body)?;
            let auth = headers.get("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(str::to_owned);
            let (status, resp) = self.handle(&method, &target, auth.as_deref(), &body);
            let out = serde_json::to_vec(&resp).unwrap_or_default();
            let reason = match status {
                200 => "OK",
                400 => "Bad Request",
                401 => "Unauthorized",
                403 => "Forbidden",
                404 => "Not Found",
                _ => "Error",
            };
            let w = r.get_mut();
            write!(
                w,
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                out.len()
            )?;
            w.write_all(&out)?;
            w.flush()?;
            if headers.get("connection").is_some_and(|v| v.eq_ignore_ascii_case("close")) {
                return Ok(());
            }
        }
    }

    fn handle(&self, method: &str, target: &str, bearer: Option<&str>, body: &[u8]) -> (u16, Value) {
        let err = |status: u16, code: &str, msg: &str| (status, json!({"error": msg, "code": code}));
        let url = match Url::parse("https://x").and_then(|b| b.join(target)) {
            Ok(u) => u,
            Err(_) => return err(400, "invalid_request", "requête invalide"),
        };
        let segs: Vec<String> = url.path_segments().map(|s| s.map(percent_decode).collect()).unwrap_or_default();
        let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        let mut st = self.state.lock().unwrap();
        st.requests.push(format!("{method} {}", url.path()));
        let now = Instant::now();

        // Authentification par jeton pour les routes de lecture et les suppressions.
        let session_device = bearer.and_then(|t| match st.sessions.get(t) {
            Some((dev, exp)) if *exp > now => Some(dev.clone()),
            _ => None,
        });

        match (method, segs.as_slice()) {
            ("POST", ["api", "v1", "pair"]) => {
                let Ok(req) = serde_json::from_slice::<PairRequest>(body) else {
                    return err(400, "invalid_request", "requête invalide");
                };
                match st.codes.remove(&req.code) {
                    Some(exp) if exp > now => {}
                    Some(_) => return err(403, "invalid_code", "code d'appairage expiré"),
                    None => {
                        return err(403, "invalid_code", "code d'appairage inconnu ou déjà utilisé");
                    }
                }
                if req.recipient.parse::<age::pq::Recipient>().is_err() {
                    return err(400, "invalid_request", "clé publique age invalide");
                }
                let id = random_token();
                let mut verification = verification_code(&req.code, &req.recipient);
                if st.tamper_verification {
                    verification = "000000".into();
                }
                let status = if st.auto_approve { DeviceStatus::Approved } else { DeviceStatus::Pending };
                st.devices.insert(id.clone(), Device { name: req.device_name, recipient: req.recipient, status });
                (200, json!(PairResponse { device_id: id, verification, status }))
            }
            ("GET", ["api", "v1", "pair", id]) => match st.devices.get(*id) {
                Some(d) => (200, json!(StatusResponse { status: d.status })),
                None => err(404, "not_found", "appareil inconnu"),
            },
            ("DELETE", ["api", "v1", "pair", id]) => {
                if session_device.as_deref() != Some(*id) {
                    return err(401, "unauthorized", "session absente ou expirée");
                }
                if let Some(d) = st.devices.get_mut(*id) {
                    d.status = DeviceStatus::Revoked;
                }
                st.sessions.retain(|_, (dev, _)| dev != id);
                (200, json!({}))
            }
            ("POST", ["api", "v1", "session", "challenge"]) => {
                let Ok(req) = serde_json::from_slice::<ChallengeRequest>(body) else {
                    return err(400, "invalid_request", "requête invalide");
                };
                let Some(d) = st.devices.get(&req.device_id) else {
                    return err(404, "not_found", "appareil inconnu");
                };
                match d.status {
                    DeviceStatus::Approved => {}
                    DeviceStatus::Pending => {
                        return err(403, "pending", "appareil en attente de confirmation dans le dashboard");
                    }
                    DeviceStatus::Rejected => return err(403, "rejected", "appareil refusé"),
                    DeviceStatus::Revoked => return err(403, "revoked", "appareil révoqué"),
                }
                let recipient: age::pq::Recipient = d.recipient.parse().expect("vérifiée à l'appairage");
                let clear = random_bytes::<32>();
                let ct = age::encrypt(&recipient, &clear).expect("chiffrement age");
                let cid = random_token();
                st.challenges.insert(cid.clone(), (req.device_id, clear, now + Duration::from_secs(120)));
                (200, json!(ChallengeResponse { challenge_id: cid, ciphertext: B64.encode(ct) }))
            }
            ("POST", ["api", "v1", "session"]) => {
                let Ok(req) = serde_json::from_slice::<SessionRequest>(body) else {
                    return err(400, "invalid_request", "requête invalide");
                };
                let Some((dev, clear, exp)) = st.challenges.remove(&req.challenge_id) else {
                    return err(401, "expired", "défi inconnu ou déjà utilisé");
                };
                if exp < now {
                    return err(401, "expired", "défi expiré");
                }
                if dev != req.device_id || B64.decode(&req.response).ok().as_deref() != Some(&clear[..]) {
                    return err(401, "expired", "réponse au défi incorrecte");
                }
                let token = random_token();
                st.sessions.insert(token.clone(), (dev, now + Duration::from_mins(15)));
                let exp = std::time::SystemTime::now() + Duration::from_mins(15);
                (200, json!(SessionResponse { token, expires_at: rfc3339(exp) }))
            }
            ("DELETE", ["api", "v1", "session"]) => {
                if let Some(t) = bearer {
                    st.sessions.remove(t);
                }
                (200, json!({}))
            }
            ("GET", ["api", "v1", ..]) if session_device.is_none() => {
                err(401, "unauthorized", "session absente ou expirée")
            }
            ("GET", ["api", "v1", "summary"]) => {
                let mut s = st.summary.clone();
                s.generated_at = rfc3339(std::time::SystemTime::now());
                (200, json!(s))
            }
            ("GET", ["api", "v1", "findings"]) => {
                let mut out: Vec<Finding> = st.vulns.iter().flat_map(|v| v.findings.clone()).collect();
                let get = |k: &str| q.get(k).map_or("", String::as_str);
                let (target, sev, text) = (get("target"), get("severity"), get("q").to_lowercase());
                out.retain(|f| {
                    (target.is_empty() || f.target_id == target)
                        && (sev.is_empty() || f.severity == sev)
                        && (get("fixable") != "1" || !f.fixed.is_empty())
                        && (get("kev") != "1" || f.kev)
                        && (get("dismissed") == "1")
                            == matches!(f.status.as_str(), "accepted" | "false_positive" | "postponed")
                        && match get("relevance") {
                            "" | "all" => true,
                            "noise" => matches!(f.relevance.as_str(), "unlikely" | "unused"),
                            "relevant" => matches!(f.relevance.as_str(), "" | "relevant"),
                            r => f.relevance == r,
                        }
                        && (get("priority").is_empty()
                            || priority_rank(&f.priority_level) <= priority_rank(get("priority")))
                        && (text.is_empty()
                            || f.vuln_id.to_lowercase().contains(&text)
                            || f.package.to_lowercase().contains(&text)
                            || f.summary.to_lowercase().contains(&text)
                            || f.cves.iter().any(|c| c.to_lowercase().contains(&text)))
                });
                out.sort_by(|a, b| b.priority.cmp(&a.priority).then(sev_rank(&a.severity).cmp(&sev_rank(&b.severity))));
                if let Ok(n) = get("limit").parse::<usize>() {
                    out.truncate(n);
                }
                (200, json!(Findings { findings: out }))
            }
            ("PATCH", ["api", "v1", "settings"]) => {
                if session_device.is_none() {
                    return err(401, "unauthorized", "session absente ou expirée");
                }
                let Ok(req) = serde_json::from_slice::<Value>(body) else {
                    return err(400, "invalid_request", "requête invalide");
                };
                let mut fields = Vec::new();
                for (k, v) in req.get("set").and_then(Value::as_object).cloned().unwrap_or_default() {
                    if k == "connectors.pr_interval" && v.as_str() == Some("10s") {
                        return err(400, "invalid_request", "PR Renovate : fréquence : au moins 5 minutes");
                    }
                    // Un secret n'est jamais renvoyé : seulement « défini ».
                    if k.ends_with("_token") {
                        fields.push(json!({"key": k, "secret": true, "set": true}));
                    } else {
                        fields.push(json!({"key": k, "value": v, "set": true, "source": "réglage"}));
                    }
                }
                (200, json!({"fields": fields, "connector_test": {"ok": false, "prs": 0, "repos": []}}))
            }
            ("POST", ["api", "v1", "settings", "test-connector"]) => {
                if session_device.is_none() {
                    return err(401, "unauthorized", "session absente ou expirée");
                }
                (202, json!({"requested": true}))
            }
            ("POST", ["api", "v1", "actions", "open-pr"]) => {
                if session_device.is_none() {
                    return err(401, "unauthorized", "session absente ou expirée");
                }
                let Ok(req) = serde_json::from_slice::<Value>(body) else {
                    return err(400, "invalid_request", "requête invalide");
                };
                let get = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_owned();
                let (action, repo, file) = (get("action"), get("repo"), get("file"));
                if action.is_empty() || repo.is_empty() || file.is_empty() {
                    return err(400, "invalid_request", "action, repo et file sont requis");
                }
                if !demo_plan(&st.summary, &st.vulns).actions.iter().any(|a| a.id == action) {
                    return err(
                        404,
                        "not_found",
                        "action ou déclaration introuvable : le plan a changé, rechargez la page",
                    );
                }
                (202, json!({"requested": true, "status": "pending", "repo": repo, "file": file, "name": "demo/image"}))
            }
            ("GET", ["api", "v1", "actions", "open-pr"]) => {
                if session_device.is_none() {
                    return err(401, "unauthorized", "session absente ou expirée");
                }
                if q.get("repo").is_none_or(String::is_empty) {
                    return err(404, "not_found", "aucune demande pour cette ligne");
                }
                (200, json!({"state": "ok", "url": "https://github.com/demo/infra/pull/1", "number": 1}))
            }
            ("POST", ["api", "v1", "triage"]) => {
                if session_device.is_none() {
                    return err(401, "unauthorized", "session absente ou expirée");
                }
                let Ok(req) = serde_json::from_slice::<Value>(body) else {
                    return err(400, "invalid_request", "requête invalide");
                };
                let get = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_owned();
                let (target, vuln, status, note) = (get("target_id"), get("vuln_id"), get("status"), get("note"));
                if !["open", "in_progress", "postponed", "accepted", "false_positive"].contains(&status.as_str()) {
                    return err(400, "invalid_request", "statut inconnu");
                }
                if matches!(status.as_str(), "accepted" | "false_positive") && note.is_empty() {
                    return err(400, "invalid_request", "une justification est demandée");
                }
                if status == "postponed" && get("until").is_empty() {
                    return err(400, "invalid_request", "date de report requise");
                }
                let mut found = false;
                for f in st.vulns.iter_mut().flat_map(|v| v.findings.iter_mut()) {
                    if f.target_id == target && f.vuln_id == vuln {
                        f.status = status.clone();
                        found = true;
                    }
                }
                if !found {
                    return err(404, "not_found", "constat inconnu");
                }
                (200, json!({"target_id": target, "vuln_id": vuln, "status": status, "note": note}))
            }
            ("GET", ["api", "v1", "remediation"]) => {
                let get = |k: &str| q.get(k).map_or("", String::as_str);
                let found = st
                    .vulns
                    .iter()
                    .flat_map(|v| v.findings.iter())
                    .find(|f| f.target_id == get("target") && f.vuln_id == get("vuln"));
                match found {
                    Some(f) => {
                        let fix = !f.fixed.is_empty();
                        (
                            200,
                            json!({"finding": f, "stage": if fix { "available" } else { "exposed" },
                            "remedies": [
                                {"kind": "update", "label": "Mettre à jour", "detail": format!("{} → {}", f.version, f.fixed), "possible": fix, "recommended": fix, "status": "in_progress"},
                                {"kind": "reduce", "label": "Réduire l'exposition", "detail": "Retirer le port public", "possible": true, "recommended": !fix, "status": "in_progress"},
                                {"kind": "postpone", "label": "Reporter", "detail": "", "possible": true, "recommended": false, "status": "postponed"},
                            ]}),
                        )
                    }
                    None => err(404, "not_found", "constat inconnu"),
                }
            }
            ("GET", ["api", "v1", "announcements"]) => (
                200,
                json!({"announcements": [
                    {"title": "Démo : nouvelle version d'OpenSSL annoncée", "link": "https://example.org/openssl", "summary": "Correctif de sécurité prévu.", "feed": "demo", "published": rfc3339(std::time::SystemTime::now()), "seen_at": rfc3339(std::time::SystemTime::now()), "matches": ["openssl"]}
                ]}),
            ),
            ("GET", ["api", "v1", "intrusion"]) => {
                if session_device.is_none() {
                    return err(401, "unauthorized", "session absente ou expirée");
                }
                let closed = q.get("closed").is_some_and(|c| c == "1");
                let node = q.get("node").map_or("", String::as_str);
                let mut out = st.intrusion.clone();
                out.nodes.retain(|n| node.is_empty() || n.node == node);
                out.signals.retain(|g| (node.is_empty() || g.node == node) && (closed || !g.closed));
                (200, json!(out))
            }
            ("POST", ["api", "v1", "intrusion", "validate"]) => {
                if session_device.is_none() {
                    return err(401, "unauthorized", "session absente ou expirée");
                }
                let Ok(req) = serde_json::from_slice::<Value>(body) else {
                    return err(400, "invalid_request", "requête invalide");
                };
                let get = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_owned();
                let (node, digest) = (get("node"), get("digest"));
                if digest.is_empty() {
                    return err(
                        400,
                        "invalid_request",
                        "digest est requis : c'est le pending_digest de la liste relue",
                    );
                }
                let Some(n) = st.intrusion.nodes.iter_mut().find(|n| n.node == node) else {
                    return err(404, "not_found", "machine inconnue");
                };
                if n.pending_digest != digest {
                    return err(409, "stale", "la référence a changé depuis votre relecture");
                }
                n.validated = true;
                n.pending = 0;
                n.pending_entries.clear();
                n.pending_digest.clear();
                (200, json!({"node": node, "validated": true}))
            }
            ("POST", ["api", "v1", "intrusion", "triage"]) => {
                if session_device.is_none() {
                    return err(401, "unauthorized", "session absente ou expirée");
                }
                let Ok(req) = serde_json::from_slice::<Value>(body) else {
                    return err(400, "invalid_request", "requête invalide");
                };
                let id = req.get("id").and_then(Value::as_i64).unwrap_or(0);
                let status = req.get("status").and_then(Value::as_str).unwrap_or("").trim().to_owned();
                let note = req.get("note").and_then(Value::as_str).unwrap_or("").trim().to_owned();
                if !["open", "in_progress", "accepted", "false_positive"].contains(&status.as_str()) {
                    return err(400, "invalid_request", "statut inconnu");
                }
                let Some(g) = st.intrusion.signals.iter_mut().find(|g| g.id == id) else {
                    return err(400, "invalid_request", "signal inconnu");
                };
                g.status = status.clone();
                g.status_note = note.clone();
                g.closed = matches!(status.as_str(), "accepted" | "false_positive");
                (200, json!({"id": id, "status": status, "status_note": note}))
            }
            ("GET", ["api", "v1", "actions"]) => (200, json!(demo_plan(&st.summary, &st.vulns))),
            ("GET", ["api", "v1", "history"]) => {
                let get = |k: &str| q.get(k).cloned().unwrap_or_default();
                let hq = HistoryQuery {
                    kind: get("kind"),
                    period: get("period"),
                    day: get("day"),
                    noise: get("noise") == "1",
                    target: get("target"),
                    offset: get("offset").parse().unwrap_or(0),
                };
                if !["", "resolved", "new", "triage"].contains(&hq.kind.as_str()) {
                    return err(400, "invalid_request", "genre inconnu (resolved, new, triage)");
                }
                (200, json!(demo_history(&hq)))
            }
            ("GET", ["api", "v1", "vulns", id]) => match st.vulns.iter().find(|v| v.id == *id) {
                Some(v) => (200, json!(v)),
                None => err(404, "not_found", "faille inconnue"),
            },
            _ => err(404, "not_found", "route inconnue"),
        }
    }
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={}", s.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// Le plan d'action de la démonstration, déduit des constats comme le ferait le serveur (en
/// plus simple) : un geste par cible, qui corrige ses failles pertinentes à correctif publié.
/// (il y a n jours, heure, genre, faille, cible, nom, projet, paquet, version, vers, gravité,
/// priorité, pertinence, ouverte depuis n jours)
type DemoEvent = (
    u64,
    u64,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    u32,
    &'static str,
    u64,
);

/// L'historique de la démo : un mois de suivi, des failles traitées et d'autres apparues,
/// quelques décisions. Les compteurs sont tirés des événements, comme sur un vrai serveur.
fn demo_history(q: &HistoryQuery) -> History {
    #[rustfmt::skip]
    let raw: &[DemoEvent] = &[
        (0, 9, "fixed", "DEMO-2026-0009", "vps1:c:api", "API Notes", "Travail", "undici", "6.19.2", "6.21.1", "HIGH", 62, "relevant", 6),
        (0, 9, "new", "DEMO-2026-0001", "vps2:c:shop", "Boutique", "Perso", "fastparse-http", "4.19.0", "", "CRITICAL", 99, "relevant", 0),
        (1, 14, "triage", "DEMO-2026-0002", "vps1:c:api", "API Notes", "Travail", "", "", "", "", 0, "", 0),
        (1, 10, "fixed", "DEMO-2026-0010", "vps1:host", "vps1 (Debian 12)", "", "openssh-server", "1:9.2p1-2", "1:9.2p1-2+deb12u3", "HIGH", 58, "relevant", 12),
        (1, 10, "fixed", "DEMO-2026-0011", "vps1:host", "vps1 (Debian 12)", "", "libexpat1", "2.5.0-1", "2.5.0-1+deb12u1", "MEDIUM", 34, "relevant", 12),
        (2, 16, "new", "DEMO-2026-0002", "vps1:c:api", "API Notes", "Travail", "session-guard", "2.3.0", "", "HIGH", 55, "relevant", 0),
        (3, 11, "gone", "DEMO-2026-0012", "vps2:c:old", "Ancienne boutique", "Perso", "lodash", "4.17.15", "", "HIGH", 48, "relevant", 40),
        (3, 11, "gone", "DEMO-2026-0013", "vps2:c:old", "Ancienne boutique", "Perso", "minimist", "1.2.5", "", "CRITICAL", 71, "relevant", 40),
        (4, 8, "new", "DEMO-2026-0003", "vps1:c:blog", "Blog", "Perso", "md-render", "11.0.2", "", "HIGH", 40, "relevant", 0),
        (4, 8, "new", "DEMO-2026-0003", "vps2:c:shop", "Boutique", "Perso", "md-render", "11.0.2", "", "HIGH", 40, "relevant", 0),
        (5, 13, "withdrawn", "DEMO-2026-0014", "vps1:c:pg", "Base Notes", "Travail", "libpq5", "15.4-0+deb12u1", "", "MEDIUM", 27, "relevant", 9),
        (6, 15, "new", "DEMO-2026-0004", "vps1:c:pg", "Base Notes", "Travail", "libzstd1", "1.5.4+dfsg2-5", "", "MEDIUM", 27, "relevant", 0),
        (6, 15, "new", "DEMO-2026-0007", "vps2:c:shop", "Boutique", "Perso", "devtool-cli", "2.1.0", "", "LOW", 12, "unused", 0),
        (8, 9, "fixed", "DEMO-2026-0015", "vps2:host", "vps2 (Ubuntu 24.04)", "", "linux-image-generic", "6.8.0-45", "6.8.0-49", "HIGH", 64, "relevant", 21),
        (9, 17, "triage", "DEMO-2026-0006", "vps2:c:redis", "Cache Boutique", "Perso", "", "", "", "", 0, "", 0),
        (11, 10, "fixed", "DEMO-2026-0016", "vps1:c:blog", "Blog", "Perso", "sharp", "0.32.1", "0.33.5", "HIGH", 52, "relevant", 3),
        (12, 12, "new", "DEMO-2026-0005", "vps2:host", "vps2 (Ubuntu 24.04)", "", "libssl3t64", "3.0.13-0ubuntu3.4", "", "MEDIUM", 24, "relevant", 0),
        (15, 9, "fixed", "DEMO-2026-0017", "vps1:c:api", "API Notes", "Travail", "jsonwebtoken", "8.5.1", "9.0.2", "CRITICAL", 82, "relevant", 2),
        (17, 9, "new", "DEMO-2026-0017", "vps1:c:api", "API Notes", "Travail", "jsonwebtoken", "8.5.1", "", "CRITICAL", 82, "relevant", 0),
        (20, 14, "fixed", "DEMO-2026-0018", "vps2:c:shop", "Boutique", "Perso", "axios", "1.6.0", "1.7.4", "HIGH", 50, "relevant", 8),
        (24, 11, "fixed", "DEMO-2026-0019", "vps1:host", "vps1 (Debian 12)", "", "sudo", "1.9.13p3-1", "1.9.13p3-1+deb12u1", "HIGH", 57, "relevant", 5),
        (27, 16, "new", "DEMO-2026-0020", "vps2:c:shop", "Boutique", "Perso", "path-to-regexp", "0.1.7", "", "HIGH", 45, "relevant", 0),
    ];
    let now = std::time::SystemTime::now();
    let now_s = now.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let midnight = now_s - now_s % 86_400;
    let at = |ago: u64, hour: u64| -> u64 { (midnight - ago * 86_400 + hour * 3600).min(now_s) };
    let ts = |s: u64| rfc3339(std::time::UNIX_EPOCH + Duration::from_secs(s));
    let mut events: Vec<HistoryEvent> = raw
        .iter()
        .map(|&(ago, h, kind, vuln, tid, tname, project, pkg, ver, to, sev, prio, rel, open)| {
            let t = at(ago, h);
            let triage = kind == "triage";
            HistoryEvent {
                at: ts(t),
                kind: kind.into(),
                label: match kind {
                    "new" => "nouvelle",
                    "fixed" => "corrigée",
                    "removed" => "paquet retiré",
                    "gone" => "cible retirée",
                    "withdrawn" => "avis révisé",
                    _ => "décision",
                }
                .into(),
                target_id: tid.into(),
                target_name: tname.into(),
                project: project.into(),
                vuln_id: vuln.into(),
                package: pkg.into(),
                version: ver.into(),
                to_version: to.into(),
                severity: sev.into(),
                priority: prio,
                priority_level: if triage {
                    String::new()
                } else {
                    match prio {
                        70.. => "urgent",
                        50..=69 => "haute",
                        30..=49 => "moyenne",
                        _ => "basse",
                    }
                    .into()
                },
                relevance: rel.into(),
                kev: vuln == "DEMO-2026-0001",
                opened_at: if triage { String::new() } else { ts(t - open * 86_400) },
                open_hours: if kind != "new" && !triage { (open * 24) as f64 } else { 0.0 },
                status: if triage {
                    if vuln == "DEMO-2026-0006" { "false_positive" } else { "in_progress" }.into()
                } else {
                    String::new()
                },
                note: match (triage, vuln) {
                    (true, "DEMO-2026-0006") => "Redis n'est joignable que depuis le réseau interne.".into(),
                    (true, _) => "Mise à jour prévue avec la prochaine version de l'API.".into(),
                    _ => String::new(),
                },
            }
        })
        .collect();
    events.sort_by(|a, b| b.at.cmp(&a.at));
    let day_of = |e: &HistoryEvent| e.at[..10].to_string();
    let relevant = |e: &&HistoryEvent| e.relevance == "relevant";
    let rank = |s: &str| ["CRITICAL", "HIGH", "MEDIUM", "LOW"].iter().position(|x| *x == s).unwrap_or(9);
    let totals = |from: u64| {
        let from = ts(midnight - from * 86_400);
        let mut t = HistoryTotals::default();
        for e in events.iter().filter(|e| e.at >= from) {
            match e.kind.as_str() {
                "triage" => t.triaged += 1,
                _ if e.relevance != "relevant" => {}
                "new" => t.new += 1,
                k => {
                    t.resolved += 1;
                    if k == "gone" {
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
    };
    let days: Vec<HistoryDay> = (0..30u64)
        .rev()
        .map(|ago| {
            let day = ts(midnight - ago * 86_400)[..10].to_string();
            let mut d = HistoryDay { day: day.clone(), open: 6 + (ago as i64 % 4), urgent: 2, ..Default::default() };
            for e in events.iter().filter(|e| day_of(e) == day) {
                match e.kind.as_str() {
                    "triage" => d.triaged += 1,
                    _ if e.relevance != "relevant" => {}
                    "new" => {
                        d.new += 1;
                        if d.new_severity.is_empty() || rank(&e.severity) < rank(&d.new_severity) {
                            d.new_severity = e.severity.clone();
                        }
                    }
                    _ => d.resolved += 1,
                }
            }
            d
        })
        .collect();
    let mut ages: Vec<f64> = events.iter().filter(relevant).filter(|e| e.resolves()).map(|e| e.open_hours).collect();
    ages.sort_by(f64::total_cmp);
    let resolved_all_time = ages.len() as u32;
    // Le journal filtré
    let since = if q.day.is_empty() {
        match q.period.as_str() {
            "all" => String::new(),
            "1" => ts(midnight)[..10].to_string(),
            "30" => ts(midnight - 29 * 86_400)[..10].to_string(),
            _ => ts(midnight - 6 * 86_400)[..10].to_string(),
        }
    } else {
        q.day.clone()
    };
    let mut journal: Vec<HistoryEvent> = events
        .iter()
        .filter(|e| {
            let d = day_of(e);
            (if q.day.is_empty() { d >= since } else { d == since })
                && match q.kind.as_str() {
                    "resolved" => e.resolves(),
                    "new" => e.kind == "new",
                    "triage" => e.kind == "triage",
                    _ => true,
                }
                && (q.noise || e.kind == "triage" || e.relevance == "relevant")
                && (q.target.is_empty() || e.target_id == q.target)
        })
        .cloned()
        .collect();
    let off = (q.offset as usize).min(journal.len());
    journal.drain(..off);
    History {
        since: ts(midnight - 40 * 86_400),
        today: totals(0),
        week: totals(6),
        month: totals(29),
        open: 7,
        urgent: 2,
        median_fix_hours: ages.get(ages.len() / 2).copied().unwrap_or(0.0),
        opened_this_week: 4,
        resolved_all_time,
        more: false,
        days,
        events: journal,
        utc_offset_minutes: 0,
    }
}

fn demo_plan(summary: &Summary, vulns: &[Vuln]) -> Plan {
    use std::collections::{BTreeMap, BTreeSet};
    let open: Vec<&Finding> = vulns
        .iter()
        .flat_map(|v| v.findings.iter())
        .filter(|f| matches!(f.relevance.as_str(), "" | "relevant"))
        .filter(|f| !matches!(f.status.as_str(), "accepted" | "false_positive" | "postponed"))
        .collect();
    let mut by_target: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in &open {
        by_target.entry(f.target_id.as_str()).or_default().push(f);
    }
    let mut plan = Plan::default();
    let distinct = |fs: &[&Finding]| fs.iter().map(|f| f.vuln_id.as_str()).collect::<BTreeSet<_>>().len() as u32;
    plan.open = distinct(&open);
    let fixable: Vec<&Finding> = open.iter().copied().filter(|f| !f.fixed.is_empty()).collect();
    plan.fixable = distinct(&fixable);
    plan.waiting = plan.open - plan.fixable;
    plan.waiting_exploited =
        open.iter().filter(|f| f.fixed.is_empty() && f.kev).map(|f| f.vuln_id.as_str()).collect::<BTreeSet<_>>().len()
            as u32;
    for (tid, fs) in by_target {
        let fix: Vec<&Finding> = fs.iter().copied().filter(|f| !f.fixed.is_empty()).collect();
        if fix.is_empty() {
            continue;
        }
        let Some(t) = summary.targets.iter().find(|t| t.id == tid) else { continue };
        let name =
            t.coolify.as_ref().map(|c| c.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| t.name.clone());
        let project =
            t.coolify.as_ref().map(|c| c.project.clone()).filter(|p| !p.is_empty()).unwrap_or_else(|| t.node.clone());
        let (kind, title, steps, command) = if t.kind == "host" {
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
                ],
                String::new(),
            )
        };
        let mut vs: Vec<String> = fix.iter().map(|f| f.vuln_id.clone()).collect::<BTreeSet<_>>().into_iter().collect();
        vs.truncate(30);
        let fixes = vs.len() as u32;
        let before = distinct(&fs);
        let priority = fix.iter().map(|f| f.priority).max().unwrap_or(0);
        let urgent = fix.iter().any(|f| f.priority_level == "urgent" || f.kev);
        let exploited = fix.iter().filter(|f| f.kev).map(|f| f.vuln_id.as_str()).collect::<BTreeSet<_>>().len() as u32;
        plan.actions.push(Action {
            id: format!("{kind}|{tid}"),
            kind: kind.into(),
            title,
            project,
            targets: vec![ActionTarget { id: tid.into(), name, node: t.node.clone() }],
            vulns: vs,
            fixes,
            before,
            after: before - fixes,
            exploited,
            urgent,
            priority,
            priority_level: if priority >= 70 {
                "urgent"
            } else if priority >= 50 {
                "haute"
            } else {
                "moyenne"
            }
            .into(),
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
        });
    }
    plan.actions.sort_by(|a, b| b.urgent.cmp(&a.urgent).then(b.priority.cmp(&a.priority)).then(b.fixes.cmp(&a.fixes)));
    plan.urgent = plan.actions.iter().filter(|a| a.urgent).count() as u32;
    plan
}

fn sev_rank(s: &str) -> usize {
    SEVERITIES.iter().position(|x| *x == s).unwrap_or(SEVERITIES.len())
}

/// Jeu de données de démonstration : deux VPS d'un cluster Coolify. Les identifiants de
/// failles sont fictifs (préfixe DEMO) pour ne pas être confondus avec de vrais avis.
fn demo_data(instance: &str) -> (Summary, Vec<Vuln>) {
    let ago = |mins: u64| rfc3339(std::time::SystemTime::now() - Duration::from_secs(mins * 60));
    let coolify = |name: &str, project: &str, fqdn: &str, git: &str| {
        Some(Coolify {
            name: name.into(),
            kind: "application".into(),
            project: project.into(),
            fqdn: fqdn.into(),
            git: git.into(),
        })
    };
    let mut targets = vec![
        Target {
            id: "vps1:host".into(),
            node: "vps1".into(),
            kind: "host".into(),
            name: "vps1 (Debian 12)".into(),
            state: "running".into(),
            packages: 412,
            ..Default::default()
        },
        Target {
            id: "vps1:c:blog".into(),
            node: "vps1".into(),
            kind: "container".into(),
            name: "blog-x8k2".into(),
            image: "ghcr.io/lightinn/blog:2026.12.01".into(),
            state: "running".into(),
            public_ports: vec!["443".into()],
            packages: 286,
            coolify: coolify("Blog", "Perso", "https://blog.example.org", "github.com/example/blog@4f2c1a9"),
            ..Default::default()
        },
        Target {
            id: "vps1:c:api".into(),
            node: "vps1".into(),
            kind: "container".into(),
            name: "api-m31q".into(),
            image: "ghcr.io/lightinn/api:1.8.3".into(),
            state: "running".into(),
            public_ports: vec!["443".into()],
            packages: 530,
            coolify: coolify("API Notes", "Perso", "https://api.example.org", "github.com/example/notes-api@91be0d2"),
            ..Default::default()
        },
        Target {
            id: "vps1:c:pg".into(),
            node: "vps1".into(),
            kind: "container".into(),
            name: "postgres-a1".into(),
            image: "postgres:16.4".into(),
            state: "running".into(),
            packages: 138,
            coolify: coolify("Base Notes", "Perso", "", ""),
            ..Default::default()
        },
        Target {
            id: "vps2:host".into(),
            node: "vps2".into(),
            kind: "host".into(),
            name: "vps2 (Ubuntu 24.04)".into(),
            state: "running".into(),
            packages: 498,
            ..Default::default()
        },
        Target {
            id: "vps2:c:shop".into(),
            node: "vps2".into(),
            kind: "container".into(),
            name: "shop-p0w9".into(),
            image: "ghcr.io/lightinn/shop:3.2.0".into(),
            state: "running".into(),
            public_ports: vec!["443".into(), "8080".into()],
            packages: 712,
            coolify: coolify("Boutique", "Travail", "https://shop.example.com", "github.com/example/shop@c03e77f"),
            ..Default::default()
        },
        Target {
            id: "vps2:c:redis".into(),
            node: "vps2".into(),
            kind: "container".into(),
            name: "redis-k2".into(),
            image: "redis:7.2.4".into(),
            state: "running".into(),
            packages: 41,
            coolify: coolify("Cache Boutique", "Travail", "", ""),
            ..Default::default()
        },
    ];
    let f = |t: &Target, eco: &str, pkg: &str, ver: &str, fixed: &str| Finding {
        target_id: t.id.clone(),
        node: t.node.clone(),
        target_name: t.name.clone(),
        coolify_name: t.coolify.as_ref().map(|c| c.name.clone()).unwrap_or_default(),
        coolify_project: t.project().to_owned(),
        ecosystem: eco.into(),
        package: pkg.into(),
        version: ver.into(),
        fixed: fixed.into(),
        ..Default::default()
    };
    let v = |id: &str, sev: &str, score: f64, summary: &str, details: &str, mut fs: Vec<Finding>, days: u64| {
        for x in &mut fs {
            x.vuln_id = id.into();
            x.severity = sev.into();
            x.score = score;
            x.summary = summary.into();
            x.first_seen = ago(days * 1440 + 17);
        }
        Vuln {
            id: id.into(),
            summary: summary.into(),
            details: details.into(),
            severity: sev.into(),
            score,
            cves: vec![],
            published: ago(days * 1440 + 600),
            modified: ago(days * 1440),
            references: vec![format!("https://osv.dev/vulnerability/{id}")],
            findings: fs,
        }
    };
    let t = targets.clone();
    let vulns = vec![
        v(
            "DEMO-2026-0001",
            "CRITICAL",
            9.8,
            "Exécution de code à distance via un en-tête HTTP mal formé",
            "Données de démonstration. Un en-tête trop long provoque un débordement dans l'analyseur HTTP, exploitable sans authentification.\n\nCorrigé en 4.21.2.",
            vec![
                f(&t[5], "npm", "fastparse-http", "4.19.0", "4.21.2"),
                f(&t[2], "npm", "fastparse-http", "4.20.1", "4.21.2"),
            ],
            1,
        ),
        v(
            "DEMO-2026-0002",
            "HIGH",
            8.1,
            "Contournement d'authentification dans le middleware de session",
            "Données de démonstration. Une signature de cookie vide est acceptée.",
            vec![f(&t[2], "npm", "session-guard", "2.3.0", "2.3.4")],
            3,
        ),
        v(
            "DEMO-2026-0003",
            "HIGH",
            7.5,
            "Déni de service par expression régulière",
            "Données de démonstration.",
            vec![f(&t[1], "npm", "md-render", "11.0.2", ""), f(&t[5], "npm", "md-render", "11.0.2", "")],
            6,
        ),
        v(
            "DEMO-2026-0004",
            "MEDIUM",
            6.5,
            "Lecture hors limites dans la bibliothèque de compression",
            "Données de démonstration.",
            vec![
                f(&t[0], "Debian:12", "libzstd1", "1.5.4+dfsg2-5", "1.5.4+dfsg2-5+deb12u1"),
                f(&t[3], "Debian:12", "libzstd1", "1.5.4+dfsg2-5", "1.5.4+dfsg2-5+deb12u1"),
            ],
            9,
        ),
        v(
            "DEMO-2026-0005",
            "MEDIUM",
            5.9,
            "Fuite de mémoire lors de la renégociation TLS",
            "Données de démonstration.",
            vec![
                f(&t[4], "Ubuntu:24.04", "libssl3t64", "3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5"),
                f(&t[6], "Debian:12", "libssl3", "3.0.15-1~deb12u1", ""),
            ],
            12,
        ),
        v(
            "DEMO-2026-0006",
            "LOW",
            3.1,
            "Message d'erreur trop bavard",
            "Données de démonstration.",
            vec![f(&t[3], "Debian:12", "postgresql-16", "16.4-1", "16.6-1")],
            20,
        ),
        v(
            "DEMO-2026-0007",
            "UNKNOWN",
            0.0,
            "Avis sans score publié",
            "Données de démonstration.",
            vec![f(&t[6], "Debian:12", "redis-tools", "7.2.4", "")],
            2,
        ),
    ];
    // Priorité, comme le principal : CVSS × 4, +30 si KEV, jusqu'à +20 selon EPSS, +10 si exposé.
    let mut vulns = vulns;
    let targets_ref = targets.clone();
    for vu in &mut vulns {
        let (kev, epss) = match vu.id.as_str() {
            "DEMO-2026-0001" => (true, 0.62_f64),
            "DEMO-2026-0002" => (false, 0.31),
            "DEMO-2026-0004" => (false, 0.02),
            _ => (false, 0.0),
        };
        for fd in &mut vu.findings {
            let exposed = targets_ref.iter().any(|t| {
                t.id == fd.target_id
                    && (!t.public_ports.is_empty() || t.coolify.as_ref().is_some_and(|c| !c.fqdn.is_empty()))
            });
            let p = vu.score * 4.0
                + if kev { 30.0 } else { 0.0 }
                + (epss / 0.5).min(1.0) * 20.0
                + if exposed { 10.0 } else { 0.0 };
            fd.priority = (p.round() as u32).min(100);
            fd.priority_level = match fd.priority {
                70.. => "urgent",
                50.. => "haute",
                30.. => "moyenne",
                _ => "basse",
            }
            .into();
            fd.kev = kev;
            fd.stage = if fd.fixed.is_empty() { "exposed" } else { "available" }.into();
            // Du bruit, comme sur un vrai serveur : masqué par défaut, jamais supprimé
            fd.relevance = match vu.id.as_str() {
                "DEMO-2026-0006" => "unlikely",
                "DEMO-2026-0007" => "unused",
                _ => "relevant",
            }
            .into();
            fd.ransomware = false;
            fd.epss = epss;
            fd.exposed = exposed;
        }
    }
    // Suivi : quelques décisions prises dans le dashboard.
    for vu in &mut vulns {
        for fd in &mut vu.findings {
            fd.status = "open".into();
            fd.criticality = if fd.target_id == "vps2:c:shop" { "critique" } else { "normale" }.into();
            match (vu.id.as_str(), fd.target_id.as_str()) {
                ("DEMO-2026-0002", _) => {
                    fd.status = "in_progress".into();
                    fd.status_note = "Mise à jour prévue avec la 1.9.0".into();
                }
                ("DEMO-2026-0006", _) => {
                    fd.status = "false_positive".into();
                    fd.status_note = "Messages d'erreur désactivés en production".into();
                }
                ("DEMO-2026-0004", "vps1:host") => {
                    fd.status = "postponed".into();
                    fd.status_note = "Attente de la fenêtre de maintenance".into();
                    fd.postponed_until = rfc3339(std::time::SystemTime::now() + Duration::from_hours(168));
                }
                _ => {}
            }
        }
    }
    let is_dismissed = |f: &Finding| matches!(f.status.as_str(), "accepted" | "false_positive" | "postponed");
    let dismissed = vulns.iter().flat_map(|v| &v.findings).filter(|f| is_dismissed(f)).count() as u32;
    let urgent = vulns.iter().flat_map(|v| &v.findings).filter(|f| f.priority_level == "urgent").count() as u32;
    let exploited = vulns.iter().flat_map(|v| &v.findings).filter(|f| f.kev).count() as u32;
    let mut counts = Counts::default();
    for tg in &mut targets {
        for vu in &vulns {
            if let Some(fd) = vu.findings.iter().find(|fd| fd.target_id == tg.id && !is_dismissed(fd)) {
                for c in [&mut tg.counts, &mut counts] {
                    match vu.severity.as_str() {
                        "CRITICAL" => c.critical += 1,
                        "HIGH" => c.high += 1,
                        "MEDIUM" => c.medium += 1,
                        "LOW" => c.low += 1,
                        _ => c.unknown += 1,
                    }
                    if !fd.fixed.is_empty() {
                        c.fixable += 1;
                    }
                }
            }
        }
    }
    let nodes = vec![
        Node {
            name: "vps1".into(),
            role: "primary".into(),
            last_seen: ago(4),
            version: "0.1.0".into(),
            targets: 4,
            ..Default::default()
        },
        Node {
            name: "vps2".into(),
            role: "secondary".into(),
            last_seen: ago(38),
            version: "0.1.0".into(),
            targets: 3,
            ..Default::default()
        },
    ];
    let summary = Summary {
        instance: instance.into(),
        generated_at: String::new(),
        counts,
        last_scan: Some(LastScan {
            kind: "match".into(),
            status: "ok".into(),
            finished_at: ago(12),
            message: String::new(),
        }),
        nodes,
        targets,
        urgent,
        exploited,
        dismissed,
        noise: vulns.iter().flat_map(|v| v.findings.iter()).filter(|f| f.relevance != "relevant").count() as u32,
        urgent_relevant: vulns
            .iter()
            .flat_map(|v| v.findings.iter())
            .filter(|f| f.relevance == "relevant" && f.priority_level == "urgent")
            .count() as u32,
    };
    (summary, vulns)
}

/// Deux machines : une hôte validée avec deux signaux, une instance dont la référence attend la relecture.
fn demo_intrusion() -> IntrusionReport {
    let now = std::time::SystemTime::now();
    let ago = |h: u64| rfc3339(now - Duration::from_secs(h * 3600));
    let run = |h: u64, ok: bool, message: &str| IntrusionRun {
        at: ago(h),
        duration_ms: 41_200,
        ok,
        incomplete: false,
        files: 18_432,
        bytes: 96 << 20,
        cpu_ms: 3_900,
        message: message.to_owned(),
    };
    let sig = |id: i64, node: &str, check: &str, change: &str, sev: &str, title: &str, detail: &str| IntrusionSignal {
        id,
        node: node.to_owned(),
        check: check.to_owned(),
        key: format!("demo-{id}"),
        change: change.to_owned(),
        severity: sev.to_owned(),
        title: title.to_owned(),
        detail: detail.to_owned(),
        status: "open".into(),
        first_seen: ago(30),
        last_seen: ago(2),
        ..Default::default()
    };
    IntrusionReport {
        nodes: vec![
            IntrusionNode {
                node: "hote-incus".into(),
                last_run: Some(run(3, true, "")),
                baseline: true,
                validated: true,
                ..Default::default()
            },
            IntrusionNode {
                node: "k3s-dev".into(),
                last_run: Some(run(5, true, "")),
                baseline: true,
                validated: false,
                pending: 2,
                unreadable: [("journal-ssh".to_owned(), "journal absent".to_owned())].into(),
                pending_entries: vec![
                    IntrusionEntry {
                        check: "cles-ssh".into(),
                        key: "deploy@ed25519:SHA256:demo".into(),
                        title: "Clé SSH de deploy".into(),
                        path: "/home/deploy/.ssh/authorized_keys".into(),
                    },
                    IntrusionEntry {
                        check: "taches".into(),
                        key: "cron:/etc/cron.d/backup".into(),
                        title: "Tâche planifiée backup".into(),
                        path: "/etc/cron.d/backup".into(),
                    },
                ],
                pending_digest: "demo-digest".into(),
                ..Default::default()
            },
        ],
        signals: vec![
            sig(
                1,
                "hote-incus",
                "comptes",
                "rule",
                "critique",
                "Second compte d'UID 0",
                "Le compte « support » a l'UID 0 dans /etc/passwd.",
            ),
            sig(
                2,
                "hote-incus",
                "cles-ssh",
                "added",
                "haute",
                "Nouvelle clé SSH pour root",
                "SHA256:demoDEMOdemo ajoutée à /root/.ssh/authorized_keys.",
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{ApiCode, Error};
    use crate::model::FindingFilter;
    use crate::{Client, Connection, PairingLink};

    fn pair(srv: &MockServer) -> crate::Profile {
        Client::pair(&srv.pairing_link(), "poste de test", "2026-12-15T00:00:00Z").unwrap()
    }

    #[test]
    fn rfc3339_known_dates() {
        assert_eq!(rfc3339(std::time::UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(std::time::UNIX_EPOCH + Duration::from_secs(1_797_313_641)), "2026-12-15T05:47:21Z");
    }

    #[test]
    fn full_flow() {
        let srv = MockServer::start("test").unwrap();
        let p = pair(&srv);
        assert_eq!(p.status, DeviceStatus::Pending);
        assert!(p.recipient.starts_with("age1pq1"));
        assert_eq!(srv.device_name(&p.device_id).as_deref(), Some("poste de test"));

        // En attente : pas de session.
        let e = Connection::open(&p).err().unwrap();
        assert_eq!(e.api_code(), Some(&ApiCode::Pending));
        let client = Client::new(&p.url, &p.pin).unwrap();
        assert_eq!(client.status(&p.device_id).unwrap(), DeviceStatus::Pending);

        srv.approve(&p.device_id);
        assert_eq!(client.status(&p.device_id).unwrap(), DeviceStatus::Approved);
        let mut c = Connection::open(&p).unwrap();
        let s = c.summary().unwrap();
        assert_eq!(s.instance, "test");
        assert_eq!(s.nodes.len(), 2);
        assert!(s.counts.critical >= 1);

        let everything = FindingFilter { relevance: "all".into(), ..Default::default() };
        let all = c.findings(&everything).unwrap();
        assert_eq!(all[0].severity, "CRITICAL");
        assert!(all.windows(2).all(|w| w[0].priority >= w[1].priority));
        assert_eq!(all[0].priority_level, "urgent");
        assert!(s.urgent >= 1 && s.exploited >= 1);
        let kev = c.findings(&FindingFilter { kev_only: true, ..Default::default() }).unwrap();
        assert!(!kev.is_empty() && kev.iter().all(|f| f.kev));
        let dis = c.findings(&FindingFilter { dismissed: true, ..everything.clone() }).unwrap();
        assert_eq!(dis.len() as u32, s.dismissed);
        assert!(dis.iter().all(|f| f.status == "false_positive" || f.status == "postponed"));
        assert!(all.iter().all(|f| f.status == "open" || f.status == "in_progress"));
        assert_eq!(all.len() as u32, s.counts.total());
        // Par défaut, le bruit est masqué ; il reste consultable
        let relevant = c.findings(&FindingFilter::default()).unwrap();
        let noise = c.findings(&FindingFilter { relevance: "noise".into(), ..Default::default() }).unwrap();
        assert!(!noise.is_empty() && noise.iter().all(|f| f.relevance != "relevant"));
        assert_eq!(relevant.len() + noise.len(), all.len());
        // Le plan : des gestes, urgents d'abord, qui corrigent les failles à correctif publié
        let plan = c.actions().unwrap();
        assert!(!plan.actions.is_empty() && plan.actions[0].urgent);
        assert!(plan.fixable > 0 && plan.waiting > 0 && plan.fixable + plan.waiting == plan.open);
        assert!(plan.actions.iter().all(|a| a.fixes > 0 && a.after + a.fixes == a.before && !a.targets.is_empty()));
        let high = c.findings(&FindingFilter { priority: "haute".into(), ..Default::default() }).unwrap();
        assert!(high.iter().all(|f| priority_rank(&f.priority_level) <= 1));
        let crit = c.findings(&FindingFilter { severity: "CRITICAL".into(), ..Default::default() }).unwrap();
        assert!(crit.iter().all(|f| f.severity == "CRITICAL"));
        let q = c.findings(&FindingFilter { query: "session-guard".into(), ..Default::default() }).unwrap();
        assert_eq!(q.len(), 1);
        let fixable = c.findings(&FindingFilter { fixable_only: true, ..Default::default() }).unwrap();
        assert!(fixable.iter().all(|f| !f.fixed.is_empty()));

        let v = c.vuln("DEMO-2026-0001").unwrap();
        assert_eq!(v.findings.len(), 2);
        assert_eq!(c.vuln("inconnue").err().unwrap().api_code(), Some(&ApiCode::NotFound));

        // Jeton expiré : nouveau défi automatique.
        srv.expire_sessions();
        assert!(c.summary().is_ok());
        let reqs = srv.requests();
        assert_eq!(
            reqs.iter().filter(|r| *r == "POST /api/v1/session/challenge").count(),
            3,
            "attente + ouverture + renouvellement"
        );

        c.logout().unwrap();
        // Après déconnexion, le prochain appel rouvre une session.
        assert!(c.summary().is_ok());

        // Révocation par le dashboard : plus de session possible.
        srv.revoke(&p.device_id);
        let e = c.summary().err().unwrap();
        assert_eq!(e.api_code(), Some(&ApiCode::Revoked));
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
        let link = srv.pairing_link();
        Client::pair(&link, "a", "").unwrap();
        let e = Client::pair(&link, "b", "").err().unwrap();
        assert_eq!(e.api_code(), Some(&ApiCode::InvalidCode));
    }

    #[test]
    fn wrong_pin_is_refused() {
        let srv = MockServer::start("test").unwrap();
        let mut link = srv.pairing_link();
        link.pin = "ab".repeat(32);
        match Client::pair(&link, "a", "") {
            Err(Error::Transport(m)) => assert!(m.contains("empreinte"), "{m}"),
            other => panic!("attendu : refus TLS, obtenu {other:?}"),
        }
        // Rien n'a atteint le serveur au-delà de la poignée de main.
        assert!(srv.requests().is_empty());
    }

    #[test]
    fn tampered_verification_is_detected() {
        let srv = MockServer::start("test").unwrap();
        srv.set_tamper_verification(true);
        match Client::pair(&srv.pairing_link(), "a", "") {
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
        forged["device_id"] = a.device_id.clone().into();
        let forged: crate::Profile = serde_json::from_value(forged).unwrap();
        match Connection::open(&forged) {
            Err(Error::Challenge(_)) => {}
            other => panic!("attendu : défi indéchiffrable, obtenu {:?}", other.err()),
        }
    }

    #[test]
    fn link_round_trips_through_text() {
        let srv = MockServer::start("démo").unwrap();
        let l = srv.pairing_link();
        assert_eq!(PairingLink::parse(&l.to_link()).unwrap(), l);
    }
}
