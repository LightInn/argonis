//! Les routes du faux serveur, une fonction chacune.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use url::Url;

use super::{Challenge, Device, MockServer, State, demo, random_bytes, random_token};
use crate::model::{
    ActionDecision, ChallengeRequest, ChallengeResponse, DeviceStatus, Finding, Findings, HistoryQuery, IntrusionNode,
    PairRequest, PairResponse, SEVERITIES, SessionRequest, SessionResponse, StatusResponse, priority_rank, rfc3339,
};
use crate::pairing::verification_code;

/// Statut HTTP et corps JSON.
type Reply = (u16, Value);

fn err(status: u16, code: &str, msg: &str) -> Reply {
    (status, json!({"error": msg, "code": code}))
}

fn bad_request() -> Reply {
    err(400, "invalid_request", "requête invalide")
}

fn unauthorized() -> Reply {
    err(401, "unauthorized", "session absente ou expirée")
}

fn internal() -> Reply {
    err(500, "internal", "aléa du système indisponible")
}

/// Ce que les routes lisent de la requête.
struct Ctx<'a> {
    method: &'a str,
    segs: &'a [&'a str],
    bearer: Option<&'a str>,
    query: HashMap<String, String>,
    body: &'a [u8],
    now: Instant,
}

impl Ctx<'_> {
    /// Un paramètre de l'URL, ou "".
    fn param(&self, k: &str) -> &str {
        self.query.get(k).map_or("", String::as_str)
    }

    fn json<T: DeserializeOwned>(&self) -> Option<T> {
        serde_json::from_slice(self.body).ok()
    }
}

/// Un champ texte d'un corps JSON, sans les espaces autour, ou "".
fn text(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").trim().to_owned()
}

impl MockServer {
    pub(super) fn handle(&self, method: &str, target: &str, bearer: Option<&str>, body: &[u8]) -> Reply {
        let Ok(url) = Url::parse("https://x").and_then(|b| b.join(target)) else {
            return bad_request();
        };
        let segs: Vec<String> = url.path_segments().map(|s| s.map(percent_decode).collect()).unwrap_or_default();
        let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let ctx = Ctx {
            method,
            segs: &segs,
            bearer,
            query: url.query_pairs().into_owned().collect(),
            body,
            now: Instant::now(),
        };
        route(&mut self.state(), &format!("{method} {}", url.path()), &ctx)
    }
}

/// Note la requête, puis la sert : routes publiques d'abord, les autres avec une session.
fn route(st: &mut State, line: &str, ctx: &Ctx<'_>) -> Reply {
    st.requests.push(line.to_owned());
    if let Some(reply) = public_route(st, ctx) {
        return reply;
    }
    let session = ctx.bearer.and_then(|t| st.sessions.get(t)).filter(|(_, exp)| *exp > ctx.now);
    let Some(device) = session.map(|(dev, _)| dev.clone()) else {
        return unauthorized();
    };
    let folder = st.folders.get(&device).or(st.folder_all.as_ref()).cloned();
    match folder {
        Some(f) => folder_route(st, &device, &f, ctx),
        None => authed_route(st, &device, ctx),
    }
}

/// Un appareil limité à un dossier (v0.19) : la synthèse, les constats, les fiches, la
/// remédiation et le plan, rien d'autre (403 `forbidden`) ; la synthèse tait la flotte.
fn folder_route(st: &mut State, device: &str, folder: &str, ctx: &Ctx<'_>) -> Reply {
    match (ctx.method, ctx.segs) {
        ("GET", ["api", "v1", "summary"]) => {
            let (status, mut v) = summary(st);
            if let Some(o) = v.as_object_mut() {
                o.insert("folder".into(), json!(folder));
                o.insert("nodes".into(), json!([]));
                o.remove("last_scan");
            }
            (status, v)
        }
        ("GET", ["api", "v1", "findings" | "remediation" | "actions"] | ["api", "v1", "vulns", _])
        | ("DELETE", ["api", "v1", "pair", _]) => authed_route(st, device, ctx),
        _ => err(
            403,
            "forbidden",
            &format!("appareil limité au dossier {folder} : route de toute la flotte, ou écriture"),
        ),
    }
}

/// Appairage et ouverture de session : sans jeton.
fn public_route(st: &mut State, ctx: &Ctx<'_>) -> Option<Reply> {
    Some(match (ctx.method, ctx.segs) {
        ("POST", ["api", "v1", "pair"]) => pair(st, ctx),
        ("GET", ["api", "v1", "pair", id]) => pair_status(st, id),
        ("POST", ["api", "v1", "session", "challenge"]) => challenge(st, ctx),
        ("POST", ["api", "v1", "session"]) => open_session(st, ctx),
        ("DELETE", ["api", "v1", "session"]) => {
            if let Some(t) = ctx.bearer {
                st.sessions.remove(t);
            }
            (200, json!({}))
        }
        _ => return None,
    })
}

/// Les routes qui demandent une session ouverte par `device`.
fn authed_route(st: &mut State, device: &str, ctx: &Ctx<'_>) -> Reply {
    match (ctx.method, ctx.segs) {
        ("DELETE", ["api", "v1", "pair", id]) => forget(st, device, id),
        ("GET", ["api", "v1", "summary"]) => summary(st),
        ("GET", ["api", "v1", "findings"]) => findings(st, ctx),
        ("GET", ["api", "v1", "vulns", id]) => st
            .vulns
            .iter()
            .find(|v| v.id == *id)
            .map_or_else(|| err(404, "not_found", "faille inconnue"), |v| (200, json!(v))),
        ("GET", ["api", "v1", "remediation"]) => remediation(st, ctx),
        ("GET", ["api", "v1", "announcements"]) => announcements(),
        ("GET", ["api", "v1", "actions"]) => (200, json!(demo::plan(&st.summary, &st.vulns, &st.extra))),
        ("GET", ["api", "v1", "actions", "open-pr"]) => open_pr_status(ctx),
        ("POST", ["api", "v1", "actions", "open-pr"]) => open_pr(st, ctx),
        ("POST", ["api", "v1", "actions", "decision"]) => action_decision(st, ctx),
        ("GET", ["api", "v1", "history"]) => history(ctx),
        ("POST", ["api", "v1", "triage"]) => triage(st, ctx),
        ("PATCH", ["api", "v1", "settings"]) => settings(ctx),
        // Le test du connecteur et la liste des dépôts du jeton sont deux demandes au collecteur
        ("POST", ["api", "v1", "settings", "test-connector" | "repo-catalog"]) => (202, json!({"requested": true})),
        ("GET", ["api", "v1", "intrusion"]) => intrusion(st, ctx),
        ("POST", ["api", "v1", "intrusion", "validate"]) => intrusion_validate(st, ctx),
        ("POST", ["api", "v1", "intrusion", "triage"]) => intrusion_triage(st, ctx),
        _ => err(404, "not_found", "route inconnue"),
    }
}

fn pair(st: &mut State, ctx: &Ctx<'_>) -> Reply {
    let Some(req) = ctx.json::<PairRequest>() else {
        return bad_request();
    };
    match st.codes.remove(&req.code) {
        Some(exp) if exp > ctx.now => {}
        Some(_) => return err(403, "invalid_code", "code d'appairage expiré"),
        None => return err(403, "invalid_code", "code d'appairage inconnu ou déjà utilisé"),
    }
    if req.recipient.parse::<age::pq::Recipient>().is_err() {
        return err(400, "invalid_request", "clé publique age invalide");
    }
    let Ok(id) = random_token() else {
        return internal();
    };
    let verification =
        if st.tamper_verification { "000000".into() } else { verification_code(&req.code, &req.recipient) };
    let status = if st.auto_approve { DeviceStatus::Approved } else { DeviceStatus::Pending };
    st.devices.insert(id.clone(), Device { name: req.device_name, recipient: req.recipient, status });
    (200, json!(PairResponse { device_id: id, verification, status }))
}

fn pair_status(st: &State, id: &str) -> Reply {
    st.devices.get(id).map_or_else(
        || err(404, "not_found", "appareil inconnu"),
        |d| (200, json!(StatusResponse { status: d.status })),
    )
}

/// « Oublier ce serveur » : seul l'appareil lui-même peut se révoquer.
fn forget(st: &mut State, device: &str, id: &str) -> Reply {
    if device != id {
        return unauthorized();
    }
    if let Some(d) = st.devices.get_mut(id) {
        d.status = DeviceStatus::Revoked;
    }
    st.sessions.retain(|_, (dev, _)| dev != id);
    (200, json!({}))
}

fn challenge(st: &mut State, ctx: &Ctx<'_>) -> Reply {
    let Some(req) = ctx.json::<ChallengeRequest>() else {
        return bad_request();
    };
    let Some(d) = st.devices.get(&req.device_id) else {
        return err(404, "not_found", "appareil inconnu");
    };
    match d.status {
        DeviceStatus::Approved => {}
        DeviceStatus::Pending => return err(403, "pending", "appareil en attente de confirmation dans le dashboard"),
        DeviceStatus::Rejected => return err(403, "rejected", "appareil refusé"),
        DeviceStatus::Revoked => return err(403, "revoked", "appareil révoqué"),
    }
    let Ok(recipient) = d.recipient.parse::<age::pq::Recipient>() else {
        return internal();
    };
    let (Ok(clear), Ok(cid)) = (random_bytes::<32>(), random_token()) else {
        return internal();
    };
    let Ok(ct) = age::encrypt(&recipient, &clear) else {
        return internal();
    };
    let expires = ctx.now + Duration::from_mins(2);
    st.challenges.insert(cid.clone(), Challenge { device_id: req.device_id, clear, expires });
    (200, json!(ChallengeResponse { challenge_id: cid, ciphertext: B64.encode(ct) }))
}

fn open_session(st: &mut State, ctx: &Ctx<'_>) -> Reply {
    let Some(req) = ctx.json::<SessionRequest>() else {
        return bad_request();
    };
    let Some(ch) = st.challenges.remove(&req.challenge_id) else {
        return err(401, "expired", "défi inconnu ou déjà utilisé");
    };
    if ch.expires < ctx.now {
        return err(401, "expired", "défi expiré");
    }
    if ch.device_id != req.device_id || B64.decode(&req.response).ok().as_deref() != Some(&ch.clear[..]) {
        return err(401, "expired", "réponse au défi incorrecte");
    }
    let Ok(token) = random_token() else {
        return internal();
    };
    st.sessions.insert(token.clone(), (ch.device_id, ctx.now + Duration::from_mins(15)));
    let exp = std::time::SystemTime::now() + Duration::from_mins(15);
    (200, json!(SessionResponse { token, expires_at: rfc3339(exp) }))
}

fn summary(st: &State) -> Reply {
    let mut s = st.summary.clone();
    s.generated_at = rfc3339(std::time::SystemTime::now());
    (200, json!(s))
}

fn findings(st: &State, ctx: &Ctx<'_>) -> Reply {
    let mut out: Vec<Finding> =
        st.vulns.iter().flat_map(|v| v.findings.iter()).filter(|f| finding_matches(f, ctx)).cloned().collect();
    out.sort_by(|a, b| b.priority.cmp(&a.priority).then(sev_rank(&a.severity).cmp(&sev_rank(&b.severity))));
    page(&mut out, ctx.param("offset"), ctx.param("limit"));
    (200, json!(Findings { findings: out }))
}

/// La page demandée : `offset` éléments sautés, puis `limit` gardés
fn page<T>(out: &mut Vec<T>, offset: &str, limit: &str) {
    let skip = offset.parse::<usize>().unwrap_or(0).min(out.len());
    out.drain(..skip);
    if let Ok(n) = limit.parse::<usize>() {
        out.truncate(n);
    }
}

fn sev_rank(s: &str) -> usize {
    SEVERITIES.iter().position(|x| *x == s).unwrap_or(SEVERITIES.len())
}

/// Les filtres de `GET /api/v1/findings`, comme le serveur les applique.
fn finding_matches(f: &Finding, ctx: &Ctx<'_>) -> bool {
    let (target, sev, priority) = (ctx.param("target"), ctx.param("severity"), ctx.param("priority"));
    let dismissed = matches!(f.status.as_str(), "accepted" | "false_positive" | "postponed");
    (target.is_empty() || f.target_id == target)
        && (sev.is_empty() || f.severity == sev)
        && (ctx.param("fixable") != "1" || !f.fixed.is_empty())
        && (ctx.param("kev") != "1" || f.kev)
        && (ctx.param("dismissed") == "1") == dismissed
        && relevance_matches(&f.relevance, ctx.param("relevance"))
        && (priority.is_empty() || priority_rank(&f.priority_level) <= priority_rank(priority))
        && text_matches(f, &ctx.param("q").to_lowercase())
}

fn relevance_matches(relevance: &str, wanted: &str) -> bool {
    match wanted {
        "" | "all" => true,
        "noise" => matches!(relevance, "unlikely" | "unused"),
        "relevant" => matches!(relevance, "" | "relevant"),
        r => relevance == r,
    }
}

/// Recherche libre (déjà en minuscules) dans l'identifiant, le paquet, le résumé et les CVE.
fn text_matches(f: &Finding, text: &str) -> bool {
    text.is_empty()
        || [&f.vuln_id, &f.package, &f.summary].into_iter().chain(&f.cves).any(|s| s.to_lowercase().contains(text))
}

fn settings(ctx: &Ctx<'_>) -> Reply {
    let Some(req) = ctx.json::<Value>() else {
        return bad_request();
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

fn open_pr(st: &State, ctx: &Ctx<'_>) -> Reply {
    let Some(req) = ctx.json::<Value>() else {
        return bad_request();
    };
    let (action, repo, file) = (text(&req, "action"), text(&req, "repo"), text(&req, "file"));
    if action.is_empty() || repo.is_empty() || file.is_empty() {
        return err(400, "invalid_request", "action, repo et file sont requis");
    }
    if !demo::plan(&st.summary, &st.vulns, &st.extra).actions.iter().any(|a| a.id == action) {
        return err(404, "not_found", "action ou déclaration introuvable : le plan a changé, rechargez la page");
    }
    (202, json!({"requested": true, "status": "pending", "repo": repo, "file": file, "name": "demo/image"}))
}

fn open_pr_status(ctx: &Ctx<'_>) -> Reply {
    if ctx.param("repo").is_empty() {
        return err(404, "not_found", "aucune demande pour cette ligne");
    }
    (200, json!({"state": "ok", "url": "https://github.com/demo/infra/pull/1", "number": 1}))
}

fn triage(st: &mut State, ctx: &Ctx<'_>) -> Reply {
    let Some(req) = ctx.json::<Value>() else {
        return bad_request();
    };
    let (target, vuln, status, note) =
        (text(&req, "target_id"), text(&req, "vuln_id"), text(&req, "status"), text(&req, "note"));
    if !["open", "in_progress", "postponed", "accepted", "false_positive"].contains(&status.as_str()) {
        return err(400, "invalid_request", "statut inconnu");
    }
    if matches!(status.as_str(), "accepted" | "false_positive") && note.is_empty() {
        return err(400, "invalid_request", "une justification est demandée");
    }
    if status == "postponed" && text(&req, "until").is_empty() {
        return err(400, "invalid_request", "date de report requise");
    }
    let mut found = false;
    for f in st.vulns.iter_mut().flat_map(|v| v.findings.iter_mut()) {
        if f.target_id == target && f.vuln_id == vuln {
            f.status.clone_from(&status);
            found = true;
        }
    }
    if !found {
        return err(404, "not_found", "constat inconnu");
    }
    (200, json!({"target_id": target, "vuln_id": vuln, "status": status, "note": note}))
}

/// Une décision sur un geste entier : mêmes règles que le serveur (pas de faux positif pour un
/// geste) ; gardée, le plan suivant la montre.
fn action_decision(st: &mut State, ctx: &Ctx<'_>) -> Reply {
    let Some(req) = ctx.json::<Value>() else {
        return bad_request();
    };
    let (id, status, note) = (text(&req, "action_id"), text(&req, "status"), text(&req, "note"));
    if !["open", "in_progress", "postponed", "accepted"].contains(&status.as_str()) {
        return err(400, "invalid_request", "statut inconnu (open, in_progress, postponed, accepted)");
    }
    if status == "accepted" && note.is_empty() {
        return err(400, "invalid_request", "une justification est demandée");
    }
    if status == "postponed" && text(&req, "until").is_empty() {
        return err(400, "invalid_request", "date de report requise");
    }
    let plan = json!(demo::plan(&st.summary, &st.vulns, &st.extra));
    let found = plan
        .get("actions")
        .and_then(Value::as_array)
        .and_then(|a| a.iter().find(|a| a.get("id").and_then(Value::as_str) == Some(id.as_str())));
    let Some(a) = found else {
        return err(404, "not_found", "geste inconnu ou déjà fait");
    };
    let title = a.get("title").cloned().unwrap_or(Value::Null);
    let decision = (status != "open").then(|| ActionDecision {
        status_label: demo::status_label(&status).into(),
        status: status.clone(),
        note,
        until: text(&req, "until"),
        decided_at: rfc3339(std::time::SystemTime::now()),
        ..Default::default()
    });
    match &decision {
        Some(d) => st.extra.decisions.insert(id.clone(), d.clone()),
        None => st.extra.decisions.remove(&id),
    };
    (200, json!({"action_id": id, "title": title, "status": status, "decision": decision}))
}

fn remediation(st: &State, ctx: &Ctx<'_>) -> Reply {
    let found = st
        .vulns
        .iter()
        .flat_map(|v| v.findings.iter())
        .find(|f| f.target_id == ctx.param("target") && f.vuln_id == ctx.param("vuln"));
    let Some(f) = found else {
        return err(404, "not_found", "constat inconnu");
    };
    let fix = !f.fixed.is_empty();
    let update = format!("{} → {}", f.version, f.fixed);
    (
        200,
        json!({"finding": f, "stage": if fix { "available" } else { "exposed" },
        "remedies": [
            {"kind": "update", "label": "Mettre à jour", "detail": update, "possible": fix, "recommended": fix, "status": "in_progress"},
            {"kind": "reduce", "label": "Réduire l'exposition", "detail": "Retirer le port public", "possible": true, "recommended": !fix, "status": "in_progress"},
            {"kind": "postpone", "label": "Reporter", "detail": "", "possible": true, "recommended": false, "status": "postponed"},
        ]}),
    )
}

fn announcements() -> Reply {
    let now = rfc3339(std::time::SystemTime::now());
    (
        200,
        json!({"announcements": [
            {"title": "Démo : nouvelle version d'OpenSSL annoncée", "link": "https://example.org/openssl", "summary": "Correctif de sécurité prévu.", "feed": "demo", "published": now, "seen_at": now, "matches": ["openssl"]}
        ]}),
    )
}

fn history(ctx: &Ctx<'_>) -> Reply {
    let hq = HistoryQuery {
        kind: ctx.param("kind").to_owned(),
        period: ctx.param("period").to_owned(),
        day: ctx.param("day").to_owned(),
        noise: ctx.param("noise") == "1",
        target: ctx.param("target").to_owned(),
        offset: ctx.param("offset").parse().unwrap_or(0),
        limit: ctx.param("limit").parse().unwrap_or(0),
    };
    if !["", "resolved", "new", "triage"].contains(&hq.kind.as_str()) {
        return err(400, "invalid_request", "genre inconnu (resolved, new, triage)");
    }
    (200, json!(demo::history(&hq)))
}

fn intrusion(st: &State, ctx: &Ctx<'_>) -> Reply {
    let closed = ctx.param("closed") == "1";
    let node = ctx.param("node");
    let mut out = st.intrusion.clone();
    out.nodes.retain(|n| node.is_empty() || n.node == node);
    out.signals.retain(|g| (node.is_empty() || g.node == node) && (closed || !g.closed));
    (200, json!(out))
}

fn intrusion_validate(st: &mut State, ctx: &Ctx<'_>) -> Reply {
    let Some(req) = ctx.json::<Value>() else {
        return bad_request();
    };
    let (node, digest) = (text(&req, "node"), text(&req, "digest"));
    if digest.is_empty() {
        return err(400, "invalid_request", "digest est requis : c'est le pending_digest de la liste relue");
    }
    let Some(n) = st.intrusion.nodes.iter_mut().find(|n| n.node == node) else {
        return err(404, "not_found", "machine inconnue");
    };
    let list = |k: &str| -> BTreeSet<String> {
        req.get(k)
            .and_then(Value::as_array)
            .map(|k| k.iter().filter_map(Value::as_str).map(str::to_owned).collect())
            .unwrap_or_default()
    };
    let (only, except) = if st.before_selection { Default::default() } else { (list("only"), list("except")) };
    let keys = list("keys");
    let keys: BTreeSet<&str> = keys.iter().map(String::as_str).collect();
    if !only.is_empty() || !except.is_empty() {
        if !keys.is_empty() || (!only.is_empty() && !except.is_empty()) {
            return err(400, "invalid_request", "keys (un lot), only et except s'excluent");
        }
        return validate_selection(n, &node, &digest, &only, &except);
    }
    if !keys.is_empty() {
        // Un lot se valide entier et tel qu'il a été vu
        let Some(i) = n
            .pending_lots
            .iter()
            .position(|l| l.digest == digest && l.keys.iter().map(String::as_str).collect::<BTreeSet<_>>() == keys)
        else {
            return err(409, "stale", "le lot a changé depuis votre relecture");
        };
        n.pending_lots.remove(i);
        n.pending_entries.retain(|e| !keys.contains(e.key.as_str()));
        n.monitored = true;
        n.validated = n.pending_entries.is_empty();
        n.pending = u32::try_from(n.pending_entries.len()).unwrap_or(u32::MAX);
        n.pending_expected = u32::try_from(n.pending_entries.iter().filter(|e| e.expected).count()).unwrap_or(u32::MAX);
        n.pending_review = n.pending - n.pending_expected;
        n.pending_digest = if n.validated { String::new() } else { format!("demo-digest-{}", n.pending) };
        return (200, json!({"node": node, "validated": n.validated}));
    }
    if n.pending_digest != digest {
        return err(409, "stale", "la référence a changé depuis votre relecture");
    }
    n.validated = true;
    n.monitored = true;
    n.pending = 0;
    n.pending_review = 0;
    n.pending_expected = 0;
    n.pending_entries.clear();
    n.pending_lots.clear();
    n.pending_digest.clear();
    (200, json!({"node": node, "validated": true}))
}

/// Une sélection dans la liste relue (v0.20) : `only`, exactement ces éléments ; `except`, tous
/// sauf ceux-là. Le reste attend, ses lots perdent ce qui a été validé.
fn validate_selection(
    n: &mut IntrusionNode,
    node: &str,
    digest: &str,
    only: &BTreeSet<String>,
    except: &BTreeSet<String>,
) -> Reply {
    if n.pending_digest != digest {
        return err(409, "stale", "la référence a changé depuis votre relecture");
    }
    let known: BTreeSet<&str> = n.pending_entries.iter().map(|e| e.key.as_str()).collect();
    if let Some(k) = only.iter().chain(except).find(|k| !known.contains(k.as_str())) {
        return err(400, "invalid_request", &format!("élément absent de la liste relue : {k}"));
    }
    let chosen: BTreeSet<String> = known
        .iter()
        .filter(|k| if only.is_empty() { !except.contains(**k) } else { only.contains(**k) })
        .map(|k| (*k).to_owned())
        .collect();
    if chosen.is_empty() {
        return err(400, "invalid_request", "la sélection ne laisse rien à valider");
    }
    n.pending_entries.retain(|e| !chosen.contains(&e.key));
    for l in &mut n.pending_lots {
        l.keys.retain(|k| !chosen.contains(k));
        l.count = u32::try_from(l.keys.len()).unwrap_or(u32::MAX);
        l.digest = format!("demo-lot-{}-{}", l.id, l.count);
    }
    n.pending_lots.retain(|l| !l.keys.is_empty());
    n.monitored = true;
    n.validated = n.pending_entries.is_empty();
    n.pending = u32::try_from(n.pending_entries.len()).unwrap_or(u32::MAX);
    n.pending_expected = u32::try_from(n.pending_entries.iter().filter(|e| e.expected).count()).unwrap_or(u32::MAX);
    n.pending_review = n.pending - n.pending_expected;
    n.pending_digest = if n.validated { String::new() } else { format!("demo-digest-{}", n.pending) };
    (200, json!({"node": node, "validated": n.validated, "pending": n.pending}))
}

fn intrusion_triage(st: &mut State, ctx: &Ctx<'_>) -> Reply {
    let Some(req) = ctx.json::<Value>() else {
        return bad_request();
    };
    let id = req.get("id").and_then(Value::as_i64).unwrap_or(0);
    let (status, note) = (text(&req, "status"), text(&req, "note"));
    if !["open", "in_progress", "accepted", "false_positive"].contains(&status.as_str()) {
        return err(400, "invalid_request", "statut inconnu");
    }
    let Some(g) = st.intrusion.signals.iter_mut().find(|g| g.id == id) else {
        return err(400, "invalid_request", "signal inconnu");
    };
    g.status.clone_from(&status);
    g.status_note.clone_from(&note);
    g.closed = matches!(status.as_str(), "accepted" | "false_positive");
    (200, json!({"id": id, "status": status, "status_note": note}))
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={}", s.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}
