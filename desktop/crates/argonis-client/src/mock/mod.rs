//! Faux principal Argonis, conforme au contrat de `docs/api.md`.
//!
//! Il sert aux tests de bout en bout du client et au mode démonstration de l'application
//! (`argonis-desktop --demo`). Il tient tout en mémoire, sert du TLS 1.3 avec un
//! certificat auto-signé et n'implémente que ce que le client utilise.

mod demo;
mod http;
mod routes;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use url::Url;

pub use crate::model::rfc3339;
use crate::model::{DeviceStatus, IntrusionReport, Summary, Vuln};
use crate::pairing::PairingLink;
use crate::tls::fingerprint;

fn random_bytes<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut b = [0_u8; N];
    getrandom::fill(&mut b).map_err(std::io::Error::other)?;
    Ok(b)
}

fn random_token() -> std::io::Result<String> {
    Ok(B64URL.encode(random_bytes::<24>()?))
}

struct Device {
    name: String,
    recipient: String,
    status: DeviceStatus,
}

/// Un défi en attente : l'appareil, le clair attendu et son expiration.
struct Challenge {
    device_id: String,
    clear: [u8; 32],
    expires: Instant,
}

#[derive(Default)]
struct State {
    codes: HashMap<String, Instant>,
    devices: HashMap<String, Device>,
    challenges: HashMap<String, Challenge>,
    sessions: HashMap<String, (String, Instant)>,
    auto_approve: bool,
    /// Simule un serveur qui ment sur le code de vérification (homme du milieu).
    tamper_verification: bool,
    summary: Summary,
    vulns: Vec<Vuln>,
    intrusion: IntrusionReport,
    /// Gestes sans faille corrigée, mises à jour automatiques et décisions sur des gestes
    extra: demo::Extra,
    /// Les appareils limités à un dossier (v0.19) : le dossier, par appareil, ou pour tous
    /// (`folder_all`, la démonstration `ARGONIS_DEMO_FOLDER`)
    folders: HashMap<String, String>,
    folder_all: Option<String>,
    /// Joue un serveur d'avant la v0.20 : `only` et `except` sont ignorés à la validation
    before_selection: bool,
    requests: Vec<String>,
}

/// Faux serveur en cours d'exécution.
#[derive(Clone)]
pub struct MockServer {
    /// Adresse d'écoute
    pub addr: SocketAddr,
    /// Empreinte SHA-256 de son certificat
    pub pin: String,
    /// Nom de l'instance
    pub instance: String,
    url: Url,
    state: Arc<Mutex<State>>,
}

impl std::fmt::Debug for MockServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockServer").field("addr", &self.addr).field("instance", &self.instance).finish_non_exhaustive()
    }
}

impl MockServer {
    /// Démarre sur 127.0.0.1, port libre.
    ///
    /// # Errors
    ///
    /// Celles de [`Self::start_on`].
    pub fn start(instance: &str) -> std::io::Result<Self> {
        Self::start_on("127.0.0.1:0", instance)
    }

    /// Démarre sur `addr` ; chaque connexion est servie sur un fil à elle.
    ///
    /// # Errors
    ///
    /// Si le certificat ne se génère pas ou si l'adresse est prise.
    pub fn start_on(addr: &str, instance: &str) -> std::io::Result<Self> {
        Self::start_with(addr, instance, false)
    }

    /// Un serveur calme sur 127.0.0.1 : les mêmes cibles, mais seulement du bruit (rien ne vous
    /// y concerne). Pour la démonstration à plusieurs serveurs.
    ///
    /// # Errors
    ///
    /// Celles de [`Self::start_on`].
    pub fn start_quiet(instance: &str) -> std::io::Result<Self> {
        Self::start_with("127.0.0.1:0", instance, true)
    }

    fn start_with(addr: &str, instance: &str, quiet: bool) -> std::io::Result<Self> {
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
        let (summary, vulns) = demo::data(instance, quiet);
        let state = Arc::new(Mutex::new(State {
            summary,
            vulns,
            intrusion: demo::intrusion(),
            extra: demo::extra(quiet),
            ..Default::default()
        }));
        let addr = listener.local_addr()?;
        let url = Url::parse(&format!("https://{addr}")).map_err(std::io::Error::other)?;
        let srv = Self { addr, pin, instance: instance.to_owned(), url, state };
        let accepting = srv.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (conn, cfg) = (accepting.clone(), Arc::clone(&cfg));
                // Une connexion qui échoue (client parti, TLS refusé) ne concerne qu'elle.
                std::thread::spawn(move || drop(conn.serve_conn(stream, cfg)));
            }
        });
        Ok(srv)
    }

    /// L'état partagé. Un fil qui a paniqué en le tenant ne le rend pas inutilisable : les
    /// données d'un faux serveur restent cohérentes champ par champ.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adresse https du serveur.
    #[must_use]
    pub fn url(&self) -> Url {
        self.url.clone()
    }

    /// Crée un code à usage unique (10 min) et renvoie le lien d'appairage.
    ///
    /// # Errors
    ///
    /// Si l'aléa du système est indisponible.
    pub fn pairing_link(&self) -> std::io::Result<PairingLink> {
        let code = random_token()?;
        self.state().codes.insert(code.clone(), Instant::now() + Duration::from_secs(600));
        Ok(PairingLink { url: self.url(), pin: self.pin.clone(), code, name: self.instance.clone() })
    }

    /// Approuve automatiquement les appareils (mode démonstration).
    pub fn set_auto_approve(&self, on: bool) {
        self.state().auto_approve = on;
    }

    /// Fait mentir le serveur sur le code de vérification, pour tester sa détection.
    pub fn set_tamper_verification(&self, on: bool) {
        self.state().tamper_verification = on;
    }

    fn set_status(&self, device_id: &str, st: DeviceStatus) {
        let mut s = self.state();
        if let Some(d) = s.devices.get_mut(device_id) {
            d.status = st;
        }
        if st != DeviceStatus::Approved {
            s.sessions.retain(|_, (dev, _)| dev != device_id);
        }
    }

    /// Confirme l'appareil, comme dans le dashboard.
    pub fn approve(&self, device_id: &str) {
        self.set_status(device_id, DeviceStatus::Approved);
    }

    /// Refuse l'appareil.
    pub fn reject(&self, device_id: &str) {
        self.set_status(device_id, DeviceStatus::Rejected);
    }

    /// Révoque l'appareil et ferme ses sessions.
    pub fn revoke(&self, device_id: &str) {
        self.set_status(device_id, DeviceStatus::Revoked);
    }

    /// Fait expirer toutes les sessions, pour tester le renouvellement.
    pub fn expire_sessions(&self) {
        self.state().sessions.clear();
    }

    /// État d'un appareil connu du serveur.
    #[must_use]
    pub fn device_status(&self, device_id: &str) -> Option<DeviceStatus> {
        self.state().devices.get(device_id).map(|d| d.status)
    }

    /// Nom qu'un appareil a donné à l'appairage.
    #[must_use]
    pub fn device_name(&self, device_id: &str) -> Option<String> {
        self.state().devices.get(device_id).map(|d| d.name.clone())
    }

    /// Limite un appareil à la lecture d'un dossier (v0.19), comme `argonis device pair --dossier`.
    pub fn limit_device(&self, device_id: &str, folder: &str) {
        self.state().folders.insert(device_id.to_owned(), folder.to_owned());
    }

    /// Limite tout appareil à la lecture d'un dossier : la démonstration d'un accès partagé.
    pub fn limit_all(&self, folder: &str) {
        self.state().folder_all = Some(folder.to_owned());
    }

    /// Joue un serveur d'avant la v0.20, qui ignore une sélection (`only`, `except`) et valide
    /// alors toute la liste : ce que le client doit éviter.
    pub fn before_selection(&self) {
        self.state().before_selection = true;
    }

    /// Requêtes reçues ("MÉTHODE chemin"), pour les tests.
    #[must_use]
    pub fn requests(&self) -> Vec<String> {
        self.state().requests.clone()
    }
}
