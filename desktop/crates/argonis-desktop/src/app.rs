//! État de l'application et travaux en arrière-plan.
//!
//! L'interface ne bloque jamais : chaque appel réseau part dans un fil d'exécution et
//! renvoie son résultat par un canal, puis l'interface se redessine.

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argonis_client::mock::MockServer;
use argonis_client::model::{DeviceStatus, Finding, FindingFilter, Summary, Vuln};
use argonis_client::{Client, Connection, Error, PairingLink, Profile, ProfileStore};
use eframe::egui;

/// Rafraîchissement automatique des données d'un serveur ouvert.
const REFRESH_EVERY: Duration = Duration::from_secs(300);
/// Interrogation de l'état d'un appareil en attente de confirmation.
const POLL_PENDING_EVERY: Duration = Duration::from_secs(3);

pub enum Msg {
    Paired(Result<Profile, Error>),
    QrDecoded(Result<String, String>),
    Status(String, Result<DeviceStatus, Error>),
    Connected(String, Result<Connection, Error>),
    Summary(String, Result<Summary, Error>),
    Findings(String, u64, Result<Vec<Finding>, Error>),
    Vuln(String, Result<Vuln, Error>),
    Forgot(String, Result<(), Error>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Findings,
}

/// Formulaire d'appairage.
#[derive(Default)]
pub struct PairForm {
    pub link: String,
    pub device_name: String,
    pub error: Option<String>,
    pub busy: bool,
    pub decoding: bool,
}

/// Ce qu'on affiche d'un serveur appairé.
pub struct ServerView {
    pub conn: Option<Arc<Mutex<Connection>>>,
    pub connecting: bool,
    pub summary: Option<Summary>,
    pub findings: Vec<Finding>,
    pub findings_loaded: bool,
    pub filter: FindingFilter,
    /// Filtre tapé, appliqué après une courte pause pour ne pas interroger à chaque touche.
    pub filter_dirty: Option<Instant>,
    pub findings_gen: u64,
    pub tab: Tab,
    pub vuln: Option<Vuln>,
    pub vuln_loading: bool,
    pub loading: u32,
    pub error: Option<String>,
    pub last_refresh: Option<Instant>,
    pub last_poll: Option<Instant>,
    pub confirm_forget: bool,
}

impl Default for ServerView {
    fn default() -> Self {
        Self {
            conn: None,
            connecting: false,
            summary: None,
            findings: Vec::new(),
            findings_loaded: false,
            filter: FindingFilter { limit: 500, ..Default::default() },
            filter_dirty: None,
            findings_gen: 0,
            tab: Tab::Overview,
            vuln: None,
            vuln_loading: false,
            loading: 0,
            error: None,
            last_refresh: None,
            last_poll: None,
            confirm_forget: false,
        }
    }
}

pub enum Screen {
    Pair,
    Server(String),
}

pub struct App {
    pub ctx: egui::Context,
    pub store: ProfileStore,
    pub profiles: Vec<Profile>,
    pub screen: Screen,
    pub pair: PairForm,
    pub views: HashMap<String, ServerView>,
    pub demo: Option<MockServer>,
    pub notice: Option<(String, Instant)>,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
}

/// Message d'erreur pour l'utilisateur.
pub fn describe(e: &Error) -> String {
    use argonis_client::error::ApiCode::*;
    match e.api_code() {
        Some(InvalidCode) => {
            "Code d'appairage faux, expiré ou déjà utilisé : générez-en un nouveau dans le dashboard.".into()
        }
        Some(Pending) => "En attente de confirmation dans le dashboard.".into(),
        Some(Rejected) => "L'appairage a été refusé dans le dashboard.".into(),
        Some(Revoked) => "Cet appareil a été révoqué sur le serveur.".into(),
        Some(RateLimited) => "Trop de tentatives : réessayez dans une minute.".into(),
        _ => e.to_string(),
    }
}

impl App {
    pub fn new(ctx: egui::Context, store: ProfileStore, demo: Option<MockServer>) -> Self {
        let (tx, rx) = channel();
        let (profiles, load_error) = match store.load() {
            Ok(p) => (p, None),
            Err(e) => (Vec::new(), Some(format!("Serveurs enregistrés illisibles ({}) : {e}", store.path().display()))),
        };
        let mut pair = PairForm {
            device_name: gethostname::gethostname().to_string_lossy().chars().take(64).collect(),
            error: load_error,
            ..Default::default()
        };
        if let Some(d) = &demo {
            // En démonstration, le lien est prérempli et le faux dashboard confirme tout seul.
            pair.link = d.pairing_link().to_link();
        }
        let screen = match profiles.first() {
            Some(p) => Screen::Server(p.device_id.clone()),
            None => Screen::Pair,
        };
        Self { ctx, store, profiles, screen, pair, views: HashMap::new(), demo, notice: None, tx, rx }
    }

    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.device_id == id)
    }

    pub fn notify(&mut self, t: impl Into<String>) {
        self.notice = Some((t.into(), Instant::now()));
    }

    fn spawn(&self, f: impl FnOnce() -> Msg + Send + 'static) {
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(f());
            ctx.request_repaint();
        });
    }

    // ---- Appairage ----

    pub fn start_pairing(&mut self) {
        let link = match PairingLink::parse(&self.pair.link) {
            Ok(l) => l,
            Err(e) => {
                self.pair.error = Some(e.to_string());
                return;
            }
        };
        if self.profiles.iter().any(|p| p.url == link.url.as_str() && p.status == DeviceStatus::Approved) {
            self.pair.error =
                Some(format!("Ce poste est déjà appairé à {} : oubliez-le d'abord pour recommencer.", link.name));
            return;
        }
        self.pair.error = None;
        self.pair.busy = true;
        let name = if self.pair.device_name.trim().is_empty() {
            "Argonis Desktop".to_owned()
        } else {
            self.pair.device_name.clone()
        };
        let now = argonis_client::model::rfc3339(std::time::SystemTime::now());
        self.spawn(move || Msg::Paired(Client::pair(&link, &name, &now)));
    }

    pub fn paste_qr(&mut self) {
        self.pair.decoding = true;
        self.spawn(|| Msg::QrDecoded(crate::qr::from_clipboard()));
    }

    pub fn open_qr_image(&mut self) {
        self.pair.decoding = true;
        self.spawn(|| {
            let file = rfd::FileDialog::new()
                .set_title("Image du QR code d'appairage")
                .add_filter("Images", &["png", "jpg", "jpeg", "bmp", "webp"])
                .pick_file();
            Msg::QrDecoded(match file {
                Some(f) => crate::qr::decode_file(&f),
                None => Err(String::new()),
            })
        });
    }

    fn save(&mut self, p: &Profile) {
        match self.store.upsert(p) {
            Ok(all) => self.profiles = all,
            Err(e) => self.notify(format!("Enregistrement impossible : {e}")),
        }
    }

    // ---- Serveur ----

    pub fn view(&mut self, id: &str) -> &mut ServerView {
        self.views.entry(id.to_owned()).or_default()
    }

    fn poll_status(&mut self, id: &str) {
        let Some(p) = self.profile(id).cloned() else {
            return;
        };
        self.view(id).last_poll = Some(Instant::now());
        let id = id.to_owned();
        self.spawn(move || {
            let r = Client::new(&p.url, &p.pin).and_then(|c| c.status(&p.device_id));
            Msg::Status(id, r)
        });
    }

    pub fn connect(&mut self, id: &str) {
        let Some(p) = self.profile(id).cloned() else {
            return;
        };
        let v = self.view(id);
        if v.connecting {
            return;
        }
        v.connecting = true;
        v.error = None;
        let id = id.to_owned();
        self.spawn(move || Msg::Connected(id, Connection::open(&p)));
    }

    pub fn refresh(&mut self, id: &str) {
        let Some(conn) = self.view(id).conn.clone() else {
            self.connect(id);
            return;
        };
        let v = self.view(id);
        v.last_refresh = Some(Instant::now());
        v.loading += 1;
        let id2 = id.to_owned();
        let c = conn.clone();
        self.spawn(move || Msg::Summary(id2, c.lock().unwrap().summary()));
        self.load_findings(id);
    }

    pub fn load_findings(&mut self, id: &str) {
        let v = self.view(id);
        let Some(conn) = v.conn.clone() else { return };
        v.filter_dirty = None;
        v.findings_gen += 1;
        v.loading += 1;
        let (filter, generation, id) = (v.filter.clone(), v.findings_gen, id.to_owned());
        self.spawn(move || Msg::Findings(id, generation, conn.lock().unwrap().findings(&filter)));
    }

    pub fn open_vuln(&mut self, id: &str, vuln_id: &str) {
        let v = self.view(id);
        let Some(conn) = v.conn.clone() else { return };
        v.vuln_loading = true;
        let (id, vid) = (id.to_owned(), vuln_id.to_owned());
        self.spawn(move || Msg::Vuln(id, conn.lock().unwrap().vuln(&vid)));
    }

    /// Révoque l'appareil sur le serveur (si possible) puis supprime le profil local.
    pub fn forget(&mut self, id: &str) {
        let conn = self.view(id).conn.clone();
        let id2 = id.to_owned();
        self.spawn(move || {
            let r = match conn {
                Some(c) => c.lock().unwrap().forget(),
                None => Ok(()),
            };
            Msg::Forgot(id2, r)
        });
    }

    fn remove_local(&mut self, id: &str) {
        match self.store.remove(id) {
            Ok(all) => self.profiles = all,
            Err(e) => self.notify(format!("Suppression impossible : {e}")),
        }
        self.views.remove(id);
        self.screen = match self.profiles.first() {
            Some(p) => Screen::Server(p.device_id.clone()),
            None => Screen::Pair,
        };
    }

    pub fn select(&mut self, id: &str) {
        self.screen = Screen::Server(id.to_owned());
    }

    // ---- Boucle ----

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::QrDecoded(r) => {
                self.pair.decoding = false;
                match r {
                    Ok(link) => {
                        self.pair.link = link;
                        self.pair.error = None;
                    }
                    Err(e) if e.is_empty() => {} // sélection annulée
                    Err(e) => self.pair.error = Some(e),
                }
            }
            Msg::Paired(r) => {
                self.pair.busy = false;
                match r {
                    Ok(p) => {
                        let id = p.device_id.clone();
                        self.save(&p);
                        self.pair.link.clear();
                        if let Some(d) = &self.demo {
                            // Le faux dashboard confirme au bout de quelques secondes.
                            let (d2, id2) = (d.clone(), id.clone());
                            std::thread::spawn(move || {
                                std::thread::sleep(Duration::from_secs(4));
                                d2.approve(&id2);
                            });
                            self.pair.link = d.pairing_link().to_link();
                        }
                        self.select(&id);
                    }
                    Err(e) => self.pair.error = Some(describe(&e)),
                }
            }
            Msg::Status(id, r) => match r {
                Ok(st) => {
                    if let Some(mut p) = self.profile(&id).cloned()
                        && p.status != st
                    {
                        p.status = st;
                        self.save(&p);
                        if st == DeviceStatus::Approved {
                            self.notify(format!("Appareil confirmé sur {}", p.name));
                            self.connect(&id);
                        }
                    }
                }
                Err(e) => self.view(&id).error = Some(describe(&e)),
            },
            Msg::Connected(id, r) => {
                let v = self.view(&id);
                v.connecting = false;
                match r {
                    Ok(c) => {
                        v.conn = Some(Arc::new(Mutex::new(c)));
                        self.refresh(&id);
                    }
                    Err(e) => self.on_error(&id, e),
                }
            }
            Msg::Summary(id, r) => {
                let v = self.view(&id);
                v.loading = v.loading.saturating_sub(1);
                match r {
                    Ok(s) => {
                        v.summary = Some(s);
                        v.error = None;
                    }
                    Err(e) => self.on_error(&id, e),
                }
            }
            Msg::Findings(id, generation, r) => {
                let v = self.view(&id);
                v.loading = v.loading.saturating_sub(1);
                if generation != v.findings_gen {
                    return; // réponse d'un filtre déjà remplacé
                }
                match r {
                    Ok(f) => {
                        v.findings = f;
                        v.findings_loaded = true;
                    }
                    Err(e) => self.on_error(&id, e),
                }
            }
            Msg::Vuln(id, r) => {
                let v = self.view(&id);
                v.vuln_loading = false;
                match r {
                    Ok(x) => v.vuln = Some(x),
                    Err(e) => self.on_error(&id, e),
                }
            }
            Msg::Forgot(id, r) => {
                if let Err(e) = r {
                    // Le profil local est supprimé quand même : la clé disparaît du poste.
                    self.notify(format!(
                        "Révocation côté serveur impossible ({}) : pensez à révoquer l'appareil dans le dashboard.",
                        describe(&e)
                    ));
                } else {
                    self.notify("Appareil révoqué et oublié.");
                }
                self.remove_local(&id);
            }
        }
    }

    fn on_error(&mut self, id: &str, e: Error) {
        use argonis_client::error::ApiCode;
        let status = match e.api_code() {
            Some(ApiCode::Pending) => Some(DeviceStatus::Pending),
            Some(ApiCode::Rejected) => Some(DeviceStatus::Rejected),
            Some(ApiCode::Revoked) => Some(DeviceStatus::Revoked),
            _ => None,
        };
        let msg = describe(&e);
        let v = self.view(id);
        v.error = Some(msg);
        if let Some(st) = status {
            v.conn = None;
            if let Some(mut p) = self.profile(id).cloned() {
                p.status = st;
                self.save(&p);
            }
        }
    }

    /// Tâches périodiques : interrogation des appareils en attente, rafraîchissement,
    /// application des filtres tapés.
    fn tick(&mut self) {
        let Screen::Server(id) = &self.screen else {
            return;
        };
        let id = id.clone();
        let Some(p) = self.profile(&id).cloned() else {
            return;
        };
        let now = Instant::now();
        match p.status {
            DeviceStatus::Pending => {
                if self.view(&id).last_poll.is_none_or(|t| now - t >= POLL_PENDING_EVERY) {
                    self.poll_status(&id);
                }
                self.ctx.request_repaint_after(POLL_PENDING_EVERY);
            }
            DeviceStatus::Approved => {
                let v = self.view(&id);
                if v.conn.is_none() && !v.connecting && v.error.is_none() {
                    self.connect(&id);
                } else if v.conn.is_some() && v.last_refresh.is_some_and(|t| now - t >= REFRESH_EVERY) {
                    self.refresh(&id);
                }
                let v = self.view(&id);
                if let Some(t) = v.filter_dirty {
                    if now - t >= Duration::from_millis(350) {
                        self.load_findings(&id);
                    } else {
                        self.ctx.request_repaint_after(Duration::from_millis(100));
                    }
                }
                self.ctx.request_repaint_after(REFRESH_EVERY);
            }
            DeviceStatus::Rejected | DeviceStatus::Revoked => {}
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(m) = self.rx.try_recv() {
            self.handle(m);
        }
        self.tick();
        if self.notice.as_ref().is_some_and(|(_, t)| t.elapsed() > Duration::from_secs(6)) {
            self.notice = None;
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        crate::views::root(self, ui);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Ferme proprement les sessions ouvertes (au mieux, sans attendre longtemps).
        for v in self.views.values() {
            if let Some(c) = &v.conn
                && let Ok(c) = c.try_lock()
            {
                let _ = c.logout();
            }
        }
    }
}
