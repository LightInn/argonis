//! État de l'application et travaux en arrière-plan.
//!
//! L'interface ne bloque jamais : chaque appel réseau part dans un fil d'exécution et
//! renvoie son résultat par un canal, puis l'interface se redessine.
//!
//! * `mod.rs` (ce fichier) : l'état, les travaux, la boucle ;
//! * `shell.rs` : ce qui entoure chaque page (rail, barre d'état, palette, bannières) ;
//! * `need.rs` : ce qu'un serveur demande, en un mot (vue d'ensemble, projets, menu) ;
//! * `pages/` : une page par fichier.

mod need;
mod pages;
mod shell;

use crate::common::num;
use crate::common::sync;
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use argonis_client::mock::MockServer;
use argonis_client::model::{DeviceStatus, Finding, FindingFilter, IntrusionLot, IntrusionReport, Summary, Vuln};
use argonis_client::{Client, Connection, Error, PairingLink, Profile, ProfileStore, Selection};
use eframe::egui;

use crate::common::settings::Settings;
use crate::platform::{install, notify, update};
use crate::ui::motion;
use crate::ui::widgets::{Toast, ToastKind};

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
    Plan(String, Result<argonis_client::model::Plan, Error>),
    Forgot(String, Result<(), Error>),
    /// L'historique ; `true` : la suite du journal (« Plus ancien »), à ajouter
    History(String, bool, Result<argonis_client::model::History, Error>),
    Intrusion(String, Result<IntrusionReport, Error>),
    /// Une décision ou une validation d'intrusion enregistrée : le texte du succès, puis l'état à relire
    IntrusionDone(String, Result<String, Error>),
    /// Une décision sur un geste entier, enregistrée ou refusée
    Decided(String, Result<String, Error>),
    Installed(Result<install::Installed, String>),
    /// L'inscription du serveur MCP auprès des assistants (puis leur état)
    Mcp(Option<Vec<Result<String, String>>>, Vec<crate::mcp::setup::Client>),
    /// Un clic sur la notification d'un geste urgent : (serveur, geste)
    OpenGesture(String, String),
}

/// Une décision sur un geste entier, telle que la personne l'a choisie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GestureDecision {
    /// Identifiant du geste dans le plan
    pub action: String,
    /// `in_progress`, postponed, accepted, ou open pour retirer la décision
    pub status: &'static str,
    /// La raison, exigée pour un risque accepté
    pub note: String,
    /// La durée d'un report, en jours
    pub days: u64,
}

/// Les pages de l'application. `Overview` et `Findings` sont celles du serveur ouvert.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Overview,
    Findings,
    /// Ce qui a changé d'une analyse à l'autre : failles traitées, apparues, décisions
    History,
    Intrusions,
    Pair,
    Settings,
    /// Tous les projets (clusters Argonis appairés) côte à côte.
    Projects,
}

/// Comment tourne l'application : normalement, ou pour une capture (`--screenshot`).
pub enum RunMode {
    Normal,
    Screenshot { path: PathBuf, frames: u32, done: Arc<AtomicBool> },
}

/// Le serveur MCP chez les assistants (Réglages → Assistant IA)
#[derive(Default)]
pub struct McpState {
    /// None : pas encore regardé
    pub clients: Option<Vec<crate::mcp::setup::Client>>,
    pub busy: bool,
    /// Le compte rendu de la dernière inscription
    pub report: Option<(bool, String)>,
}

/// L'installation sur le poste : rien, proposée, en cours.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallState {
    None,
    Offered,
    Working,
}

/// Formulaire d'appairage.
#[derive(Default)]
pub struct PairForm {
    pub link: String,
    pub device_name: String,
    pub error: Option<String>,
    /// Le détail technique de l'erreur, au survol
    pub detail: Option<String>,
    pub busy: bool,
    pub decoding: bool,
}

/// Ce qu'on affiche d'un serveur appairé.
#[expect(
    clippy::struct_excessive_bools,
    reason = "des états indépendants de la vue (connexion, chargements, versions du serveur)"
)]
pub struct ServerView {
    pub conn: Option<Arc<Mutex<Connection>>>,
    pub connecting: bool,
    pub summary: Option<Summary>,
    /// Le plan d'action : la vue d'ensemble (None : pas encore reçu)
    pub plan: Option<argonis_client::model::Plan>,
    /// Le serveur est trop ancien pour calculer le plan (avant l'API v0.6)
    pub plan_unsupported: bool,
    /// Le plan a échoué (erreur du serveur autre qu'une route absente) : le message
    pub plan_error: Option<String>,
    pub findings: Vec<Finding>,
    pub findings_loaded: bool,
    pub filter: FindingFilter,
    /// Filtre tapé, appliqué après une courte pause pour ne pas interroger à chaque touche.
    pub filter_dirty: Option<Instant>,
    pub findings_gen: u64,
    pub history: Option<argonis_client::model::History>,
    pub history_q: argonis_client::model::HistoryQuery,
    /// Le serveur est trop ancien pour l'historique
    pub history_unsupported: bool,
    pub history_busy: bool,
    pub intrusion: Option<IntrusionReport>,
    /// Le serveur est trop ancien pour les contrôles d'intrusion
    pub intrusion_unsupported: bool,
    pub intrusion_busy: bool,
    pub vuln: Option<Vuln>,
    pub vuln_loading: bool,
    pub loading: u32,
    pub error: Option<String>,
    /// Le dernier échange a échoué faute de joindre le serveur (réseau, délai, TLS) : il est
    /// injoignable, quel que soit le résumé gardé en mémoire. Effacé à la première réponse.
    pub unreachable: Option<String>,
    pub last_refresh: Option<Instant>,
    pub last_poll: Option<Instant>,
    /// Tri de la liste des failles : (clé de colonne, décroissant).
    pub sort: (u8, bool),
    /// Cet appareil ne lit qu'un dossier (v0.19) : son nom, vide s'il n'a pas été dit. Les
    /// fonctions de toute la flotte (historique, intrusions) et l'écriture sont masquées, sans
    /// nouvel essai ni déconnexion : ce n'est ni une panne ni un serveur injoignable.
    pub limited: Option<String>,
}

impl ServerView {
    /// Cet appareil ne lit qu'un dossier
    #[must_use]
    pub const fn is_limited(&self) -> bool {
        self.limited.is_some()
    }

    /// Retient le dossier d'un accès limité ; un dossier déjà connu reste si le nouveau est muet
    fn limit(&mut self, folder: &str) {
        if folder.is_empty() && self.limited.as_ref().is_some_and(|f| !f.is_empty()) {
            return;
        }
        self.limited = Some(folder.to_owned());
    }
}

/// « Cet accès ne voit que le dossier clients » : ce que dit le desktop d'un appareil limité
#[must_use]
pub fn limited_sentence(folder: &str) -> String {
    if folder.is_empty() {
        "Cet accès ne voit qu'un dossier".to_owned()
    } else {
        format!("Cet accès ne voit que le dossier {folder}")
    }
}

/// « Sélection validée sur srv-a : 2 éléments attendent encore. »
fn selection_done(node: &str, out: &serde_json::Value) -> String {
    match out.get("pending").and_then(serde_json::Value::as_u64) {
        Some(0) | None => format!("Sélection validée sur {node}."),
        Some(1) => format!("Sélection validée sur {node} : 1 élément attend encore."),
        Some(p) => format!("Sélection validée sur {node} : {p} éléments attendent encore."),
    }
}

/// Une fiche que le serveur ne donne pas (404 `not_found`) : pour un accès limité, la faille est
/// absente de ce dossier et rien ne dit si elle existe ailleurs (v0.19) ; sinon, inconnue.
#[must_use]
pub fn vuln_missing(limited: Option<&str>) -> String {
    let Some(f) = limited else { return "Faille inconnue de ce serveur.".to_owned() };
    let seen = if f.is_empty() { "un seul dossier".to_owned() } else { format!("dossier {f}") };
    format!("Faille absente de ce que voit cet accès ({seen}) : il ne dit pas si elle existe ailleurs sur le serveur.")
}

impl Default for ServerView {
    fn default() -> Self {
        Self {
            conn: None,
            connecting: false,
            summary: None,
            plan: None,
            plan_unsupported: false,
            plan_error: None,
            findings: Vec::new(),
            findings_loaded: false,
            filter: FindingFilter { limit: 500, ..Default::default() },
            filter_dirty: None,
            findings_gen: 0,
            history: None,
            history_q: argonis_client::model::HistoryQuery::default(),
            history_unsupported: false,
            history_busy: false,
            intrusion: None,
            intrusion_unsupported: false,
            intrusion_busy: false,
            vuln: None,
            vuln_loading: false,
            loading: 0,
            error: None,
            unreachable: None,
            last_refresh: None,
            last_poll: None,
            sort: (pages::findings::COL_PRIORITY, true),
            limited: None,
        }
    }
}

pub struct App {
    pub ctx: egui::Context,
    pub store: ProfileStore,
    pub profiles: Vec<Profile>,
    pub page: Page,
    /// Le serveur ouvert (identifiant de l'appareil).
    pub current: Option<String>,
    pub pair: PairForm,
    /// Projet en cours de renommage : (identifiant de l'appareil, texte saisi).
    pub renaming: Option<(String, String)>,
    pub views: HashMap<String, ServerView>,
    pub demo: Option<MockServer>,
    /// Un second faux serveur, calme (`ARGONIS_DEMO_SERVERS=2`) : la démonstration à plusieurs
    /// serveurs appairés, l'un qui demande quelque chose, l'autre rien.
    demo_quiet: Option<MockServer>,
    /// Après l'oubli d'un serveur refusé, repartir sur l'appairage
    repair: bool,
    pub toasts: Vec<Toast>,
    pub settings: Settings,
    pub updater: update::Updater,
    pub install: InstallState,
    pub mcp: McpState,
    /// Par serveur, les gestes urgents déjà connus : seul un geste urgent nouveau se notifie
    /// (le premier plan lu d'un serveur ne fait que remplir la liste)
    urgent_seen: HashMap<String, BTreeSet<String>>,
    pub palette: shell::Palette,
    pub run: RunMode,
    /// La mise à jour a été installée : on ferme, `on_exit` lance le nouveau programme.
    restarting: bool,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
}

/// Le second faux serveur, calme, de la démonstration à plusieurs serveurs
/// (`ARGONIS_DEMO_SERVERS=2`, avec `--demo` ou `--screenshot`).
fn quiet_demo(demo: Option<&MockServer>) -> Option<MockServer> {
    if demo.is_some() && std::env::var("ARGONIS_DEMO_SERVERS").is_ok_and(|v| v == "2") {
        MockServer::start_quiet("Préproduction").ok()
    } else {
        None
    }
}

/// Les gestes urgents du plan que `seen` ne connaît pas : (identifiant, titre). Le premier plan
/// lu d'un serveur (`seen` absent) n'en a aucun de nouveau : on ne notifie pas ce qui était là.
fn fresh_urgent(seen: Option<&BTreeSet<String>>, p: &argonis_client::model::Plan) -> Vec<(String, String)> {
    let Some(seen) = seen else { return Vec::new() };
    p.actions
        .iter()
        .filter(|a| a.is_urgent() && !a.installs_itself() && !seen.contains(&a.id))
        .map(|a| (a.id.clone(), a.title.clone()))
        .collect()
}

/// Une décision sur un geste refusée, en une phrase. Un 404 sans message du serveur vient de
/// son routeur : la route n'existe pas (serveur d'avant la décision sur un geste) ; avec un
/// message, c'est le geste qui n'est plus dans le plan.
fn decision_failure(e: &Error) -> String {
    let Error::Api { status: status @ (404 | 405), message, .. } = e else { return describe(e) };
    if message.starts_with(NO_MESSAGE) {
        "Ce serveur Argonis ne sait pas encore décider d'un geste : mettez-le à jour.".to_owned()
    } else if *status == 404 {
        "Ce geste n'est plus dans le plan : il a changé ou il est fait. Actualisez.".to_owned()
    } else {
        describe(e)
    }
}

/// Le début du message d'une erreur que le serveur n'a pas expliquée (`argonis_client::api`)
const NO_MESSAGE: &str = "le serveur a répondu";

/// L'erreur dit que le serveur n'a pas pu être joint (réseau, délai, ou un mandataire qui ne
/// le joint plus), et non qu'il a répondu par une erreur. Un certificat qui a changé n'est pas
/// un serveur injoignable : c'est un serveur qu'on refuse de croire.
fn unreachable(e: &Error) -> bool {
    matches!(e, Error::Api { status: 502..=504, .. })
        || (matches!(e, Error::Transport(_)) && transport(e) != Transport::Pin)
}

/// Ce qui a empêché de joindre le serveur, d'après le message de la pile réseau
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    /// Le certificat n'a pas l'empreinte épinglée
    Pin,
    /// Le nom ne se résout pas
    Dns,
    /// Rien n'écoute à cette adresse
    Refused,
    /// Pas de réponse à temps
    Timeout,
    /// Autre chose (TLS, réseau coupé…)
    Other,
}

fn transport(e: &Error) -> Transport {
    let Error::Transport(m) = e else {
        return Transport::Other;
    };
    let m = m.to_lowercase();
    if m.contains("empreinte") {
        Transport::Pin
    } else if m.contains("dns") || m.contains("lookup") || m.contains("name or service not known") {
        Transport::Dns
    } else if m.contains("refused") || m.contains("refusé") {
        Transport::Refused
    } else if m.contains("timed out") || m.contains("timeout") || m.contains("délai") {
        Transport::Timeout
    } else {
        Transport::Other
    }
}

/// L'erreur en une phrase qui dit quoi faire ; le détail technique reste dans `Error`.
pub fn describe(e: &Error) -> String {
    use argonis_client::error::ApiCode::{
        Expired, Internal, InvalidCode, Pending, RateLimited, Rejected, Revoked, Unauthorized,
    };
    if let Some(folder) = e.limited_folder() {
        return format!(
            "{} : cette fonction couvre toute la flotte ou modifie le serveur, elle demande un accès complet.",
            limited_sentence(&folder)
        );
    }
    let s = match (e, e.api_code()) {
        (_, Some(InvalidCode)) => {
            "Code d'appairage faux, expiré ou déjà utilisé : affichez un nouveau QR code dans le dashboard."
        }
        (_, Some(Pending)) => "Confirmez ce poste dans le dashboard du serveur.",
        (_, Some(Rejected)) => "L'appairage a été refusé dans le dashboard : appairez à nouveau ce poste.",
        (_, Some(Revoked)) => "Ce poste a été révoqué sur le serveur : appairez-le à nouveau.",
        (_, Some(RateLimited)) => "Trop de tentatives : réessayez dans une minute.",
        (_, Some(Unauthorized | Expired)) => {
            "Le serveur ne reconnaît plus la session de ce poste : appairez-le à nouveau."
        }
        (Error::Api { status: 502..=504, .. }, _) => {
            "Le serveur ne répond plus derrière son mandataire : vérifiez qu'Argonis tourne."
        }
        (_, Some(Internal)) | (Error::Api { status: 500.., .. }, _) => {
            "Le serveur a rencontré une erreur : réessayez, et voyez ses journaux si elle revient."
        }
        (Error::Transport(_), _) => match transport(e) {
            Transport::Pin => {
                "Le certificat du serveur a changé depuis l'appairage : s'il a été réinstallé, appairez à nouveau ce poste ; sinon, n'allez pas plus loin."
            }
            Transport::Dns => "Adresse du serveur introuvable : vérifiez le réseau ou le VPN.",
            Transport::Refused => {
                "Le serveur refuse la connexion : vérifiez qu'Argonis tourne et que son port est ouvert."
            }
            Transport::Timeout => "Le serveur ne répond pas : vérifiez le réseau, le VPN ou le pare-feu.",
            Transport::Other => "Serveur injoignable : vérifiez le réseau, le VPN ou l'adresse.",
        },
        (Error::Decode(_), _) => "Réponse inattendue du serveur : mettez à jour Argonis ou ce programme.",
        (Error::VerificationMismatch { .. }, _) => {
            "Les codes de vérification diffèrent : quelqu'un s'interpose peut-être. Appairage annulé ; recommencez depuis un réseau sûr."
        }
        _ => return e.to_string(),
    };
    s.to_owned()
}

/// Pendant l'appairage, un certificat qui ne correspond pas vient d'un QR code d'un autre
/// serveur, ou périmé : pas d'un serveur réinstallé.
pub fn describe_pairing(e: &Error) -> String {
    if matches!(e, Error::InvalidLink(_)) {
        "Lien illisible : copiez à nouveau le lien argonis://pair du dashboard.".to_owned()
    } else if matches!(e, Error::Transport(_)) && transport(e) == Transport::Pin {
        "Le certificat du serveur ne correspond pas au QR code : affichez-en un nouveau ; si cela revient, quelqu'un s'interpose peut-être.".to_owned()
    } else {
        describe(e)
    }
}

/// Faut-il proposer d'installer ce programme (voir `install::offer`)
fn offer_install(settings: &Settings) -> bool {
    let exe = std::env::current_exe().ok();
    let at_home = install::Places::of_this_pc().zip(exe).is_some_and(|(p, e)| p.is_home(&e));
    let released = update::Version::parse(crate::common::version::VERSION).is_some_and(|v| v.follows_releases());
    install::offer(settings.install_asked, released, at_home)
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        store: ProfileStore,
        demo: Option<MockServer>,
        run: RunMode,
        settings: Settings,
    ) -> Self {
        let ctx = cc.egui_ctx.clone();
        let (tx, rx) = channel();
        let demo_quiet = quiet_demo(demo.as_ref());
        let quiet = !matches!(run, RunMode::Normal);
        let (profiles, load_error) = match store.load() {
            Ok(p) => (p, None),
            Err(e) => (Vec::new(), Some(format!("Projets enregistrés illisibles ({}) : {e}", store.path().display()))),
        };
        let mut pair = PairForm {
            device_name: gethostname::gethostname().to_string_lossy().chars().take(64).collect(),
            error: load_error,
            ..Default::default()
        };
        if let Some(d) = &demo {
            // En démonstration, le lien est prérempli et le faux dashboard confirme tout seul.
            if let Ok(link) = d.pairing_link() {
                pair.link = link.to_link();
            }
        }
        let current = profiles
            .iter()
            .find(|p| p.device_id == settings.last_server)
            .or_else(|| profiles.first())
            .map(|p| p.device_id.clone());
        let page = if current.is_some() { Page::Overview } else { Page::Pair };

        let install_state = if !quiet && demo.is_none() && offer_install(&settings) {
            InstallState::Offered
        } else {
            InstallState::None
        };
        let updater = update::Updater::start(ctx.clone(), !quiet && demo.is_none(), settings.auto_update);
        let mut app = Self {
            ctx,
            store,
            profiles,
            page,
            current,
            pair,
            renaming: None,
            views: HashMap::new(),
            demo,
            demo_quiet,
            repair: false,
            toasts: Vec::new(),
            settings,
            updater,
            install: install_state,
            mcp: McpState::default(),
            urgent_seen: HashMap::new(),
            palette: shell::Palette::default(),
            run,
            restarting: false,
            tx,
            rx,
        };
        app.start_page_from_env();
        app.pair_for_screenshot();
        app
    }

    /// Capture sur la démonstration : les faux serveurs confirment tout de suite, la page
    /// demandée s'affiche remplie.
    fn pair_for_screenshot(&mut self) {
        if !matches!(self.run, RunMode::Screenshot { .. }) || self.demo.is_none() || !self.profiles.is_empty() {
            return;
        }
        for d in self.demo.iter().chain(&self.demo_quiet) {
            d.set_auto_approve(true);
        }
        // Le serveur calme d'abord : le principal, appairé en dernier, reste ouvert
        if let Some(link) = self.demo_quiet.as_ref().and_then(|d| d.pairing_link().ok()) {
            self.pair.link = link.to_link();
        }
        self.start_pairing();
    }

    /// `ARGONIS_PAGE=overview|findings|pair|settings` (captures) : la page où l'on démarre.
    fn start_page_from_env(&mut self) {
        let Ok(p) = std::env::var("ARGONIS_PAGE") else { return };
        self.page = match p.as_str() {
            "findings" => Page::Findings,
            "intrusions" => Page::Intrusions,
            "history" => Page::History,
            "pair" => Page::Pair,
            "settings" => Page::Settings,
            "projects" => Page::Projects,
            _ => Page::Overview,
        };
    }

    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.device_id == id)
    }

    pub fn notify(&mut self, t: impl Into<String>) {
        self.toasts.push(Toast::new(ToastKind::Success, t));
    }

    pub fn warn(&mut self, t: impl Into<String>) {
        self.toasts.push(Toast::new(ToastKind::Warn, t));
    }

    pub fn fail(&mut self, t: impl Into<String>) {
        self.toasts.push(Toast::new(ToastKind::Error, t));
    }

    fn spawn(&self, f: impl FnOnce() -> Msg + Send + 'static) {
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(f());
            ctx.request_repaint();
        });
    }

    /// Ouvre une page : ses blocs arrivent à nouveau.
    pub fn go(&mut self, page: Page) {
        if self.page != page {
            self.page = page;
            motion::restart_page(&self.ctx);
        }
    }

    // ---- Appairage ----

    pub fn start_pairing(&mut self) {
        let link = match PairingLink::parse(&self.pair.link) {
            Ok(l) => l,
            Err(e) => {
                self.pair.detail = Some(e.to_string());
                self.pair.error = Some(describe_pairing(&e));
                return;
            }
        };
        if self.profiles.iter().any(|p| p.url == link.url.as_str() && p.status == DeviceStatus::Approved) {
            self.pair.error =
                Some(format!("Ce poste est déjà appairé à {} : oubliez-le d'abord pour recommencer.", link.name));
            return;
        }
        self.pair.error = None;
        self.pair.detail = None;
        self.pair.busy = true;
        let name = if self.pair.device_name.trim().is_empty() {
            "Argonis Desktop".to_owned()
        } else {
            self.pair.device_name.clone()
        };
        let now = argonis_client::model::rfc3339(SystemTime::now());
        self.spawn(move || Msg::Paired(Client::pair(&link, &name, &now)));
    }

    pub fn paste_qr(&mut self) {
        self.pair.decoding = true;
        self.spawn(|| Msg::QrDecoded(crate::common::qr::from_clipboard()));
    }

    pub fn open_qr_image(&mut self) {
        self.pair.decoding = true;
        self.spawn(|| {
            let file = rfd::FileDialog::new()
                .set_title("Image du QR code d'appairage")
                .add_filter("Images", &["png", "jpg", "jpeg", "bmp", "webp"])
                .pick_file();
            Msg::QrDecoded(file.map_or_else(|| Err(String::new()), |f| crate::common::qr::decode_file(&f)))
        });
    }

    fn save_profile(&mut self, p: &Profile) {
        match self.store.upsert(p) {
            Ok(all) => self.profiles = all,
            Err(e) => self.fail(format!("Enregistrement impossible : {e}")),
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
        let c = Arc::clone(&conn);
        self.spawn(move || Msg::Summary(id2, sync::lock(&c).summary()));
        let (id3, c) = (id.to_owned(), conn);
        self.view(id).loading += 1;
        self.spawn(move || Msg::Plan(id3, sync::lock(&c).actions()));
        self.load_findings(id);
        // Un appareil limité à un dossier ne lit pas les intrusions (toute la flotte) : ni essai
        if !self.view(id).is_limited() {
            self.refresh_intrusion(id);
        }
    }

    /// Actualise seulement le résumé et le plan (les projets non ouverts n'ont pas besoin de la liste).
    pub fn refresh_summary(&mut self, id: &str) {
        let Some(conn) = self.view(id).conn.clone() else {
            self.connect(id);
            return;
        };
        let v = self.view(id);
        v.last_refresh = Some(Instant::now());
        v.loading += 1;
        let id2 = id.to_owned();
        let c = Arc::clone(&conn);
        self.spawn(move || Msg::Summary(id2, sync::lock(&c).summary()));
        // Le plan aussi : c'est lui qui dit ce que le serveur demande (menu, page des projets)
        if !self.view(id).plan_unsupported {
            self.view(id).loading += 1;
            let id3 = id.to_owned();
            self.spawn(move || Msg::Plan(id3, sync::lock(&conn).actions()));
        }
    }

    /// Donne un nom au projet.
    pub fn rename_project(&mut self, id: &str, alias: &str) {
        match self.store.rename(id, alias) {
            Ok(all) => self.profiles = all,
            Err(e) => self.fail(format!("Renommage impossible : {e}")),
        }
    }

    pub fn load_findings(&mut self, id: &str) {
        let v = self.view(id);
        let Some(conn) = v.conn.clone() else { return };
        v.filter_dirty = None;
        v.findings_gen += 1;
        v.loading += 1;
        let (filter, generation, id) = (v.filter.clone(), v.findings_gen, id.to_owned());
        self.spawn(move || Msg::Findings(id, generation, sync::lock(&conn).findings(&filter)));
    }

    /// Relit l'historique avec ses filtres ; `more` : la page suivante du journal, à ajouter.
    pub fn refresh_history(&mut self, id: &str, more: bool) {
        let v = self.view(id);
        let Some(conn) = v.conn.clone() else { return };
        let mut q = v.history_q.clone();
        q.offset = if more { v.history.as_ref().map_or(0, |h| num::u32_of_len(h.events.len())) } else { 0 };
        v.history_busy = true;
        let id = id.to_owned();
        self.spawn(move || Msg::History(id, more, sync::lock(&conn).history(&q)));
    }

    /// Relit les contrôles d'intrusion du serveur.
    pub fn refresh_intrusion(&mut self, id: &str) {
        let v = self.view(id);
        let Some(conn) = v.conn.clone() else { return };
        v.intrusion_busy = true;
        let id = id.to_owned();
        self.spawn(move || Msg::Intrusion(id, sync::lock(&conn).intrusion(false)));
    }

    /// Enregistre une décision sur un signal, puis relit l'état.
    pub fn intrusion_triage(&mut self, id: &str, signal: i64, status: &'static str, note: &str) {
        let Some(conn) = self.view(id).conn.clone() else { return };
        self.view(id).intrusion_busy = true;
        let (id, note) = (id.to_owned(), note.to_owned());
        self.spawn(move || {
            let r = sync::lock(&conn).intrusion_triage(signal, status, &note);
            Msg::IntrusionDone(id, r.map(|_| "Décision enregistrée.".to_owned()))
        });
    }

    /// Décide d'un geste entier (en cours, reporté, risque accepté, ou retirer la décision),
    /// puis relit le plan.
    pub fn decide_action(&mut self, id: &str, d: GestureDecision) {
        let Some(conn) = self.view(id).conn.clone() else { return };
        let GestureDecision { action, status, note, days } = d;
        let until = if status == "postponed" {
            argonis_client::model::rfc3339(SystemTime::now() + Duration::from_secs(days.clamp(1, 3650) * 86_400))
        } else {
            String::new()
        };
        let id = id.to_owned();
        self.spawn(move || {
            let r = sync::lock(&conn).decide_action(&action, status, &note, &until);
            let said = match status {
                "open" => "Décision retirée : le geste est de nouveau à faire.",
                _ => "Décision enregistrée : le geste revient de lui-même s'il change ou presse davantage.",
            };
            Msg::Decided(id, r.map(|_| said.to_owned()))
        });
    }

    /// Valide la référence d'une machine, telle que la personne l'a relue (`digest`).
    pub fn intrusion_validate(&mut self, id: &str, node: &str, digest: &str) {
        let Some(conn) = self.view(id).conn.clone() else { return };
        self.view(id).intrusion_busy = true;
        let (id, node, digest) = (id.to_owned(), node.to_owned(), digest.to_owned());
        self.spawn(move || {
            let r = sync::lock(&conn).intrusion_validate(&node, &digest);
            Msg::IntrusionDone(id, r.map(|_| format!("Référence de {node} validée.")))
        });
    }

    /// Valide un lot de la référence d'une machine, tel que la personne l'a relu (`digest` du
    /// lot) ; le reste attend, la machine est surveillée.
    pub fn intrusion_validate_lot(&mut self, id: &str, node: &str, lot: IntrusionLot) {
        let Some(conn) = self.view(id).conn.clone() else { return };
        self.view(id).intrusion_busy = true;
        let (id, node) = (id.to_owned(), node.to_owned());
        self.spawn(move || {
            let r = sync::lock(&conn).intrusion_validate_lot(&node, &lot.keys, &lot.digest);
            Msg::IntrusionDone(id, r.map(|_| format!("{} : validé sur {node}.", lot.title)))
        });
    }

    /// Valide une sélection dans la liste relue d'une machine (v0.20) : tout sauf ce qui est mis
    /// de côté, ou exactement les éléments gardés d'un lot. Un serveur plus ancien n'en reçoit rien.
    pub fn intrusion_validate_selection(&mut self, id: &str, node: &str, digest: &str, sel: Selection) {
        let Some(conn) = self.view(id).conn.clone() else { return };
        self.view(id).intrusion_busy = true;
        let (id, node, digest) = (id.to_owned(), node.to_owned(), digest.to_owned());
        self.spawn(move || {
            let r = sync::lock(&conn).intrusion_validate_selection(&node, &digest, &sel);
            Msg::IntrusionDone(id, r.map(|out| selection_done(&node, &out)))
        });
    }

    pub fn open_vuln(&mut self, id: &str, vuln_id: &str) {
        let v = self.view(id);
        let Some(conn) = v.conn.clone() else { return };
        v.vuln_loading = true;
        let (id, vid) = (id.to_owned(), vuln_id.to_owned());
        self.spawn(move || Msg::Vuln(id, sync::lock(&conn).vuln(&vid)));
    }

    /// Révoque l'appareil sur le serveur (si possible) puis supprime le profil local.
    pub fn forget(&mut self, id: &str) {
        let conn = self.view(id).conn.clone();
        let id2 = id.to_owned();
        self.spawn(move || {
            let r = conn.map_or(Ok(()), |c| sync::lock(&c).forget());
            Msg::Forgot(id2, r)
        });
    }

    /// Oublie un serveur qui refuse ce poste, puis ouvre l'appairage : un seul clic pour recommencer
    pub fn pair_again(&mut self, id: &str) {
        self.repair = true;
        self.forget(id);
    }

    fn remove_local(&mut self, id: &str) {
        match self.store.remove(id) {
            Ok(all) => self.profiles = all,
            Err(e) => self.fail(format!("Suppression impossible : {e}")),
        }
        self.views.remove(id);
        self.current = self.profiles.first().map(|p| p.device_id.clone());
        let page =
            if self.current.is_some() && !std::mem::take(&mut self.repair) { Page::Overview } else { Page::Pair };
        self.page = page;
        motion::restart_page(&self.ctx);
    }

    /// Ouvre un serveur (sur sa vue d'ensemble, sauf si l'on était déjà sur une de ses pages).
    pub fn select(&mut self, id: &str) {
        self.current = Some(id.to_owned());
        if self.settings.last_server != id {
            id.clone_into(&mut self.settings.last_server);
            self.settings.save();
        }
        if matches!(self.page, Page::Pair | Page::Settings | Page::Projects) {
            self.go(Page::Overview);
        }
    }

    /// Ouvre la liste des failles avec ce filtre.
    pub fn show_findings(&mut self, id: &str, filter: FindingFilter) {
        let v = self.view(id);
        let limit = v.filter.limit;
        v.filter = FindingFilter { limit, ..filter };
        self.go(Page::Findings);
        self.load_findings(id);
    }

    pub fn refresh_current(&mut self) {
        if let Some(id) = self.current.clone()
            && self.profile(&id).is_some_and(|p| p.status == DeviceStatus::Approved)
        {
            self.refresh(&id);
        }
    }

    // ---- Mise à jour et installation ----

    /// Remplace le programme par la version téléchargée et redémarre.
    pub fn install_update(&mut self) {
        match self.updater.install() {
            Ok(()) => {
                self.restarting = true;
                self.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(e) => self.fail(format!("Mise à jour impossible : {e}")),
        }
    }

    pub fn start_install(&mut self, menu: bool, desktop: bool) {
        let Some(places) = install::Places::of_this_pc() else {
            self.fail("Installation impossible sur ce système.");
            return;
        };
        let Ok(exe) = std::env::current_exe() else { return };
        self.install = InstallState::Working;
        self.settings.install_asked = true;
        self.settings.save();
        self.spawn(move || Msg::Installed(install::install(&exe, &places, install::Choice { menu, desktop })));
    }

    pub const fn is_screenshot(&self) -> bool {
        matches!(self.run, RunMode::Screenshot { .. })
    }

    /// Lit où le serveur MCP est inscrit (une commande `claude` : en tâche de fond).
    pub fn mcp_refresh(&mut self) {
        if self.mcp.busy {
            return;
        }
        self.mcp.busy = true;
        self.spawn(|| Msg::Mcp(None, crate::mcp::setup::status()));
    }

    /// Inscrit (ou retire) le serveur MCP auprès des assistants du poste.
    pub fn mcp_register(&mut self, on: bool) {
        self.mcp.busy = true;
        self.spawn(move || {
            let r = if on { crate::mcp::setup::register() } else { crate::mcp::setup::unregister() };
            Msg::Mcp(Some(r), crate::mcp::setup::status())
        });
    }

    pub fn decline_install(&mut self) {
        self.install = InstallState::None;
        self.settings.install_asked = true;
        self.settings.save();
    }

    // ---- Boucle ----

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::QrDecoded(r) => self.on_qr_decoded(r),
            Msg::Paired(r) => self.on_paired(r),
            Msg::Status(id, r) => self.on_status(&id, r),
            Msg::Connected(id, r) => self.on_connected(&id, r),
            Msg::Summary(id, r) => self.on_summary(&id, r),
            Msg::Findings(id, generation, r) => self.on_findings(&id, generation, r),
            Msg::Plan(id, r) => self.on_plan(&id, r),
            Msg::OpenGesture(id, action) => self.open_gesture(&id, &action),
            Msg::History(id, more, r) => self.on_history(&id, more, r),
            Msg::Intrusion(id, r) => self.on_intrusion(&id, r),
            Msg::IntrusionDone(id, r) => self.on_intrusion_done(&id, r),
            Msg::Decided(id, r) => match r {
                Ok(text) => {
                    self.notify(text);
                    self.refresh_summary(&id);
                }
                Err(e) if self.limited_refusal(&id, &e) => {}
                Err(e) => self.fail(decision_failure(&e)),
            },
            Msg::Vuln(id, r) => self.on_vuln(&id, r),
            Msg::Forgot(id, r) => self.on_forgot(&id, r.is_ok()),
            Msg::Installed(r) => self.on_installed(r),
            Msg::Mcp(report, clients) => self.on_mcp(report, clients),
        }
    }

    fn on_qr_decoded(&mut self, r: Result<String, String>) {
        self.pair.decoding = false;
        match r {
            Ok(link) => {
                self.pair.link = link;
                self.pair.error = None;
                self.pair.detail = None;
            }
            Err(e) if e.is_empty() => {} // sélection annulée
            Err(e) => self.pair.error = Some(e),
        }
    }

    fn on_paired(&mut self, r: Result<Profile, Error>) {
        self.pair.busy = false;
        match r {
            Ok(p) => {
                let id = p.device_id.clone();
                self.save_profile(&p);
                self.pair.link.clear();
                let quiet = self.demo_quiet.clone().filter(|q| p.url == q.url().as_str());
                if let Some(d) = quiet.as_ref().or(self.demo.as_ref()) {
                    // Le faux dashboard confirme au bout de quelques secondes.
                    let (d2, id2) = (d.clone(), id.clone());
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_secs(4));
                        d2.approve(&id2);
                    });
                }
                // Le lien prérempli : le serveur de démonstration pas encore appairé
                let next = self
                    .demo
                    .iter()
                    .chain(&self.demo_quiet)
                    .find(|d| !self.profiles.iter().any(|q| q.url == d.url().as_str()))
                    .or(self.demo.as_ref());
                if let Some(link) = next.and_then(|d| d.pairing_link().ok()) {
                    self.pair.link = link.to_link();
                }
                if quiet.is_some() && self.is_screenshot() {
                    // Capture à deux serveurs : le principal ensuite
                    self.start_pairing();
                    return;
                }
                self.current = Some(id.clone());
                self.go(Page::Overview);
                self.select(&id);
                if matches!(self.run, RunMode::Screenshot { .. }) {
                    self.start_page_from_env();
                }
            }
            Err(e) => {
                self.pair.detail = Some(e.to_string());
                self.pair.error = Some(describe_pairing(&e));
            }
        }
    }

    fn on_status(&mut self, id: &str, r: Result<DeviceStatus, Error>) {
        match r {
            Ok(st) => {
                if let Some(mut p) = self.profile(id).cloned()
                    && p.status != st
                {
                    p.status = st;
                    self.save_profile(&p);
                    if st == DeviceStatus::Approved {
                        self.notify(format!("Appareil confirmé sur {}", p.name));
                        self.connect(id);
                    }
                }
            }
            Err(e) => self.view(id).error = Some(describe(&e)),
        }
    }

    fn on_connected(&mut self, id: &str, r: Result<Connection, Error>) {
        let v = self.view(id);
        v.connecting = false;
        match r {
            Ok(c) => {
                v.unreachable = None;
                v.conn = Some(Arc::new(Mutex::new(c)));
                self.refresh(id);
            }
            Err(e) => self.on_error(id, &e),
        }
    }

    fn on_summary(&mut self, id: &str, r: Result<Summary, Error>) {
        let v = self.view(id);
        v.loading = v.loading.saturating_sub(1);
        match r {
            Ok(s) => {
                if let Some(f) = s.limited_to() {
                    v.limit(f);
                }
                v.summary = Some(s);
                v.error = None;
                v.unreachable = None;
            }
            Err(e) => self.on_error(id, &e),
        }
    }

    fn on_findings(&mut self, id: &str, generation: u64, r: Result<Vec<Finding>, Error>) {
        let v = self.view(id);
        v.loading = v.loading.saturating_sub(1);
        if generation != v.findings_gen {
            return; // réponse d'un filtre déjà remplacé
        }
        match r {
            Ok(f) => {
                v.findings = f;
                v.findings_loaded = true;
            }
            Err(e) => self.on_error(id, &e),
        }
    }

    fn on_plan(&mut self, id: &str, r: Result<argonis_client::model::Plan, Error>) {
        let v = self.view(id);
        v.loading = v.loading.saturating_sub(1);
        match r {
            Ok(p) => {
                let fresh = fresh_urgent(self.urgent_seen.get(id), &p);
                self.urgent_seen
                    .insert(id.to_owned(), p.actions.iter().filter(|a| a.is_urgent()).map(|a| a.id.clone()).collect());
                let v = self.view(id);
                v.plan = Some(p);
                v.plan_unsupported = false;
                v.plan_error = None;
                v.unreachable = None;
                self.notify_urgent(id, &fresh);
            }
            // Un serveur d'avant le plan d'action : la vue d'ensemble le dit, sans erreur
            Err(Error::Api { status: 404 | 405, .. }) => {
                v.plan_unsupported = true;
                v.plan_error = None;
            }
            Err(e) => {
                v.plan_error = Some(describe(&e));
                self.on_error(id, &e);
            }
        }
    }

    /// Une notification du système par geste urgent nouveau ; au-delà de trois d'un coup, une
    /// seule qui les compte. Rien quand la fenêtre est au premier plan : la page le montre.
    fn notify_urgent(&self, id: &str, fresh: &[(String, String)]) {
        let focused = self.ctx.input(|i| i.viewport().focused) == Some(true);
        if fresh.is_empty() || focused || !self.settings.notifications || self.is_screenshot() {
            return;
        }
        let server = self.profiles.iter().find(|p| p.device_id == id).map_or("Argonis", |p| p.label());
        let quiet = notify::night();
        let notes: Vec<(notify::Note, &String)> = if let (true, Some((first, t))) = (fresh.len() > 3, fresh.first()) {
            let body = format!("{t}, et {} autres", fresh.len() - 1);
            let title = format!("{server} : {} gestes urgents", fresh.len());
            vec![(notify::Note { title, body, quiet }, first)]
        } else {
            let title = format!("{server} : geste urgent");
            fresh.iter().map(|(a, t)| (notify::Note { title: title.clone(), body: t.clone(), quiet }, a)).collect()
        };
        for (note, action) in notes {
            let (tx, ctx, id, action) = (self.tx.clone(), self.ctx.clone(), id.to_owned(), action.clone());
            notify::send(note, move || {
                let _ = tx.send(Msg::OpenGesture(id, action));
                ctx.request_repaint();
            });
        }
    }

    /// Le clic sur une notification : la fenêtre revient, sur le geste
    fn open_gesture(&mut self, id: &str, action: &str) {
        self.ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        self.ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        if self.profile(id).is_none() {
            return;
        }
        self.select(id);
        self.go(Page::Overview);
        pages::overview::focus(&self.ctx, action);
    }

    fn on_history(&mut self, id: &str, more: bool, r: Result<argonis_client::model::History, Error>) {
        let v = self.view(id);
        v.history_busy = false;
        match r {
            Ok(mut x) => {
                if more && let Some(old) = v.history.take() {
                    let mut evs = old.events;
                    evs.append(&mut x.events);
                    x.events = evs;
                }
                v.history = Some(x);
                v.history_unsupported = false;
            }
            Err(Error::Api { status: 404 | 405, .. }) => v.history_unsupported = true,
            Err(e) => self.on_error(id, &e),
        }
    }

    fn on_intrusion(&mut self, id: &str, r: Result<IntrusionReport, Error>) {
        let v = self.view(id);
        v.intrusion_busy = false;
        match r {
            Ok(x) => {
                v.intrusion = Some(x);
                v.intrusion_unsupported = false;
            }
            Err(Error::Api { status: 404 | 405, .. }) => v.intrusion_unsupported = true,
            Err(e) => self.on_error(id, &e),
        }
    }

    fn on_intrusion_done(&mut self, id: &str, r: Result<String, Error>) {
        match r {
            Ok(text) => {
                self.notify(text);
                self.refresh_intrusion(id);
            }
            Err(e) if self.limited_refusal(id, &e) => self.view(id).intrusion_busy = false,
            // Un serveur d'avant la v0.20 : rien ne lui a été envoyé, rien n'est validé
            Err(Error::Unsupported(why)) => {
                self.view(id).intrusion_busy = false;
                self.warn(format!("Rien n'est validé : {why}."));
            }
            Err(e) => {
                self.view(id).intrusion_busy = false;
                let stale = matches!(e.api_code(), Some(argonis_client::error::ApiCode::Other(c)) if c == "stale");
                if stale {
                    self.warn("La référence a changé depuis votre relecture : relisez la liste, puis validez.");
                    self.refresh_intrusion(id);
                } else {
                    self.fail(describe(&e));
                }
            }
        }
    }

    fn on_vuln(&mut self, id: &str, r: Result<Vuln, Error>) {
        let v = self.view(id);
        v.vuln_loading = false;
        match r {
            Ok(x) => v.vuln = Some(x),
            // Une fiche absente n'est pas une panne du serveur : un avis, rien de plus
            Err(e) if e.api_code() == Some(&argonis_client::error::ApiCode::NotFound) => {
                let msg = vuln_missing(v.limited.as_deref());
                self.warn(msg);
            }
            Err(e) => self.on_error(id, &e),
        }
    }

    fn on_forgot(&mut self, id: &str, told: bool) {
        if told {
            self.notify("Appareil révoqué et oublié.");
        } else {
            // Le profil local est supprimé quand même : la clé disparaît du poste.
            self.warn("Oublié ici, mais le serveur n'a pas pu être prévenu : révoquez ce poste dans son dashboard.");
        }
        self.remove_local(id);
    }

    fn on_installed(&mut self, r: Result<install::Installed, String>) {
        self.install = InstallState::None;
        match r {
            Ok(done) => {
                for f in &done.failed {
                    self.warn(format!("Raccourci non créé : {f}"));
                }
                if done.moved {
                    // Le programme installé prend le relais : celui-ci se ferme.
                    let _ = std::process::Command::new(&done.program).spawn();
                    self.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                } else {
                    self.notify("Argonis est installé sur ce poste.");
                }
            }
            Err(e) => self.fail(format!("Installation impossible : {e}")),
        }
    }

    fn on_mcp(&mut self, report: Option<Vec<Result<String, String>>>, clients: Vec<crate::mcp::setup::Client>) {
        self.mcp.busy = false;
        self.mcp.clients = Some(clients);
        if let Some(r) = report {
            self.mcp.report = Some(crate::mcp::setup::report(&r));
        }
    }

    /// Une écriture refusée à un appareil limité à un dossier : un avertissement qui le dit,
    /// pas une erreur ; la fonction est désormais masquée. Rend `false` pour toute autre erreur.
    fn limited_refusal(&mut self, id: &str, e: &Error) -> bool {
        let Some(folder) = e.limited_folder() else { return false };
        self.view(id).limit(&folder);
        self.warn(describe(e));
        true
    }

    fn on_error(&mut self, id: &str, e: &Error) {
        use argonis_client::error::ApiCode;
        // Un appareil limité à un dossier : la fonction se masque, ce n'est pas une panne
        if let Some(folder) = e.limited_folder() {
            self.view(id).limit(&folder);
            return;
        }
        let status = match e.api_code() {
            Some(ApiCode::Pending) => Some(DeviceStatus::Pending),
            Some(ApiCode::Rejected) => Some(DeviceStatus::Rejected),
            Some(ApiCode::Revoked) => Some(DeviceStatus::Revoked),
            _ => None,
        };
        let msg = describe(e);
        let v = self.view(id);
        if unreachable(e) {
            v.unreachable = Some(msg.clone());
        }
        v.error = Some(msg);
        if let Some(st) = status {
            v.conn = None;
            if let Some(mut p) = self.profile(id).cloned() {
                p.status = st;
                self.save_profile(&p);
            }
        }
    }

    /// Tâches périodiques : interrogation des appareils en attente, rafraîchissement,
    /// application des filtres tapés.
    fn tick(&mut self) {
        // Les autres projets restent à jour en arrière-plan (compteurs seulement), pour que
        // la page « Projets » et le rail montrent l'état de chacun sans l'ouvrir.
        let now = Instant::now();
        let every = self.settings.refresh.every();
        let others: Vec<String> = self
            .profiles
            .iter()
            .filter(|p| p.status == DeviceStatus::Approved && Some(&p.device_id) != self.current.as_ref())
            .map(|p| p.device_id.clone())
            .collect();
        for id in others {
            let v = self.view(&id);
            if v.conn.is_none() {
                if !v.connecting && v.error.is_none() {
                    self.connect(&id);
                }
            } else if v.loading == 0 && every.zip(v.last_refresh).is_some_and(|(e, t)| now - t >= e) {
                self.refresh_summary(&id);
            }
        }
        let Some(id) = self.current.clone() else {
            return;
        };
        let Some(p) = self.profile(&id).cloned() else {
            return;
        };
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
                } else if v.conn.is_some() && every.zip(v.last_refresh).is_some_and(|(e, t)| now - t >= e) {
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
                if let Some(e) = every {
                    self.ctx.request_repaint_after(e);
                }
            }
            DeviceStatus::Rejected | DeviceStatus::Revoked => {}
        }
    }

    /// En mode capture : après quelques images, demande l'image de la fenêtre, l'enregistre et ferme.
    fn drive_screenshot(&mut self, ctx: &egui::Context) {
        // `ARGONIS_VULN=<id>` ouvre, en capture, le panneau d'une faille
        if let RunMode::Screenshot { frames, .. } = &self.run
            && *frames == 100
            && let (Ok(v), Some(id)) = (std::env::var("ARGONIS_VULN"), self.current.clone())
        {
            self.open_vuln(&id, &v);
        }
        let RunMode::Screenshot { path, frames, done } = &mut self.run else { return };
        *frames += 1;
        if done.load(Ordering::Relaxed) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        // Le temps de se connecter au faux serveur et de charger ses données
        if *frames == 150 {
            let (path, done) = (path.clone(), Arc::clone(done));
            ctx.request_screenshot(move |img| {
                let [w, h] = img.resolution();
                let raw: Vec<u8> = img.pixels().iter().flat_map(egui::Color32::to_array).collect();
                if let Some(out) = image::RgbaImage::from_raw(num::u32_of_len(w), num::u32_of_len(h), raw) {
                    let _ = out.save(&path);
                }
                done.store(true, Ordering::Relaxed);
            });
        }
        ctx.request_repaint();
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        motion::set_enabled(
            !self.settings.reduce_motion && !self.settings.sober && matches!(self.run, RunMode::Normal),
        );
        while let Ok(m) = self.rx.try_recv() {
            self.handle(m);
        }
        self.tick();
        self.drive_screenshot(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        shell::root(self, ui);
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.settings.save();
        // Ferme proprement les sessions ouvertes (au mieux, sans attendre longtemps).
        for v in self.views.values() {
            if let Some(c) = &v.conn
                && let Ok(c) = c.try_lock()
            {
                let _ = c.logout();
            }
        }
        if self.restarting {
            self.updater.relaunch();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use argonis_client::error::ApiCode;

    #[test]
    fn only_transport_failures_make_a_server_unreachable() {
        assert!(unreachable(&Error::Transport("délai dépassé".into())));
        let api = |status| Error::Api { status, code: ApiCode::NotFound, message: String::new() };
        assert!(unreachable(&api(503)));
        // Le serveur a répondu : une 404 (serveur ancien) ou une erreur d'API n'est pas une panne
        assert!(!unreachable(&api(404)));
        assert!(!unreachable(&Error::Decode("json".into())));
        // Un certificat changé n'est pas une panne réseau : on refuse de croire le serveur
        assert!(!unreachable(&Error::Transport(PIN.into())));
    }

    #[test]
    fn only_a_new_urgent_gesture_is_notified() {
        use argonis_client::model::{Action, Plan};
        let act =
            |id: &str, urgent| Action { id: id.into(), title: format!("geste {id}"), urgent, ..Default::default() };
        let plan = Plan { actions: vec![act("a", true), act("b", true), act("c", false)], ..Default::default() };
        // Le premier plan d'un serveur ne notifie rien : ce qui était là l'était déjà
        assert_eq!(fresh_urgent(None, &plan), Vec::<(String, String)>::new());
        let seen: BTreeSet<String> = ["a".to_owned()].into();
        // Un geste urgent inconnu, une notification ; jamais pour un geste qui n'est pas urgent
        assert_eq!(fresh_urgent(Some(&seen), &plan), vec![("b".to_owned(), "geste b".to_owned())]);
        // Des correctifs que la machine installera seule cette nuit : rien à faire, rien à notifier
        let mut plan = plan;
        plan.actions[1].auto =
            Some(argonis_client::model::ActionAuto { state: "pending".into(), ..Default::default() });
        assert_eq!(fresh_urgent(Some(&seen), &plan), Vec::<(String, String)>::new());
        // L'entretien n'est jamais urgent, même marqué comme tel
        plan.actions[1] = Action { kind: "backup".into(), ..act("d", true) };
        assert_eq!(fresh_urgent(Some(&seen), &plan), Vec::<(String, String)>::new());
    }

    #[test]
    fn a_decision_refused_says_why_in_one_sentence() {
        let api = |status, message: &str| Error::Api { status, code: ApiCode::NotFound, message: message.into() };
        assert!(decision_failure(&api(404, "geste inconnu ou déjà fait")).contains("plus dans le plan"));
        let old = api(404, "le serveur a répondu 404 Not Found");
        assert!(decision_failure(&old).contains("mettez-le à jour"), "{}", decision_failure(&old));
    }

    #[test]
    fn a_folder_device_is_limited_not_broken() {
        let e = Error::Api {
            status: 403,
            code: ApiCode::Forbidden,
            message: "appareil limité au dossier clients : route de toute la flotte, ou écriture".into(),
        };
        assert!(!unreachable(&e));
        assert!(describe(&e).starts_with("Cet accès ne voit que le dossier clients"), "{}", describe(&e));
        let mut v = ServerView::default();
        v.limit("clients");
        // Un refus muet ne fait pas oublier le dossier déjà connu
        v.limit("");
        assert_eq!(v.limited.as_deref(), Some("clients"));
        assert_eq!(limited_sentence(""), "Cet accès ne voit qu'un dossier");
        // v0.19 : la fiche d'une faille absente du dossier répond 404, comme une faille inconnue
        assert!(vuln_missing(Some("clients")).starts_with("Faille absente de ce que voit cet accès (dossier clients)"));
        assert_eq!(vuln_missing(None), "Faille inconnue de ce serveur.");
    }

    const PIN: &str =
        "connexion impossible : certificat inattendu : l'empreinte ne correspond pas à celle de l'appairage";

    #[test]
    fn each_failure_says_what_to_do_in_one_sentence() {
        let t = |m: &str| describe(&Error::Transport(m.into()));
        assert!(t(PIN).contains("a changé depuis l'appairage"), "{}", t(PIN));
        assert!(t("tcp connect error: Connection refused (os error 111)").contains("refuse la connexion"));
        assert!(t("dns error: failed to lookup address information").contains("introuvable"));
        assert!(t("operation timed out").contains("ne répond pas"));
        assert!(t("network unreachable").starts_with("Serveur injoignable"));
        let api = |status, code| Error::Api { status, code, message: "interne".into() };
        assert!(describe(&api(401, ApiCode::Unauthorized)).contains("appairez-le à nouveau"));
        assert!(describe(&api(500, ApiCode::Internal)).contains("journaux"));
        assert!(describe(&api(502, ApiCode::Other(String::new()))).contains("mandataire"));
        // Pendant l'appairage, le certificat vient du QR code
        assert!(describe_pairing(&Error::Transport(PIN.into())).contains("QR code"));
        for e in [
            Error::Transport(PIN.into()),
            Error::Transport("x".into()),
            Error::Decode("json".into()),
            api(401, ApiCode::Unauthorized),
            api(400, ApiCode::InvalidCode),
        ] {
            let s = describe(&e);
            // Une phrase, qui dit quoi faire après les deux-points
            assert!(s.contains(" : ") && s.ends_with('.'), "{s}");
        }
    }
}
