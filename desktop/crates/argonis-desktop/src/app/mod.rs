//! État de l'application, travaux en arrière-plan et navigation.
//!
//! Le réseau et les fichiers passent par des threads ; chaque résultat revient à l'interface par
//! un message, traité au début de l'image suivante. Les demandes à un même serveur partent en
//! parallèle sur la même session.

mod actions;
mod data;
mod describe;
pub mod need;
mod pair;
mod screen;
mod screens;
mod setup;
mod shell;

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant, SystemTime};

use argonis_client::error::{ApiCode, Error};
use argonis_client::mock::MockServer;
use argonis_client::model::{DeviceStatus, History, IntrusionReport, Plan, Summary, Vuln};
use argonis_client::{Client, Connection, PairingLink, Profile, ProfileStore};
use eframe::egui;

use crate::common::num;
use crate::common::settings::Settings;
use crate::platform::{install, notify, update};
use crate::ui::motion;
use crate::ui::palette::Palette;
use crate::ui::widgets::{Toast, ToastKind};
use crate::views::{ViewId, findings};
use data::ServerData;
use describe::{describe, describe_pairing, unreachable};
use screen::TableState;

/// Interrogation de l'état d'un appareil en attente de confirmation.
const POLL_PENDING_EVERY: Duration = Duration::from_secs(3);

pub enum Msg {
    Paired(Result<Profile, Error>),
    QrDecoded(Result<String, String>),
    Status(String, Result<DeviceStatus, Error>),
    Connected(String, Result<Connection, Error>),
    Summary(String, u64, Result<Summary, Error>),
    Plan(String, u64, Result<Plan, Error>),
    Findings(String, u64, Result<findings::Data, Error>),
    History(String, u64, Result<History, Error>),
    Intrusion(String, u64, Result<IntrusionReport, Error>),
    Vuln(String, String, Result<Vuln, Error>),
    /// Une écriture (décision, validation) : le texte du succès, puis ce qu'il faut relire
    Written(String, Reload, Result<String, Error>),
    Forgot(String, Result<(), Error>),
    Installed(Result<install::Installed, String>),
    /// L'inscription du serveur MCP auprès des assistants (puis leur état)
    Mcp(Option<Vec<Result<String, String>>>, Vec<crate::mcp::setup::Client>),
    /// Un clic sur la notification d'un geste urgent : (serveur, geste)
    OpenGesture(String, String),
}

/// Ce qu'une écriture a changé
#[derive(Clone, Copy)]
pub enum Reload {
    Plan,
    Intrusion,
}

/// Comment tourne l'application : normalement, ou pour une capture (`--screenshot`).
pub enum RunMode {
    Normal,
    Screenshot { path: PathBuf, frames: u32, done: Arc<AtomicBool> },
}

/// Le serveur MCP chez les assistants (vue Réglages)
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

pub struct App {
    pub ctx: egui::Context,
    pub store: ProfileStore,
    pub profiles: Vec<Profile>,
    pub view: ViewId,
    /// L'écran d'appairage est ouvert
    pub pairing: bool,
    /// Le serveur ouvert (identifiant de l'appareil).
    pub current: Option<String>,
    pub pair: PairForm,
    pub servers: HashMap<String, ServerData>,
    /// Filtre, tri, curseur et sélection de chaque tableau
    tables: HashMap<ViewId, TableState>,
    pub demo: Option<MockServer>,
    /// Un second faux serveur, calme (`ARGONIS_DEMO_SERVERS=2`)
    demo_quiet: Option<MockServer>,
    /// Après l'oubli d'un serveur refusé, repartir sur l'appairage
    repair: bool,
    pub toasts: Vec<Toast>,
    pub settings: Settings,
    pub updater: update::Updater,
    pub install: InstallState,
    pub mcp: McpState,
    /// Par serveur, les gestes urgents déjà connus : seul un geste urgent nouveau se notifie
    urgent_seen: HashMap<String, BTreeSet<String>>,
    pub palette: Palette,
    pub run: RunMode,
    /// La mise à jour a été installée : on ferme, `on_exit` lance le nouveau programme.
    restarting: bool,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
}

/// Le second faux serveur, calme, de la démonstration à plusieurs serveurs
fn quiet_demo(demo: Option<&MockServer>) -> Option<MockServer> {
    if demo.is_some() && std::env::var("ARGONIS_DEMO_SERVERS").is_ok_and(|v| v == "2") {
        MockServer::start_quiet("Préproduction").ok()
    } else {
        None
    }
}

/// Les gestes urgents du plan que `seen` ne connaît pas : (identifiant, titre). Le premier plan
/// lu d'un serveur (`seen` absent) n'en a aucun de nouveau : on ne notifie pas ce qui était là.
fn fresh_urgent(seen: Option<&BTreeSet<String>>, p: &Plan) -> Vec<(String, String)> {
    let Some(seen) = seen else { return Vec::new() };
    p.actions
        .iter()
        .filter(|a| a.is_urgent() && !a.installs_itself() && !seen.contains(&a.id))
        .map(|a| (a.id.clone(), a.title.clone()))
        .collect()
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
            Err(e) => (Vec::new(), Some(format!("Serveurs enregistrés illisibles ({}) : {e}", store.path().display()))),
        };
        let mut pair = PairForm {
            device_name: gethostname::gethostname().to_string_lossy().chars().take(64).collect(),
            error: load_error,
            ..Default::default()
        };
        // En démonstration, le lien est prérempli et le faux dashboard confirme tout seul.
        if let Some(link) = demo.as_ref().and_then(|d| d.pairing_link().ok()) {
            pair.link = link.to_link();
        }
        let current = profiles
            .iter()
            .find(|p| p.device_id == settings.last_server)
            .or_else(|| profiles.first())
            .map(|p| p.device_id.clone());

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
            view: ViewId::default(),
            pairing: current.is_none(),
            current,
            pair,
            servers: HashMap::new(),
            tables: HashMap::new(),
            demo,
            demo_quiet,
            repair: false,
            toasts: Vec::new(),
            settings,
            updater,
            install: install_state,
            mcp: McpState::default(),
            urgent_seen: HashMap::new(),
            palette: Palette::default(),
            run,
            restarting: false,
            tx,
            rx,
        };
        app.start_view_from_env();
        app.pair_for_screenshot();
        app
    }

    /// Capture sur la démonstration : les faux serveurs confirment tout de suite, la vue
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

    /// `ARGONIS_PAGE=actions|findings|journal|intrusions|machines|settings|pair` (captures)
    fn start_view_from_env(&mut self) {
        let Ok(p) = std::env::var("ARGONIS_PAGE") else { return };
        self.pairing = p == "pair";
        self.view = match p.as_str() {
            "findings" => ViewId::Findings,
            "journal" => ViewId::Journal,
            "intrusions" => ViewId::Intrusions,
            "machines" => ViewId::Machines,
            "settings" => ViewId::Settings,
            _ => ViewId::Actions,
        };
    }

    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.device_id == id)
    }

    pub fn server(&mut self, id: &str) -> &mut ServerData {
        self.servers.entry(id.to_owned()).or_default()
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

    /// Ouvre une vue.
    pub fn go(&mut self, view: ViewId) {
        self.pairing = false;
        if self.view != view {
            self.view = view;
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

    /// Donne un nom au serveur, sur ce poste.
    pub fn rename_server(&mut self, id: &str, alias: &str) {
        match self.store.rename(id, alias) {
            Ok(all) => self.profiles = all,
            Err(e) => self.fail(format!("Renommage impossible : {e}")),
        }
    }

    // ---- Serveur ----

    fn poll_status(&mut self, id: &str) {
        let Some(p) = self.profile(id).cloned() else { return };
        self.server(id).last_poll = Some(Instant::now());
        let id = id.to_owned();
        self.spawn(move || {
            let r = Client::new(&p.url, &p.pin).and_then(|c| c.status(&p.device_id));
            Msg::Status(id, r)
        });
    }

    pub fn connect(&mut self, id: &str) {
        let Some(p) = self.profile(id).cloned() else { return };
        let v = self.server(id);
        if v.connecting {
            return;
        }
        v.connecting = true;
        v.error = None;
        let id = id.to_owned();
        self.spawn(move || Msg::Connected(id, Connection::open(&p)));
    }

    /// Lit ce qui manque ou a vieilli, pour ce qu'on regarde : le résumé et le plan toujours
    /// (le rail et les alertes s'en servent), le reste quand sa vue est ouverte
    fn load(&mut self, id: &str, open_view: Option<ViewId>) {
        let palette = self.palette.open;
        let v = self.server(id);
        let Some(conn) = v.conn.clone() else { return };
        let limited = v.is_limited();
        if v.summary.needs_load() {
            let (ticket, id, c) = (v.summary.start(), id.to_owned(), Arc::clone(&conn));
            v.last_refresh = Some(Instant::now());
            self.spawn(move || Msg::Summary(id, ticket, c.summary()));
        }
        let v = self.server(id);
        if v.plan.needs_load() {
            let (ticket, id, c) = (v.plan.start(), id.to_owned(), Arc::clone(&conn));
            self.spawn(move || Msg::Plan(id, ticket, c.actions()));
        }
        let Some(view) = open_view else { return };
        let v = self.server(id);
        if (view == ViewId::Findings || palette) && v.findings.needs_load() {
            let (ticket, id, c) = (v.findings.start(), id.to_owned(), Arc::clone(&conn));
            self.spawn(move || Msg::Findings(id, ticket, data::load_findings(&c)));
        }
        // Un appareil limité à un dossier ne lit ni le journal ni les intrusions (toute la flotte)
        if limited {
            return;
        }
        let v = self.server(id);
        if view == ViewId::Journal && v.history.needs_load() {
            let (ticket, id, c) = (v.history.start(), id.to_owned(), Arc::clone(&conn));
            self.spawn(move || Msg::History(id, ticket, data::load_history(&c)));
        }
        let v = self.server(id);
        if v.intrusion.needs_load() {
            let (ticket, id) = (v.intrusion.start(), id.to_owned());
            self.spawn(move || Msg::Intrusion(id, ticket, conn.intrusion(true)));
        }
    }

    /// Tout relire : les données affichées restent en attendant
    pub fn refresh(&mut self, id: &str) {
        let v = self.server(id);
        v.expire();
        v.last_refresh = Some(Instant::now());
        v.error = None;
        if v.conn.is_none() {
            self.connect(id);
        }
    }

    /// « Réessayer » après un échec de lecture
    pub fn retry(&mut self, id: &str) {
        self.refresh(id);
    }

    pub fn refresh_current(&mut self) {
        if let Some(id) = self.current.clone()
            && self.profile(&id).is_some_and(|p| p.status == DeviceStatus::Approved)
        {
            self.refresh(&id);
        }
    }

    /// Révoque l'appareil sur le serveur (si possible) puis supprime le profil local.
    pub fn forget(&mut self, id: &str) {
        let conn = self.server(id).conn.clone();
        let id2 = id.to_owned();
        self.spawn(move || {
            let r = conn.map_or(Ok(()), |c| c.forget());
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
        self.servers.remove(id);
        self.urgent_seen.remove(id);
        if self.current.as_deref() == Some(id) {
            self.current = self.profiles.first().map(|p| p.device_id.clone());
        }
        self.pairing = std::mem::take(&mut self.repair) || self.current.is_none();
    }

    /// Ouvre un serveur.
    pub fn select(&mut self, id: &str) {
        self.current = Some(id.to_owned());
        if self.settings.last_server != id {
            id.clone_into(&mut self.settings.last_server);
            self.settings.save();
        }
        // La sélection, la ligne ouverte et le geste armé appartiennent au serveur précédent
        for t in self.tables.values_mut() {
            t.follow_server(id);
        }
        self.pairing = false;
        if self.view == ViewId::Settings {
            self.go(ViewId::Actions);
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

    // ---- Messages ----

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::QrDecoded(r) => self.on_qr_decoded(r),
            Msg::Paired(r) => self.on_paired(r),
            Msg::Status(id, r) => self.on_status(&id, r),
            Msg::Connected(id, r) => self.on_connected(&id, r),
            Msg::Summary(id, ticket, r) => self.on_summary(&id, ticket, r),
            Msg::Plan(id, ticket, r) => self.on_plan(&id, ticket, r),
            Msg::Findings(id, ticket, r) => {
                let e = self.server(&id).findings.finish(ticket, r);
                self.settle(&id, e);
            }
            Msg::History(id, ticket, r) => {
                let e = self.server(&id).history.finish(ticket, r);
                self.settle(&id, e);
            }
            Msg::Intrusion(id, ticket, r) => {
                let e = self.server(&id).intrusion.finish(ticket, r);
                self.settle(&id, e);
            }
            Msg::Vuln(id, vuln, r) => self.on_vuln(&id, &vuln, r),
            Msg::Written(id, reload, r) => self.on_written(&id, reload, r),
            Msg::OpenGesture(id, action) => self.notification_clicked(&id, &action),
            Msg::Forgot(id, r) => self.on_forgot(&id, r.is_ok()),
            Msg::Installed(r) => self.on_installed(r),
            Msg::Mcp(report, clients) => self.on_mcp(report, clients),
        }
    }

    /// Après une réponse : l'erreur éventuelle, sinon le serveur est joignable
    fn settle(&mut self, id: &str, error: Option<Error>) {
        match error {
            Some(e) => self.on_error(id, &e),
            None => self.server(id).unreachable = None,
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
                if self.prepare_demo(&p, &id) {
                    return;
                }
                self.select(&id);
                if self.is_screenshot() {
                    self.start_view_from_env();
                }
            }
            Err(e) => {
                self.pair.detail = Some(e.to_string());
                self.pair.error = Some(describe_pairing(&e));
            }
        }
    }

    /// Démonstration : le faux dashboard confirme, et le lien suivant est prérempli. Rend vrai
    /// quand un autre appairage part aussitôt (capture à deux serveurs).
    fn prepare_demo(&mut self, p: &Profile, id: &str) -> bool {
        let quiet = self.demo_quiet.clone().filter(|q| p.url == q.url().as_str());
        if let Some(d) = quiet.as_ref().or(self.demo.as_ref()) {
            // Le faux dashboard confirme au bout de quelques secondes.
            let (d2, id2) = (d.clone(), id.to_owned());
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
        let again = quiet.is_some() && self.is_screenshot();
        if again {
            self.start_pairing();
        }
        again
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
                        self.notify(format!("Appareil confirmé sur {}", p.label()));
                        self.connect(id);
                    }
                }
            }
            Err(e) => self.server(id).error = Some(describe(&e)),
        }
    }

    fn on_connected(&mut self, id: &str, r: Result<Connection, Error>) {
        let v = self.server(id);
        v.connecting = false;
        match r {
            Ok(c) => {
                v.unreachable = None;
                v.error = None;
                v.conn = Some(Arc::new(c));
            }
            Err(e) => {
                v.error = Some(describe(&e));
                self.on_error(id, &e);
            }
        }
    }

    fn on_summary(&mut self, id: &str, ticket: u64, r: Result<Summary, Error>) {
        let v = self.server(id);
        if let Some(folder) = r.as_ref().ok().and_then(Summary::limited_to) {
            v.limit(folder);
        }
        let e = v.summary.finish(ticket, r);
        self.settle(id, e);
    }

    fn on_plan(&mut self, id: &str, ticket: u64, r: Result<Plan, Error>) {
        let v = self.servers.entry(id.to_owned()).or_default();
        let before = v.plan.version;
        let e = v.plan.finish(ticket, r);
        let fresh = v.plan.data.as_ref().filter(|_| v.plan.version != before).map(|p| {
            let urgent: BTreeSet<String> = p.actions.iter().filter(|a| a.is_urgent()).map(|a| a.id.clone()).collect();
            (fresh_urgent(self.urgent_seen.get(id), p), urgent)
        });
        if let Some((fresh, urgent)) = fresh {
            self.urgent_seen.insert(id.to_owned(), urgent);
            self.notify_urgent(id, &fresh);
        }
        self.settle(id, e);
    }

    /// Une notification du système par geste urgent nouveau ; au-delà de trois d'un coup, une
    /// seule qui les compte. Rien quand la fenêtre est au premier plan : la vue le montre.
    fn notify_urgent(&self, id: &str, fresh: &[(String, String)]) {
        let focused = self.ctx.input(|i| i.viewport().focused) == Some(true);
        if fresh.is_empty() || focused || !self.settings.notifications || self.is_screenshot() {
            return;
        }
        let server = self.profile(id).map_or("Argonis", Profile::label);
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
            notify::send(&note, move || {
                let _ = tx.send(Msg::OpenGesture(id, action));
                ctx.request_repaint();
            });
        }
    }

    /// Le clic sur une notification : la fenêtre revient, sur le geste
    fn notification_clicked(&mut self, id: &str, action: &str) {
        self.ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        self.ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        if self.profile(id).is_some() {
            self.select(id);
            self.open_gesture(id, action);
        }
    }

    fn on_written(&mut self, id: &str, reload: Reload, r: Result<String, Error>) {
        match r {
            Ok(text) => {
                self.notify(text);
                self.expire(id, reload);
            }
            Err(e) if self.limited_refusal(id, &e) => {}
            // Un serveur trop ancien pour cette validation : rien ne lui a été envoyé
            Err(Error::Unsupported(why)) => self.warn(format!("Rien n'est validé : {why}.")),
            Err(e) if matches!(e.api_code(), Some(ApiCode::Other(c)) if c == "stale") => {
                self.warn("La référence a changé depuis votre relecture : relisez la liste, puis validez.");
                self.expire(id, reload);
            }
            Err(e) => {
                let message = match reload {
                    Reload::Plan => describe::decision_failure(&e),
                    Reload::Intrusion => describe(&e),
                };
                self.fail(message);
            }
        }
    }

    fn expire(&mut self, id: &str, reload: Reload) {
        let v = self.server(id);
        match reload {
            Reload::Plan => v.plan.expire(),
            Reload::Intrusion => v.intrusion.expire(),
        }
    }

    fn on_vuln(&mut self, id: &str, vuln: &str, r: Result<Vuln, Error>) {
        let v = self.server(id);
        if v.sheet_pending.as_deref() == Some(vuln) {
            v.sheet_pending = None;
        }
        match r {
            Ok(x) => v.keep_sheet(x),
            // Une fiche absente n'est pas une panne du serveur : une fiche vide le retient
            Err(e) if e.api_code() == Some(&ApiCode::NotFound) => {
                let message = describe::vuln_missing(v.limited.as_deref());
                v.keep_sheet(Vuln { id: vuln.to_owned(), details: message, ..Default::default() });
            }
            Err(e) => {
                v.keep_sheet(Vuln { id: vuln.to_owned(), ..Default::default() });
                self.on_error(id, &e);
            }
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
        self.server(id).limit(&folder);
        self.warn(describe(e));
        true
    }

    fn on_error(&mut self, id: &str, e: &Error) {
        // Un appareil limité à un dossier : la fonction se masque, ce n'est pas une panne
        if let Some(folder) = e.limited_folder() {
            self.server(id).limit(&folder);
            return;
        }
        let status = match e.api_code() {
            Some(ApiCode::Pending) => Some(DeviceStatus::Pending),
            Some(ApiCode::Rejected) => Some(DeviceStatus::Rejected),
            Some(ApiCode::Revoked) => Some(DeviceStatus::Revoked),
            _ => None,
        };
        let v = self.server(id);
        if unreachable(e) {
            v.unreachable = Some(describe(e));
        }
        if let Some(st) = status {
            v.conn = None;
            if let Some(mut p) = self.profile(id).cloned() {
                p.status = st;
                self.save_profile(&p);
            }
        }
    }

    // ---- Boucle ----

    /// Tâches périodiques : interrogation des appareils en attente, connexion, lectures et
    /// actualisation.
    fn tick(&mut self) {
        let now = Instant::now();
        let every = self.settings.refresh.every();
        let approved: Vec<String> =
            self.profiles.iter().filter(|p| p.status == DeviceStatus::Approved).map(|p| p.device_id.clone()).collect();
        // Tous les serveurs restent à jour : le menu montre ce que chacun demande
        for id in approved {
            let open = (self.current.as_deref() == Some(id.as_str())).then_some(self.view);
            let v = self.server(&id);
            if v.conn.is_none() {
                if !v.connecting && v.error.is_none() {
                    self.connect(&id);
                }
                continue;
            }
            if every.zip(v.last_refresh).is_some_and(|(e, t)| now - t >= e) {
                self.refresh(&id);
            }
            self.load(&id, open);
        }
        self.tick_pending(now);
        if let Some(e) = every {
            self.ctx.request_repaint_after(e);
        }
    }

    fn tick_pending(&mut self, now: Instant) {
        let Some(id) = self.current.clone() else { return };
        if self.profile(&id).is_some_and(|p| p.status == DeviceStatus::Pending) {
            if self.server(&id).last_poll.is_none_or(|t| now - t >= POLL_PENDING_EVERY) {
                self.poll_status(&id);
            }
            self.ctx.request_repaint_after(POLL_PENDING_EVERY);
        }
    }

    /// En mode capture : après quelques images, demande l'image de la fenêtre, l'enregistre et ferme.
    fn drive_screenshot(&mut self, ctx: &egui::Context) {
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
        if *frames == 100 {
            self.stage_screenshot();
        }
    }

    /// `ARGONIS_OPEN=<rang>` ouvre une ligne, `ARGONIS_PALETTE=1` la palette,
    /// `ARGONIS_FAB=1` le bouton flottant
    fn stage_screenshot(&mut self) {
        let view = self.view;
        let table = self.tables.entry(view).or_insert_with(|| TableState::new(view));
        if let Some(n) = std::env::var("ARGONIS_OPEN").ok().and_then(|v| v.parse().ok()) {
            table.open_nth = Some(n);
        }
        if std::env::var("ARGONIS_FAB").is_ok_and(|v| v == "1") {
            table.show_actions();
        }
        if std::env::var("ARGONIS_PALETTE").is_ok_and(|v| v == "1") {
            self.palette.toggle();
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        motion::set_enabled(!self.settings.reduce_motion && matches!(self.run, RunMode::Normal));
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
        // Ferme les sessions ouvertes, sauf vers un serveur qui ne répond pas
        for v in self.servers.values() {
            if let Some(c) = &v.conn
                && v.unreachable.is_none()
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

    #[test]
    fn only_a_new_urgent_gesture_is_notified() {
        use argonis_client::model::Action;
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
}
