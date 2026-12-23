//! Argonis Desktop se met à jour tout seul : une version publiée cherche une version plus récente,
//! la télécharge en arrière-plan et s'échange avec elle quand la personne clique l'avis de la barre
//! d'état.
//!
//! Le flux se lit en HTTPS seulement, ses réponses sont plafonnées, et le programme n'est gardé que
//! s'il a la taille et le SHA-256 annoncés, et si la version du flux est celle de sa release. Quand
//! la clé publique Ed25519 est posée à la compilation (`ARGONIS_UPDATE_KEY`), le flux doit en plus
//! être signé : déposer des fichiers sur une release ne suffit plus à installer un programme chez
//! les utilisateurs. La signature ne vaut que ce que vaut l'accès à la clé privée : qui peut faire
//! tourner la CI de publication avec elle peut signer (voir docs/RELEASING.md).
//!
//! Le flux, ce sont les releases GitHub du dépôt (public) : la plus récente release stable
//! `desktop-v*` (ni brouillon ni bêta) porte deux fichiers que la CI écrit (`tools/release/feed.sh`) :
//! * `update.json` : la version et, par plateforme, le fichier du programme, sa taille et son SHA-256 ;
//! * `update.json.sig` : la signature du fichier précédent, quand les releases sont signées ;
//! * `argonis-desktop-<plateforme>.gz` : le programme, compressé.
//!
//! Une version publiée (stable ou bêta) suit la dernière version stable ; toute autre compilation
//! (`-dev`) ne suit rien, comme un binaire installé là où il ne peut pas se remplacer (`/usr/bin`, une image `AppImage`). Voir docs/RELEASING.md, « Mises à jour ».
//!
//! Un seul fil, endormi presque tout le temps : un coup d'œil toutes les `EVERY` (une petite
//! requête). Le nouveau programme est écrit à côté de l'actuel (`argonis-desktop.new`) une fois sa
//! taille et son SHA-256 conformes au flux. L'installer renomme le programme en marche en `.old`
//! (Windows comme Linux permettent de renommer un programme qui tourne, pas de l'écraser), met le
//! nouveau à sa place et le lance une fois la fenêtre fermée ; le démarrage suivant attend la
//! disparition de l'ancien et supprime le `.old` (`settle`).

use crate::common::sync;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use eframe::egui;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::common::version::{RELEASES_API, RELEASES_URL, VERSION};

/// L'index du flux, à côté du programme
pub const MANIFEST: &str = "update.json";
/// La signature de l'index
const SIGNATURE: &str = "update.json.sig";
/// La clé publique Ed25519 des mises à jour (64 chiffres hexadécimaux), posée à la compilation
const UPDATE_KEY: Option<&str> = option_env!("ARGONIS_UPDATE_KEY");
/// Au-delà, une réponse n'est pas celle qu'on attend
const MAX_RELEASES: u64 = 8 << 20;
const MAX_MANIFEST: u64 = 64 << 10;
/// Le nom de la plateforme de ce binaire dans le flux ; None là où rien n'est publié
pub const TARGET: Option<&str> = if cfg!(all(windows, target_arch = "x86_64")) {
    Some("windows-x64")
} else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    Some("linux-x64")
} else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    Some("macos-arm64")
} else {
    None
};

/// Entre deux coups d'œil au flux
const EVERY: Duration = Duration::from_mins(30);
/// Le premier, une fois l'application démarrée
const FIRST: Duration = Duration::from_secs(8);
/// En pause (mises à jour coupées), à quelle fréquence regarder si c'est fini
const PAUSED: Duration = Duration::from_secs(30);
/// Le téléchargement du programme peut durer jusque-là
const DOWNLOAD: Duration = Duration::from_mins(10);
/// Un programme décompressé ne dépasse jamais cette taille : un flux qui dit autre chose n'est pas le nôtre
const MAX_SIZE: u64 = 256 << 20;

// ---- Versions

/// Où en est une version avant sa publication : `-dev`, `-beta.N`, publiée
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Stage {
    Dev,
    Beta(u32),
    Stable,
}

/// Une version d'Argonis Desktop, ordonnée : `0.4.0-beta.1` < `0.4.0` < `0.5.0-beta.1`. Ce qui suit
/// un `+` (le commit) nomme la compilation et ne l'ordonne pas.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Version {
    core: (u32, u32, u32),
    stage: Stage,
}

impl Version {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().split('+').next()?;
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (s, None),
        };
        let mut n = core.split('.').map(|p| p.parse::<u32>().ok().filter(|_| p.bytes().all(|b| b.is_ascii_digit())));
        let core = (n.next()??, n.next()??, n.next()??);
        if n.next().is_some() {
            return None;
        }
        let stage = match pre {
            None => Stage::Stable,
            Some("dev") => Stage::Dev,
            Some(p) => {
                let (name, n) = p.split_once('.')?;
                let n = n.parse::<u32>().ok().filter(|_| n.bytes().all(|b| b.is_ascii_digit()))?;
                match name {
                    "beta" => Stage::Beta(n),
                    _ => return None,
                }
            }
        };
        Some(Self { core, stage })
    }

    /// Les versions que ce binaire suit ; None pour une compilation jamais publiée
    pub const fn follows_releases(&self) -> bool {
        matches!(self.stage, Stage::Stable | Stage::Beta(_))
    }
}

/// Une version comme l'avis la dit : sans son commit
pub fn short(version: &str) -> &str {
    version.split('+').next().unwrap_or(version)
}

/// Le dossier des fichiers d'une release (avec son `/` final)
fn feed_url(tag: &str) -> String {
    format!("{RELEASES_URL}/download/{tag}/")
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// Le tag de la plus récente version stable d'Argonis Desktop parmi les releases du dépôt (le
/// serveur Argonis y publie aussi les siennes, `vX.Y.Z`, ignorées ici)
fn latest_tag(releases: &str) -> Result<Option<String>, String> {
    let all: Vec<Release> = serde_json::from_str(releases).map_err(|e| format!("releases illisibles : {e}"))?;
    Ok(all
        .into_iter()
        .filter(|r| !r.draft && !r.prerelease)
        .filter_map(|r| {
            let v = Version::parse(r.tag_name.strip_prefix("desktop-v")?)?;
            (v.stage == Stage::Stable).then_some((v, r.tag_name))
        })
        .max_by_key(|(v, _)| *v)
        .map(|(_, t)| t))
}

// ---- Le flux

#[derive(Deserialize, Debug)]
struct Manifest {
    version: String,
    /// Par plateforme (`TARGET`)
    assets: std::collections::HashMap<String, Asset>,
}

#[derive(Deserialize, Clone, Debug)]
struct Asset {
    /// Le programme compressé, un fichier à côté du manifeste
    file: String,
    /// Du programme lui-même (décompressé), en hexadécimal
    sha256: String,
    /// Du programme lui-même, en octets
    size: u64,
}

impl Asset {
    /// Un flux ne se suit que dans son propre dossier, vers un programme de taille crédible
    fn checked(&self) -> Result<&Self, String> {
        let plain = !self.file.is_empty()
            && !self.file.starts_with('.')
            && self.file.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        let hash = self.sha256.len() == 64 && self.sha256.bytes().all(|b| b.is_ascii_hexdigit());
        if plain && hash && self.size > 0 && self.size <= MAX_SIZE {
            Ok(self)
        } else {
            Err(format!("entrée du flux refusée ({})", self.file))
        }
    }
}

/// Ce qu'un manifeste offre à ce binaire : la version et le programme à chercher quand elle est
/// plus récente que `current` et publiée pour `target`, None quand il n'y a rien à faire
fn offer(manifest: &str, current: Version, tagged: Version, target: &str) -> Result<Option<(String, Asset)>, String> {
    let m: Manifest = serde_json::from_str(manifest).map_err(|e| format!("flux illisible : {e}"))?;
    let new = Version::parse(&m.version).ok_or_else(|| format!("version du flux illisible : {}", m.version))?;
    // Un flux signé d'une autre release (une bêta, une ancienne) rejoué sous ce tag est refusé
    if new != tagged {
        return Err(format!("le flux ({}) n'est pas celui de cette release", m.version));
    }
    if new <= current {
        return Ok(None);
    }
    match m.assets.get(target) {
        Some(a) => Ok(Some((m.version, a.checked()?.clone()))),
        None => Ok(None),
    }
}

/// Une réponse lue en entier, jusqu'à `max` octets : au-delà, elle est refusée
fn read_capped(body: impl Read, max: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    body.take(max + 1).read_to_end(&mut out).map_err(|e| format!("téléchargement coupé : {e}"))?;
    if out.len() as u64 > max {
        return Err("réponse du flux trop longue : refusée".to_owned());
    }
    Ok(out)
}

/// Le manifeste est-il signé par la clé `key` (hexadécimal) ?
fn verify(manifest: &[u8], signature: &[u8], key: &str) -> Result<(), String> {
    let key = hex::decode(key.trim()).map_err(|_| "clé de mise à jour illisible".to_owned())?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(manifest, signature)
        .map_err(|_| "signature du flux refusée".to_owned())
}

/// Le SHA-256 d'un fichier, None quand il est illisible
fn file_sha256(path: &Path) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = Read::read(&mut f, &mut buf).ok()?;
        let Some(read) = buf.get(..n).filter(|r| !r.is_empty()) else { break };
        h.update(read);
    }
    Some(hex::encode(h.finalize()))
}

// ---- Les fichiers à côté du programme

/// `argonis-desktop` → `argonis-desktop.<ext>`
pub fn beside(exe: &Path, ext: &str) -> PathBuf {
    let mut name = exe.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(ext);
    exe.with_file_name(name)
}

/// Le programme compressé lu dans `body` et écrit dans `to`, gardé seulement si sa taille et son
/// SHA-256 sont ceux du flux (par un fichier `.part` : `to` est entier ou absent)
fn stage(body: impl Read, asset: &Asset, to: &Path) -> Result<(), String> {
    // Un fichier par processus : deux instances ne s'écrivent pas l'une sur l'autre
    let part = beside(to, &format!("part{}", std::process::id()));
    let done = (|| {
        let mut out = std::fs::File::create(&part).map_err(|e| format!("{}: {e}", part.display()))?;
        // Un octet de plus que la taille dite : un fichier plus long est vu sans être écrit en entier
        let mut gz = flate2::read::GzDecoder::new(body).take(asset.size + 1);
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 64 << 10];
        let mut size = 0u64;
        loop {
            let n = gz.read(&mut buf).map_err(|e| format!("téléchargement coupé : {e}"))?;
            let Some(read) = buf.get(..n).filter(|r| !r.is_empty()) else { break };
            h.update(read);
            out.write_all(read).map_err(|e| e.to_string())?;
            size += n as u64;
        }
        out.sync_all().map_err(|e| e.to_string())?;
        if size != asset.size || !hex::encode(h.finalize()).eq_ignore_ascii_case(&asset.sha256) {
            return Err("le programme téléchargé n'est pas celui que décrit le flux".to_owned());
        }
        make_executable(&part);
        std::fs::rename(&part, to).map_err(|e| e.to_string())
    })();
    if done.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    done
}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755));
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) {}

/// Le programme en marche cède sa place à celui qui l'attend et reste à côté en `.old` ; quand le
/// second déplacement échoue, le premier est défait
pub fn swap(exe: &Path, staged: &Path) -> std::io::Result<()> {
    let old = beside(exe, "old");
    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old)?;
    if let Err(e) = std::fs::rename(staged, exe) {
        let _ = std::fs::rename(&old, exe);
        return Err(e);
    }
    Ok(())
}

/// Le dossier du programme accepte-t-il qu'on y remplace un fichier ? (Pas `/usr/bin`, pas une
/// image `AppImage` montée en lecture seule.)
pub fn can_replace(exe: &Path) -> bool {
    let Some(dir) = exe.parent() else { return false };
    let probe = dir.join(format!(".argonis-write-test-{}", std::process::id()));
    let ok = std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// Ce qu'une mise à jour passée ou un téléchargement coupé a laissé à côté du programme
fn sweep(exe: &Path) {
    let _ = std::fs::remove_file(beside(exe, "old"));
    let part = beside(&beside(exe, "new"), "part");
    let (Some(dir), Some(prefix)) = (exe.parent(), part.file_name().and_then(std::ffi::OsStr::to_str)) else {
        return;
    };
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_name().to_str().is_some_and(|n| n.starts_with(prefix)) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Première chose d'un démarrage normal. Quand ce programme vient d'être mis en place par une
/// mise à jour, celui qu'il remplace peut encore se fermer : son fichier ne peut pas être supprimé
/// tant qu'il tourne, donc le supprimer, c'est aussi l'attendre (3 s au plus). Une recherche de
/// fichier sinon.
pub fn settle() {
    let Ok(exe) = std::env::current_exe() else { return };
    let old = beside(&exe, "old");
    for _ in 0..40 {
        if !old.exists() || std::fs::remove_file(&old).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(75));
    }
}

// ---- Le mécanisme

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum Status {
    /// Pas encore regardé, ou ce binaire ne suit aucune version
    #[default]
    Idle,
    /// Le flux n'a rien de plus récent
    UpToDate,
    /// Une version plus récente est en cours de téléchargement
    Downloading(String),
    /// Une version plus récente attend à côté du programme : `install` l'échange
    Ready(String),
    /// Le dernier coup d'œil a échoué (réessayé au suivant)
    Failed(String),
}

struct Shared {
    status: Mutex<Status>,
    /// Le SHA-256 du programme qui attend
    expected: Mutex<String>,
    paused: AtomicBool,
    /// Le programme a été échangé : `relaunch` lance le nouveau
    installed: AtomicBool,
    ctx: egui::Context,
}

impl Shared {
    fn set(&self, s: Status) {
        let changed = {
            let mut cur = sync::lock(&self.status);
            let changed = *cur != s;
            if changed {
                *cur = s;
            }
            changed
        };
        if changed {
            self.ctx.request_repaint();
        }
    }
}

/// Pourquoi ce binaire ne suit rien, quand c'est le cas
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    /// Compilation locale (`-dev`) ou aucune adresse de flux
    NotReleased,
    /// Aucune version n'est publiée pour cette plateforme
    NoPlatform,
    /// Le dossier du programme est en lecture seule
    ReadOnly,
}

pub struct Updater {
    shared: Arc<Shared>,
    /// Réveille le fil pour un coup d'œil tout de suite ; None quand ce binaire ne suit rien
    wake: Option<Sender<()>>,
    exe: Option<PathBuf>,
    pub why_not: Option<Why>,
}

impl Updater {
    /// L'updater de ce binaire. `live` : faux dans les contrôles (capture, démo), qui n'atteignent
    /// jamais le réseau.
    pub fn start(ctx: egui::Context, live: bool, enabled: bool) -> Self {
        let shared = Arc::new(Shared {
            status: Mutex::default(),
            expected: Mutex::default(),
            paused: AtomicBool::new(!enabled),
            installed: AtomicBool::new(false),
            ctx,
        });
        let exe = std::env::current_exe().ok();
        let none = |why| Self { shared: Arc::clone(&shared), wake: None, exe: exe.clone(), why_not: Some(why) };
        let Some(current) = Version::parse(VERSION).filter(Version::follows_releases) else {
            return none(Why::NotReleased);
        };
        let Some(target) = TARGET else { return none(Why::NoPlatform) };
        let Some(path) = exe.clone() else { return none(Why::NotReleased) };
        if !live {
            return Self { shared, wake: None, exe, why_not: None };
        }
        if !can_replace(&path) {
            return none(Why::ReadOnly);
        }
        let (tx, rx) = channel::<()>();
        let sh = Arc::clone(&shared);
        let _ = std::thread::Builder::new().name("update".into()).spawn(move || {
            let mut wait = FIRST;
            loop {
                match rx.recv_timeout(wait) {
                    Ok(()) | Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => return,
                }
                if sh.installed.load(Ordering::Relaxed) {
                    return;
                }
                sweep(&path);
                if sh.paused.load(Ordering::Relaxed) {
                    wait = PAUSED;
                    continue;
                }
                wait = EVERY;
                match look(&sh, current, target, &path) {
                    Ok(s) => sh.set(s),
                    // Une version déjà en attente reste proposée quand un coup d'œil ultérieur échoue
                    Err(e) if !matches!(*sync::lock(&sh.status), Status::Ready(_)) => sh.set(Status::Failed(e)),
                    Err(_) => {}
                }
            }
        });
        Self { shared, wake: Some(tx), exe, why_not: None }
    }

    /// Ce binaire cherche des mises à jour
    pub const fn follows(&self) -> bool {
        self.wake.is_some()
    }

    pub fn status(&self) -> Status {
        sync::lock(&self.shared.status).clone()
    }

    /// Ni coup d'œil ni téléchargement tant que c'est en pause : la personne a coupé les mises à jour
    pub fn set_paused(&self, paused: bool) {
        self.shared.paused.store(paused, Ordering::Relaxed);
        if !paused {
            self.check_now();
        }
    }

    /// Regarder maintenant plutôt qu'au prochain tour
    pub fn check_now(&self) {
        if let Some(tx) = &self.wake {
            let _ = tx.send(());
        }
    }

    /// Met la version en attente à la place du programme. La fenêtre doit se fermer ensuite :
    /// `relaunch`, appelé une fois tout enregistré, lance le nouveau programme.
    pub fn install(&self) -> Result<(), String> {
        let exe = self.exe.as_deref().ok_or("chemin du programme inconnu")?;
        if !matches!(self.status(), Status::Ready(_)) {
            return Err("aucune mise à jour n'attend".into());
        }
        // Revérifié à l'instant de l'échange : une autre instance a pu toucher au fichier
        let staged = beside(exe, "new");
        let expected = sync::lock(&self.shared.expected).clone();
        if !file_sha256(&staged).is_some_and(|h| h.eq_ignore_ascii_case(&expected)) {
            let _ = std::fs::remove_file(&staged);
            return Err("le programme en attente a changé : il sera téléchargé de nouveau".into());
        }
        swap(exe, &staged).map_err(|e| format!("{} : {e}", exe.display()))?;
        self.shared.installed.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Après `install`, à la sortie : lance le nouveau programme. Rien sinon.
    pub fn relaunch(&self) {
        if let (true, Some(exe)) = (self.shared.installed.load(Ordering::Relaxed), &self.exe) {
            let _ = std::process::Command::new(exe).spawn();
        }
    }
}

/// Un client pour ce coup d'œil seul : son fil et ses racines de confiance ne restent pas les
/// heures d'entre-deux.
fn http() -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(25))
        .user_agent(format!("argonis-desktop/{}", short(VERSION)))
        .build()
        .map_err(|e| e.to_string())
}

/// Un coup d'œil au flux : rien de plus récent, ou le programme plus récent récupéré et vérifié
fn look(sh: &Shared, current: Version, target: &str, exe: &Path) -> Result<Status, String> {
    let client = http()?;
    let releases = client
        .get(RELEASES_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|e| e.without_url().to_string())?;
    let releases = read_capped(releases, MAX_RELEASES)?;
    let Some(tag) = latest_tag(&String::from_utf8_lossy(&releases))? else {
        return Ok(Status::UpToDate);
    };
    let tagged = tag.strip_prefix("desktop-v").and_then(Version::parse).ok_or("tag de release illisible")?;
    let feed = feed_url(&tag);
    let get = |file: &str| {
        client
            .get(format!("{feed}{file}"))
            .send()
            .and_then(reqwest::blocking::Response::error_for_status)
            .map_err(|e| e.without_url().to_string())
    };
    let manifest = read_capped(get(MANIFEST)?, MAX_MANIFEST)?;
    if let Some(key) = UPDATE_KEY.filter(|k| !k.trim().is_empty()) {
        // La signature porte sur les octets reçus, avant toute lecture du contenu
        verify(&manifest, &read_capped(get(SIGNATURE)?, MAX_MANIFEST)?, key)?;
    }
    let Some((version, asset)) = offer(&String::from_utf8_lossy(&manifest), current, tagged, target)? else {
        return Ok(Status::UpToDate);
    };
    let staged = beside(exe, "new");
    // Récupéré à un démarrage précédent et pas installé : c'est toujours le programme du flux
    if file_sha256(&staged).is_some_and(|h| h.eq_ignore_ascii_case(&asset.sha256)) {
        sync::lock(&sh.expected).clone_from(&asset.sha256);
        return Ok(Status::Ready(version));
    }
    if !matches!(*sync::lock(&sh.status), Status::Ready(_)) {
        sh.set(Status::Downloading(version.clone()));
    }
    let body = client
        .get(format!("{feed}{}", asset.file))
        .timeout(DOWNLOAD)
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|e| e.without_url().to_string())?;
    stage(body, &asset, &staged)?;
    sync::lock(&sh.expected).clone_from(&asset.sha256);
    Ok(Status::Ready(version))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap_or_else(|| panic!("{s}"))
    }

    #[test]
    fn versions_are_ordered_as_they_are_released() {
        let order = ["0.3.0", "0.4.0-dev+abc1234", "0.4.0-beta.1", "0.4.0-beta.2", "0.4.0", "0.4.1", "0.10.0", "1.0.0"];
        for w in order.windows(2) {
            assert!(v(w[0]) < v(w[1]), "{} < {}", w[0], w[1]);
        }
        // Le commit nomme la compilation, il ne l'ordonne pas
        assert_eq!(v("0.4.0-dev+abc1234"), v("0.4.0-dev+fff0000"));
        for junk in ["", "0.4", "0.4.0.1", "v0.4.0", "0.4.0-rc.1", "0.4.0-beta", "0.4.0-beta.x", "0.+4.0", "0.4.-1"] {
            assert_eq!(Version::parse(junk), None, "{junk}");
        }
        assert_eq!(short("0.4.0-beta.2+abc1234"), "0.4.0-beta.2");
    }

    #[test]
    fn each_build_follows_its_own_releases() {
        assert!(v("0.4.0").follows_releases());
        assert!(v("0.4.0-beta.3").follows_releases());
        assert!(!v("0.4.0-dev+abc1234").follows_releases());
        assert!(Version::parse(VERSION).is_some(), "{VERSION}");
    }

    const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn manifest(version: &str, file: &str, sha: &str, size: u64) -> String {
        format!(
            r#"{{"version":"{version}","assets":{{"linux-x64":{{"file":"{file}","sha256":"{sha}","size":{size}}}}}}}"#
        )
    }

    #[test]
    fn the_latest_stable_desktop_release_is_followed() {
        let r = r#"[
            {"tag_name": "v0.9.0", "draft": false, "prerelease": false},
            {"tag_name": "desktop-v0.3.0-beta.1", "draft": false, "prerelease": true},
            {"tag_name": "desktop-v0.4.0", "draft": true, "prerelease": false},
            {"tag_name": "desktop-v0.2.0", "draft": false, "prerelease": false},
            {"tag_name": "desktop-v0.10.0", "draft": false, "prerelease": false},
            {"tag_name": "desktop-vabc", "draft": false, "prerelease": false}
        ]"#;
        assert_eq!(latest_tag(r).unwrap().as_deref(), Some("desktop-v0.10.0"));
        assert_eq!(latest_tag(r#"[{"tag_name": "v1.0.0"}]"#).unwrap(), None);
        assert!(latest_tag("{").is_err());
        assert_eq!(feed_url("desktop-v0.2.0"), "https://github.com/LightInn/argonis/releases/download/desktop-v0.2.0/");
    }

    #[test]
    fn only_a_newer_version_for_this_platform_is_offered() {
        let m = manifest("0.5.0", "argonis-desktop-linux-x64.gz", HASH, 4);
        let got = offer(&m, v("0.4.0"), v("0.5.0"), "linux-x64").unwrap().expect("newer");
        assert_eq!((got.0.as_str(), got.1.file.as_str(), got.1.size), ("0.5.0", "argonis-desktop-linux-x64.gz", 4));
        // Une bêta de la même version est derrière sa version publiée ; celle-ci non
        assert!(offer(&m, v("0.5.0-beta.2"), v("0.5.0"), "linux-x64").unwrap().is_some());
        assert!(offer(&m, v("0.5.0"), v("0.5.0"), "linux-x64").unwrap().is_none());
        assert!(offer(&m, v("0.6.0"), v("0.5.0"), "linux-x64").unwrap().is_none());
        assert!(offer(&m, v("0.4.0"), v("0.5.0"), "windows-x64").unwrap().is_none());
        // Le flux d'une bêta, ou d'une version antérieure, sous le tag d'une autre
        for tagged in ["0.5.1", "0.5.0-beta.1"] {
            assert!(offer(&m, v("0.4.0"), v(tagged), "linux-x64").is_err(), "{tagged}");
        }
        assert!(offer("<html>", v("0.4.0"), v("0.5.0"), "linux-x64").is_err());
        assert!(offer(&manifest("latest", "a.gz", HASH, 4), v("0.4.0"), v("0.5.0"), "linux-x64").is_err());
    }

    #[test]
    fn a_feed_cannot_point_outside_its_folder() {
        for file in ["../evil.gz", "a/b.gz", "https://example.com/a.gz", "a\\b.gz", "", ".hidden", "a b.gz", "a?x=1"] {
            assert!(
                offer(&manifest("0.5.0", &file.replace('\\', "\\\\"), HASH, 4), v("0.4.0"), v("0.5.0"), "linux-x64")
                    .is_err(),
                "{file}"
            );
        }
        assert!(offer(&manifest("0.5.0", "a.gz", "abc", 4), v("0.4.0"), v("0.5.0"), "linux-x64").is_err());
        assert!(offer(&manifest("0.5.0", "a.gz", HASH, 0), v("0.4.0"), v("0.5.0"), "linux-x64").is_err());
        assert!(offer(&manifest("0.5.0", "a.gz", HASH, MAX_SIZE + 1), v("0.4.0"), v("0.5.0"), "linux-x64").is_err());
    }

    fn gz(bytes: &[u8]) -> Vec<u8> {
        let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(bytes).unwrap();
        z.finish().unwrap()
    }

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("argonis-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_download_is_kept_only_when_it_is_the_feeds_program() {
        let dir = folder("stage");
        let to = dir.join("argonis-desktop.new");
        // « test » : le SHA-256 ci-dessus
        let good = Asset { file: "a.gz".into(), sha256: HASH.to_uppercase(), size: 4 };
        stage(&gz(b"test")[..], &good, &to).unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"test");
        assert_eq!(file_sha256(&to).as_deref(), Some(HASH));
        std::fs::remove_file(&to).unwrap();
        // Un autre contenu, un plus long, un coupé, pas du gzip : rien ne reste derrière
        let cut = gz(b"test");
        for body in [gz(b"tesu"), gz(b"test and more"), gz(b"tes"), cut[..cut.len() - 6].to_vec(), b"test".to_vec()] {
            assert!(stage(&body[..], &good, &to).is_err());
            assert!(!to.exists() && std::fs::read_dir(&dir).unwrap().count() == 0);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_new_program_takes_the_place_of_the_running_one() {
        let dir = folder("swap");
        let exe = dir.join("argonis-desktop");
        let staged = beside(&exe, "new");
        assert_eq!(staged, dir.join("argonis-desktop.new"));
        std::fs::write(&exe, b"old").unwrap();
        std::fs::write(&staged, b"new").unwrap();
        std::fs::write(beside(&exe, "old"), b"older").unwrap();
        swap(&exe, &staged).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new");
        assert_eq!(std::fs::read(beside(&exe, "old")).unwrap(), b"old");
        assert!(!staged.exists());
        // Rien en attente : le programme reste où il est
        assert!(swap(&exe, &staged).is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"new");
        // Le démarrage suivant nettoie ce que la mise à jour a laissé
        std::fs::write(beside(&staged, "part"), b"half").unwrap();
        sweep(&exe);
        assert!(!beside(&exe, "old").exists() && !beside(&staged, "part").exists() && exe.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn only_a_manifest_signed_by_the_key_passes() {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        let pair = Ed25519KeyPair::generate().unwrap();
        let key = hex::encode(pair.public_key().as_ref());
        let signature = pair.sign(b"flux");
        verify(b"flux", signature.as_ref(), &key).unwrap();
        assert!(verify(b"flux!", signature.as_ref(), &key).is_err());
        assert!(verify(b"flux", b"", &key).is_err());
        let other = hex::encode(Ed25519KeyPair::generate().unwrap().public_key().as_ref());
        assert!(verify(b"flux", signature.as_ref(), &other).is_err());
        assert!(verify(b"flux", signature.as_ref(), "pas une clé").is_err());
    }

    #[test]
    fn a_signature_made_by_openssl_is_accepted() {
        // Signé comme `feed.sh` le fait, avec une clé jetable
        let key = "4e96c00faca2e8c47a94f422333750383729150fbe76bd4cad008166e51d4900";
        let signature = hex::decode(concat!(
            "28490779e59e60a200c70e68608d2f7ee5e0acd108bf38f2a620ee7eaaed860b",
            "812530d37347ac9bed1d84a8fbc12bbc1a1e477e7332299ec1d86353cad2eb05"
        ))
        .unwrap();
        verify(b"{\"version\":\"0.0.1\",\"assets\":{}}\n", &signature, key).unwrap();
    }

    #[test]
    fn an_endless_answer_is_refused() {
        assert_eq!(read_capped(&b"abcd"[..], 4).unwrap(), b"abcd");
        assert!(read_capped(&b"abcde"[..], 4).is_err());
        assert!(read_capped(std::io::repeat(0), 1024).is_err());
    }

    #[test]
    fn a_writable_folder_can_be_replaced_into() {
        let dir = folder("writable");
        assert!(can_replace(&dir.join("argonis-desktop")));
        assert!(!can_replace(Path::new("/")));
        let _ = std::fs::remove_dir_all(dir);
    }
}
