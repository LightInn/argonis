//! Argonis Desktop sur le poste : le programme dans un dossier à lui, dans le menu des
//! applications, sur le bureau et, sous Windows, dans la liste des applications installées.
//!
//! Argonis Desktop est un seul fichier, téléchargé et lancé d'où il est tombé (Téléchargements,
//! une clé USB). La première fois, l'application propose de l'installer (`offer`, la bannière de
//! `app/shell.rs`) :
//!
//! * le programme est copié dans le dossier des programmes de l'utilisateur
//!   (`%LOCALAPPDATA%\Programs\Argonis`, `~/.local/share/argonis-desktop`) : aucun administrateur,
//!   et un dossier modifiable, donc les mises à jour continuent de marcher (`update.rs` échange le
//!   programme sur place) ;
//! * un raccourci (`Argonis.lnk` sous Windows, `argonis-desktop.desktop` sous Linux) va dans le menu
//!   des applications (cherchable, épinglable) et sur le bureau ;
//! * sous Windows, Argonis est listé dans Paramètres → Applications, dont « Désinstaller » lance
//!   `argonis-desktop.exe --uninstall`.
//!
//! Rien de la personne ne vit dans ce dossier : les réglages et les serveurs appairés sont dans le
//! dossier de configuration (`common/settings.rs`), que la désinstallation ne touche jamais.
//!
//! Les déplacements de fichiers sont du `std::fs` simple, testés partout ; ce que seul un système a
//! (un fichier `.lnk`, le registre, une boîte de message) est dans `sys`.

use crate::common::cli;
use std::path::{Path, PathBuf};

use super::update::{beside, swap};

/// Le nom du programme une fois installé
pub const EXE: &str = if cfg!(windows) { "argonis-desktop.exe" } else { "argonis-desktop" };
/// Le nom du raccourci, dans le menu et sur le bureau
const LINK: &str = if cfg!(windows) {
    "Argonis.lnk"
} else if cfg!(target_os = "macos") {
    "Info.plist"
} else {
    "argonis-desktop.desktop"
};
/// L'icône du raccourci, posée à côté du programme
const ICON_PNG: &[u8] = include_bytes!("../../assets/icon/argonis.png");

/// Où vit un Argonis Desktop installé sur ce poste
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Places {
    /// Le dossier du programme
    pub home: PathBuf,
    /// Le raccourci du menu des applications
    pub menu: PathBuf,
    /// Le raccourci du bureau (None : ce compte n'a pas de dossier bureau)
    pub desktop: Option<PathBuf>,
}

impl Places {
    /// None sur un système sans ces dossiers
    pub fn of_this_pc() -> Option<Self> {
        if cfg!(windows) {
            Some(Self {
                home: dirs_local()?.join("Programs").join("Argonis"),
                menu: dirs_roaming()?.join("Microsoft").join("Windows").join("Start Menu").join("Programs").join(LINK),
                desktop: desktop_dir().map(|d| d.join(LINK)),
            })
        } else if cfg!(target_os = "macos") {
            // Une application : `~/Applications/Argonis.app`, que Spotlight et le Launchpad listent.
            // Le raccourci du menu est son `Info.plist`, qui fait d'un dossier une application ; pas
            // de raccourci sur le bureau.
            let app = directories::UserDirs::new()?.home_dir().join("Applications").join("Argonis.app");
            Some(Self {
                home: app.join("Contents").join("MacOS"),
                menu: app.join("Contents").join(LINK),
                desktop: None,
            })
        } else {
            Some(Self {
                home: dirs_local()?.join("argonis-desktop"),
                menu: dirs_local()?.join("applications").join(LINK),
                desktop: desktop_dir().map(|d| d.join(LINK)),
            })
        }
    }

    /// Le programme installé
    pub fn program(&self) -> PathBuf {
        self.home.join(EXE)
    }

    /// L'icône posée à côté
    pub fn icon(&self) -> PathBuf {
        self.home.join("argonis-desktop.png")
    }

    /// `exe` est le programme installé lui-même (pas une copie ailleurs)
    pub fn is_home(&self, exe: &Path) -> bool {
        same_file(exe, &self.program())
    }
}

fn dirs_local() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|d| d.data_local_dir().to_path_buf())
}

fn dirs_roaming() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|d| d.data_dir().to_path_buf())
}

fn desktop_dir() -> Option<PathBuf> {
    directories::UserDirs::new().and_then(|d| d.desktop_dir().map(Path::to_path_buf)).filter(|d| d.is_dir())
}

/// Deux chemins vers un même fichier existant. Windows écrit un chemin de plusieurs façons
/// (casse, `\\?\`) : les deux sont résolus d'abord ; un chemin qui ne se résout pas n'est pas un
/// fichier existant
fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Faut-il proposer l'installation : une fois (`asked`), à une version publiée (la compilation d'un
/// développeur se lance de son dossier de build exprès), quand ce programme n'est pas déjà
/// l'installé, et si la plateforme sait faire (pas un `AppImage` ni un paquet système)
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "trois faits indépendants, que l'appelant lit chacun ailleurs ; testés en table"
)]
pub fn offer(asked: bool, released: bool, at_home: bool) -> bool {
    sys::supported() && !asked && released && !at_home
}

/// Ce qui est en place sur ce poste, comme la page des réglages le montre
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// Le programme en marche est l'installé
    pub at_home: bool,
    pub menu: bool,
    pub desktop: bool,
}

pub fn state(places: &Places, exe: &Path) -> State {
    State {
        at_home: places.is_home(exe),
        menu: places.menu.exists(),
        desktop: places.desktop.as_deref().is_some_and(Path::exists),
    }
}

/// `exe` copié dans le dossier du programme ; le chemin du programme installé. Un programme déjà là
/// (une ancienne installation, peut-être en marche) s'écarte en `.old`, comme dans une mise à jour :
/// le démarrage suivant le supprime (`update::settle`). Rien n'est copié quand `exe` est l'installé.
pub fn place_program(exe: &Path, places: &Places) -> std::io::Result<PathBuf> {
    let program = places.program();
    if places.is_home(exe) {
        return Ok(program);
    }
    std::fs::create_dir_all(&places.home)?;
    // Copié entier à côté de sa place d'abord : l'installé est l'ancien ou le nouveau
    let part = beside(&program, "part");
    let copied = std::fs::copy(exe, &part)
        .and_then(|_| if program.exists() { swap(&program, &part) } else { std::fs::rename(&part, &program) });
    if copied.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    copied.map(|()| program)
}

/// Les raccourcis que la personne veut
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    pub menu: bool,
    pub desktop: bool,
}

/// Ce qu'`install` a fait
#[derive(Debug)]
pub struct Installed {
    /// Le programme installé, à lancer à la place de celui en marche quand c'est un autre fichier
    pub program: PathBuf,
    /// Le programme a été copié : celui en marche n'est pas l'installé
    pub moved: bool,
    /// Les raccourcis qui n'ont pas pu être faits (le programme est installé quand même)
    pub failed: Vec<String>,
}

/// Argonis Desktop installé depuis le programme en marche `exe` : le programme dans son dossier, les
/// raccourcis choisis, et sa ligne dans la liste des applications du système
pub fn install(exe: &Path, places: &Places, choice: Choice) -> Result<Installed, String> {
    let moved = !places.is_home(exe);
    let program = place_program(exe, places).map_err(|e| format!("{} : {e}", places.home.display()))?;
    let _ = std::fs::write(places.icon(), ICON_PNG);
    let mut failed = Vec::new();
    for (lnk, on) in [(Some(&places.menu), choice.menu), (places.desktop.as_ref(), choice.desktop)] {
        let Some(lnk) = lnk else { continue };
        if let Err(e) = set_link(lnk, &program, &places.icon(), on) {
            failed.push(format!("{} : {e}", lnk.display()));
        }
    }
    sys::register(&program, &places.home);
    Ok(Installed { program, moved, failed })
}

/// Le raccourci `lnk` vers `program` fait (`on`) ou retiré
pub fn set_link(lnk: &Path, program: &Path, icon: &Path, on: bool) -> Result<(), String> {
    if on {
        if let Some(dir) = lnk.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        sys::link(lnk, program, icon)
    } else {
        match std::fs::remove_file(lnk) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    }
}

/// À un démarrage normal. Le programme installé dit sa version actuelle au système (une mise à
/// jour l'a changée depuis l'installation) et refait son raccourci à son chemin ; tout autre
/// programme ne fait rien.
pub fn refresh() {
    let (Some(places), Ok(exe)) = (Places::of_this_pc(), std::env::current_exe()) else { return };
    if places.is_home(&exe) {
        sys::register(&places.program(), &places.home);
        if cfg!(unix) {
            // Le chemin du raccourci suit un déplacement du dossier personnel
            for lnk in [Some(&places.menu), places.desktop.as_ref()].into_iter().flatten() {
                if lnk.exists() {
                    let _ = sys::link(lnk, &places.program(), &places.icon());
                }
            }
        }
    }
}

/// Les fichiers qu'Argonis met lui-même dans son dossier : le programme, son icône et ce qu'une mise
/// à jour laisse à côté
fn own_files(places: &Places) -> Vec<PathBuf> {
    let program = places.program();
    let new = beside(&program, "new");
    vec![beside(&program, "old"), beside(&new, "part"), new, beside(&program, "part"), places.icon(), program]
}

/// Les raccourcis et la ligne du système retirés, et la proposition d'installer refaite par un
/// prochain Argonis. Les fichiers du programme sont rendus pour que l'appelant les supprime : le
/// programme en marche ne peut pas se supprimer lui-même sous Windows. Le dossier de configuration
/// n'est pas touché.
pub fn remove(places: &Places) -> Vec<PathBuf> {
    let _ = std::fs::remove_file(&places.menu);
    if let Some(d) = &places.desktop {
        let _ = std::fs::remove_file(d);
    }
    sys::unregister();
    crate::common::settings::forget_install();
    own_files(places)
}

/// `argonis-desktop --install` : l'installation sans fenêtre, avec le raccourci du menu. Le code de sortie.
pub fn install_cli() -> i32 {
    let (Some(places), Ok(exe)) = (Places::of_this_pc(), std::env::current_exe()) else {
        cli::err(format_args!("installation impossible sur ce système"));
        return 1;
    };
    match install(&exe, &places, Choice { menu: true, desktop: false }) {
        Ok(done) => {
            crate::common::settings::mark_install_asked();
            cli::out(format_args!("Argonis Desktop installé : {}", done.program.display()));
            done.failed.iter().for_each(|f| cli::err(format_args!("raccourci manquant : {f}")));
            i32::from(!done.failed.is_empty())
        }
        Err(e) => {
            cli::err(e);
            1
        }
    }
}

/// `argonis-desktop --uninstall`, ce que « Désinstaller » lance dans les paramètres Windows :
/// Argonis quitte le poste, les réglages et les serveurs appairés restent. Le code de sortie.
pub fn uninstall() -> i32 {
    let Some(places) = Places::of_this_pc() else { return 1 };
    let files = remove(&places);
    let kept = crate::common::settings::dir().map(|d| d.display().to_string()).unwrap_or_default();
    sys::say(&format!(
        "Argonis Desktop a été désinstallé.\n\nVos réglages et vos serveurs appairés sont gardés ({kept}) : \
         vous les retrouverez si vous réinstallez Argonis."
    ));
    sys::remove_after_exit(&files, &places.home);
    0
}

#[cfg(windows)]
#[expect(unsafe_code, reason = "raccourcis COM, registre et boîte de message : seules les API Windows le font")]
mod sys {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    /// La ligne d'Argonis dans la liste des applications installées, pour cet utilisateur seul
    const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ArgonisDesktop";

    pub fn supported() -> bool {
        true
    }

    fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(Some(0)).collect()
    }

    /// Un fichier `.lnk` vers `target`, avec l'icône du programme. Sur un fil à lui : COM est
    /// initialisé pour cet appel seul, quoi qu'ait fait le fil appelant
    pub fn link(lnk: &Path, target: &Path, _icon: &Path) -> Result<(), String> {
        let (lnk, target) = (lnk.to_path_buf(), target.to_path_buf());
        std::thread::spawn(move || unsafe { link_here(&lnk, &target) })
            .join()
            .map_err(|_| "le fil du raccourci s'est arrêté".to_string())?
    }

    unsafe fn link_here(lnk: &Path, target: &Path) -> Result<(), String> {
        use windows::Win32::System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
            IPersistFile,
        };
        use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
        use windows::core::{HSTRING, Interface};
        unsafe {
            let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let made = (|| -> windows::core::Result<()> {
                let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
                link.SetPath(&HSTRING::from(target.as_os_str()))?;
                if let Some(dir) = target.parent() {
                    link.SetWorkingDirectory(&HSTRING::from(dir.as_os_str()))?;
                }
                link.SetDescription(&HSTRING::from("Argonis Desktop"))?;
                link.SetIconLocation(&HSTRING::from(target.as_os_str()), 0)?;
                let file: IPersistFile = link.cast()?;
                file.Save(&HSTRING::from(lnk.as_os_str()), true)
            })();
            if init.is_ok() {
                CoUninitialize();
            }
            made.map_err(|e| e.message())
        }
    }

    /// La ligne de Paramètres → Applications : nom, version, icône, et ce que « Désinstaller » lance
    pub fn register(program: &Path, home: &Path) {
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, REG_DWORD, REG_SZ, RegSetKeyValueW};
        let key = wide(UNINSTALL_KEY);
        let text = |name: &str, value: &OsStr| {
            let (name, value) = (wide(name), wide(value));
            unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    name.as_ptr(),
                    REG_SZ,
                    value.as_ptr().cast(),
                    (value.len() * 2) as u32,
                )
            };
        };
        let number = |name: &str, value: u32| {
            let name = wide(name);
            unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    name.as_ptr(),
                    REG_DWORD,
                    (&value as *const u32).cast(),
                    4,
                )
            };
        };
        let mut uninstall = std::ffi::OsString::from("\"");
        uninstall.push(program);
        uninstall.push("\" --uninstall");
        text("DisplayName", OsStr::new("Argonis Desktop"));
        text("DisplayVersion", OsStr::new(crate::platform::update::short(crate::common::version::VERSION)));
        text("Publisher", OsStr::new("Argonis"));
        text("DisplayIcon", program.as_os_str());
        text("InstallLocation", home.as_os_str());
        text("UninstallString", &uninstall);
        number("NoModify", 1);
        number("NoRepair", 1);
        if let Ok(m) = std::fs::metadata(program) {
            // En Ko, comme la liste montre la taille de l'application
            number("EstimatedSize", (m.len() / 1024) as u32);
        }
    }

    pub fn unregister() {
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteKeyW, RegDeleteTreeW};
        let key = wide(UNINSTALL_KEY);
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, key.as_ptr());
            RegDeleteKeyW(HKEY_CURRENT_USER, key.as_ptr());
        }
    }

    /// Une boîte de message, pour une exécution sans fenêtre
    pub fn say(text: &str) {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MessageBoxW};
        let (text, title) = (wide(text), wide("Argonis Desktop"));
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONINFORMATION) };
    }

    /// `files` supprimés, puis `home` quand il ne reste rien dedans, environ deux secondes après la
    /// sortie de ce programme (un programme en marche ne supprime pas son propre fichier). Seuls les
    /// fichiers nommés sont supprimés, jamais le contenu d'un dossier. Les chemins arrivent à la
    /// commande par l'environnement : aucun caractère d'un nom d'utilisateur n'est lu comme de la commande.
    pub fn remove_after_exit(files: &[PathBuf], home: &Path) {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = std::process::Command::new("cmd");
        let mut script = String::from("ping -n 3 127.0.0.1 >NUL");
        for (i, f) in files.iter().enumerate() {
            cmd.env(format!("ARGONIS_RM{i}"), f);
            script.push_str(&format!(" & del /F /Q \"%ARGONIS_RM{i}%\" 2>NUL"));
        }
        cmd.env("ARGONIS_RMDIR", home);
        script.push_str(" & rmdir \"%ARGONIS_RMDIR%\" 2>NUL");
        // (hors du dossier supprimé, que Windows tiendrait sinon)
        if let Some(parent) = home.parent() {
            cmd.current_dir(parent);
        }
        let _ = cmd.raw_arg(format!("/C \"{script}\"")).creation_flags(CREATE_NO_WINDOW).spawn();
    }
}

#[cfg(not(windows))]
mod sys {
    use std::path::{Path, PathBuf};

    /// Sous Linux, on n'installe pas depuis une image `AppImage` ni un paquet système : leur
    /// gestionnaire s'en charge.
    pub fn supported() -> bool {
        cfg!(target_os = "macos")
            || (std::env::var_os("APPIMAGE").is_none()
                && std::env::var_os("FLATPAK_ID").is_none()
                && cfg!(target_os = "linux"))
    }

    /// Le `Info.plist` de `lnk` fait du dossier `Argonis.app` une application ; son icône est
    /// convertie du PNG par `sips`. Le programme porte sa propre signature : le dossier n'est pas
    /// signé, une mise à jour peut donc changer le programme sans casser un sceau.
    #[cfg(target_os = "macos")]
    pub fn link(lnk: &Path, target: &Path, icon: &Path) -> Result<(), String> {
        let contents = lnk.parent().ok_or("dossier de l'application introuvable")?;
        let resources = contents.join("Resources");
        std::fs::create_dir_all(&resources).map_err(|e| e.to_string())?;
        let icns = resources.join("argonis.icns");
        if !icns.exists() {
            let _ = std::process::Command::new("sips")
                .args(["-s", "format", "icns"])
                .arg(icon)
                .arg("--out")
                .arg(&icns)
                .output();
        }
        let version = crate::platform::update::short(crate::common::version::VERSION);
        let exe = target.file_name().unwrap_or_default().to_string_lossy();
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n<dict>\n\
             <key>CFBundleName</key><string>Argonis</string>\n\
             <key>CFBundleDisplayName</key><string>Argonis</string>\n\
             <key>CFBundleIdentifier</key><string>io.argonis.desktop</string>\n\
             <key>CFBundleExecutable</key><string>{exe}</string>\n\
             <key>CFBundleIconFile</key><string>argonis</string>\n\
             <key>CFBundlePackageType</key><string>APPL</string>\n\
             <key>CFBundleShortVersionString</key><string>{version}</string>\n\
             <key>CFBundleVersion</key><string>{version}</string>\n\
             <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>\n\
             <key>LSMinimumSystemVersion</key><string>11.0</string>\n\
             <key>NSHighResolutionCapable</key><true/>\n\
             </dict>\n</plist>\n"
        );
        std::fs::write(lnk, plist).map_err(|e| e.to_string())?;
        // Un programme téléchargé par un navigateur porte la quarantaine, qui ferait ouvrir l'application par Gatekeeper
        if let Some(app) = contents.parent() {
            let _ = std::process::Command::new("xattr").args(["-dr", "com.apple.quarantine"]).arg(app).output();
        }
        Ok(())
    }

    /// Une entrée `.desktop` vers `target`
    #[cfg(not(target_os = "macos"))]
    pub fn link(lnk: &Path, target: &Path, icon: &Path) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt as _;
        let quote = |p: &Path| format!("\"{}\"", p.display().to_string().replace('\\', "\\\\").replace('"', "\\\""));
        let body = format!(
            "[Desktop Entry]\nType=Application\nName=Argonis\nComment=Veille des vulnérabilités de vos serveurs Argonis\n\
             Exec={}\nIcon={}\nTerminal=false\nCategories=Network;Security;System;\nStartupWMClass=argonis-desktop\n",
            quote(target),
            icon.display()
        );
        std::fs::write(lnk, body).map_err(|e| e.to_string())?;
        let _ = std::fs::set_permissions(lnk, std::fs::Permissions::from_mode(0o755));
        Ok(())
    }

    pub const fn register(_program: &Path, _home: &Path) {}
    pub const fn unregister() {}
    pub fn say(text: &str) {
        crate::common::cli::out(text);
    }

    /// Sous Linux et macOS, un programme en marche peut supprimer son propre fichier. Sous macOS,
    /// il ne reste ensuite que les dossiers de l'application, vides.
    pub fn remove_after_exit(files: &[PathBuf], home: &Path) {
        for f in files {
            let _ = std::fs::remove_file(f);
        }
        let _ = std::fs::remove_dir(home);
        if cfg!(target_os = "macos")
            && let Some(contents) = home.parent()
        {
            let resources = contents.join("Resources");
            let _ = std::fs::remove_file(resources.join("argonis.icns"));
            let _ = std::fs::remove_dir(&resources);
            let _ = std::fs::remove_dir(contents);
            if let Some(app) = contents.parent() {
                let _ = std::fs::remove_dir(app);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pc(name: &str) -> (PathBuf, Places) {
        let dir = std::env::temp_dir().join(format!("argonis-install-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Downloads")).unwrap();
        std::fs::create_dir_all(dir.join("Desktop")).unwrap();
        let places = Places {
            home: dir.join("Local").join("Programs").join("Argonis"),
            menu: dir.join("Menu").join(LINK),
            desktop: Some(dir.join("Desktop").join(LINK)),
        };
        (dir, places)
    }

    #[test]
    fn the_offer_is_made_once_to_a_downloaded_release() {
        assert_eq!(offer(false, true, false), sys::supported());
        assert!(!offer(true, true, false), "déjà répondu");
        assert!(!offer(false, false, false), "compilation d'un développeur");
        assert!(!offer(false, true, true), "déjà le programme installé");
    }

    #[test]
    fn the_program_is_copied_to_its_folder() {
        let (dir, places) = pc("copy");
        let downloaded = dir.join("Downloads").join("argonis-desktop (2)");
        std::fs::write(&downloaded, b"v1").unwrap();
        assert!(!places.is_home(&downloaded));
        assert_eq!(state(&places, &downloaded), State::default());
        let program = place_program(&downloaded, &places).unwrap();
        assert_eq!(program, places.home.join(EXE));
        assert_eq!(std::fs::read(&program).unwrap(), b"v1");
        // Le téléchargement reste où il était (la personne le supprime) et n'est toujours pas l'installé
        assert!(downloaded.exists() && !places.is_home(&downloaded));
        assert!(places.is_home(&program));
        // L'installé qui s'installe : rien ne bouge
        assert_eq!(place_program(&program, &places).unwrap(), program);
        assert_eq!(std::fs::read(&program).unwrap(), b"v1");
        assert!(!beside(&program, "old").exists() && !beside(&program, "part").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_newer_download_replaces_the_installed_program() {
        let (dir, places) = pc("replace");
        let v1 = dir.join("Downloads").join("a");
        std::fs::write(&v1, b"v1").unwrap();
        place_program(&v1, &places).unwrap();
        let v2 = dir.join("Downloads").join("b");
        std::fs::write(&v2, b"v2").unwrap();
        let program = place_program(&v2, &places).unwrap();
        assert_eq!(std::fs::read(&program).unwrap(), b"v2");
        // Celui qu'il remplace s'écarte comme dans une mise à jour, pour que le démarrage suivant le supprime
        assert_eq!(std::fs::read(beside(&program, "old")).unwrap(), b"v1");
        // Une source absente : l'installé reste tel quel
        assert!(place_program(&dir.join("Downloads").join("gone"), &places).is_err());
        assert_eq!(std::fs::read(&program).unwrap(), b"v2");
        assert!(!beside(&program, "part").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn removing_argonis_takes_its_own_files_only() {
        let (dir, places) = pc("remove");
        let downloaded = dir.join("Downloads").join("a");
        std::fs::write(&downloaded, b"v1").unwrap();
        let program = place_program(&downloaded, &places).unwrap();
        std::fs::create_dir_all(places.menu.parent().unwrap()).unwrap();
        std::fs::write(&places.menu, b"lnk").unwrap();
        std::fs::write(places.desktop.as_ref().unwrap(), b"lnk").unwrap();
        assert_eq!(state(&places, &program), State { at_home: true, menu: true, desktop: true });
        // Éteindre un raccourci retire ce fichier ; deux fois n'est pas une erreur
        set_link(places.desktop.as_ref().unwrap(), &program, &places.icon(), false).unwrap();
        set_link(places.desktop.as_ref().unwrap(), &program, &places.icon(), false).unwrap();
        assert_eq!(state(&places, &program), State { at_home: true, menu: true, desktop: false });
        let files = own_files(&places);
        assert!(files.contains(&program) && files.contains(&beside(&program, "old")));
        assert!(files.iter().all(|f| f.parent() == Some(places.home.as_path())), "{files:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_app_bundle_names_the_installed_program() {
        let (dir, places) = pc("bundle");
        let downloaded = dir.join("Downloads").join("a");
        std::fs::write(&downloaded, b"v1").unwrap();
        let done = install(&downloaded, &places, Choice { menu: true, desktop: false }).unwrap();
        assert!(done.moved && done.failed.is_empty());
        let plist = std::fs::read_to_string(&places.menu).unwrap();
        assert!(plist.contains("<key>CFBundleExecutable</key><string>argonis-desktop</string>"), "{plist}");
        assert!(places.icon().exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_desktop_entry_names_the_installed_program() {
        let (dir, places) = pc("desktop");
        let downloaded = dir.join("Downloads").join("a");
        std::fs::write(&downloaded, b"v1").unwrap();
        let done = install(&downloaded, &places, Choice { menu: true, desktop: false }).unwrap();
        assert!(done.moved && done.failed.is_empty());
        let entry = std::fs::read_to_string(&places.menu).unwrap();
        assert!(entry.contains(&format!("Exec=\"{}\"", done.program.display())), "{entry}");
        assert!(places.icon().exists());
        assert!(!places.desktop.as_ref().unwrap().exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
