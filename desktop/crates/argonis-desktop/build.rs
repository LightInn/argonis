//! Donne au binaire sa version, le commit dont il sort et, sous Windows, son icône et ses
//! informations de version.

include!("src/common/version_scheme.rs");

fn main() {
    println!("cargo:rerun-if-changed=assets/icon/argonis.ico");
    println!("cargo:rerun-if-changed=src/common/version_scheme.rs");
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    if let Some(sha) = git(&["rev-parse", "--short=12", "HEAD"]) {
        println!("cargo:rustc-env=ARGONIS_GIT_SHA={sha}");
        // Recompilé quand le commit change ou qu'un tag arrive (les fichiers qui n'existent pas
        // sont omis : ils provoqueraient une recompilation à chaque fois)
        for f in [
            git(&["rev-parse", "--git-path", "HEAD"]),
            git(&["rev-parse", "--git-path", "logs/HEAD"]),
            git(&["rev-parse", "--git-path", "refs/tags"]),
            git(&["rev-parse", "--git-path", "packed-refs"]),
        ]
        .into_iter()
        .flatten()
        {
            if std::path::Path::new(&f).exists() {
                println!("cargo:rerun-if-changed={f}");
            }
        }
    }

    // La version affichée (src/common/version.rs) : la CI la donne (`0.2.0`, `0.2.0-beta.1`) ;
    // une compilation locale vaut `<cargo>-dev+<sha7>`.
    println!("cargo:rerun-if-env-changed=ARGONIS_DESKTOP_VERSION");
    let cargo = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let version = match std::env::var("ARGONIS_DESKTOP_VERSION").map(|v| v.trim().to_string()) {
        Ok(v) if !v.is_empty() => v,
        _ => dev_version(
            &cargo,
            git(&["describe", "--tags", "--exact-match", "--match", "desktop-v*"]).as_deref(),
            git(&["rev-parse", "--short=7", "HEAD"]).as_deref(),
        ),
    };
    println!("cargo:rustc-env=ARGONIS_DESKTOP_VERSION={version}");

    // L'adresse du bucket public des mises à jour, fixée à la compilation par la CI. Vide : ce
    // binaire ne cherche aucune mise à jour.
    println!("cargo:rerun-if-env-changed=ARGONIS_DESKTOP_UPDATES_URL");
    let updates = std::env::var("ARGONIS_DESKTOP_UPDATES_URL").unwrap_or_default();
    println!("cargo:rustc-env=ARGONIS_DESKTOP_UPDATES_URL={}", updates.trim().trim_end_matches('/'));

    // La cible, pas la machine qui compile : la CI peut compiler pour Windows depuis Linux.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icon/argonis.ico");
        res.set("ProductName", "Argonis Desktop");
        res.set("FileDescription", "Argonis - veille des vulnérabilités");
        res.set("FileVersion", &file_version(&version));
        res.set("ProductVersion", &version);
        if let Err(e) = res.compile() {
            // Sans le compilateur de ressources de Windows le programme se construit quand même,
            // simplement sans son icône.
            println!("cargo:warning=icône non intégrée : {e}");
        }
    }
}
