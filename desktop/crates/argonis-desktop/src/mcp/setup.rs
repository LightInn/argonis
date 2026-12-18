//! Inscrire le serveur MCP d'Argonis auprès des assistants du poste, sans rien éditer à la main.
//!
//! * Claude Code : `claude mcp add --scope user argonis -- <programme> mcp`, donc disponible dans
//!   toutes les sessions, tous dossiers confondus ;
//! * Claude Desktop : l'entrée `mcpServers.argonis` de `claude_desktop_config.json`, si
//!   l'application est installée (le reste du fichier est gardé tel quel).
//!
//! Le programme inscrit est la copie installée (`platform/install.rs`) quand elle existe : les mises
//! à jour la remplacent sur place, l'inscription reste donc valable.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use crate::common::settings::write_whole;
use crate::platform::install;

/// Le nom du serveur chez l'assistant (les outils s'appellent `argonis_*`)
pub const NAME: &str = "argonis";

/// Le programme à inscrire : la copie installée si elle existe, sinon celui-ci.
pub fn program() -> PathBuf {
    if let Some(p) = install::Places::of_this_pc() {
        let exe = p.home.join(install::EXE);
        if exe.is_file() {
            return exe;
        }
    }
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from(install::EXE))
}

/// Où chercher la commande `claude` : le PATH, puis ses emplacements d'installation habituels.
fn claude_cli() -> Option<PathBuf> {
    let name = if cfg!(windows) { "claude.exe" } else { "claude" };
    let mut dirs: Vec<PathBuf> =
        std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    if let Some(home) = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()) {
        dirs.push(home.join(".local").join("bin"));
        dirs.push(home.join(".claude").join("local"));
        dirs.push(home.join(".npm-global").join("bin"));
    }
    let mut found = dirs.into_iter().map(|d| d.join(name)).find(|p| p.is_file());
    if found.is_none() && cfg!(windows) {
        found = std::env::var_os("APPDATA")
            .map(|a| PathBuf::from(a).join("npm").join("claude.cmd"))
            .filter(|p| p.is_file());
    }
    found
}

/// Le fichier de configuration de Claude Desktop (None : Claude Desktop n'est pas installé).
fn desktop_config() -> Option<PathBuf> {
    let dir = directories::BaseDirs::new()?.config_dir().join("Claude");
    dir.is_dir().then(|| dir.join("claude_desktop_config.json"))
}

/// L'état de l'inscription chez un assistant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    pub name: &'static str,
    /// None : cet assistant n'est pas installé sur ce poste
    pub registered: Option<bool>,
    pub detail: String,
}

/// Où en est l'inscription, assistant par assistant.
pub fn status() -> Vec<Client> {
    let code = match claude_cli() {
        None => Client { name: "Claude Code", registered: None, detail: "commande claude introuvable".into() },
        Some(cli) => {
            let ok = Command::new(&cli).args(["mcp", "get", NAME]).output().is_ok_and(|o| o.status.success());
            Client { name: "Claude Code", registered: Some(ok), detail: cli.display().to_string() }
        }
    };
    let desk = match desktop_config() {
        None => Client { name: "Claude Desktop", registered: None, detail: "non installé".into() },
        Some(path) => {
            let cfg = read_json(&path).unwrap_or(Value::Null);
            let ok = cfg.pointer(&format!("/mcpServers/{NAME}")).is_some();
            Client { name: "Claude Desktop", registered: Some(ok), detail: path.display().to_string() }
        }
    };
    vec![code, desk]
}

fn read_json(path: &Path) -> Result<Value, String> {
    match std::fs::read(path) {
        Ok(b) if b.iter().all(u8::is_ascii_whitespace) => Ok(json!({})),
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{} illisible : {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(format!("{} : {e}", path.display())),
    }
}

/// Ajoute (ou retire, `exe` None) l'entrée d'Argonis ; le reste de la configuration est gardé.
pub fn merge_desktop(cfg: &mut Value, exe: Option<&Path>) -> Result<(), String> {
    let root = cfg.as_object_mut().ok_or("la configuration n'est pas un objet JSON")?;
    let servers = root.entry("mcpServers").or_insert_with(|| json!({}));
    let servers = servers.as_object_mut().ok_or("mcpServers n'est pas un objet JSON")?;
    match exe {
        Some(exe) => {
            servers.insert(NAME.into(), json!({"command": exe.display().to_string(), "args": ["mcp"]}));
        }
        None => {
            servers.remove(NAME);
        }
    }
    Ok(())
}

fn set_desktop(path: &Path, exe: Option<&Path>) -> Result<(), String> {
    let mut cfg = read_json(path)?;
    merge_desktop(&mut cfg, exe)?;
    let text = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    write_whole(path, text.as_bytes()).map_err(|e| format!("{} : {e}", path.display()))
}

fn run(cli: &Path, args: &[&str]) -> Result<String, String> {
    let o = Command::new(cli).args(args).output().map_err(|e| format!("{} : {e}", cli.display()))?;
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).trim().to_owned())
    } else {
        let err = String::from_utf8_lossy(&o.stderr);
        Err(err.trim().lines().last().unwrap_or("échec").to_owned())
    }
}

/// Inscrit Argonis auprès de chaque assistant présent. Renvoie une ligne par assistant.
pub fn register() -> Vec<Result<String, String>> {
    let exe = program();
    let exe_s = exe.display().to_string();
    let mut out = Vec::new();
    match claude_cli() {
        Some(cli) => {
            // Réinscrire met à jour le chemin du programme s'il a changé
            let _ = run(&cli, &["mcp", "remove", "--scope", "user", NAME]);
            out.push(
                run(&cli, &["mcp", "add", "--scope", "user", NAME, "--", &exe_s, "mcp"])
                    .map(|_| "Claude Code : serveur « argonis » ajouté pour toutes les sessions".to_owned())
                    .map_err(|e| format!("Claude Code : {e}")),
            );
        }
        None => out.push(Err(format!(
            "Claude Code : commande claude introuvable ; à la main : claude mcp add --scope user {NAME} -- \"{exe_s}\" mcp"
        ))),
    }
    if let Some(path) = desktop_config() {
        out.push(
            set_desktop(&path, Some(&exe))
                .map(|()| "Claude Desktop : ajouté (relancez Claude Desktop)".to_owned())
                .map_err(|e| format!("Claude Desktop : {e}")),
        );
    }
    out
}

/// Retire Argonis des assistants.
pub fn unregister() -> Vec<Result<String, String>> {
    let mut out = Vec::new();
    if let Some(cli) = claude_cli() {
        out.push(
            run(&cli, &["mcp", "remove", "--scope", "user", NAME])
                .map(|_| "Claude Code : retiré".to_owned())
                .map_err(|e| format!("Claude Code : {e}")),
        );
    }
    if let Some(path) = desktop_config()
        && path.is_file()
    {
        out.push(
            set_desktop(&path, None)
                .map(|()| "Claude Desktop : retiré".to_owned())
                .map_err(|e| format!("Claude Desktop : {e}")),
        );
    }
    out
}

/// Ce qu'un humain lit après `argonis-desktop mcp install` ou le bouton des réglages.
pub fn report(lines: &[Result<String, String>]) -> (bool, String) {
    let ok = lines.iter().any(Result::is_ok);
    let text = lines.iter().map(|l| l.clone().unwrap_or_else(|e| e)).collect::<Vec<_>>().join("\n");
    (ok, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_config_keeps_the_rest() {
        let mut cfg = json!({"theme": "dark", "mcpServers": {"autre": {"command": "x"}}});
        merge_desktop(&mut cfg, Some(Path::new("/opt/argonis-desktop"))).unwrap();
        assert_eq!(cfg["theme"], "dark");
        assert_eq!(cfg["mcpServers"]["autre"]["command"], "x");
        assert_eq!(cfg["mcpServers"]["argonis"], json!({"command": "/opt/argonis-desktop", "args": ["mcp"]}));
        merge_desktop(&mut cfg, None).unwrap();
        assert!(cfg["mcpServers"].get("argonis").is_none());
        assert_eq!(cfg["mcpServers"]["autre"]["command"], "x");

        let mut empty = json!({});
        merge_desktop(&mut empty, Some(Path::new("a"))).unwrap();
        assert_eq!(empty["mcpServers"]["argonis"]["args"][0], "mcp");
        assert!(merge_desktop(&mut json!([1]), None).is_err());
    }

    #[test]
    fn file_round_trip() {
        let dir = std::env::temp_dir().join(format!("argonis-mcp-setup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("claude_desktop_config.json");
        std::fs::write(&path, r#"{"globalShortcut": "Ctrl+Space"}"#).unwrap();
        set_desktop(&path, Some(Path::new("/x/argonis-desktop"))).unwrap();
        let v = read_json(&path).unwrap();
        assert_eq!(v["globalShortcut"], "Ctrl+Space");
        assert_eq!(v["mcpServers"]["argonis"]["command"], "/x/argonis-desktop");
        // Un fichier illisible n'est jamais écrasé
        std::fs::write(&path, "{pas du json").unwrap();
        assert!(set_desktop(&path, None).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{pas du json");
        let _ = std::fs::remove_dir_all(dir);
    }
}
