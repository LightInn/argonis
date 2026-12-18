//! Serveurs appairés, enregistrés sur l'appareil.
//!
//! La clé privée age est générée ici et ne quitte jamais l'appareil. Elle est écrite dans
//! le dossier de configuration de l'utilisateur, avec des droits 0600 sous Linux (sous
//! Windows, `%APPDATA%` n'est lisible que par l'utilisateur).

use std::fmt;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::model::DeviceStatus;

/// Un serveur Argonis appairé (ou en cours d'appairage).
#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    /// Nom de l'instance, tel qu'annoncé par le lien d'appairage.
    pub name: String,
    /// Nom choisi par l'utilisateur pour ce projet (cluster Argonis) ; vide : le nom de l'instance.
    #[serde(default)]
    pub alias: String,
    pub url: String,
    pub pin: String,
    pub device_id: String,
    pub device_name: String,
    /// Clé publique age (`age1pq1…`).
    pub recipient: String,
    /// Clé privée age (`AGE-SECRET-KEY-PQ-1…`). Jamais affichée, jamais envoyée.
    identity: String,
    pub verification: String,
    pub status: DeviceStatus,
    pub paired_at: String,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("device_id", &self.device_id)
            .field("status", &self.status)
            .field("identity", &"<secret>")
            .finish()
    }
}

/// Paire de clés age hybride post-quantique de l'appareil.
pub struct DeviceKey {
    pub(crate) identity: age::pq::Identity,
}

impl DeviceKey {
    /// Génère une nouvelle clé ML-KEM-768 + X25519.
    #[must_use]
    pub fn generate() -> Self {
        Self { identity: age::pq::Identity::generate() }
    }

    #[must_use]
    pub fn recipient(&self) -> String {
        self.identity.to_public().to_string()
    }

    pub(crate) fn secret(&self) -> String {
        self.identity.to_string().expose_secret().to_owned()
    }
}

impl Profile {
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn new(
        name: String,
        url: String,
        pin: String,
        device_id: String,
        device_name: String,
        key: &DeviceKey,
        verification: String,
        status: DeviceStatus,
        paired_at: String,
    ) -> Self {
        Self {
            name,
            alias: String::new(),
            url,
            pin,
            device_id,
            device_name,
            recipient: key.recipient(),
            identity: key.secret(),
            verification,
            status,
            paired_at,
        }
    }

    /// Le nom affiché : celui que l'utilisateur a choisi, sinon celui de l'instance.
    #[must_use]
    pub fn label(&self) -> &str {
        if self.alias.trim().is_empty() { &self.name } else { self.alias.trim() }
    }

    pub(crate) fn key(&self) -> Result<DeviceKey> {
        let identity = self
            .identity
            .parse::<age::pq::Identity>()
            .map_err(|e| Error::Profile(format!("clé de l'appareil illisible : {e}")))?;
        Ok(DeviceKey { identity })
    }
}

/// Fichier des profils.
#[derive(Debug, Clone)]
pub struct ProfileStore {
    path: PathBuf,
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    #[serde(default)]
    profiles: Vec<Profile>,
}

impl ProfileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Vec<Profile>> {
        match fs::read(&self.path) {
            Ok(b) => {
                let f: File = serde_json::from_slice(&b).map_err(|e| Error::Profile(e.to_string()))?;
                Ok(f.profiles)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }

    /// Écrit tous les profils, de façon atomique (fichier temporaire puis renommage).
    pub fn save(&self, profiles: &[Profile]) -> Result<()> {
        let dir = self.path.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        let body = serde_json::to_vec_pretty(&File { profiles: profiles.to_vec() })
            .map_err(|e| Error::Profile(e.to_string()))?;
        let tmp = self.path.with_extension("tmp");
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Ajoute ou remplace le profil de même `device_id`.
    pub fn upsert(&self, p: &Profile) -> Result<Vec<Profile>> {
        let mut all = self.load()?;
        match all.iter_mut().find(|x| x.device_id == p.device_id) {
            Some(x) => *x = p.clone(),
            None => all.push(p.clone()),
        }
        self.save(&all)?;
        Ok(all)
    }

    /// Donne un nom au projet ; un nom vide rend celui de l'instance.
    pub fn rename(&self, device_id: &str, alias: &str) -> Result<Vec<Profile>> {
        let mut all = self.load()?;
        if let Some(p) = all.iter_mut().find(|x| x.device_id == device_id) {
            p.alias = alias.trim().chars().take(60).collect();
        }
        self.save(&all)?;
        Ok(all)
    }

    pub fn remove(&self, device_id: &str) -> Result<Vec<Profile>> {
        let mut all = self.load()?;
        all.retain(|x| x.device_id != device_id);
        self.save(&all)?;
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_round_trip_and_permissions() {
        let dir = std::env::temp_dir().join(format!("argonis-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let st = ProfileStore::new(dir.join("profiles.json"));
        assert!(st.load().unwrap().is_empty());
        let key = DeviceKey::generate();
        assert!(key.recipient().starts_with("age1pq1"));
        let p = Profile::new(
            "perso".into(),
            "https://h:8486".into(),
            "00".repeat(32),
            "dev1".into(),
            "pc".into(),
            &key,
            "123456".into(),
            DeviceStatus::Pending,
            "2026-12-15T00:00:00Z".into(),
        );
        assert!(!format!("{p:?}").contains("AGE-SECRET"));
        st.upsert(&p).unwrap();
        let mut p2 = p.clone();
        p2.status = DeviceStatus::Approved;
        let all = st.upsert(&p2).unwrap();
        assert_eq!(all.len(), 1);
        let loaded = st.load().unwrap();
        assert_eq!(loaded[0].status, DeviceStatus::Approved);
        assert_eq!(loaded[0].key().unwrap().recipient(), key.recipient());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(st.path()).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Un projet se renomme sans perdre sa clé ; un nom vide revient au nom de l'instance.
        assert_eq!(st.load().unwrap()[0].label(), "perso");
        let renamed = st.rename("dev1", "  Production  ").unwrap();
        assert_eq!(renamed[0].label(), "Production");
        assert_eq!(st.load().unwrap()[0].key().unwrap().recipient(), key.recipient());
        assert_eq!(st.rename("dev1", " ").unwrap()[0].label(), "perso");
        assert!(st.remove("dev1").unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
