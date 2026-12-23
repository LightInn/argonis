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
use crate::pairing::PairingLink;

/// Un serveur Argonis appairé (ou en cours d'appairage).
#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    /// Nom de l'instance, tel qu'annoncé par le lien d'appairage.
    pub name: String,
    /// Nom choisi par l'utilisateur pour ce projet (cluster Argonis) ; vide : le nom de l'instance.
    #[serde(default)]
    pub alias: String,
    /// Adresse de l'API, en https
    pub url: String,
    /// Empreinte SHA-256 du certificat du serveur
    pub pin: String,
    /// Identifiant de l'appareil chez ce serveur
    pub device_id: String,
    /// Nom de l'appareil, tel que le dashboard l'affiche
    pub device_name: String,
    /// Clé publique age (`age1pq1…`).
    pub recipient: String,
    /// Clé privée age (`AGE-SECRET-KEY-PQ-1…`). Jamais affichée, jamais envoyée.
    identity: String,
    /// Code à 6 chiffres comparé à l'appairage
    pub verification: String,
    /// État de l'appareil chez le serveur
    pub status: DeviceStatus,
    /// Date de l'appairage, RFC 3339
    pub paired_at: String,
}

/// Ce que le serveur a répondu à l'appairage, pour former le profil.
#[derive(Debug)]
pub(crate) struct Enrollment {
    pub(crate) device_id: String,
    pub(crate) device_name: String,
    pub(crate) verification: String,
    pub(crate) status: DeviceStatus,
    pub(crate) paired_at: String,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("device_id", &self.device_id)
            .field("status", &self.status)
            .field("identity", &"<secret>")
            .finish_non_exhaustive()
    }
}

/// Paire de clés age hybride post-quantique de l'appareil.
#[expect(missing_debug_implementations, reason = "la clé privée ne doit jamais apparaître dans un journal")]
pub struct DeviceKey {
    pub(crate) identity: age::pq::Identity,
}

impl DeviceKey {
    /// Génère une nouvelle clé ML-KEM-768 + X25519.
    #[must_use]
    pub fn generate() -> Self {
        Self { identity: age::pq::Identity::generate() }
    }

    /// La clé publique, à envoyer au serveur.
    #[must_use]
    pub fn recipient(&self) -> String {
        self.identity.to_public().to_string()
    }

    pub(crate) fn secret(&self) -> String {
        self.identity.to_string().expose_secret().to_owned()
    }
}

impl Profile {
    pub(crate) fn new(link: &PairingLink, key: &DeviceKey, e: Enrollment) -> Self {
        Self {
            name: link.name.clone(),
            alias: String::new(),
            url: link.url.to_string(),
            pin: link.pin.clone(),
            device_id: e.device_id,
            device_name: e.device_name,
            recipient: key.recipient(),
            identity: key.secret(),
            verification: e.verification,
            status: e.status,
            paired_at: e.paired_at,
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
    /// Le fichier des profils à `path` (créé au premier enregistrement).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Chemin du fichier.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Les profils enregistrés ; aucun si le fichier n'existe pas encore.
    ///
    /// # Errors
    ///
    /// `Io` si le fichier ne se lit pas, `Profile` s'il est illisible.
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
    ///
    /// # Errors
    ///
    /// `Io` si le dossier ou le fichier ne s'écrivent pas.
    pub fn save(&self, profiles: &[Profile]) -> Result<()> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            // Au mieux : le fichier lui-même est créé en 0600 plus bas.
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        let body = serde_json::to_vec_pretty(&File { profiles: profiles.to_vec() })
            .map_err(|e| Error::Profile(e.to_string()))?;
        // Un fichier neuf à chaque écriture : un reste aux droits plus larges, ou un lien posé là,
        // ne recevrait pas les clés. Le numéro du processus sépare l'application du serveur MCP.
        // Un arrêt brutal laisse un tel fichier, clés comprises : il ne doit pas rester
        sweep_temporaries(&self.path);
        let tmp = self.path.with_extension(format!("tmp{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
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
    ///
    /// # Errors
    ///
    /// Celles de [`Self::load`] et [`Self::save`].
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
    ///
    /// # Errors
    ///
    /// Celles de [`Self::load`] et [`Self::save`].
    pub fn rename(&self, device_id: &str, alias: &str) -> Result<Vec<Profile>> {
        let mut all = self.load()?;
        if let Some(p) = all.iter_mut().find(|x| x.device_id == device_id) {
            p.alias = alias.trim().chars().take(60).collect();
        }
        self.save(&all)?;
        Ok(all)
    }

    /// Oublie le profil de cet appareil.
    ///
    /// # Errors
    ///
    /// Celles de [`Self::load`] et [`Self::save`].
    pub fn remove(&self, device_id: &str) -> Result<Vec<Profile>> {
        let mut all = self.load()?;
        all.retain(|x| x.device_id != device_id);
        self.save(&all)?;
        Ok(all)
    }
}

/// Retire les écritures abandonnées à côté de `path`, assez anciennes pour ne pas être en cours
fn sweep_temporaries(path: &Path) {
    let prefix = path.with_extension("tmp");
    let (Some(dir), Some(prefix)) = (path.parent(), prefix.file_name().and_then(|n| n.to_str())) else {
        return;
    };
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|at| at.elapsed().is_ok_and(|age| age.as_secs() > 60));
        if old && entry.file_name().to_str().is_some_and(|n| n.starts_with(prefix)) {
            let _ = fs::remove_file(entry.path());
        }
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
        let link = PairingLink {
            url: "https://h:8486".parse().unwrap(),
            pin: "00".repeat(32),
            code: "code".into(),
            name: "perso".into(),
        };
        let p = Profile::new(
            &link,
            &key,
            Enrollment {
                device_id: "dev1".into(),
                device_name: "pc".into(),
                verification: "123456".into(),
                status: DeviceStatus::Pending,
                paired_at: "2026-12-15T00:00:00Z".into(),
            },
        );
        assert!(!format!("{p:?}").contains("AGE-SECRET"));
        st.upsert(&p).unwrap();
        let mut p2 = p;
        p2.status = DeviceStatus::Approved;
        let all = st.upsert(&p2).unwrap();
        assert_eq!(all.len(), 1);
        let loaded = st.load().unwrap();
        assert_eq!(loaded[0].status, DeviceStatus::Approved);
        assert_eq!(loaded[0].key().unwrap().recipient(), key.recipient());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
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
