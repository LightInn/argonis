//! Essai en ligne de commande contre un vrai principal :
//!   cargo run -p argonis-client --example pair -- '<argonis://pair>?...' [fichier-profils]
//! Appaire, attend la confirmation, ouvre une session et affiche la synthèse.

use std::io::Write as _;

use argonis_client::model::{DeviceStatus, FindingFilter};
use argonis_client::{Client, Connection, PairingLink, ProfileStore};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = std::io::stdout().lock();
    let mut args = std::env::args().skip(1);
    let link = PairingLink::parse(&args.next().ok_or("lien argonis://pair attendu")?)?;
    let store = ProfileStore::new(args.next().unwrap_or_else(|| "profiles.json".into()));
    let mut profile = Client::pair(
        &link,
        "essai en ligne de commande",
        &argonis_client::model::rfc3339(std::time::SystemTime::now()),
    )?;
    store.upsert(&profile)?;
    writeln!(out, "appareil {} : code de vérification {}", profile.device_id, profile.verification)?;
    let client = Client::new(&profile.url, &profile.pin)?;
    loop {
        profile.status = client.status(&profile.device_id)?;
        match profile.status {
            DeviceStatus::Approved => break,
            DeviceStatus::Pending => std::thread::sleep(std::time::Duration::from_secs(1)),
            st @ (DeviceStatus::Rejected | DeviceStatus::Revoked) => return Err(format!("appareil {st:?}").into()),
        }
    }
    store.upsert(&profile)?;
    let mut conn = Connection::open(&profile)?;
    writeln!(out, "session ouverte, expire à {}", conn.expires_at)?;
    let summary = conn.summary()?;
    writeln!(out, "{}", serde_json::to_string_pretty(&summary)?)?;
    let findings = conn.findings(&FindingFilter { limit: 5, ..Default::default() })?;
    writeln!(out, "{} constats (5 max)", findings.len())?;
    match conn.vuln("INEXISTANTE") {
        Err(e) => writeln!(out, "faille inconnue : {e} ({:?})", e.api_code())?,
        Ok(_) => writeln!(out, "faille inconnue renvoyée ?!")?,
    }
    conn.logout()?;
    writeln!(out, "déconnecté")?;
    Ok(())
}
