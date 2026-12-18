//! Essai en ligne de commande contre un vrai principal :
//!   cargo run -p argonis-client --example pair -- '<argonis://pair>?...' [fichier-profils]
//! Appaire, attend la confirmation, ouvre une session et affiche la synthèse.

use argonis_client::model::{DeviceStatus, FindingFilter};
use argonis_client::{Client, Connection, PairingLink, ProfileStore};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let link = PairingLink::parse(&args.next().ok_or("lien argonis://pair attendu")?)?;
    let store = ProfileStore::new(args.next().unwrap_or_else(|| "profiles.json".into()));
    let mut p = Client::pair(
        &link,
        "essai en ligne de commande",
        &argonis_client::model::rfc3339(std::time::SystemTime::now()),
    )?;
    store.upsert(&p)?;
    println!("appareil {} : code de vérification {}", p.device_id, p.verification);
    let client = Client::new(&p.url, &p.pin)?;
    loop {
        p.status = client.status(&p.device_id)?;
        match p.status {
            DeviceStatus::Approved => break,
            DeviceStatus::Pending => std::thread::sleep(std::time::Duration::from_secs(1)),
            st => return Err(format!("appareil {st:?}").into()),
        }
    }
    store.upsert(&p)?;
    let mut c = Connection::open(&p)?;
    println!("session ouverte, expire à {}", c.expires_at);
    let s = c.summary()?;
    println!("{}", serde_json::to_string_pretty(&s)?);
    let f = c.findings(&FindingFilter { limit: 5, ..Default::default() })?;
    println!("{} constats (5 max)", f.len());
    match c.vuln("INEXISTANTE") {
        Err(e) => println!("faille inconnue : {e} ({:?})", e.api_code()),
        Ok(_) => println!("faille inconnue renvoyée ?!"),
    }
    c.logout()?;
    println!("déconnecté");
    Ok(())
}
