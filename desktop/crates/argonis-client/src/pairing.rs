//! Lien d'appairage `argonis://pair` et code de vérification.

use sha2::{Digest as _, Sha256};
use url::Url;

use crate::error::{Error, Result};

/// Contenu du lien d'appairage affiché (et mis en QR code) par le principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingLink {
    /// Adresse de l'API, toujours en https.
    pub url: Url,
    /// Empreinte SHA-256 du certificat DER du principal, 64 caractères hexadécimaux minuscules.
    pub pin: String,
    /// Code à usage unique, valable 10 minutes.
    pub code: String,
    /// Nom de l'instance, pour l'affichage.
    pub name: String,
}

impl PairingLink {
    /// Lit un lien `argonis://pair?v=1&url=...&pin=...&code=...&name=...`.
    /// Les espaces autour (copier-coller) sont ignorés.
    ///
    /// # Errors
    ///
    /// `InvalidLink`, avec le motif, si le lien est mal formé ou incomplet.
    pub fn parse(s: &str) -> Result<Self> {
        let bad = |m: &str| Error::InvalidLink(m.to_owned());
        let u = Url::parse(s.trim()).map_err(|_| bad("ce n'est pas un lien argonis://pair"))?;
        if u.scheme() != "argonis" || u.host_str() != Some("pair") {
            return Err(bad("ce n'est pas un lien argonis://pair"));
        }
        let mut v = None;
        let (mut url, mut pin, mut code, mut name) = (None, None, None, None);
        for (k, val) in u.query_pairs() {
            let val = val.into_owned();
            match &*k {
                "v" => v = Some(val),
                "url" => url = Some(val),
                "pin" => pin = Some(val),
                "code" => code = Some(val),
                "name" => name = Some(val),
                _ => {} // champs futurs ignorés
            }
        }
        if v.as_deref() != Some("1") {
            return Err(bad("version du lien non prise en charge (mettez l'application à jour)"));
        }
        let url = url.ok_or_else(|| bad("adresse manquante"))?;
        let url = Url::parse(&url).map_err(|_| bad("adresse invalide"))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            return Err(bad("l'adresse doit être en https"));
        }
        let pin = pin.ok_or_else(|| bad("empreinte manquante"))?.to_ascii_lowercase();
        if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad("empreinte invalide (64 caractères hexadécimaux attendus)"));
        }
        let code = code.filter(|c| !c.is_empty()).ok_or_else(|| bad("code manquant"))?;
        if code.len() > 128 || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(bad("code invalide"));
        }
        let name =
            name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| url.host_str().unwrap_or("argonis").to_owned());
        Ok(Self { url, pin, code, name: name.chars().take(80).collect() })
    }

    /// Reconstruit le lien (utile pour les tests et le faux serveur).
    #[must_use]
    pub fn to_link(&self) -> String {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("v", "1")
            .append_pair("url", self.url.as_str())
            .append_pair("pin", &self.pin)
            .append_pair("code", &self.code)
            .append_pair("name", &self.name)
            .finish();
        format!("argonis://pair?{query}")
    }
}

/// Code de vérification à 6 chiffres que l'humain compare entre l'appareil et le dashboard :
/// (8 premiers octets de SHA-256("argonis-pair-v1\n" + code + "\n" + recipient), big-endian) mod 1 000 000.
#[must_use]
pub fn verification_code(code: &str, recipient: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"argonis-pair-v1\n");
    h.update(code.as_bytes());
    h.update(b"\n");
    h.update(recipient.as_bytes());
    let n = h.finalize().iter().take(8).fold(0_u64, |acc, &b| (acc << 8) | u64::from(b));
    format!("{:06}", n % 1_000_000)
}

/// Présente un code de vérification "123456" en "123 456".
#[must_use]
pub fn format_verification(v: &str) -> String {
    match v.split_at_checked(3) {
        Some((head, tail)) if v.len() == 6 => format!("{head} {tail}"),
        _ => v.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn parse_round_trip() {
        let l = PairingLink {
            url: Url::parse("https://vps1.example.org:8486").unwrap(),
            pin: PIN.into(),
            code: "AbC_12-x".into(),
            name: "Perso & co".into(),
        };
        assert_eq!(PairingLink::parse(&format!("  {}\n", l.to_link())).unwrap(), l);
    }

    #[test]
    fn parse_rejects() {
        let ok = format!("argonis://pair?v=1&url=https%3A%2F%2Fh%3A8486&pin={PIN}&code=abc");
        assert!(PairingLink::parse(&ok).is_ok());
        for bad in [
            ok.replace("v=1", "v=2"),
            ok.replace("https%3A", "http%3A"),
            ok.replace(PIN, PIN.split_at(60).0),
            ok.replace(PIN.split_at(2).0, "zz"),
            ok.replace("code=abc", "code="),
            ok.replace("code=abc", "code=a%20b"),
            ok.replace("argonis://pair", "argonis://other"),
            ok.replace("argonis://", "https://"),
            "n'importe quoi".into(),
        ] {
            assert!(PairingLink::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn name_defaults_to_host() {
        let l = PairingLink::parse(&format!("argonis://pair?v=1&url=https%3A%2F%2Fvps2%3A8486&pin={PIN}&code=abc"))
            .unwrap();
        assert_eq!(l.name, "vps2");
    }

    #[test]
    fn verification_is_stable() {
        // Valeur de référence partagée avec le serveur Go (même formule).
        let v = verification_code("code", "age1pq1abc");
        assert_eq!(v, "126481");
        assert_ne!(v, verification_code("code", "age1pq1abd"));
        assert_eq!(format_verification("012345"), "012 345");
    }
}
