//! Ce qu'une erreur veut dire pour la personne : une phrase qui dit quoi faire. Le détail
//! technique reste dans `Error`.

use argonis_client::error::Error;

use crate::views::words::limited_sentence;

/// Une fiche que le serveur ne donne pas (404 `not_found`) : pour un accès limité, la faille est
/// absente de ce dossier et rien ne dit si elle existe ailleurs (v0.19) ; sinon, inconnue.
#[must_use]
pub fn vuln_missing(limited: Option<&str>) -> String {
    let Some(f) = limited else { return "Faille inconnue de ce serveur.".to_owned() };
    let seen = if f.is_empty() { "un seul dossier".to_owned() } else { format!("dossier {f}") };
    format!("Faille absente de ce que voit cet accès ({seen}) : il ne dit pas si elle existe ailleurs sur le serveur.")
}

/// Une décision sur un geste refusée, en une phrase. Un 404 sans message du serveur vient de
/// son routeur : la route n'existe pas (serveur d'avant la décision sur un geste) ; avec un
/// message, c'est le geste qui n'est plus dans le plan.
pub fn decision_failure(e: &Error) -> String {
    let Error::Api { status: status @ (404 | 405), message, .. } = e else { return describe(e) };
    if message.starts_with(NO_MESSAGE) {
        "Ce serveur Argonis ne sait pas encore décider d'un geste : mettez-le à jour.".to_owned()
    } else if *status == 404 {
        "Ce geste n'est plus dans le plan : il a changé ou il est fait. Actualisez.".to_owned()
    } else {
        describe(e)
    }
}

/// Le début du message d'une erreur que le serveur n'a pas expliquée (`argonis_client::api`)
const NO_MESSAGE: &str = "le serveur a répondu";

/// L'erreur dit que le serveur n'a pas pu être joint (réseau, délai, ou un mandataire qui ne
/// le joint plus), et non qu'il a répondu par une erreur. Un certificat qui a changé n'est pas
/// un serveur injoignable : c'est un serveur qu'on refuse de croire.
pub fn unreachable(e: &Error) -> bool {
    matches!(e, Error::Api { status: 502..=504, .. })
        || (matches!(e, Error::Transport(_)) && transport(e) != Transport::Pin)
}

/// Ce qui a empêché de joindre le serveur, d'après le message de la pile réseau
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    /// Le certificat n'a pas l'empreinte épinglée
    Pin,
    /// Le nom ne se résout pas
    Dns,
    /// Rien n'écoute à cette adresse
    Refused,
    /// Pas de réponse à temps
    Timeout,
    /// Autre chose (TLS, réseau coupé…)
    Other,
}

fn transport(e: &Error) -> Transport {
    let Error::Transport(m) = e else {
        return Transport::Other;
    };
    let m = m.to_lowercase();
    if m.contains("empreinte") {
        Transport::Pin
    } else if m.contains("dns") || m.contains("lookup") || m.contains("name or service not known") {
        Transport::Dns
    } else if m.contains("refused") || m.contains("refusé") {
        Transport::Refused
    } else if m.contains("timed out") || m.contains("timeout") || m.contains("délai") {
        Transport::Timeout
    } else {
        Transport::Other
    }
}

/// L'erreur en une phrase qui dit quoi faire ; le détail technique reste dans `Error`.
pub fn describe(e: &Error) -> String {
    use argonis_client::error::ApiCode::{
        Expired, Internal, InvalidCode, Pending, RateLimited, Rejected, Revoked, Unauthorized,
    };
    if let Some(folder) = e.limited_folder() {
        return format!(
            "{} : cette fonction couvre toute la flotte ou modifie le serveur, elle demande un accès complet.",
            limited_sentence(&folder)
        );
    }
    let s = match (e, e.api_code()) {
        (_, Some(InvalidCode)) => {
            "Code d'appairage faux, expiré ou déjà utilisé : affichez un nouveau QR code dans le dashboard."
        }
        (_, Some(Pending)) => "Confirmez ce poste dans le dashboard du serveur.",
        (_, Some(Rejected)) => "L'appairage a été refusé dans le dashboard : appairez à nouveau ce poste.",
        (_, Some(Revoked)) => "Ce poste a été révoqué sur le serveur : appairez-le à nouveau.",
        (_, Some(RateLimited)) => "Trop de tentatives : réessayez dans une minute.",
        (_, Some(Unauthorized | Expired)) => {
            "Le serveur ne reconnaît plus la session de ce poste : appairez-le à nouveau."
        }
        (Error::Api { status: 502..=504, .. }, _) => {
            "Le serveur ne répond plus derrière son mandataire : vérifiez qu'Argonis tourne."
        }
        (_, Some(Internal)) | (Error::Api { status: 500.., .. }, _) => {
            "Le serveur a rencontré une erreur : réessayez, et voyez ses journaux si elle revient."
        }
        (Error::Transport(_), _) => match transport(e) {
            Transport::Pin => {
                "Le certificat du serveur a changé depuis l'appairage : s'il a été réinstallé, appairez à nouveau ce poste ; sinon, n'allez pas plus loin."
            }
            Transport::Dns => "Adresse du serveur introuvable : vérifiez le réseau ou le VPN.",
            Transport::Refused => {
                "Le serveur refuse la connexion : vérifiez qu'Argonis tourne et que son port est ouvert."
            }
            Transport::Timeout => "Le serveur ne répond pas : vérifiez le réseau, le VPN ou le pare-feu.",
            Transport::Other => "Serveur injoignable : vérifiez le réseau, le VPN ou l'adresse.",
        },
        (Error::Decode(_), _) => "Réponse inattendue du serveur : mettez à jour Argonis ou ce programme.",
        (Error::VerificationMismatch { .. }, _) => {
            "Les codes de vérification diffèrent : quelqu'un s'interpose peut-être. Appairage annulé ; recommencez depuis un réseau sûr."
        }
        _ => return e.to_string(),
    };
    s.to_owned()
}

/// Pendant l'appairage, un certificat qui ne correspond pas vient d'un QR code d'un autre
/// serveur, ou périmé : pas d'un serveur réinstallé.
pub fn describe_pairing(e: &Error) -> String {
    if matches!(e, Error::InvalidLink(_)) {
        "Lien illisible : copiez à nouveau le lien argonis://pair du dashboard.".to_owned()
    } else if matches!(e, Error::Transport(_)) && transport(e) == Transport::Pin {
        "Le certificat du serveur ne correspond pas au QR code : affichez-en un nouveau ; si cela revient, quelqu'un s'interpose peut-être.".to_owned()
    } else {
        describe(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use argonis_client::error::ApiCode;

    #[test]
    fn only_transport_failures_make_a_server_unreachable() {
        assert!(unreachable(&Error::Transport("délai dépassé".into())));
        let api = |status| Error::Api { status, code: ApiCode::NotFound, message: String::new() };
        assert!(unreachable(&api(503)));
        // Le serveur a répondu : une 404 (serveur ancien) ou une erreur d'API n'est pas une panne
        assert!(!unreachable(&api(404)));
        assert!(!unreachable(&Error::Decode("json".into())));
        // Un certificat changé n'est pas une panne réseau : on refuse de croire le serveur
        assert!(!unreachable(&Error::Transport(PIN.into())));
    }

    #[test]
    fn a_decision_refused_says_why_in_one_sentence() {
        let api = |status, message: &str| Error::Api { status, code: ApiCode::NotFound, message: message.into() };
        assert!(decision_failure(&api(404, "geste inconnu ou déjà fait")).contains("plus dans le plan"));
        let old = api(404, "le serveur a répondu 404 Not Found");
        assert!(decision_failure(&old).contains("mettez-le à jour"), "{}", decision_failure(&old));
    }

    #[test]
    fn a_folder_device_is_limited_not_broken() {
        let e = Error::Api {
            status: 403,
            code: ApiCode::Forbidden,
            message: "appareil limité au dossier clients : route de toute la flotte, ou écriture".into(),
        };
        assert!(!unreachable(&e));
        assert!(describe(&e).starts_with("Cet accès ne voit que le dossier clients"), "{}", describe(&e));
        assert_eq!(limited_sentence(""), "Cet accès ne voit qu'un dossier");
        // v0.19 : la fiche d'une faille absente du dossier répond 404, comme une faille inconnue
        assert!(vuln_missing(Some("clients")).starts_with("Faille absente de ce que voit cet accès (dossier clients)"));
        assert_eq!(vuln_missing(None), "Faille inconnue de ce serveur.");
    }

    const PIN: &str =
        "connexion impossible : certificat inattendu : l'empreinte ne correspond pas à celle de l'appairage";

    #[test]
    fn each_failure_says_what_to_do_in_one_sentence() {
        let t = |m: &str| describe(&Error::Transport(m.into()));
        assert!(t(PIN).contains("a changé depuis l'appairage"), "{}", t(PIN));
        assert!(t("tcp connect error: Connection refused (os error 111)").contains("refuse la connexion"));
        assert!(t("dns error: failed to lookup address information").contains("introuvable"));
        assert!(t("operation timed out").contains("ne répond pas"));
        assert!(t("network unreachable").starts_with("Serveur injoignable"));
        let api = |status, code| Error::Api { status, code, message: "interne".into() };
        assert!(describe(&api(401, ApiCode::Unauthorized)).contains("appairez-le à nouveau"));
        assert!(describe(&api(500, ApiCode::Internal)).contains("journaux"));
        assert!(describe(&api(502, ApiCode::Other(String::new()))).contains("mandataire"));
        // Pendant l'appairage, le certificat vient du QR code
        assert!(describe_pairing(&Error::Transport(PIN.into())).contains("QR code"));
        for e in [
            Error::Transport(PIN.into()),
            Error::Transport("x".into()),
            Error::Decode("json".into()),
            api(401, ApiCode::Unauthorized),
            api(400, ApiCode::InvalidCode),
        ] {
            let s = describe(&e);
            // Une phrase, qui dit quoi faire après les deux-points
            assert!(s.contains(" : ") && s.ends_with('.'), "{s}");
        }
    }
}
