//! Erreurs du client et codes d'erreur de l'API.

use std::fmt;

/// Résultat des opérations du client.
pub type Result<T> = std::result::Result<T, Error>;

/// Code d'erreur renvoyé par le serveur, dans le champ `code`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiCode {
    /// Requête illisible ou champ invalide
    InvalidRequest,
    /// Code d'appairage faux, expiré ou déjà utilisé
    InvalidCode,
    /// Défi expiré ou réponse fausse : redemander un défi
    Expired,
    /// Appareil en attente de confirmation
    Pending,
    /// Appairage refusé dans le dashboard
    Rejected,
    /// Appareil révoqué
    Revoked,
    /// Jeton absent, inconnu ou expiré : refaire le défi
    Unauthorized,
    /// Appareil limité à un dossier : route de toute la flotte, ou écriture (v0.19). La fonction
    /// se masque : ni nouvel essai ni déconnexion.
    Forbidden,
    /// Appareil, faille ou constat inconnus
    NotFound,
    /// Trop de requêtes non authentifiées
    RateLimited,
    /// Erreur du serveur
    Internal,
    /// Code inconnu de ce client
    Other(String),
}

impl ApiCode {
    /// Le code d'une réponse d'erreur ; un code inconnu donne `Other`.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "invalid_request" => Self::InvalidRequest,
            "invalid_code" => Self::InvalidCode,
            "expired" => Self::Expired,
            "pending" => Self::Pending,
            "rejected" => Self::Rejected,
            "revoked" => Self::Revoked,
            "unauthorized" => Self::Unauthorized,
            "forbidden" => Self::Forbidden,
            "not_found" => Self::NotFound,
            "rate_limited" => Self::RateLimited,
            "internal" => Self::Internal,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// Erreurs du client.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Lien d'appairage illisible
    #[error("lien d'appairage invalide : {0}")]
    InvalidLink(String),
    #[error(
        "le code de vérification calculé ({ours}) ne correspond pas à celui du serveur ({theirs}) : appairage annulé"
    )]
    /// Le code à 6 chiffres diffère : quelqu'un s'est interposé
    VerificationMismatch {
        /// Code calculé ici
        ours: String,
        /// Code renvoyé par le serveur
        theirs: String,
    },
    /// Réseau ou TLS
    #[error("connexion impossible : {0}")]
    Transport(String),
    #[error("{message}")]
    /// Réponse d'erreur du serveur
    Api {
        /// Statut HTTP
        status: u16,
        /// Code stable de l'API
        code: ApiCode,
        /// Message lisible
        message: String,
    },
    /// Réponse au format inattendu
    #[error("réponse du serveur illisible : {0}")]
    Decode(String),
    /// Défi impossible à déchiffrer
    #[error("défi illisible : {0}")]
    Challenge(String),
    /// Lecture ou écriture d'un fichier local
    #[error("fichier local : {0}")]
    Io(#[from] std::io::Error),
    /// Profil enregistré illisible
    #[error("profil local illisible : {0}")]
    Profile(String),
    /// Le serveur ne connaît pas encore cette fonction : rien ne lui a été demandé
    #[error("{0}")]
    Unsupported(String),
}

impl Error {
    /// Code de l'API, s'il s'agit d'une erreur renvoyée par le serveur.
    #[must_use]
    pub const fn api_code(&self) -> Option<&ApiCode> {
        match self {
            Self::Api { code, .. } => Some(code),
            Self::InvalidLink(_)
            | Self::VerificationMismatch { .. }
            | Self::Transport(_)
            | Self::Decode(_)
            | Self::Challenge(_)
            | Self::Io(_)
            | Self::Profile(_)
            | Self::Unsupported(_) => None,
        }
    }

    /// Un refus d'appareil limité à un dossier (403 `forbidden`, v0.19) : le dossier, tel que le
    /// message du serveur le nomme (« appareil limité au dossier clients : … »), vide s'il ne le
    /// nomme pas. None pour toute autre erreur : ce n'est ni une panne ni un serveur injoignable.
    #[must_use]
    pub fn limited_folder(&self) -> Option<String> {
        let Self::Api { code: ApiCode::Forbidden, message, .. } = self else { return None };
        let folder = message
            .split_once("limité au dossier ")
            .map_or("", |(_, rest)| rest.split_once(" :").map_or(rest, |(f, _)| f).trim());
        Some(folder.to_owned())
    }

    pub(crate) fn transport(e: impl fmt::Display) -> Self {
        // reqwest cache la cause utile (certificat refusé, etc.) dans la chaîne d'erreurs.
        Self::Transport(e.to_string())
    }
}

/// Rend la chaîne complète des causes, pour les messages à l'utilisateur.
pub(crate) fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let cs = c.to_string();
        if !s.contains(&cs) {
            s.push_str(" : ");
            s.push_str(&cs);
        }
        cur = c.source();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_device_refusal_names_its_folder() {
        let e = |code: &str, message: &str| Error::Api {
            status: 403,
            code: ApiCode::parse(code),
            message: message.to_owned(),
        };
        let limited = e("forbidden", "appareil limité au dossier clients : route de toute la flotte, ou écriture");
        assert_eq!(limited.limited_folder().as_deref(), Some("clients"));
        assert_eq!(e("forbidden", "interdit").limited_folder().as_deref(), Some(""));
        assert_eq!(e("revoked", "appareil révoqué").limited_folder(), None);
    }
}
