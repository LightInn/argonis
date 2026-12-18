use std::fmt;

/// Résultat des opérations du client.
pub type Result<T> = std::result::Result<T, Error>;

/// Code d'erreur renvoyé par le serveur, dans le champ `code`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiCode {
    InvalidRequest,
    InvalidCode,
    Expired,
    Pending,
    Rejected,
    Revoked,
    Unauthorized,
    NotFound,
    RateLimited,
    Internal,
    Other(String),
}

impl ApiCode {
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
    #[error("lien d'appairage invalide : {0}")]
    InvalidLink(String),
    #[error(
        "le code de vérification calculé ({ours}) ne correspond pas à celui du serveur ({theirs}) : appairage annulé"
    )]
    VerificationMismatch { ours: String, theirs: String },
    #[error("connexion impossible : {0}")]
    Transport(String),
    #[error("{message}")]
    Api { status: u16, code: ApiCode, message: String },
    #[error("réponse du serveur illisible : {0}")]
    Decode(String),
    #[error("défi illisible : {0}")]
    Challenge(String),
    #[error("fichier local : {0}")]
    Io(#[from] std::io::Error),
    #[error("profil local illisible : {0}")]
    Profile(String),
}

impl Error {
    /// Code de l'API, s'il s'agit d'une erreur renvoyée par le serveur.
    #[must_use]
    pub const fn api_code(&self) -> Option<&ApiCode> {
        match self {
            Self::Api { code, .. } => Some(code),
            _ => None,
        }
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
