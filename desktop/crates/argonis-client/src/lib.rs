//! Client de l'API de lecture d'Argonis.
//!
//! Le contrat est décrit dans `docs/api.md` à la racine du dépôt. En bref :
//!
//! - le principal affiche un lien `argonis://pair?...` (aussi en QR code) qui porte son
//!   adresse, l'empreinte SHA-256 de son certificat et un code à usage unique ;
//! - l'appareil génère sur place une clé age hybride post-quantique (ML-KEM-768 + X25519)
//!   et n'envoie que la clé publique ;
//! - un humain confirme l'appareil dans le dashboard en comparant un code à 6 chiffres ;
//! - chaque session commence par un défi chiffré pour la clé de l'appareil : seul le
//!   détenteur de la clé privée peut répondre et obtenir un jeton de 15 minutes ;
//! - tout passe en TLS 1.3, échange de clés X25519MLKEM768 uniquement, certificat épinglé.

pub mod api;
pub mod error;
pub mod model;
pub mod pairing;
pub mod profile;
pub mod tls;

#[cfg(any(test, feature = "mock"))]
pub mod mock;

pub use api::{Client, Connection, Selection};
pub use error::{Error, Result};
pub use pairing::PairingLink;
pub use profile::{Profile, ProfileStore};
