//! TLS 1.3 avec certificat épinglé et échange de clés hybride post-quantique.
//!
//! Le principal présente un certificat auto-signé : il n'y a pas d'autorité de
//! certification, on compare l'empreinte SHA-256 du certificat avec celle reçue lors de
//! l'appairage. La signature de la poignée de main TLS est quand même vérifiée, pour
//! prouver que le serveur détient la clé privée du certificat épinglé.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest as _, Sha256};

/// Empreinte SHA-256 d'un certificat DER, en hexadécimal minuscule.
#[must_use]
pub fn fingerprint(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// Fournisseur cryptographique : aws-lc-rs, échange de clés X25519MLKEM768 uniquement.
/// Aucun repli vers un échange classique : un serveur qui ne le propose pas est refusé.
#[must_use]
pub fn provider() -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(p)
}

#[derive(Debug)]
struct PinnedVerifier {
    pin: String,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Comparaison en temps constant inutile : l'empreinte n'est pas un secret.
        if fingerprint(end_entity) == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "certificat inattendu : l'empreinte ne correspond pas à celle de l'appairage".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 refusé".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Configuration TLS du client pour un principal dont on connaît l'empreinte.
///
/// # Errors
///
/// Si le fournisseur cryptographique refuse TLS 1.3 (ce qu'aws-lc-rs ne fait pas).
pub fn client_config(pin: &str) -> Result<rustls::ClientConfig, rustls::Error> {
    let provider = provider();
    let verifier =
        Arc::new(PinnedVerifier { pin: pin.to_ascii_lowercase(), algs: provider.signature_verification_algorithms });
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous() // seulement pour remplacer la vérification par autorité par l'épinglage
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}
