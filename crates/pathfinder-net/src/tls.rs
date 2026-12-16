//! `rustls` TLS client configuration supporting WebPKI roots, custom PEM root CAs,
//! exact leaf SHA-256 certificate pinning, and explicit opt-in insecure local testing.

use std::sync::Arc;

use bitcoin::hashes::{Hash, sha256};
use pathfinder_core::BlockchainError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use crate::transport::TlsVerify;

/// Build a `rustls::ClientConfig` with an explicit `ring` [`CryptoProvider`] so
/// callers never depend on process-global provider installation.
pub(crate) fn build_rustls_client_config(
    verify: &TlsVerify,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, BlockchainError> {
    // Use the `ring` crypto provider to match `reqwest`'s `rustls-tls-webpki-roots`
    // feature and keep static ARM64/AMD64 Start9/Umbrel builds free of CMake/`aws-lc-sys`.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut cfg = match verify {
        TlsVerify::SystemWebPki => {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .map_err(|e| BlockchainError::Transport(format!("TLS config error: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        TlsVerify::CustomCaPem(pem_bytes) => {
            let mut roots = RootCertStore::empty();
            let mut added = 0usize;
            for item in CertificateDer::pem_slice_iter(pem_bytes) {
                let cert = item.map_err(|e| {
                    BlockchainError::Transport(format!("invalid custom CA PEM certificate: {e}"))
                })?;
                roots.add(cert).map_err(|e| {
                    BlockchainError::Transport(format!("failed to add custom CA root: {e}"))
                })?;
                added += 1;
            }
            if added == 0 {
                return Err(BlockchainError::Transport(
                    "custom CA PEM bundle contained zero certificates".to_string(),
                ));
            }
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .map_err(|e| BlockchainError::Transport(format!("TLS config error: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        TlsVerify::CertSha256Pin(pin) => {
            let verifier = Arc::new(PinnedCertVerifier {
                expected_sha256: Some(*pin),
                provider: Arc::clone(&provider),
            });
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .map_err(|e| BlockchainError::Transport(format!("TLS config error: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        }
        TlsVerify::InsecureSkipVerify => {
            let verifier = Arc::new(PinnedCertVerifier {
                expected_sha256: None,
                provider: Arc::clone(&provider),
            });
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .map_err(|e| BlockchainError::Transport(format!("TLS config error: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        }
    };

    cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: Option<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if let Some(expected) = self.expected_sha256 {
            let actual = sha256::Hash::hash(end_entity.as_ref()).to_byte_array();
            // Constant-time byte comparison to avoid timing leaks on pin checks.
            let mut diff = 0u8;
            for (a, b) in actual.iter().zip(expected.iter()) {
                diff |= a ^ b;
            }
            if diff != 0 {
                return Err(RustlsError::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
