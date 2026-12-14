//! TLS configuration for outbound connectors.

use rustls::ClientConfig;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls_platform_verifier::BuilderVerifierExt;
use std::path::Path;
use std::sync::Arc;

/// The crypto provider every connector TLS config uses.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)] // See module docs: ring is pinned by async-nats' provider selection.
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

/// Which certificates a client trusts.
#[derive(Debug, Clone)]
pub enum Trust {
    Platform,
    Bundle(Vec<CertificateDer<'static>>),
}

/// Loads a PEM bundle of CA certificates.
pub fn load_ca_bundle(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e.kind()))?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            format!(
                "{} is not a valid PEM certificate bundle: {e}",
                path.display()
            )
        })?;
    if certs.is_empty() {
        return Err(format!("{} contains no CERTIFICATE blocks", path.display()));
    }
    Ok(certs)
}

/// A client config with the given trust, using [`crypto_provider`].
pub fn client_config(trust: &Trust) -> Result<ClientConfig, String> {
    let provider = crypto_provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS configuration failed: {e}"))?;
    let config = match trust {
        Trust::Platform => builder
            .with_platform_verifier()
            .map_err(|e| format!("loading the platform trust store failed: {e}"))?
            .with_no_client_auth(),
        Trust::Bundle(certs) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in certs {
                roots
                    .add(cert.clone())
                    .map_err(|e| format!("CA certificate rejected: {e}"))?;
            }
            let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| format!("building the certificate verifier failed: {e}"))?;
            builder.with_webpki_verifier(verifier).with_no_client_auth()
        }
    };
    Ok(config)
}
