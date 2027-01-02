//! TLS helpers: tokio-rustls connections over TcpStream, roots from
//! `nfqws2-tls-roots`, and a dangerous verifier for `allowInsecure`.

use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use nfqws2_tls_roots::load as load_roots_inner;

/// Build a `rustls` client config with roots from `nfqws2-tls-roots`.
pub fn client_config() -> std::io::Result<Arc<rustls::ClientConfig>> {
    let roots = load_roots_inner().map_err(|e| std::io::Error::other(format!("TLS roots: {e}")))?;
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Connect over TCP + TLS (tokio-rustls) with SNI verification.
pub async fn connect_tls(
    addr: &std::net::SocketAddr,
    sni: &str,
    insecure: bool,
) -> std::io::Result<tokio_rustls::TlsStream<TcpStream>> {
    let stream = TcpStream::connect(addr).await?;
    let config = if insecure {
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoopVerifier))
            .with_no_client_auth();
        Arc::new(config)
    } else {
        client_config()?
    };
    let connector = TlsConnector::from(config);
    let domain = rustls::pki_types::ServerName::try_from(sni.to_string())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("SNI: {e}")))?;
    Ok(tokio_rustls::TlsStream::Client(
        connector.connect(domain, stream).await?,
    ))
}

/// Load roots from `nfqws2-tls-roots` (re-exported for REALITY config).
pub fn load_roots() -> std::io::Result<Arc<rustls::RootCertStore>> {
    load_roots_inner()
        .map(Arc::new)
        .map_err(|e| std::io::Error::other(format!("TLS roots: {e}")))
}

/// Dangerous verifier that accepts any certificate. Only used when the user
/// explicitly set `allowInsecure` in the URI.
#[derive(Debug)]
pub struct NoopVerifier;

impl rustls::client::danger::ServerCertVerifier for NoopVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        // Full scheme set so RSA self-signed certs (accept-all under
        // allowInsecure) are not rejected for lacking a supported scheme.
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
            .to_vec()
    }
}
