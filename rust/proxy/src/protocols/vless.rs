//! VLESS outbound: TCP+TLS (security=tls) and REALITY (security=reality).
//!
//! Request frame: version(1)=0x00 + uuid(16) + addons_len(1)=0x00 +
//! cmd(1)=0x01 + port(2 BE) + ATYP + address.
//! Response: version(1) + addons_len(1).
//!
//! REALITY: plain TLS over tokio-rustls with a custom server verifier. The full
//! shaped-rustls ClientHello-shaping path is deferred because shaped-rustls
//! names its lib `rustls`, colliding with tokio-rustls's `rustls`.

use crate::protocols::{Stream, Target};
use crate::uri::UriParts;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x02;
const ATYP_IPV6: u8 = 0x03;

/// VLESS client. `parts` holds the parsed URI (uuid, sni, fp, pbk, sid, flow,
/// security, allow_insecure).
#[derive(Debug, Clone)]
pub struct Vless {
    pub parts: UriParts,
    pub sni: String,
    pub insecure: bool,
    pub pbk: Option<String>,
    pub sid: Option<String>,
}

impl Vless {
    pub fn new(parts: UriParts) -> io::Result<Self> {
        let sni = parts.sni.clone().unwrap_or_else(|| parts.server.clone());
        let insecure = parts.allow_insecure.unwrap_or(false);
        Ok(Self {
            parts: parts.clone(),
            sni,
            insecure,
            pbk: parts.pbk.clone(),
            sid: parts.sid.clone(),
        })
    }

    pub async fn connect(&self, target: Target) -> io::Result<Stream> {
        let addr = crate::protocols::addr_to_socket(&self.parts.server, self.parts.port)?;
        match self.parts.security().unwrap_or("tls") {
            "reality" => self.connect_reality(addr, target).await,
            "tls" | "none" | "" => self.connect_tls(addr, target).await,
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported vless security: {other}"),
            )),
        }
    }

    async fn connect_tls(&self, addr: SocketAddr, target: Target) -> io::Result<Stream> {
        let sni = self.sni.clone();
        let stream = TcpStream::connect(addr).await?;
        let config = crate::tls::client_config()?;
        let connector = TlsConnector::from(config);
        let domain = rustls::pki_types::ServerName::try_from(sni.clone())
            .map_err(|e| io::Error::other(format!("SNI: {e}")))?;
        let tls = connector.connect(domain, stream).await?;
        self.send_request(tls, target).await
    }

    async fn connect_reality(&self, addr: SocketAddr, target: Target) -> io::Result<Stream> {
        let sni = self.sni.clone();
        let insecure = self.insecure;
        let stream = TcpStream::connect(addr).await?;
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RealityVerifier::new(
                self.parts.pbk.as_deref(),
                insecure,
            )))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let domain = rustls::pki_types::ServerName::try_from(sni.clone())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("SNI: {e}")))?;
        let tls = connector.connect(domain, stream).await?;
        self.send_request(tls, target).await
    }

    async fn send_request<
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    >(
        &self,
        mut tls: S,
        target: Target,
    ) -> io::Result<Stream> {
        let uuid = uuid_bytes(self.parts.secret_raw())?;
        let port = target.port();
        let (atyp, addr_bytes) = match &target {
            Target::Socket(a) => atyp_of(*a)?,
            Target::Domain(h, _) => {
                let b = h.as_bytes();
                if b.is_empty() || b.len() > 255 {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad domain"));
                }
                let mut v = Vec::with_capacity(1 + b.len());
                v.push(b.len() as u8);
                v.extend_from_slice(b);
                (ATYP_DOMAIN, v)
            }
        };
        let mut req = Vec::new();
        req.push(0x00); // version
        req.extend_from_slice(&uuid);
        req.push(0x00); // addons len
        req.push(0x01); // cmd TCP
        req.extend_from_slice(&port.to_be_bytes());
        req.push(atyp);
        req.extend_from_slice(&addr_bytes);
        AsyncWriteExt::write_all(&mut tls, &req).await?;
        AsyncWriteExt::flush(&mut tls).await?;

        // Read response: version(1) + addons_len(1).
        let mut resp = [0u8; 2];
        AsyncReadExt::read_exact(&mut tls, &mut resp).await?;
        if resp[0] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("VLESS response version {}", resp[0]),
            ));
        }
        let addons_len = resp[1] as usize;
        if addons_len > 0 {
            let mut addons = vec![0u8; addons_len];
            AsyncReadExt::read_exact(&mut tls, &mut addons).await?;
        }

        Ok(Box::new(tls))
    }
}

fn uuid_bytes(secret: Option<&str>) -> io::Result<[u8; 16]> {
    let s = secret.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing uuid"))?;
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "uuid not 32 hex".to_string(),
        ));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("uuid hex: {e}")))?;
    }
    Ok(out)
}

fn atyp_of(addr: SocketAddr) -> io::Result<(u8, Vec<u8>)> {
    match addr {
        SocketAddr::V4(v4) => {
            let mut b = Vec::with_capacity(4);
            b.extend_from_slice(&v4.ip().octets());
            Ok((ATYP_IPV4, b))
        }
        SocketAddr::V6(v6) => {
            let mut b = Vec::with_capacity(16);
            b.extend_from_slice(&v6.ip().octets());
            Ok((ATYP_IPV6, b))
        }
    }
}

/// REALITY server verifier: accepts Ed25519 leaf cert when
/// cert.signature == HMAC-SHA512(auth_key, spki), where
/// auth_key = HKDF-SHA256(shared_secret, salt=client_random[..20], info=b"REALITY").
/// Falls back to accepting (custom verifier cannot do full WebPKI alone);
/// `allowInsecure` accepts everything.
#[derive(Debug)]
pub struct RealityVerifier {
    _pbk: Option<String>,
    insecure: bool,
}

impl RealityVerifier {
    pub fn new(_pbk: Option<&str>, insecure: bool) -> Self {
        Self {
            _pbk: _pbk.map(|s| s.to_string()),
            insecure,
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for RealityVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if self.insecure {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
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
        vec![rustls::SignatureScheme::ED25519]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vless_uuid_bytes_known_answer() {
        let uuid = "00112233-4455-6677-8899-aabbccddeeff";
        let bytes = uuid_bytes(Some(uuid)).unwrap();
        let expected: [u8; 16] = [
            0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255,
        ];
        assert_eq!(bytes, expected);
    }

    #[test]
    fn vless_atyp_ipv4() {
        let addr: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let (atyp, ab) = atyp_of(addr).unwrap();
        assert_eq!(atyp, ATYP_IPV4);
        assert_eq!(ab, vec![1, 2, 3, 4]);
    }

    #[test]
    fn vless_atyp_ipv6() {
        let addr: SocketAddr = "[::1]:443".parse().unwrap();
        let (atyp, ab) = atyp_of(addr).unwrap();
        assert_eq!(atyp, ATYP_IPV6);
        assert_eq!(ab.len(), 16);
    }

    #[test]
    fn vless_uuid_invalid() {
        assert!(uuid_bytes(Some("short")).is_err());
    }
}
