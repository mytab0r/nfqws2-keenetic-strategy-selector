//! VLESS outbound: TCP+TLS (security=tls) and REALITY (security=reality).
//!
//! Request frame: version(1)=0x00 + uuid(16) + addons_len(1)=0x00 +
//! cmd(1)=0x01 + port(2 BE) + ATYP + address.
//! Response: version(1)=0x00 + addons_len(1) + addons; version != 0 is an error.

use crate::protocols::reality::RealityConfig;
use crate::protocols::{Stream, Target};
use crate::uri::UriParts;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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
            "tls" | "" => self.connect_tls(addr, target).await,
            "none" => self.connect_plain(addr, target).await,
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported vless security: {other}"),
            )),
        }
    }

    async fn connect_tls(&self, addr: SocketAddr, target: Target) -> io::Result<Stream> {
        let mut config = if self.insecure {
            rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(crate::tls::NoopVerifier))
                .with_no_client_auth()
        } else {
            let roots = crate::tls::load_roots()?;
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(config));
        let stream = TcpStream::connect(addr).await?;
        let domain = rustls::pki_types::ServerName::try_from(self.sni.clone())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("SNI: {e}")))?;
        let tls = connector.connect(domain, stream).await?;
        self.send_request(tls, target).await
    }

    async fn connect_plain(&self, addr: SocketAddr, target: Target) -> io::Result<Stream> {
        let stream = TcpStream::connect(addr).await?;
        let tcp: Stream = Box::new(stream);
        self.send_request(tcp, target).await
    }

    async fn connect_reality(&self, addr: SocketAddr, target: Target) -> io::Result<Stream> {
        let cfg = RealityConfig::parse(self.pbk.as_deref(), self.sid.as_deref())?;
        let tls = crate::protocols::reality::connect(addr, &self.sni, &cfg, self.insecure).await?;
        self.send_request(tls, target).await
    }

    async fn send_request<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static>(
        &self,
        mut tls: S,
        target: Target,
    ) -> io::Result<Stream> {
        let uuid = uuid_bytes(self.parts.secret_raw())?;
        let req = encode_request(&uuid, &target)?;
        tls.write_all(&req).await?;
        tls.flush().await?;

        let mut head = [0u8; 2];
        tls.read_exact(&mut head).await?;
        let addons = response_addons(&head)?;
        if addons > 0 {
            let mut skip = vec![0u8; addons];
            tls.read_exact(&mut skip).await?;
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

fn target_addr(target: &Target) -> io::Result<(u8, Vec<u8>)> {
    match target {
        Target::Socket(SocketAddr::V4(v4)) => Ok((ATYP_IPV4, v4.ip().octets().to_vec())),
        Target::Socket(SocketAddr::V6(v6)) => Ok((ATYP_IPV6, v6.ip().octets().to_vec())),
        Target::Domain(h, _) => {
            let b = h.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad domain"));
            }
            let mut v = Vec::with_capacity(1 + b.len());
            v.push(b.len() as u8);
            v.extend_from_slice(b);
            Ok((ATYP_DOMAIN, v))
        }
    }
}

fn encode_request(uuid: &[u8; 16], target: &Target) -> io::Result<Vec<u8>> {
    let (atyp, addr_bytes) = target_addr(target)?;
    let mut req = Vec::with_capacity(1 + 16 + 1 + 1 + 2 + 1 + addr_bytes.len());
    req.push(0x00); // version
    req.extend_from_slice(uuid);
    req.push(0x00); // addons len
    req.push(0x01); // cmd TCP
    req.extend_from_slice(&target.port().to_be_bytes());
    req.push(atyp);
    req.extend_from_slice(&addr_bytes);
    Ok(req)
}

fn response_addons(head: &[u8; 2]) -> io::Result<usize> {
    if head[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("VLESS response version {}", head[0]),
        ));
    }
    Ok(head[1] as usize)
}

/// Validate a complete VLESS response header and return the payload after it.
fn parse_response_header(bytes: &[u8]) -> io::Result<&[u8]> {
    if bytes.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "VLESS response header truncated",
        ));
    }
    let addons = response_addons(&[bytes[0], bytes[1]])?;
    let end = 2 + addons;
    if bytes.len() < end {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "VLESS response addons truncated",
        ));
    }
    Ok(&bytes[end..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn uuid_fixture() -> [u8; 16] {
        [
            0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255,
        ]
    }

    #[test]
    fn vless_uuid_bytes_known_answer() {
        let uuid = "00112233-4455-6677-8899-aabbccddeeff";
        assert_eq!(uuid_bytes(Some(uuid)).unwrap(), uuid_fixture());
        assert!(uuid_bytes(Some("short")).is_err());
        assert!(uuid_bytes(None).is_err());
    }

    #[test]
    fn vless_atyp_known_answer() {
        assert_eq!(
            target_addr(&Target::Socket("1.2.3.4:443".parse().unwrap())).unwrap(),
            (ATYP_IPV4, vec![1, 2, 3, 4])
        );
        let (atyp, bytes) =
            target_addr(&Target::Socket("[2001:db8::1]:443".parse().unwrap())).unwrap();
        assert_eq!(atyp, ATYP_IPV6);
        assert_eq!(bytes.len(), 16);
        assert_eq!(&bytes[..4], &[0x20, 0x01, 0x0d, 0xb8]);
        let (atyp, bytes) = target_addr(&Target::Domain("example.com".into(), 443)).unwrap();
        assert_eq!(atyp, ATYP_DOMAIN);
        assert_eq!(bytes[0], 11);
        assert_eq!(&bytes[1..], b"example.com");
        assert!(target_addr(&Target::Domain("x".repeat(256), 443)).is_err());
    }

    #[test]
    fn vless_request_known_answer() {
        let req =
            encode_request(&uuid_fixture(), &Target::Domain("example.com".into(), 443)).unwrap();
        let mut expected = vec![
            0x00, // version
            0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255,  // uuid
            0x00, // addons len
            0x01, // cmd TCP
            0x01, 0xbb, // port 443
            0x02, // domain
            0x0b, // len 11
        ];
        expected.extend_from_slice(b"example.com");
        assert_eq!(req, expected);

        let req4 = encode_request(
            &uuid_fixture(),
            &Target::Socket("1.2.3.4:80".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(&req4[17..], &[0, 1, 0, 80, 1, 1, 2, 3, 4]);

        let req6 = encode_request(
            &uuid_fixture(),
            &Target::Socket("[2001:db8::1]:8443".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(req6[18], 0x01);
        assert_eq!(&req6[19..21], &8443u16.to_be_bytes());
        assert_eq!(req6[21], 0x03);
        assert_eq!(&req6[22..24], &[0x20, 0x01]);
        assert_eq!(req6.len(), 1 + 16 + 1 + 1 + 2 + 1 + 16);
    }

    #[test]
    fn vless_response_header_known_answer() {
        assert_eq!(parse_response_header(&[0x00, 0x00]).unwrap(), &[] as &[u8]);
        assert_eq!(
            parse_response_header(&[0x00, 0x00, b'd', b'a']).unwrap(),
            b"da"
        );
        assert_eq!(
            parse_response_header(&[0x00, 0x02, 0xaa, 0xbb, b'x']).unwrap(),
            b"x"
        );
        assert!(parse_response_header(&[0x00]).is_err());
        assert!(parse_response_header(&[0x00, 0x02, 0xaa]).is_err());
        assert!(parse_response_header(&[0x01, 0x00]).is_err());
    }

    fn self_signed() -> (Vec<u8>, Vec<u8>) {
        let kp = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        (cert.der().to_vec(), kp.serialize_der())
    }

    fn server_config(cert: Vec<u8>, key: Vec<u8>) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key),
        );
        let sc = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![rustls::pki_types::CertificateDer::from(cert)], key)
            .unwrap();
        Arc::new(sc)
    }

    async fn mock_vless_server(
        cert: Vec<u8>,
        key: Vec<u8>,
        expect_len: usize,
        reply_header: Vec<u8>,
    ) -> (SocketAddr, tokio::sync::oneshot::Receiver<Vec<u8>>) {
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config(cert, key));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut header = vec![0u8; expect_len];
            tls.read_exact(&mut header).await.unwrap();
            let _ = tx.send(header);
            tls.write_all(&reply_header).await.unwrap();
            tls.flush().await.unwrap();
            let mut buf = [0u8; 64];
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tls.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        (addr, rx)
    }

    fn vless_parts(port: u16, insecure: bool) -> Vless {
        let uri = format!(
            "vless://00112233-4455-6677-8899-aabbccddeeff@127.0.0.1:{port}?security=tls&sni=localhost&allowInsecure={}",
            if insecure { 1 } else { 0 }
        );
        Vless::new(crate::uri::parse(&uri).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn vless_tls_loopback_mock_known_answer() {
        let (cert, key) = self_signed();
        let target = Target::Domain("example.com".into(), 443);
        let expected = encode_request(&uuid_fixture(), &target).unwrap();
        let (addr, rx) = mock_vless_server(
            cert.clone(),
            key.clone(),
            expected.len(),
            vec![0x00, 0x02, 0xaa, 0xbb],
        )
        .await;

        let client = vless_parts(addr.port(), true);
        let mut stream = client.connect(target).await.unwrap();
        let got = rx.await.unwrap();
        assert_eq!(got, expected);

        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        // Self-signed cert must be rejected when allowInsecure is false.
        let (cert2, key2) = self_signed();
        let (addr2, _rx2) = mock_vless_server(cert2, key2, expected.len(), vec![0, 0]).await;
        let strict = vless_parts(addr2.port(), false);
        assert!(strict
            .connect(Target::Domain("example.com".into(), 443))
            .await
            .is_err());
    }
}
