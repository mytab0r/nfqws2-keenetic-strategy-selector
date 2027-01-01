//! Trojan outbound: TLS + SHA224(password) hex + CRLF + cmd 1 + ATYP+addr+port + CRLF.
//!
//! Server reply: SHA224(password) hex + CRLF, checked before proxying bytes.

use crate::protocols::{addr_to_socket, Stream, Target};
use crate::uri::UriParts;
use sha2::{Digest, Sha224};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CMD_TCP: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const HASH_HEX_LEN: usize = 56;

#[derive(Debug, Clone)]
pub struct Trojan {
    pub parts: UriParts,
    pub sni: String,
    pub insecure: bool,
}

impl Trojan {
    pub fn new(parts: UriParts) -> io::Result<Self> {
        if parts.secret_raw().filter(|s| !s.is_empty()).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing password",
            ));
        }
        let sni = parts.sni.clone().unwrap_or_else(|| parts.server.clone());
        let insecure = parts.allow_insecure.unwrap_or(false);
        Ok(Self {
            parts,
            sni,
            insecure,
        })
    }

    pub async fn connect(&self, target: Target) -> io::Result<Stream> {
        let password = self
            .parts
            .secret_raw()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing password"))?;
        let request = trojan_request(password, &target)?;
        let addr = addr_to_socket(&self.parts.server, self.parts.port)?;
        let mut tls = crate::tls::connect_tls(&addr, &self.sni, self.insecure).await?;
        tls.write_all(&request).await?;
        tls.flush().await?;

        let expected = password_hash_hex(password);
        let mut resp = [0u8; HASH_HEX_LEN + 2];
        tls.read_exact(&mut resp).await?;
        if &resp[HASH_HEX_LEN..] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trojan response malformed",
            ));
        }
        if &resp[..HASH_HEX_LEN] != expected.as_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trojan response hash mismatch",
            ));
        }
        Ok(Box::new(tls))
    }
}

fn password_hash_hex(password: &str) -> String {
    hex::encode(Sha224::digest(password.as_bytes()))
}

fn encode_addr(target: &Target) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    match target {
        Target::Domain(host, port) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "bad domain length",
                ));
            }
            out.push(ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
        Target::Socket(addr) => {
            match addr {
                std::net::SocketAddr::V4(v4) => {
                    out.push(ATYP_IPV4);
                    out.extend_from_slice(&v4.ip().octets());
                }
                std::net::SocketAddr::V6(v6) => {
                    out.push(ATYP_IPV6);
                    out.extend_from_slice(&v6.ip().octets());
                }
            }
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
    Ok(out)
}

/// Build the Trojan handshake request bytes (without sending), for unit tests.
pub fn trojan_request(password: &str, target: &Target) -> io::Result<Vec<u8>> {
    let mut req = Vec::new();
    req.extend_from_slice(password_hash_hex(password).as_bytes());
    req.extend_from_slice(b"\r\n");
    req.push(CMD_TCP);
    req.extend_from_slice(&encode_addr(target)?);
    req.extend_from_slice(b"\r\n");
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uri::parse as parse_uri;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use tokio_rustls::TlsAcceptor;

    fn tls_server_config() -> rustls::ServerConfig {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["trojan.test".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der.into())
        .unwrap()
    }

    fn trojan_client(port: u16, insecure: bool) -> io::Result<Trojan> {
        let query = if insecure {
            "?sni=trojan.test&allowInsecure=1"
        } else {
            "?sni=trojan.test"
        };
        let parts = parse_uri(&format!("trojan://pass@127.0.0.1:{port}{query}")).unwrap();
        Trojan::new(parts)
    }

    #[test]
    fn trojan_sha224_known_vector() {
        assert_eq!(
            password_hash_hex("pass"),
            "ccc9c73a37651c6b35de64c3a37858ccae045d285f57fffb409d251d"
        );
        assert_eq!(
            password_hash_hex("password"),
            "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
        assert_eq!(password_hash_hex("pass").len(), HASH_HEX_LEN);
    }

    #[test]
    fn trojan_request_domain_shape() {
        let req = trojan_request("pass", &Target::Domain("example.com".into(), 443)).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(password_hash_hex("pass").as_bytes());
        expected.extend_from_slice(b"\r\n");
        expected.push(CMD_TCP);
        expected.push(ATYP_DOMAIN);
        expected.push(11);
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&443u16.to_be_bytes());
        expected.extend_from_slice(b"\r\n");
        assert_eq!(req, expected);
        assert_eq!(req.len(), HASH_HEX_LEN + 2 + 1 + 1 + 1 + 11 + 2 + 2);
    }

    #[test]
    fn trojan_request_ipv4_ipv6_shape() {
        let req = trojan_request("pass", &Target::Socket("1.2.3.4:80".parse().unwrap())).unwrap();
        let body = &req[HASH_HEX_LEN + 2..];
        assert_eq!(body, &[CMD_TCP, ATYP_IPV4, 1, 2, 3, 4, 0, 80, 0x0d, 0x0a]);

        let req = trojan_request(
            "pass",
            &Target::Socket("[2001:db8::1]:443".parse().unwrap()),
        )
        .unwrap();
        let body = &req[HASH_HEX_LEN + 2..];
        assert_eq!(&body[..2], &[CMD_TCP, ATYP_IPV6]);
        assert_eq!(body.len(), 1 + 1 + 16 + 2 + 2);
        assert_eq!(&body[body.len() - 2..], b"\r\n");
    }

    #[tokio::test]
    async fn trojan_mock_tls_echo_and_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(tls_server_config()));
        let response = format!("{}\r\n", password_hash_hex("pass"));
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut req = vec![0u8; 76];
            tls.read_exact(&mut req).await.unwrap();
            tls.write_all(response.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            let mut buf = [0u8; 5];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(&buf).await.unwrap();
            tls.flush().await.unwrap();
            req
        });
        let trojan = trojan_client(port, true).unwrap();
        let target = Target::Domain("example.com".into(), 443);
        let expected_req = trojan_request("pass", &target).unwrap();
        let mut stream = timeout(Duration::from_secs(5), trojan.connect(target))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut got = [0u8; 5];
        timeout(Duration::from_secs(5), stream.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"hello");
        let req = server.await.unwrap();
        assert_eq!(req, expected_req);
    }

    #[tokio::test]
    async fn trojan_wrong_response_hash_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(tls_server_config()));
        let bad_response = format!("{}\r\n", password_hash_hex("other"));
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut req = [0u8; 76];
            let _ = tls.read_exact(&mut req).await;
            let _ = tls.write_all(bad_response.as_bytes()).await;
            let _ = tls.flush().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let trojan = trojan_client(port, true).unwrap();
        let res = timeout(
            Duration::from_secs(5),
            trojan.connect(Target::Domain("example.com".into(), 443)),
        )
        .await
        .unwrap();
        let err = match res {
            Ok(_) => panic!("expected error"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.abort();
    }

    #[tokio::test]
    async fn trojan_self_signed_rejected_without_insecure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(tls_server_config()));
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(tcp).await;
        });
        let trojan = trojan_client(port, false).unwrap();
        let res = timeout(
            Duration::from_secs(5),
            trojan.connect(Target::Domain("example.com".into(), 443)),
        )
        .await
        .unwrap();
        assert!(res.is_err());
        server.abort();
    }

    #[test]
    fn trojan_missing_password_rejected() {
        let parts = parse_uri("trojan://@127.0.0.1:443").unwrap_err();
        assert!(matches!(parts, crate::uri::UriError::Missing(_)));
    }
}
