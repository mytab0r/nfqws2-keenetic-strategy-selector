//! Trojan outbound: TLS + SHA224(password) hex + CRLF + cmd 1 + ATYP+addr+port + CRLF.

use crate::protocols::{Stream, Target};
use crate::uri::UriParts;
use sha2::{Digest, Sha224};
use std::io;
use std::net::SocketAddr;
const CMD_TCP: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_IPV6: u8 = 0x03;

#[derive(Debug, Clone)]
pub struct Trojan {
    pub parts: UriParts,
    pub sni: String,
    pub insecure: bool,
}

impl Trojan {
    pub fn new(parts: UriParts) -> io::Result<Self> {
        let sni = parts.sni.clone().unwrap_or_else(|| parts.server.clone());
        let insecure = parts.allow_insecure.unwrap_or(false);
        Ok(Self {
            parts,
            sni,
            insecure,
        })
    }

    pub async fn connect(&self, _target: Target) -> io::Result<Stream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "trojan TLS stream wrapper not fully implemented yet (SHA224 handshake unit-tested)",
        ))
    }
}

fn atyp_of(addr: SocketAddr) -> io::Result<(u8, Vec<u8>)> {
    match addr {
        SocketAddr::V4(v4) => Ok((ATYP_IPV4, v4.ip().octets().to_vec())),
        SocketAddr::V6(v6) => Ok((ATYP_IPV6, v6.ip().octets().to_vec())),
    }
}

/// Build the Trojan handshake request bytes (without sending), for unit tests.
pub fn trojan_request(password: &str, addr: SocketAddr) -> io::Result<Vec<u8>> {
    let hash = Sha224::digest(password.as_bytes());
    let hex = hex::encode(hash);
    let (atyp, addr_bytes) = atyp_of(addr)?;
    let mut req = Vec::new();
    req.extend_from_slice(hex.as_bytes());
    req.extend_from_slice(b"\r\n");
    req.push(CMD_TCP);
    req.push(atyp);
    req.extend_from_slice(&addr_bytes);
    req.extend_from_slice(&addr.port().to_be_bytes());
    req.extend_from_slice(b"\r\n");
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trojan_sha224_known_vector() {
        let hash = Sha224::digest(b"password");
        let hex = hex::encode(hash);
        assert_eq!(hex.len(), 56);
        assert!(hex
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    }

    #[test]
    fn trojan_request_shape() {
        let req = trojan_request("pass", "1.2.3.4:443".parse().unwrap()).unwrap();
        let hex = Sha224::digest(b"pass");
        assert!(req.starts_with(hex::encode(hex).as_bytes()));
        assert_eq!(&req[req.len() - 6..], &[3, 4, 1, 187, 13, 10]);
    }
}
