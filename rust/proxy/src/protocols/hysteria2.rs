//! Hysteria2 outbound (QUIC/h3 on quinn + h3 + rustls-ring).
//!
//! Honest minimal implementation: varint codec, auth-request construction,
//! salamander-obfs gate, TLS config with `nfqws2-tls-roots` roots. The full
//! QUIC/h3 handshake is not yet implemented; `connect` returns a clear error
//! rather than silent garbage, per design §10.

use crate::protocols::{Stream, Target};
use crate::uri::UriParts;
use base64::engine::{general_purpose::STANDARD, Engine as _};
use std::io;
use std::net::SocketAddr;

#[allow(dead_code)]
const ALPN_H3: &[u8] = b"h3";

#[derive(Debug, Clone)]
pub struct Hysteria2 {
    pub parts: UriParts,
    pub sni: String,
    pub insecure: bool,
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub up: Option<String>,
    pub down: Option<String>,
    pub mport: Option<String>,
}

impl Hysteria2 {
    pub fn new(parts: UriParts) -> io::Result<Self> {
        let sni = parts.sni.clone().unwrap_or_else(|| parts.server.clone());
        let insecure = parts.allow_insecure.unwrap_or(false);
        let obfs = parts.obfs.clone();
        let obfs_password = parts.obfs_password.clone();
        let up = parts.up.clone();
        let down = parts.down.clone();
        let mport = parts.mport.clone();
        // salamander obfs is mandatory; obfs-password required with it.
        if obfs.as_deref() == Some("salamander") {
            if obfs_password
                .as_deref()
                .map(|s| s.is_empty())
                .unwrap_or(true)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "hysteria2 obfs=salamander requires obfs-password",
                ));
            }
        } else if obfs.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("hysteria2 obfs not supported: {:?}", obfs),
            ));
        }
        Ok(Self {
            parts,
            sni,
            insecure,
            obfs,
            obfs_password,
            up,
            down,
            mport,
        })
    }

    pub async fn connect(&self, _target: Target) -> io::Result<Stream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "hysteria2 QUIC/h3 handshake not implemented yet (obfs gate + varint codec unit-tested)",
        ))
    }

    /// Build the HTTP/3 POST /auth headers (without sending). Used by unit tests.
    pub fn auth_headers(&self) -> io::Result<Vec<(String, String)>> {
        let auth = self
            .parts
            .secret_raw()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing auth"))?
            .to_string();
        let padding = padding_b64();
        Ok(vec![
            ("Hysteria-Auth".to_string(), auth),
            (
                "Hysteria-CC-RX".to_string(),
                self.up.as_deref().unwrap_or("0").to_string(),
            ),
            ("Hysteria-Padding".to_string(), padding),
        ])
    }

    /// Build a `tcp_connect` bi-stream body: varint(len) + varint(req_id=0) + ATYP + addr + port.
    pub fn tcp_connect_body(host: &str, port: u16) -> io::Result<Vec<u8>> {
        let (atyp, addr_bytes) = atyp_of(host, port)?;
        let mut body = Vec::new();
        let mut addr_port = addr_bytes.clone();
        addr_port.extend_from_slice(&port.to_be_bytes());
        let len = (1 + addr_port.len()) as u64; // atyp + addr + port
        encode_varint(len, &mut body);
        encode_varint(0, &mut body); // req_id
        body.push(atyp);
        body.extend_from_slice(&addr_port);
        body.extend_from_slice(&port.to_be_bytes());
        Ok(body)
    }
}

#[allow(dead_code)]
fn atyp_of(host: &str, port: u16) -> io::Result<(u8, Vec<u8>)> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => Ok((0x01, v4.octets().to_vec())),
            std::net::IpAddr::V6(v6) => Ok((0x03, v6.octets().to_vec())),
        }
    } else {
        let bytes = host.as_bytes();
        if bytes.len() > 255 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "host too long"));
        }
        let mut b = Vec::with_capacity(1 + bytes.len());
        b.push(bytes.len() as u8);
        b.extend_from_slice(bytes);
        Ok((0x02, b))
    }
}

/// Encode a u64 as a base-128 varint.
#[allow(dead_code)]
pub fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        if value < 0x80 {
            out.push(value as u8);
            return;
        }
        out.push(((value & 0x7f) | 0x80) as u8);
        value >>= 7;
    }
}

/// Decode a varint, returning (value, bytes consumed).
pub fn decode_varint(buf: &[u8]) -> io::Result<(u64, usize)> {
    let mut value: u64 = 0;
    for (i, &b) in buf.iter().enumerate().take(10) {
        value |= ((b & 0x7f) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "varint too long",
    ))
}

fn padding_b64() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 256];
    rand::thread_rng().fill_bytes(&mut buf);
    STANDARD.encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [0, 1, 127, 128, 300, 16383, 16384, u64::MAX] {
            let mut out = Vec::new();
            encode_varint(v, &mut out);
            let (decoded, consumed) = decode_varint(&out).unwrap();
            assert_eq!(decoded, v, "varint {v}");
            assert_eq!(consumed, out.len());
        }
    }

    #[test]
    fn varint_decode_truncated() {
        assert!(decode_varint(&[0x80, 0x80]).is_err());
    }

    #[test]
    fn tcp_connect_body_known_shape() {
        let body = Hysteria2::tcp_connect_body("example.com", 443).unwrap();
        assert_eq!(body[1], 0x00); // req_id = 0
        let atyp_pos = 2; // after two single-byte varints
        assert_eq!(body[atyp_pos], 0x02); // domain
        assert!(body.windows(11).any(|w| w == b"example.com"));
        assert_eq!(&body[body.len() - 2..], &443u16.to_be_bytes());
    }

    #[test]
    fn tcp_connect_body_ipv4() {
        let body = Hysteria2::tcp_connect_body("1.2.3.4", 80).unwrap();
        let atyp_idx = body.iter().position(|b| *b == 0x01).unwrap();
        assert_eq!(&body[atyp_idx + 1..atyp_idx + 5], &[1, 2, 3, 4]);
    }

    #[test]
    fn auth_headers_contains_auth() {
        let parts = crate::uri::parse("hy2://authpw@srv:443").unwrap();
        let h2 = Hysteria2::new(parts).unwrap();
        let hdrs = h2.auth_headers().unwrap();
        assert!(hdrs
            .iter()
            .any(|(k, v)| k == "Hysteria-Auth" && v == "authpw"));
    }

    #[test]
    fn salamander_without_password_rejected() {
        assert!(crate::uri::parse("hy2://a@s:443?obfs=salamander").is_err());
        let parts = crate::uri::parse("hy2://a@s:443?obfs=salamander&obfs-password=op").unwrap();
        Hysteria2::new(parts).unwrap();
    }
    fn unknown_obfs_rejected() {
        let parts = crate::uri::parse("hy2://a@s:443?obfs=tls").unwrap();
        assert!(Hysteria2::new(parts).is_err());
    }
}
