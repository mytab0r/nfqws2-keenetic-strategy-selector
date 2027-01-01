//! Shadowsocks classic AEAD outbound (aes-128-gcm, aes-256-gcm,
//! chacha20-ietf-poly1305).
//!
//! Key derivation: master = EVP_BytesToKey(MD5, password, key_len);
//! salt = random key_len; subkey = HKDF-SHA1(master, salt, "ss-subkey").
//! Chunks: [len u16 BE][tag][payload][tag], nonce = 12-byte LE counter.
//! First payload: ATYP + address + port.

use crate::protocols::{addr_to_socket, Stream, Target};
use crate::uri::UriParts;
use aes_gcm::aead::{Aead, KeyInit, Nonce};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use sha1::Sha1;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const MAX_CHUNK: usize = 0x3FFF;
const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Method {
    fn parse(name: &str) -> io::Result<Self> {
        match name {
            "aes-128-gcm" => Ok(Method::Aes128Gcm),
            "aes-256-gcm" => Ok(Method::Aes256Gcm),
            "chacha20-ietf-poly1305" => Ok(Method::ChaCha20Poly1305),
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported shadowsocks method: {other}"),
            )),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Method::Aes128Gcm => 16,
            Method::Aes256Gcm | Method::ChaCha20Poly1305 => 32,
        }
    }
}

enum AeadCipher {
    Aes128Gcm(Aes128Gcm),
    Aes256Gcm(Aes256Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

impl AeadCipher {
    fn new(method: Method, key: &[u8]) -> io::Result<Self> {
        let invalid =
            |e| io::Error::new(io::ErrorKind::InvalidInput, format!("shadowsocks key: {e}"));
        match method {
            Method::Aes128Gcm => Ok(AeadCipher::Aes128Gcm(
                Aes128Gcm::new_from_slice(key).map_err(invalid)?,
            )),
            Method::Aes256Gcm => Ok(AeadCipher::Aes256Gcm(
                Aes256Gcm::new_from_slice(key).map_err(invalid)?,
            )),
            Method::ChaCha20Poly1305 => Ok(AeadCipher::ChaCha20Poly1305(
                ChaCha20Poly1305::new_from_slice(key).map_err(invalid)?,
            )),
        }
    }

    fn seal(&self, nonce: &[u8; 12], plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let res = match self {
            AeadCipher::Aes128Gcm(c) => c.encrypt(&Nonce::<Aes128Gcm>::from(*nonce), plaintext),
            AeadCipher::Aes256Gcm(c) => c.encrypt(&Nonce::<Aes256Gcm>::from(*nonce), plaintext),
            AeadCipher::ChaCha20Poly1305(c) => {
                c.encrypt(&Nonce::<ChaCha20Poly1305>::from(*nonce), plaintext)
            }
        };
        res.map_err(|_| io::Error::other("shadowsocks encrypt failed"))
    }

    fn open(&self, nonce: &[u8; 12], ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        let res = match self {
            AeadCipher::Aes128Gcm(c) => c.decrypt(&Nonce::<Aes128Gcm>::from(*nonce), ciphertext),
            AeadCipher::Aes256Gcm(c) => c.decrypt(&Nonce::<Aes256Gcm>::from(*nonce), ciphertext),
            AeadCipher::ChaCha20Poly1305(c) => {
                c.decrypt(&Nonce::<ChaCha20Poly1305>::from(*nonce), ciphertext)
            }
        };
        res.map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks authentication failed",
            )
        })
    }
}

/// One-directional AEAD state: cipher + 12-byte little-endian nonce counter.
/// The nonce advances only after a successful seal/open.
struct SsCipher {
    aead: AeadCipher,
    nonce: [u8; 12],
}

impl SsCipher {
    fn new(method: Method, subkey: &[u8]) -> io::Result<Self> {
        Ok(Self {
            aead: AeadCipher::new(method, subkey)?,
            nonce: [0u8; 12],
        })
    }

    fn seal(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let out = self.aead.seal(&self.nonce, plaintext)?;
        self.bump();
        Ok(out)
    }

    fn open(&mut self, ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        let out = self.aead.open(&self.nonce, ciphertext)?;
        self.bump();
        Ok(out)
    }

    fn bump(&mut self) {
        let low = u64::from_le_bytes(self.nonce[..8].try_into().expect("8 bytes"));
        self.nonce[..8].copy_from_slice(&low.wrapping_add(1).to_le_bytes());
    }
}

struct SsCrypto {
    method: Method,
    master_key: Vec<u8>,
}

impl SsCrypto {
    fn new(method: &str, password: &str) -> io::Result<Self> {
        let method = Method::parse(method)?;
        let master_key = Self::evp_bytes_to_key(password.as_bytes(), method.key_len());
        Ok(Self { method, master_key })
    }

    /// EVP_BytesToKey(MD5, password, key_len) with one MD5 iteration (salt empty, count 1).
    fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(key_len);
        let mut prev = Vec::new();
        while out.len() < key_len {
            let mut ctx = Md5::new();
            Md5Digest::update(&mut ctx, &prev);
            Md5Digest::update(&mut ctx, password);
            let digest = ctx.finalize().to_vec();
            let take = (key_len - out.len()).min(digest.len());
            out.extend_from_slice(&digest[..take]);
            prev = digest;
        }
        out
    }

    /// HKDF-SHA1(master_key, salt, b"ss-subkey") -> subkey.
    fn subkey(&self, salt: &[u8]) -> io::Result<Vec<u8>> {
        let hk = Hkdf::<Sha1>::new(Some(salt), &self.master_key);
        let mut okm = vec![0u8; self.method.key_len()];
        hk.expand(b"ss-subkey", &mut okm)
            .map_err(|e| io::Error::other(format!("shadowsocks hkdf: {e}")))?;
        Ok(okm)
    }

    fn cipher(&self, salt: &[u8]) -> io::Result<SsCipher> {
        SsCipher::new(self.method, &self.subkey(salt)?)
    }
}

#[derive(Debug, Clone)]
pub struct Shadowsocks {
    pub parts: UriParts,
    pub method: String,
    pub password: String,
}

impl Shadowsocks {
    pub fn new(parts: UriParts) -> io::Result<Self> {
        let method = parts
            .fp
            .clone()
            .unwrap_or_else(|| "aes-128-gcm".to_string());
        Method::parse(&method)?;
        let password = parts
            .secret_raw()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing password"))?
            .to_string();
        Ok(Self {
            parts,
            method,
            password,
        })
    }

    pub async fn connect(&self, target: Target) -> io::Result<Stream> {
        let crypto = SsCrypto::new(&self.method, &self.password)?;
        let addr = addr_to_socket(&self.parts.server, self.parts.port)?;
        let salt = random_salt(crypto.method.key_len());
        let tcp = TcpStream::connect(addr).await?;
        let mut stream = SsStream::new(tcp, crypto, salt)?;
        stream.write_all(&encode_target(&target)?).await?;
        Ok(Box::new(stream))
    }
}

fn random_salt(len: usize) -> Vec<u8> {
    use rand::RngCore;
    let mut salt = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
}

/// SOCKS5-style address: ATYP + addr + port BE. Domains stay unresolved.
fn encode_target(target: &Target) -> io::Result<Vec<u8>> {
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
            out.push(0x03);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
        Target::Socket(addr) => {
            match addr {
                std::net::SocketAddr::V4(v4) => {
                    out.push(0x01);
                    out.extend_from_slice(&v4.ip().octets());
                }
                std::net::SocketAddr::V6(v6) => {
                    out.push(0x04);
                    out.extend_from_slice(&v6.ip().octets());
                }
            }
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
    Ok(out)
}

fn protocol_error(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

enum ReadStage {
    Salt,
    Len,
    Payload(usize),
}

struct SsStream<S> {
    inner: S,
    key_len: usize,
    crypto: SsCrypto,
    salt: Vec<u8>,
    salt_sent: bool,
    enc: SsCipher,
    dec: Option<SsCipher>,
    stage: ReadStage,
    raw: Vec<u8>,
    raw_pos: usize,
    plain: Vec<u8>,
    plain_pos: usize,
    pending_out: Vec<u8>,
}

impl<S> SsStream<S> {
    fn new(inner: S, crypto: SsCrypto, salt: Vec<u8>) -> io::Result<Self> {
        let key_len = crypto.method.key_len();
        let enc = crypto.cipher(&salt)?;
        Ok(Self {
            inner,
            key_len,
            crypto,
            salt,
            salt_sent: false,
            enc,
            dec: None,
            stage: ReadStage::Salt,
            raw: Vec::new(),
            raw_pos: 0,
            plain: Vec::new(),
            plain_pos: 0,
            pending_out: Vec::new(),
        })
    }

    fn avail(&self) -> usize {
        self.raw.len() - self.raw_pos
    }

    fn consume(&mut self, n: usize) {
        self.raw_pos += n;
        if self.raw_pos == self.raw.len() {
            self.raw.clear();
            self.raw_pos = 0;
        } else if self.raw_pos >= 8192 {
            self.raw.drain(..self.raw_pos);
            self.raw_pos = 0;
        }
    }

    /// Read more bytes from inner. Returns `false` on clean EOF.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>>
    where
        S: AsyncRead + Unpin,
    {
        let mut tmp = [0u8; 8192];
        let mut rb = ReadBuf::new(&mut tmp);
        match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let filled = rb.filled();
                if filled.is_empty() {
                    Poll::Ready(Ok(false))
                } else {
                    self.raw.extend_from_slice(filled);
                    Poll::Ready(Ok(true))
                }
            }
        }
    }

    /// Drain `pending_out` into inner.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while !self.pending_out.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending_out) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_out.drain(..n);
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

macro_rules! try_io {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return Poll::Ready(Err(e)),
        }
    };
}

impl<S: AsyncRead + Unpin> AsyncRead for SsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if me.plain_pos < me.plain.len() {
                let n = (me.plain.len() - me.plain_pos).min(buf.remaining());
                buf.put_slice(&me.plain[me.plain_pos..me.plain_pos + n]);
                me.plain_pos += n;
                if me.plain_pos == me.plain.len() {
                    me.plain.clear();
                    me.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match me.stage {
                ReadStage::Salt => {
                    let key_len = me.key_len;
                    if me.avail() < key_len {
                        match me.poll_fill(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(true)) => continue,
                            Poll::Ready(Ok(false)) => {
                                if me.avail() == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(protocol_error("truncated salt")));
                            }
                        }
                    }
                    let salt = me.raw[me.raw_pos..me.raw_pos + key_len].to_vec();
                    me.consume(key_len);
                    me.dec = Some(try_io!(me.crypto.cipher(&salt)));
                    me.stage = ReadStage::Len;
                }
                ReadStage::Len => {
                    let need = 2 + TAG_LEN;
                    if me.avail() < need {
                        match me.poll_fill(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(true)) => continue,
                            Poll::Ready(Ok(false)) => {
                                if me.avail() == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(protocol_error("truncated chunk length")));
                            }
                        }
                    }
                    let ct = me.raw[me.raw_pos..me.raw_pos + need].to_vec();
                    me.consume(need);
                    let dec = me.dec.as_mut().expect("dec initialized after salt");
                    let len_bytes = try_io!(dec.open(&ct));
                    if len_bytes.len() != 2 {
                        return Poll::Ready(Err(protocol_error("bad chunk length")));
                    }
                    let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
                    if len > MAX_CHUNK {
                        return Poll::Ready(Err(protocol_error(format!("chunk too large: {len}"))));
                    }
                    me.stage = ReadStage::Payload(len);
                }
                ReadStage::Payload(len) => {
                    let need = len + TAG_LEN;
                    if me.avail() < need {
                        match me.poll_fill(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(true)) => continue,
                            Poll::Ready(Ok(false)) => {
                                return Poll::Ready(Err(protocol_error("truncated chunk payload")))
                            }
                        }
                    }
                    let ct = me.raw[me.raw_pos..me.raw_pos + need].to_vec();
                    me.consume(need);
                    let dec = me.dec.as_mut().expect("dec initialized after salt");
                    let plain = try_io!(dec.open(&ct));
                    if plain.len() != len {
                        return Poll::Ready(Err(protocol_error("chunk length mismatch")));
                    }
                    me.plain = plain;
                    me.plain_pos = 0;
                    me.stage = ReadStage::Len;
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if me.pending_out.is_empty() {
            if !me.salt_sent {
                me.pending_out.extend_from_slice(&me.salt);
                me.salt_sent = true;
            }
            for chunk in buf.chunks(MAX_CHUNK) {
                let len_ct = try_io!(me.enc.seal(&(chunk.len() as u16).to_be_bytes()));
                let payload_ct = try_io!(me.enc.seal(chunk));
                me.pending_out.extend_from_slice(&len_ct);
                me.pending_out.extend_from_slice(&payload_ct);
            }
        }
        match me.poll_drain(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut me.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut me.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uri::parse as parse_uri;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn ss_uri(method: &str, password: &str, host: &str, port: u16) -> UriParts {
        let userinfo = STANDARD.encode(format!("{method}:{password}"));
        parse_uri(&format!("ss://{userinfo}@{host}:{port}#test")).unwrap()
    }

    /// Encode a server->client direction: salt + encrypted chunks.
    fn craft_server_stream(method: &str, password: &str, salt: &[u8], chunks: &[&[u8]]) -> Vec<u8> {
        let crypto = SsCrypto::new(method, password).unwrap();
        let mut cipher = crypto.cipher(salt).unwrap();
        let mut out = salt.to_vec();
        for chunk in chunks {
            let len = cipher.seal(&(chunk.len() as u16).to_be_bytes()).unwrap();
            let payload = cipher.seal(chunk).unwrap();
            out.extend_from_slice(&len);
            out.extend_from_slice(&payload);
        }
        out
    }

    #[test]
    fn ss_evp_bytes_to_key_known_answer() {
        assert_eq!(
            hex::encode(SsCrypto::evp_bytes_to_key(b"password", 16)),
            "5f4dcc3b5aa765d61d8327deb882cf99"
        );
        assert_eq!(
            hex::encode(SsCrypto::evp_bytes_to_key(b"password", 32)),
            "5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374abd8ff8c5a7a0fe08"
        );
        assert_eq!(
            hex::encode(SsCrypto::evp_bytes_to_key(b"secret", 32)),
            "5ebe2294ecd0e0f08eab7690d2a6ee6926ae5cc854e36b6bdfca366848dea6bb"
        );
    }

    #[test]
    fn ss_hkdf_subkey_known_answer() {
        let crypto = SsCrypto::new("aes-128-gcm", "password").unwrap();
        let salt: Vec<u8> = (0u8..16).collect();
        assert_eq!(
            hex::encode(crypto.subkey(&salt).unwrap()),
            "ed2a618d9490d1701de885d82aa80616"
        );
        let crypto = SsCrypto::new("aes-256-gcm", "password").unwrap();
        let salt: Vec<u8> = (0u8..32).collect();
        assert_eq!(
            hex::encode(crypto.subkey(&salt).unwrap()),
            "ee187aed3f87574907a39db98606f60a526114831288097cac66054b33a9464f"
        );
    }

    #[test]
    fn ss_supported_methods_key_len() {
        for (method, key_len) in [
            ("aes-128-gcm", 16),
            ("aes-256-gcm", 32),
            ("chacha20-ietf-poly1305", 32),
        ] {
            let crypto = SsCrypto::new(method, "password").unwrap();
            assert_eq!(crypto.master_key.len(), key_len);
        }
    }

    #[test]
    fn ss_unsupported_method() {
        assert!(SsCrypto::new("aes-128-cfb", "password").is_err());
        assert!(SsCrypto::new("2022-blake3-aes-128-gcm", "password").is_err());
    }

    #[test]
    fn ss_uri_rejects_ss2022_and_plugin() {
        let b64 = STANDARD.encode("2022-blake3-aes-128-gcm:pwd");
        let err = parse_uri(&format!("ss://{b64}@1.2.3.4:8388")).unwrap_err();
        assert!(matches!(err, crate::uri::UriError::Unsupported(_)));
        let b64 = STANDARD.encode("aes-128-gcm:pwd");
        let err = parse_uri(&format!("ss://{b64}@1.2.3.4:8388?plugin=obfs-local")).unwrap_err();
        assert!(matches!(err, crate::uri::UriError::Unsupported(_)));
        // Unknown method passes URI parsing but is rejected at outbound creation.
        let parts = ss_uri("aes-128-cfb", "pwd", "1.2.3.4", 8388);
        assert_eq!(
            Shadowsocks::new(parts).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn ss_encode_target_formats() {
        assert_eq!(
            encode_target(&Target::Domain("example.com".into(), 443)).unwrap(),
            {
                let mut v = vec![0x03, 11];
                v.extend_from_slice(b"example.com");
                v.extend_from_slice(&443u16.to_be_bytes());
                v
            }
        );
        assert_eq!(
            encode_target(&Target::Socket("1.2.3.4:80".parse().unwrap())).unwrap(),
            vec![0x01, 1, 2, 3, 4, 0x00, 0x50]
        );
        let v6 = encode_target(&Target::Socket("[2001:db8::1]:443".parse().unwrap())).unwrap();
        assert_eq!(v6[0], 0x04);
        assert_eq!(v6.len(), 1 + 16 + 2);
        assert!(encode_target(&Target::Domain(String::new(), 1)).is_err());
    }

    #[test]
    fn ss_nonce_not_advanced_on_error() {
        let crypto = SsCrypto::new("aes-128-gcm", "password").unwrap();
        let key = crypto.subkey(&[0u8; 16]).unwrap();
        let mut enc = SsCipher::new(Method::Aes128Gcm, &key).unwrap();
        let ct0 = enc.seal(b"first").unwrap();
        let ct1 = enc.seal(b"second").unwrap();
        let mut dec = SsCipher::new(Method::Aes128Gcm, &key).unwrap();
        let mut bad = ct0.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            dec.open(&bad).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(dec.open(&ct0).unwrap(), b"first");
        assert_eq!(dec.open(&ct1).unwrap(), b"second");
    }

    #[tokio::test]
    async fn ss_chunk_wire_format_and_boundaries() {
        let (a, mut b) = tokio::io::duplex(1 << 20);
        let crypto = SsCrypto::new("aes-128-gcm", "password").unwrap();
        let salt = vec![7u8; 16];
        let mut stream = SsStream::new(a, crypto, salt.clone()).unwrap();
        let data = vec![0xABu8; 16384];
        stream.write_all(&data).await.unwrap();
        drop(stream);
        let mut wire = Vec::new();
        b.read_to_end(&mut wire).await.unwrap();

        assert_eq!(&wire[..16], &salt[..]);
        let crypto = SsCrypto::new("aes-128-gcm", "password").unwrap();
        let mut dec = crypto.cipher(&salt).unwrap();
        let mut pos = 16;
        for expected_len in [16383usize, 1] {
            let len_ct = &wire[pos..pos + 18];
            pos += 18;
            let len = dec.open(len_ct).unwrap();
            assert_eq!(u16::from_be_bytes([len[0], len[1]]) as usize, expected_len);
            let payload_ct = &wire[pos..pos + expected_len + 16];
            pos += expected_len + 16;
            assert_eq!(dec.open(payload_ct).unwrap(), vec![0xABu8; expected_len]);
        }
        assert_eq!(pos, wire.len());
    }

    #[tokio::test]
    async fn ss_duplex_roundtrip_both_directions() {
        let (a, b) = tokio::io::duplex(64);
        let client = SsStream::new(
            a,
            SsCrypto::new("chacha20-ietf-poly1305", "pwd").unwrap(),
            vec![1u8; 32],
        )
        .unwrap();
        let server = SsStream::new(
            b,
            SsCrypto::new("chacha20-ietf-poly1305", "pwd").unwrap(),
            vec![2u8; 32],
        )
        .unwrap();
        let (mut cr, mut cw) = tokio::io::split(client);
        let (mut sr, mut sw) = tokio::io::split(server);

        let req: Vec<u8> = (0..40000u32).map(|i| (i % 251) as u8).collect();
        let resp: Vec<u8> = (0..20000u32).map(|i| (i % 239) as u8).collect();
        let req2 = req.clone();
        let req_len = req.len();
        let resp2 = resp.clone();
        let writer = tokio::spawn(async move {
            cw.write_all(&req2).await.unwrap();
            cw.flush().await.unwrap();
        });
        let reader = tokio::spawn(async move {
            let mut got = vec![0u8; req_len];
            for chunk in got.chunks_mut(137) {
                sr.read_exact(chunk).await.unwrap();
            }
            let echo = tokio::spawn(async move {
                sw.write_all(&resp).await.unwrap();
                sw.flush().await.unwrap();
            });
            (got, echo)
        });
        writer.await.unwrap();
        let (got_req, echo) = reader.await.unwrap();
        assert_eq!(got_req, req);
        let mut got_resp = vec![0u8; resp2.len()];
        for chunk in got_resp.chunks_mut(101) {
            cr.read_exact(chunk).await.unwrap();
        }
        echo.await.unwrap();
        assert_eq!(got_resp, resp2);
    }

    #[tokio::test]
    async fn ss_mock_server_domain_target_and_echo() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let crypto = SsCrypto::new("aes-128-gcm", "pwd").unwrap();
            let mut s = SsStream::new(tcp, crypto, vec![0x55; 16]).unwrap();
            let mut addr = [0u8; 15];
            s.read_exact(&mut addr).await.unwrap();
            let mut expected = vec![0x03, 11];
            expected.extend_from_slice(b"example.com");
            expected.extend_from_slice(&443u16.to_be_bytes());
            assert_eq!(addr.to_vec(), expected);
            s.write_all(b"pong").await.unwrap();
            s.flush().await.unwrap();
        });
        let ss = Shadowsocks::new(ss_uri("aes-128-gcm", "pwd", "127.0.0.1", port)).unwrap();
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ss.connect(Target::Domain("example.com".into(), 443)),
        )
        .await
        .unwrap()
        .unwrap();
        let mut got = [0u8; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_exact(&mut got),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&got, b"pong");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ss_wrong_password_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let resp = craft_server_stream("aes-128-gcm", "wrong", &[9u8; 16], &[b"pong"]);
            tcp.write_all(&resp).await.unwrap();
            let mut sink = [0u8; 64];
            let _ = tcp.read(&mut sink).await;
        });
        let ss = Shadowsocks::new(ss_uri("aes-128-gcm", "pwd", "127.0.0.1", port)).unwrap();
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ss.connect(Target::Domain("example.com".into(), 443)),
        )
        .await
        .unwrap()
        .unwrap();
        let mut got = [0u8; 4];
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_exact(&mut got),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.abort();
    }

    #[tokio::test]
    async fn ss_tampered_tag_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut resp = craft_server_stream("aes-128-gcm", "pwd", &[9u8; 16], &[b"pong"]);
            *resp.last_mut().unwrap() ^= 0x01;
            tcp.write_all(&resp).await.unwrap();
            let mut sink = [0u8; 64];
            let _ = tcp.read(&mut sink).await;
        });
        let ss = Shadowsocks::new(ss_uri("aes-128-gcm", "pwd", "127.0.0.1", port)).unwrap();
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ss.connect(Target::Domain("example.com".into(), 443)),
        )
        .await
        .unwrap()
        .unwrap();
        let mut got = [0u8; 4];
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_exact(&mut got),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.abort();
    }

    #[tokio::test]
    async fn ss_chunk_too_large_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut resp = craft_server_stream("aes-128-gcm", "pwd", &[9u8; 16], &[b"pong"]);
            // Header is salt(16) + encrypted length(18). Replace the encrypted
            // length with an authenticated length above 0x3FFF.
            resp.truncate(16);
            let crypto = SsCrypto::new("aes-128-gcm", "pwd").unwrap();
            let mut enc = crypto.cipher(&[9u8; 16]).unwrap();
            resp.extend_from_slice(&enc.seal(&0x4000u16.to_be_bytes()).unwrap());
            resp.extend_from_slice(&enc.seal(&[0u8; 32]).unwrap());
            tcp.write_all(&resp).await.unwrap();
            let mut sink = [0u8; 64];
            let _ = tcp.read(&mut sink).await;
        });
        let ss = Shadowsocks::new(ss_uri("aes-128-gcm", "pwd", "127.0.0.1", port)).unwrap();
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ss.connect(Target::Domain("example.com".into(), 443)),
        )
        .await
        .unwrap()
        .unwrap();
        let mut got = [0u8; 4];
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_exact(&mut got),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.abort();
    }
}
