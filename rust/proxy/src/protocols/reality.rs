//! REALITY client on shaped-rustls (TLS 1.3, ring only).
//!
//! ClientHello shaping: fixed X25519 key share generated for the connection,
//! 32-byte zero `session_id`, finalizer seals
//! `[26,12,31,0][timestamp BE][short_id 8]` with AES-256-GCM:
//! `auth_key = HKDF-SHA256(shared, salt=client_random[..20], info="REALITY")`,
//! nonce = `client_random[20..32]`, AAD = ClientHello with zeroed session_id.
//!
//! Server auth: Ed25519 leaf cert whose `signature` is
//! `HMAC-SHA512(auth_key, ed25519_pubkey)` (Xray XTLS/reality); otherwise
//! WebPKI via `nfqws2-tls-roots` (or accept-all under `allowInsecure`).

use std::cell::Cell;
use std::fmt;
use std::io::{self, BufRead as _, Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{ready, Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::array::Array;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use shaped_rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use shaped_rustls::client::{
    CapturesClientHello, ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan,
    ClientHelloSessionId, FinalizesClientHello, WebPkiServerVerifier,
};
use shaped_rustls::crypto::{
    verify_tls12_signature, verify_tls13_signature, ActiveKeyExchange, CryptoProvider,
    SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use shaped_rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use shaped_rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, NamedGroup, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

/// REALITY server parameters from the VLESS URI: `pbk` (32 bytes) and `sid`
/// (hex up to 8 bytes).
#[derive(Debug, Clone)]
pub struct RealityConfig {
    pub public_key: [u8; 32],
    pub short_id: Vec<u8>,
}

impl RealityConfig {
    pub fn parse(pbk: Option<&str>, sid: Option<&str>) -> io::Result<Self> {
        let pbk = pbk
            .filter(|s| !s.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "REALITY: missing pbk"))?;
        let public_key =
            decode_key32(pbk).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let short_id = decode_short_id(sid.unwrap_or(""))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Self {
            public_key,
            short_id,
        })
    }
}

fn decode_key32(s: &str) -> Result<[u8; 32], String> {
    let bytes = if s.len() == 64 {
        hex::decode(s).map_err(|e| format!("pbk hex: {e}"))?
    } else {
        use base64::engine::general_purpose::{
            STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
        };
        use base64::engine::Engine as _;
        [URL_SAFE_NO_PAD, URL_SAFE, STANDARD_NO_PAD, STANDARD]
            .iter()
            .find_map(|eng| eng.decode(s).ok())
            .ok_or_else(|| "pbk: invalid base64/hex".to_string())?
    };
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("pbk: expected 32 bytes, got {}", v.len()))
}

fn decode_short_id(s: &str) -> Result<Vec<u8>, String> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if s.len() > 16 || !s.len().is_multiple_of(2) {
        return Err("sid: hex up to 8 bytes".to_string());
    }
    hex::decode(s).map_err(|e| format!("sid hex: {e}"))
}

fn err(msg: impl Into<String>) -> Error {
    Error::General(msg.into())
}

/// Handshake message bytes (no record header) -> (client_random, session_id).
fn client_hello_fields(bytes: &[u8]) -> Result<([u8; 32], [u8; 32]), Error> {
    if bytes.len() < 71 || bytes[0] != 0x01 {
        return Err(err("REALITY: not a ClientHello"));
    }
    let len = ((bytes[1] as usize) << 16) | ((bytes[2] as usize) << 8) | bytes[3] as usize;
    if len + 4 != bytes.len() {
        return Err(err("REALITY: bad ClientHello length"));
    }
    if bytes[38] != 32 {
        return Err(err("REALITY: ClientHello session_id is not 32 bytes"));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&bytes[6..38]);
    let mut sid = [0u8; 32];
    sid.copy_from_slice(&bytes[39..71]);
    Ok((random, sid))
}

fn derive_auth_key(shared: &[u8; 32], client_random: &[u8; 32]) -> Result<[u8; 32], Error> {
    let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, &client_random[..20]);
    let prk = salt.extract(shared);
    let info: [&[u8]; 1] = [b"REALITY"];
    let okm = prk
        .expand(&info, ring::hkdf::HKDF_SHA256)
        .map_err(|_| err("REALITY: HKDF expand failed"))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| err("REALITY: HKDF fill failed"))?;
    Ok(out)
}

/// Seal session id. `aad` must be the ClientHello handshake message with the
/// session id bytes zeroed.
fn seal_session_id(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    timestamp: u32,
    short_id: &[u8],
    aad: &[u8],
) -> Result<[u8; 32], String> {
    if short_id.len() > 8 {
        return Err("REALITY: short_id longer than 8 bytes".into());
    }
    let mut pt = [0u8; 16];
    pt[0..3].copy_from_slice(&[26, 12, 31]);
    pt[4..8].copy_from_slice(&timestamp.to_be_bytes());
    pt[8..8 + short_id.len()].copy_from_slice(short_id);
    let key = Array::from(*auth_key);
    let cipher = Aes256Gcm::new(&key);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&client_random[20..32]);
    let nonce = Array::from(nonce);
    let ct = cipher
        .encrypt(&nonce, Payload { msg: &pt, aad })
        .map_err(|_| "REALITY: session id seal failed".to_string())?;
    ct.try_into()
        .map_err(|_| "REALITY: sealed session id must be 32 bytes".to_string())
}

thread_local! {
    static FIXED_X25519_PRIVATE: Cell<Option<[u8; 32]>> = const { Cell::new(None) };
}

#[derive(Debug)]
struct FixedKeyGuard;

impl Drop for FixedKeyGuard {
    fn drop(&mut self) {
        FIXED_X25519_PRIVATE.with(|c| c.set(None));
    }
}

fn set_fixed_x25519(private: [u8; 32]) -> FixedKeyGuard {
    FIXED_X25519_PRIVATE.with(|c| c.set(Some(private)));
    FixedKeyGuard
}

/// X25519 group whose ephemeral key is taken from a per-connection thread
/// local. `ClientHelloCustomizer` and `SupportedKxGroup::start` run
/// synchronously inside `ClientConnection::new`.
#[derive(Debug)]
struct FixedX25519Group;

static FIXED_X25519: FixedX25519Group = FixedX25519Group;

struct FixedX25519Kx {
    secret: StaticSecret,
    public: [u8; 32],
}

impl fmt::Debug for FixedX25519Kx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedX25519Kx").finish_non_exhaustive()
    }
}

impl SupportedKxGroup for FixedX25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let private = FIXED_X25519_PRIVATE
            .with(|c| c.get())
            .ok_or_else(|| err("REALITY: fixed X25519 key not set"))?;
        let secret = StaticSecret::from(private);
        let public = PublicKey::from(&secret).to_bytes();
        Ok(Box::new(FixedX25519Kx { secret, public }))
    }

    fn ffdhe_group(&self) -> Option<shaped_rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl ActiveKeyExchange for FixedX25519Kx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| err("REALITY: X25519 peer key must be 32 bytes"))?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer));
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn ffdhe_group(&self) -> Option<shaped_rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

/// Shared per-connection state: client key, auth_key (filled by finalizer) and
/// server certificate verifier.
#[derive(Debug)]
pub struct RealityAuth {
    client_private: [u8; 32],
    server_public: [u8; 32],
    short_id: Vec<u8>,
    auth_key: Mutex<Option<[u8; 32]>>,
    insecure: bool,
    provider: Arc<CryptoProvider>,
    sig_algs: WebPkiSupportedAlgorithms,
    webpki: OnceLock<Result<Arc<WebPkiServerVerifier>, String>>,
}

impl RealityAuth {
    fn webpki(&self) -> Result<Arc<WebPkiServerVerifier>, Error> {
        let cached = self.webpki.get_or_init(|| {
            let roots = crate::tls::load_roots().map_err(|e| e.to_string())?;
            let store = shaped_rustls::RootCertStore {
                roots: roots.roots.clone(),
            };
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), self.provider.clone())
                .build()
                .map_err(|e| e.to_string())
        });
        match cached {
            Ok(v) => Ok(v.clone()),
            Err(e) => Err(err(format!("REALITY: WebPKI verifier: {e}"))),
        }
    }

    fn auth_key(&self) -> Result<[u8; 32], Error> {
        self.auth_key
            .lock()
            .map_err(|_| err("REALITY: auth key lock poisoned"))?
            .ok_or_else(|| err("REALITY: auth key not derived"))
    }
}

#[derive(Debug)]
struct RealityCustomizer {
    auth: Arc<RealityAuth>,
    capture: Option<Arc<dyn CapturesClientHello>>,
}

impl ClientHelloCustomizer for RealityCustomizer {
    fn build_client_hello_plan(
        &self,
        _context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        let sid = ClientHelloSessionId::try_from(vec![0u8; 32])?;
        let mut plan = ClientHelloPlan::new()
            .with_session_id(sid)
            .with_finalizer(Arc::new(RealityFinalizer {
                auth: self.auth.clone(),
            }));
        if let Some(capture) = &self.capture {
            plan = plan.with_capture(capture.clone());
        }
        Ok(Some(plan))
    }
}

#[derive(Debug)]
struct RealityFinalizer {
    auth: Arc<RealityAuth>,
}

impl FinalizesClientHello for RealityFinalizer {
    fn finalize_client_hello(&self, bytes: &mut Vec<u8>) -> Result<(), Error> {
        let (client_random, sid) = client_hello_fields(bytes)?;
        if sid != [0u8; 32] {
            return Err(err("REALITY: session_id is not zeroed"));
        }
        let shared = StaticSecret::from(self.auth.client_private)
            .diffie_hellman(&PublicKey::from(self.auth.server_public));
        let auth_key = derive_auth_key(shared.as_bytes(), &client_random)?;
        *self
            .auth
            .auth_key
            .lock()
            .map_err(|_| err("REALITY: auth key lock poisoned"))? = Some(auth_key);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        let sealed = seal_session_id(
            &auth_key,
            &client_random,
            timestamp,
            &self.auth.short_id,
            bytes,
        )
        .map_err(err)?;
        bytes[39..71].copy_from_slice(&sealed);
        Ok(())
    }
}

struct ParsedCert<'a> {
    spki: &'a [u8],
    ed25519_pubkey: Option<[u8; 32]>,
    signature: &'a [u8],
}

fn read_tlv(b: &[u8]) -> Result<(u8, &[u8], &[u8]), Error> {
    if b.len() < 2 {
        return Err(err("certificate: truncated DER"));
    }
    let tag = b[0];
    let (len, hdr) = match b[1] {
        0..=0x7f => (b[1] as usize, 2usize),
        n => {
            let count = (n & 0x7f) as usize;
            if count == 0 || count > 4 || b.len() < 2 + count {
                return Err(err("certificate: bad DER length"));
            }
            let mut len = 0usize;
            for i in 0..count {
                len = (len << 8) | b[2 + i] as usize;
            }
            (len, 2 + count)
        }
    };
    let end = hdr
        .checked_add(len)
        .ok_or_else(|| err("certificate: DER length overflow"))?;
    if end > b.len() {
        return Err(err("certificate: DER value out of bounds"));
    }
    Ok((tag, &b[hdr..end], &b[end..]))
}

/// Minimal X.509 DER parse: SPKI (TLV), Ed25519 public key (if SPKI alg is
/// Ed25519) and `signatureValue` bytes.
fn parse_certificate(der: &[u8]) -> Result<ParsedCert<'_>, Error> {
    let (tag, cert, rest) = read_tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(err("certificate: not a DER sequence"));
    }
    let (tag, tbs, after_tbs) = read_tlv(cert)?;
    if tag != 0x30 {
        return Err(err("certificate: bad tbsCertificate"));
    }
    let (_, _, after_alg) = read_tlv(after_tbs)?;
    let (tag, sig_bits, after_sig) = read_tlv(after_alg)?;
    if tag != 0x03 || !after_sig.is_empty() || sig_bits.first() != Some(&0) {
        return Err(err("certificate: bad signatureValue"));
    }
    let signature = &sig_bits[1..];

    let mut children: Vec<(u8, &[u8], &[u8])> = Vec::new();
    let mut cur = tbs;
    while !cur.is_empty() {
        let (tag, value, next) = read_tlv(cur)?;
        children.push((tag, value, &cur[..cur.len() - next.len()]));
        cur = next;
    }
    let base = usize::from(matches!(children.first(), Some((0xa0, _, _))));
    let spki_idx = base + 5;
    let (spki_tag, spki_value, spki_tlv) = *children
        .get(spki_idx)
        .filter(|c| c.0 == 0x30)
        .ok_or_else(|| err("certificate: missing subjectPublicKeyInfo"))?;

    let (alg_tag, alg_value, after_alg) = read_tlv(spki_value)?;
    if alg_tag != 0x30 {
        return Err(err("certificate: bad SPKI algorithm"));
    }
    let (oid_tag, oid, oid_rest) = read_tlv(alg_value)?;
    let ed25519 = oid_tag == 0x06 && oid == [0x2b, 0x65, 0x70] && oid_rest.is_empty();
    let ed25519_pubkey = if ed25519 {
        let (tag, bits, rest) = read_tlv(after_alg)?;
        if tag != 0x03 || !rest.is_empty() || bits.len() != 33 || bits[0] != 0 {
            return Err(err("certificate: bad Ed25519 public key"));
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&bits[1..]);
        Some(pk)
    } else {
        None
    };
    let _ = spki_tag;
    Ok(ParsedCert {
        spki: spki_tlv,
        ed25519_pubkey,
        signature,
    })
}

fn hmac_sha512(key: &[u8; 32], data: &[u8]) -> [u8; 64] {
    let tag = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA512, key), data);
    let mut out = [0u8; 64];
    out.copy_from_slice(tag.as_ref());
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

impl ServerCertVerifier for RealityAuth {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let cert = parse_certificate(end_entity.as_ref())?;
        if let Some(pubkey) = cert.ed25519_pubkey {
            let auth_key = self.auth_key()?;
            // Xray XTLS/reality replaces the signature with
            // HMAC-SHA512(auth_key, raw Ed25519 public key). Also accept the
            // same HMAC over the full SPKI DER (design wording).
            let ok_key = cert.signature.len() == 64
                && ct_eq(&hmac_sha512(&auth_key, &pubkey), cert.signature);
            let ok_spki = cert.signature.len() == 64
                && ct_eq(&hmac_sha512(&auth_key, cert.spki), cert.signature);
            if ok_key || ok_spki {
                return Ok(ServerCertVerified::assertion());
            }
            // HMAC mismatch: fall through to regular WebPKI verification below
            // (design §10 fallback). A foreign self-signed cert is rejected
            // there.
        }
        if self.insecure {
            return Ok(ServerCertVerified::assertion());
        }
        let verifier = self.webpki()?;
        verifier.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.sig_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.sig_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.sig_algs.supported_schemes()
    }
}

fn reality_provider() -> Arc<CryptoProvider> {
    let mut provider = shaped_rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![&FIXED_X25519];
    Arc::new(provider)
}

/// Build config + shared auth for one REALITY connection. `client_private`
/// must also be installed with `set_fixed_x25519` around
/// `ClientConnection::new`.
fn build_client_config(
    cfg: &RealityConfig,
    insecure: bool,
    client_private: [u8; 32],
    capture: Option<Arc<dyn CapturesClientHello>>,
) -> io::Result<(Arc<ClientConfig>, Arc<RealityAuth>)> {
    let provider = reality_provider();
    let auth = Arc::new(RealityAuth {
        client_private,
        server_public: cfg.public_key,
        short_id: cfg.short_id.clone(),
        auth_key: Mutex::new(None),
        insecure,
        sig_algs: provider.signature_verification_algorithms,
        provider,
        webpki: OnceLock::new(),
    });
    let verifier: Arc<dyn ServerCertVerifier> = auth.clone();
    let mut config = ClientConfig::builder_with_provider(auth.provider.clone())
        .with_protocol_versions(&[&shaped_rustls::version::TLS13])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.client_hello_customizer = Some(Arc::new(RealityCustomizer {
        auth: auth.clone(),
        capture,
    }));
    Ok((Arc::new(config), auth))
}

fn to_io(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// Connect TCP + REALITY (TLS 1.3) and return the shaped stream.
pub async fn connect(
    addr: SocketAddr,
    server_name: &str,
    cfg: &RealityConfig,
    insecure: bool,
) -> io::Result<ShapedTlsStream> {
    use rand::RngCore as _;
    let mut client_private = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut client_private);
    let (config, auth) = build_client_config(cfg, insecure, client_private, None)?;
    let domain = ServerName::try_from(server_name.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("SNI: {e}")))?;
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    let conn = {
        let _guard = set_fixed_x25519(auth.client_private);
        ClientConnection::new(config, domain).map_err(to_io)?
    };
    ShapedTlsStream::connect(tcp, conn).await
}

/// Async stream over TCP + shaped-rustls `ClientConnection`.
pub struct ShapedTlsStream {
    io: TcpStream,
    conn: ClientConnection,
    eof: bool,
    need_flush: bool,
}

impl fmt::Debug for ShapedTlsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShapedTlsStream").finish_non_exhaustive()
    }
}

struct SyncReadAdapter<'a, 'b> {
    io: &'a mut TcpStream,
    cx: &'a mut Context<'b>,
}

impl Read for SyncReadAdapter<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut buf = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut buf) {
            Poll::Ready(Ok(())) => Ok(buf.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

struct SyncWriteAdapter<'a, 'b> {
    io: &'a mut TcpStream,
    cx: &'a mut Context<'b>,
}

impl Write for SyncWriteAdapter<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
            Poll::Ready(r) => r,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(r) => r,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl ShapedTlsStream {
    async fn connect(io: TcpStream, conn: ClientConnection) -> io::Result<Self> {
        let mut stream = Self {
            io,
            conn,
            eof: false,
            need_flush: false,
        };
        std::future::poll_fn(|cx| stream.poll_handshake(cx)).await?;
        Ok(stream)
    }

    fn read_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut adapter = SyncReadAdapter {
            io: &mut self.io,
            cx,
        };
        let n = match self.conn.read_tls(&mut adapter) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
            Err(e) => return Poll::Ready(Err(e)),
        };
        self.conn.process_new_packets().map_err(|e| {
            let _ = self.write_io(cx);
            io::Error::new(io::ErrorKind::InvalidData, e.to_string())
        })?;
        Poll::Ready(Ok(n))
    }

    fn write_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut adapter = SyncWriteAdapter {
            io: &mut self.io,
            cx,
        };
        match self.conn.write_tls(&mut adapter) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            r => Poll::Ready(r),
        }
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut write_blocked = false;
            let mut read_blocked = false;

            while self.conn.wants_write() {
                match self.write_io(cx) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(_)) => self.need_flush = true,
                    Poll::Pending => {
                        write_blocked = true;
                        break;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            if self.need_flush {
                match Pin::new(&mut self.io).poll_flush(cx) {
                    Poll::Ready(Ok(())) => self.need_flush = false,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => write_blocked = true,
                }
            }
            while !self.eof && self.conn.wants_read() {
                match self.read_io(cx) {
                    Poll::Ready(Ok(0)) => self.eof = true,
                    Poll::Ready(Ok(_)) => {}
                    Poll::Pending => {
                        read_blocked = true;
                        break;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            if !self.conn.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "tls handshake eof",
                )));
            }
            if write_blocked || read_blocked {
                return Poll::Pending;
            }
        }
    }

    fn poll_fill_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let mut io_pending = false;
        while !self.eof && self.conn.wants_read() {
            match self.read_io(cx) {
                Poll::Ready(Ok(0)) => {
                    // TLS EOF: connection closed by peer.
                    self.eof = true;
                    return Poll::Ready(Ok(&[]));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Pending => {
                    io_pending = true;
                    break;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        match self.conn.reader().into_first_chunk() {
            Ok(buf) => Poll::Ready(Ok(buf)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if !io_pending {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl AsyncRead for ShapedTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.conn.is_handshaking() {
            ready!(this.poll_handshake(cx))?;
        }
        let data = ready!(this.poll_fill_buf(cx))?;
        let amount = buf.remaining().min(data.len());
        buf.put_slice(&data[..amount]);
        this.conn.reader().consume(amount);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ShapedTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.conn.is_handshaking() {
            ready!(this.poll_handshake(cx))?;
        }
        let mut pos = 0;
        while pos != buf.len() {
            let mut would_block = false;
            match this.conn.writer().write(&buf[pos..]) {
                Ok(n) => pos += n,
                Err(e) => return Poll::Ready(Err(e)),
            }
            while this.conn.wants_write() {
                match this.write_io(cx) {
                    Poll::Ready(Ok(0)) | Poll::Pending => {
                        would_block = true;
                        break;
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            return match (pos, would_block) {
                (0, true) => Poll::Pending,
                (n, true) => Poll::Ready(Ok(n)),
                (_, false) => continue,
            };
        }
        Poll::Ready(Ok(pos))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.conn.is_handshaking() {
            ready!(this.poll_handshake(cx))?;
        }
        this.conn.writer().flush()?;
        while this.conn.wants_write() {
            if ready!(this.write_io(cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.conn.wants_write() {
            if ready!(this.write_io(cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
        Poll::Ready(match ready!(Pin::new(&mut this.io).poll_shutdown(cx)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
            Err(e) => Err(e),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn server_keypair() -> (StaticSecret, [u8; 32]) {
        let secret = StaticSecret::from([7u8; 32]);
        let public = PublicKey::from(&secret).to_bytes();
        (secret, public)
    }

    fn client_private() -> [u8; 32] {
        [9u8; 32]
    }

    fn ring_open(key: &[u8; 32], nonce12: &[u8; 12], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key).ok()?;
        let key = ring::aead::LessSafeKey::new(unbound);
        let nonce = ring::aead::Nonce::assume_unique_for_key(*nonce12);
        let mut buf = ct.to_vec();
        key.open_in_place(nonce, ring::aead::Aad::from(aad), &mut buf)
            .ok()
            .map(|pt| pt.to_vec())
    }

    #[test]
    fn reality_seal_open_known_answer() {
        let (server_secret, server_public) = server_keypair();
        let client_secret = StaticSecret::from(client_private());
        let client_public = PublicKey::from(&client_secret);
        let shared_client = client_secret.diffie_hellman(&PublicKey::from(server_public));
        let shared_server = server_secret.diffie_hellman(&client_public);
        assert_eq!(shared_client.as_bytes(), shared_server.as_bytes());

        let client_random = [0x11u8; 32];
        let auth_key = derive_auth_key(shared_client.as_bytes(), &client_random).unwrap();
        let timestamp = 1_700_000_000u32;
        let short_id = [1u8, 2, 3, 4];
        let mut aad = vec![0x01, 0x00, 0x00, 0x40, 0x03, 0x03];
        aad.extend_from_slice(&client_random);
        aad.push(32);
        aad.extend_from_slice(&[0u8; 32]);
        aad.extend_from_slice(b"rest-of-client-hello");

        let sealed =
            seal_session_id(&auth_key, &client_random, timestamp, &short_id, &aad).expect("seal");
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&client_random[20..32]);
        let pt = ring_open(&auth_key, &nonce, &aad, &sealed).expect("ring open");
        let mut expected = [0u8; 16];
        expected[0..3].copy_from_slice(&[26, 12, 31]);
        expected[4..8].copy_from_slice(&timestamp.to_be_bytes());
        expected[8..12].copy_from_slice(&short_id);
        assert_eq!(pt, expected);

        // Independent server-side derivation must match.
        let server_auth = derive_auth_key(shared_server.as_bytes(), &client_random).unwrap();
        assert_eq!(server_auth, auth_key);
        // Wrong AAD / tampered ciphertext must fail.
        assert!(ring_open(&auth_key, &nonce, b"other-aad", &sealed).is_none());
        let mut bad = sealed;
        bad[0] ^= 1;
        assert!(ring_open(&auth_key, &nonce, &aad, &bad).is_none());
    }

    #[derive(Debug)]
    struct RecordingCapture {
        bytes: Arc<Mutex<Vec<u8>>>,
    }

    impl CapturesClientHello for RecordingCapture {
        fn capture_client_hello(&self, bytes: &[u8]) -> Result<(), Error> {
            *self.bytes.lock().unwrap() = bytes.to_vec();
            Ok(())
        }
    }

    fn parse_key_share(hello: &[u8]) -> (u16, Vec<u8>) {
        // Handshake header(4) + version(2) + random(32) + sid_len(1) + sid(32)
        let mut p = 4 + 2 + 32;
        let sid_len = hello[p] as usize;
        p += 1 + sid_len;
        let cs_len = u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
        p += 2 + cs_len;
        let comp_len = hello[p] as usize;
        p += 1 + comp_len;
        let ext_len = u16::from_be_bytes([hello[p], hello[p + 1]]) as usize;
        p += 2;
        let ext_end = p + ext_len;
        while p + 4 <= ext_end {
            let ty = u16::from_be_bytes([hello[p], hello[p + 1]]);
            let len = u16::from_be_bytes([hello[p + 2], hello[p + 3]]) as usize;
            let data = &hello[p + 4..p + 4 + len];
            if ty == 51 {
                assert!(data.len() >= 8);
                let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                assert_eq!(list_len, data.len() - 2);
                let group = u16::from_be_bytes([data[2], data[3]]);
                let klen = u16::from_be_bytes([data[4], data[5]]) as usize;
                assert_eq!(data.len(), 6 + klen);
                return (group, data[6..].to_vec());
            }
            p += 4 + len;
        }
        panic!("key_share extension not found");
    }

    #[test]
    fn reality_captured_client_hello_seals_session_id() {
        let (server_secret, server_public) = server_keypair();
        let cfg = RealityConfig {
            public_key: server_public,
            short_id: vec![0xaa, 0xbb, 0xcc],
        };
        let captured = Arc::new(Mutex::new(Vec::new()));
        let capture = Arc::new(RecordingCapture {
            bytes: captured.clone(),
        });
        let (config, auth) =
            build_client_config(&cfg, false, client_private(), Some(capture)).unwrap();
        let domain = ServerName::try_from("example.com").unwrap();
        let mut conn = {
            let _guard = set_fixed_x25519(auth.client_private);
            ClientConnection::new(config, domain).unwrap()
        };
        let mut wire = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut wire).unwrap();
        }
        // TLS record header: type(1) + version(2) + length(2)
        assert_eq!(wire[0], 0x16);
        let hello = captured.lock().unwrap().clone();
        assert_eq!(&wire[5..], &hello[..]);

        let (client_random, sid) = client_hello_fields(&hello).unwrap();
        assert_ne!(sid, [0u8; 32], "session_id must be sealed");

        // The client key share is the public key of the fixed private key.
        let (group, key_share) = parse_key_share(&hello);
        assert_eq!(group, 0x001d);
        let expected_pub = PublicKey::from(&StaticSecret::from(client_private())).to_bytes();
        assert_eq!(key_share, expected_pub);

        // Server side: derive shared from server key and the key share, derive
        // auth_key, open the session id with AAD = hello with zeroed sid.
        let client_pub: [u8; 32] = key_share.try_into().unwrap();
        let shared = server_secret.diffie_hellman(&PublicKey::from(client_pub));
        let auth_key = derive_auth_key(shared.as_bytes(), &client_random).unwrap();
        let mut aad = hello.clone();
        aad[39..71].fill(0);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&client_random[20..32]);
        let pt = ring_open(&auth_key, &nonce, &aad, &sid).expect("server open");
        assert_eq!(&pt[0..3], &[26, 12, 31]);
        assert_eq!(pt[3], 0);
        let ts = u32::from_be_bytes(pt[4..8].try_into().unwrap());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        assert!(ts.abs_diff(now) < 60);
        assert_eq!(&pt[8..16], &[0xaa, 0xbb, 0xcc, 0, 0, 0, 0, 0]);

        // Sealing with wrong auth_key must not open.
        let wrong = derive_auth_key(&[0u8; 32], &client_random).unwrap();
        assert!(ring_open(&wrong, &nonce, &aad, &sid).is_none());
    }

    fn ed25519_cert(pem_name: &str) -> (Vec<u8>, Vec<u8>) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let params = rcgen::CertificateParams::new(vec![pem_name.to_string()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        (cert.der().to_vec(), kp.public_key_raw().to_vec())
    }

    fn ecdsa_cert(name: &str) -> (Vec<u8>, Vec<u8>) {
        let kp = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        (cert.der().to_vec(), kp.serialize_der())
    }

    fn test_auth(auth_key: Option<[u8; 32]>, insecure: bool) -> Arc<RealityAuth> {
        let cfg = RealityConfig {
            public_key: [1u8; 32],
            short_id: vec![1, 2, 3, 4],
        };
        let (_, auth) = build_client_config(&cfg, insecure, client_private(), None).unwrap();
        *auth.auth_key.lock().unwrap() = auth_key;
        auth
    }

    fn verify_cert(auth: &RealityAuth, der: &[u8]) -> Result<ServerCertVerified, Error> {
        let cert = CertificateDer::from(der.to_vec());
        let name = ServerName::try_from("example.com").unwrap();
        auth.verify_server_cert(
            &cert,
            &[],
            &name,
            &[],
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_700_000_000)),
        )
    }

    #[test]
    fn reality_verifier_ed25519_hmac_required() {
        let auth_key = [0x42u8; 32];
        let (mut der, pubkey) = ed25519_cert("example.com");
        assert_eq!(pubkey.len(), 32);
        let parsed = parse_certificate(&der).unwrap();
        assert!(parsed.ed25519_pubkey.is_some());
        assert_eq!(parsed.signature.len(), 64);

        // Negative: self-signed Ed25519 cert whose signature is not our HMAC.
        assert!(verify_cert(&test_auth(Some(auth_key), false), &der).is_err());
        // With explicit allowInsecure + auth key, HMAC mismatch is accepted.
        assert!(verify_cert(&test_auth(Some(auth_key), true), &der).is_ok());
        // Negative: no auth key (handshake without finalizer) → Err even with insecure.
        assert!(verify_cert(&test_auth(None, false), &der).is_err());
        assert!(verify_cert(&test_auth(None, true), &der).is_err());

        // Positive: replace cert signature with HMAC-SHA512(auth_key, pubkey).
        let mac = hmac_sha512(&auth_key, &pubkey);
        let n = der.len();
        der[n - 64..].copy_from_slice(&mac);
        assert!(verify_cert(&test_auth(Some(auth_key), false), &der).is_ok());
        // Negative: wrong auth key must reject.
        assert!(verify_cert(&test_auth(Some([0x43u8; 32]), false), &der).is_err());

        // Positive with HMAC over full SPKI DER.
        let (mut der_spki, _) = ed25519_cert("example.com");
        let parsed = parse_certificate(&der_spki).unwrap();
        let mac = hmac_sha512(&auth_key, parsed.spki);
        let n = der_spki.len();
        der_spki[n - 64..].copy_from_slice(&mac);
        assert!(verify_cert(&test_auth(Some(auth_key), false), &der_spki).is_ok());

        // Non-Ed25519 leaf: self-signed rejected under WebPKI, accepted under
        // explicit allowInsecure.
        let (ec_der, _) = ecdsa_cert("example.com");
        assert!(verify_cert(&test_auth(Some(auth_key), false), &ec_der).is_err());
        assert!(verify_cert(&test_auth(Some(auth_key), true), &ec_der).is_ok());
    }

    async fn echo_server(cert_der: Vec<u8>, key_der: Vec<u8>) -> SocketAddr {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
        );
        let sc = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![rustls::pki_types::CertificateDer::from(cert_der)], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = tls.read(&mut buf).await {
                        if n == 0 || tls.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn reality_shaped_tls_stream_handshake_and_echo() {
        let (cert, key) = ecdsa_cert("localhost");
        let addr = echo_server(cert, key).await;
        let cfg = RealityConfig {
            public_key: [5u8; 32],
            short_id: vec![],
        };
        let mut stream = connect(addr, "localhost", &cfg, true).await.unwrap();
        stream.write_all(b"hello reality").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 13];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello reality");
    }

    #[test]
    fn reality_config_parses_pbk_and_sid() {
        let pk = [0xabu8; 32];
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::engine::Engine as _;
        let b64 = URL_SAFE_NO_PAD.encode(pk);
        let cfg = RealityConfig::parse(Some(&b64), Some("aabbcc")).unwrap();
        assert_eq!(cfg.public_key, pk);
        assert_eq!(cfg.short_id, vec![0xaa, 0xbb, 0xcc]);
        let hex_pk = hex::encode(pk);
        assert_eq!(
            RealityConfig::parse(Some(&hex_pk), None)
                .unwrap()
                .public_key,
            pk
        );
        assert!(RealityConfig::parse(None, None).is_err());
        assert!(RealityConfig::parse(Some(&b64), Some("aabbccddeeff001122")).is_err());
        assert!(RealityConfig::parse(Some("not-a-key"), None).is_err());
    }

    #[tokio::test]
    async fn shaped_tls_stream_eof_terminates() {
        // Separate server: accept TCP, complete TLS handshake, then drop the
        // connection without sending bytes. Client read must hit EOF and stop
        // (no infinite spin).
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;
        use tokio::time::timeout;
        use tokio_rustls::TlsAcceptor;

        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
        let sc = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der.into())
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(sc));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = RealityConfig {
            public_key: [5u8; 32],
            short_id: vec![],
        };
        let accept = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(tcp).await; // complete handshake, then drop
        });
        let mut stream = timeout(
            std::time::Duration::from_secs(5),
            connect(addr, "localhost", &cfg, true),
        )
        .await
        .unwrap()
        .unwrap();
        let mut buf = [0u8; 8];
        let mut total = 0usize;
        for _ in 0..1000 {
            match timeout(std::time::Duration::from_secs(2), stream.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => total += n,
                Ok(Err(_)) | Err(_) => break,
            }
        }
        drop(accept);
        assert_eq!(total, 0, "immediate close: no payload bytes");
    }
}
