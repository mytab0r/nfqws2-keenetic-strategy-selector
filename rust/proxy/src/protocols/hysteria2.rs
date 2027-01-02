//! Hysteria2 outbound (QUIC + HTTP/3 on quinn + h3 + rustls-ring).
//!
//! Wire format follows upstream `apernet/hysteria` PROTOCOL.md (and the Go
//! reference sources `core/internal/protocol/{http,proxy,padding}.go`,
//! `extras/obfs/salamander.go`, `extras/utils/portunion.go`,
//! `app/internal/utils/bpsconv.go`):
//! - Auth: HTTP/3 `POST https://hysteria/auth` with `Hysteria-Auth`,
//!   `Hysteria-CC-RX` (client MaxRx = `down` bytes/sec) and
//!   `Hysteria-Padding`; server answers HTTP 233 (`HyOK`), anything else fails.
//! - TCP: a raw QUIC bidirectional stream on the same connection (not HTTP/3):
//!   `TCPRequest` = varint(0x401), varint(addr_len), "host:port",
//!   varint(pad_len), padding; `TCPResponse` = status u8, varint(msg_len), msg,
//!   varint(pad_len), padding; status 0 = OK, then raw payload.
//! - Varint is QUIC RFC 9000 (big-endian, top 2 bits = length), not LEB128.
//! - `obfs=salamander`: UDP datagram = 8-byte random salt + payload XOR
//!   BLAKE2b-256(PSK || salt) repeated.
//!
//! The change design (`openspec/changes/rust-multiprotocol/design.md`) sketched
//! `/tcp` over HTTP/3 with a SOCKS-style address and status 200, which does
//! not match the real protocol; this file implements PROTOCOL.md.

use crate::protocols::{addr_to_socket, Stream, Target};
use crate::uri::UriParts;
use blake2::{Blake2b256, Digest};
use bytes::Bytes;
use h3::client::SendRequest;
use http::{Method, Request};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, Connection, Endpoint, EndpointConfig, RecvStream, SendStream, UdpPoller,
};
use rand::{Rng, RngCore};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};

const ALPN_H3: &[u8] = b"h3";
const HY_AUTH_OK: u16 = 233;
const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
const MAX_ADDRESS_LENGTH: usize = 2048;
const MAX_MESSAGE_LENGTH: usize = 2048;
const MAX_PADDING_LENGTH: usize = 4096;
const MPORT_ATTEMPTS: usize = 3;
const MPORT_HOP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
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

impl fmt::Debug for Hysteria2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print auth/obfs secrets.
        f.debug_struct("Hysteria2")
            .field("protocol", &self.parts.protocol)
            .field("server", &self.parts.server)
            .field("port", &self.parts.port)
            .field("sni", &self.sni)
            .field("insecure", &self.insecure)
            .field("obfs", &self.obfs)
            .field("obfs_password", &self.obfs_password.as_ref().map(|_| "***"))
            .field("up", &self.up)
            .field("down", &self.down)
            .field("mport", &self.mport)
            .finish()
    }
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
        if obfs.as_deref() == Some("salamander") {
            if obfs_password.as_deref().map(str::is_empty).unwrap_or(true) {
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
        if let Some(spec) = &mport {
            parse_port_union(spec)?;
        }
        if let Some(spec) = &down {
            bandwidth_bps(spec)?;
        }
        if let Some(spec) = &up {
            bandwidth_bps(spec)?;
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

    pub async fn connect(&self, target: Target) -> io::Result<Stream> {
        let target_addr = target_address(&target);
        let request = tcp_request(&target_addr)?;
        let mut ports = Vec::new();
        if let Some(spec) = &self.mport {
            let ranges = parse_port_union(spec)?;
            let mut rng = rand::thread_rng();
            for _ in 0..MPORT_ATTEMPTS {
                let port = sample_port(&ranges, &mut rng);
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
            // Fallback to the configured port if hopping misses.
            if !ports.contains(&self.parts.port) {
                ports.push(self.parts.port);
            }
        } else {
            ports.push(self.parts.port);
        }
        // shortcut: one connection per chosen port (random pick + retry); a
        // per-packet hopping UDP socket is the upgrade if a server rate-limits ports.
        let mut last_err = None;
        for port in ports {
            let addr = match addr_to_socket(&self.parts.server, port) {
                Ok(a) => a,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let result = if self.mport.is_some() {
                match tokio::time::timeout(
                    MPORT_HOP_TIMEOUT,
                    self.connect_to(addr, &target_addr, &request),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("hysteria2: hop timeout on port {port}"),
                    )),
                }
            } else {
                self.connect_to(addr, &target_addr, &request).await
            };
            match result {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("hysteria2: no server port to try")))
    }

    async fn connect_to(
        &self,
        addr: SocketAddr,
        target_addr: &str,
        request: &[u8],
    ) -> io::Result<Stream> {
        let mut endpoint = self.endpoint_for(addr)?;
        let tls = self.client_tls()?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("hysteria2 QUIC TLS: {e}"),
            )
        })?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        client_config.transport_config(Arc::new(transport));
        endpoint.set_default_client_config(client_config);
        let conn = endpoint
            .connect(addr, &self.sni)
            .map_err(|e| io::Error::other(format!("hysteria2 connect: {e}")))?
            .await
            .map_err(|e| io::Error::other(format!("hysteria2 handshake: {e}")))?;
        let (mut h3_conn, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(h3_err)?;
        let driver = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
        });
        if let Err(e) = self.authenticate(&mut send_request).await {
            driver.abort();
            return Err(e);
        }
        match open_tcp_stream(&conn, target_addr, request).await {
            Ok((send, recv)) => Ok(Box::new(QuicStream {
                send,
                recv,
                _conn: conn,
                _endpoint: endpoint,
                _send_request: send_request,
                driver,
            })),
            Err(e) => {
                driver.abort();
                Err(e)
            }
        }
    }

    fn client_tls(&self) -> io::Result<rustls::ClientConfig> {
        let mut tls = if self.insecure {
            rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(crate::tls::NoopVerifier))
                .with_no_client_auth()
        } else {
            let roots = crate::tls::load_roots()?;
            rustls::ClientConfig::builder()
                .with_root_certificates((*roots).clone())
                .with_no_client_auth()
        };
        tls.alpn_protocols = vec![ALPN_H3.to_vec()];
        Ok(tls)
    }

    fn endpoint_for(&self, remote: SocketAddr) -> io::Result<Endpoint> {
        let bind: SocketAddr = if remote.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("hysteria2: no Tokio runtime for QUIC"))?;
        match self.salamander_psk()? {
            None => {
                let udp = std::net::UdpSocket::bind(bind)?;
                udp.set_nonblocking(true)?;
                Endpoint::new(EndpointConfig::default(), None, udp, runtime)
            }
            Some(psk) => {
                let udp = std::net::UdpSocket::bind(bind)?;
                udp.set_nonblocking(true)?;
                let tokio_udp = tokio::net::UdpSocket::from_std(udp)?;
                let sock = Arc::new(SalamanderUdpSocket::new(tokio_udp, psk));
                Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, sock, runtime)
            }
        }
    }

    fn salamander_psk(&self) -> io::Result<Option<Vec<u8>>> {
        if self.obfs.as_deref() == Some("salamander") {
            let psk = self
                .obfs_password
                .as_deref()
                .filter(|p| !p.is_empty())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "hysteria2 obfs=salamander requires obfs-password",
                    )
                })?;
            Ok(Some(psk.as_bytes().to_vec()))
        } else {
            Ok(None)
        }
    }

    async fn authenticate(
        &self,
        send_request: &mut SendRequest<h3_quinn::OpenStreams, Bytes>,
    ) -> io::Result<()> {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("https://hysteria/auth");
        for (name, value) in self.auth_headers()? {
            builder = builder.header(name, value);
        }
        let request = builder.body(()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("hysteria2 auth request: {e}"),
            )
        })?;
        let mut stream = send_request.send_request(request).await.map_err(h3_err)?;
        stream.finish().await.map_err(h3_err)?;
        let response = stream.recv_response().await.map_err(h3_err)?;
        let status = response.status().as_u16();
        if status != HY_AUTH_OK {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("hysteria2 auth rejected: HTTP {status}"),
            ));
        }
        Ok(())
    }

    /// Build the HTTP/3 POST /auth headers (without sending). Used by unit tests.
    pub fn auth_headers(&self) -> io::Result<Vec<(String, String)>> {
        let auth = self
            .parts
            .secret_raw()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing auth"))?
            .to_string();
        let cc_rx = match &self.down {
            Some(spec) => bandwidth_bps(spec)?,
            None => 0,
        };
        let padding = random_alnum(256, 2048);
        Ok(vec![
            ("Hysteria-Auth".to_string(), auth),
            ("Hysteria-CC-RX".to_string(), cc_rx.to_string()),
            ("Hysteria-Padding".to_string(), padding),
        ])
    }
}

fn h3_err(e: impl fmt::Display) -> io::Error {
    io::Error::other(format!("hysteria2 HTTP/3: {e}"))
}

/// Round-trip text address for `TCPRequest` ("host:port", IPv6 bracketed).
fn target_address(target: &Target) -> String {
    match target {
        Target::Socket(addr) => addr.to_string(),
        Target::Domain(host, port) => {
            if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }
    }
}

fn tcp_request(target: &str) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    write_tcp_request(target, random_alnum(64, 512).as_bytes(), &mut out)?;
    Ok(out)
}

/// Write a Hysteria2 `TCPRequest` frame (PROTOCOL.md, FrameType 0x401).
fn write_tcp_request(address: &str, padding: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    let bytes = address.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ADDRESS_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "hysteria2 TCPRequest address length out of range",
        ));
    }
    if padding.len() > MAX_PADDING_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "hysteria2 TCPRequest padding too long",
        ));
    }
    encode_varint(FRAME_TYPE_TCP_REQUEST, out);
    encode_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
    encode_varint(padding.len() as u64, out);
    out.extend_from_slice(padding);
    Ok(())
}

async fn open_tcp_stream(
    conn: &Connection,
    target_addr: &str,
    request: &[u8],
) -> io::Result<(SendStream, RecvStream)> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::other(format!("hysteria2 open stream: {e}")))?;
    send.write_all(request)
        .await
        .map_err(|e| io::Error::other(format!("hysteria2 TCPRequest: {e}")))?;
    let mut status = [0u8; 1];
    read_exact_quic(&mut recv, &mut status).await?;
    let msg_len = read_varint_async(&mut recv).await?;
    if msg_len > MAX_MESSAGE_LENGTH as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hysteria2 TCPResponse message too long",
        ));
    }
    let mut msg = vec![0u8; msg_len as usize];
    read_exact_quic(&mut recv, &mut msg).await?;
    let pad_len = read_varint_async(&mut recv).await?;
    if pad_len > MAX_PADDING_LENGTH as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hysteria2 TCPResponse padding too long",
        ));
    }
    if pad_len > 0 {
        let mut padding = vec![0u8; pad_len as usize];
        read_exact_quic(&mut recv, &mut padding).await?;
    }
    if status[0] != 0 {
        let msg: String = String::from_utf8_lossy(&msg).chars().take(200).collect();
        return Err(io::Error::other(format!(
            "hysteria2 server refused {target_addr}: {msg}"
        )));
    }
    Ok((send, recv))
}

async fn read_exact_quic(recv: &mut RecvStream, buf: &mut [u8]) -> io::Result<()> {
    recv.read_exact(buf)
        .await
        .map_err(|e| io::Error::other(format!("hysteria2 read: {e}")))
}

async fn read_varint_async(recv: &mut RecvStream) -> io::Result<u64> {
    let mut first = [0u8; 1];
    read_exact_quic(recv, &mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut buf = [0u8; 8];
    buf[0] = first[0];
    if len > 1 {
        read_exact_quic(recv, &mut buf[1..len]).await?;
    }
    decode_varint(&buf[..len]).map(|(value, _)| value)
}

/// Encode a QUIC RFC 9000 variable-length integer.
pub fn encode_varint(value: u64, out: &mut Vec<u8>) {
    assert!(value <= MAX_VARINT, "QUIC varint exceeds 62 bits");
    if value < (1 << 6) {
        out.push(value as u8);
    } else if value < (1 << 14) {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < (1 << 30) {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

const MAX_VARINT: u64 = (1 << 62) - 1;

/// Decode a QUIC varint, returning (value, bytes consumed).
pub fn decode_varint(buf: &[u8]) -> io::Result<(u64, usize)> {
    let first = *buf
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "varint: empty buffer"))?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "varint: truncated",
        ));
    }
    let mut value = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        value = (value << 8) | b as u64;
    }
    Ok((value, len))
}

/// Parse Hysteria2 `mport` port union: comma-separated ports and `a-b` ranges,
/// `all`/`*` = all ports. Returns sorted, merged inclusive ranges.
fn parse_port_union(spec: &str) -> io::Result<Vec<(u16, u16)>> {
    let mut ranges = Vec::new();
    for raw in spec.split(',') {
        let item = raw.trim();
        if item.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("hysteria2 mport: empty item in {spec:?}"),
            ));
        }
        if item.eq_ignore_ascii_case("all") || item == "*" {
            ranges.push((1, 65535));
        } else if let Some((a, b)) = item.split_once('-') {
            let a = mport_port(a, spec)?;
            let b = mport_port(b, spec)?;
            ranges.push((a.min(b), a.max(b)));
        } else {
            let p = mport_port(item, spec)?;
            ranges.push((p, p));
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (a, b) in ranges {
        match merged.last_mut() {
            Some((_, last)) if a as u32 <= *last as u32 + 1 => *last = (*last).max(b),
            _ => merged.push((a, b)),
        }
    }
    Ok(merged)
}

fn mport_port(raw: &str, spec: &str) -> io::Result<u16> {
    let p = raw
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("hysteria2 mport: bad port in {spec:?}"),
            )
        })?;
    Ok(p)
}

fn sample_port(ranges: &[(u16, u16)], rng: &mut impl Rng) -> u16 {
    let total: u32 = ranges.iter().map(|(a, b)| *b as u32 - *a as u32 + 1).sum();
    let mut pick = rng.gen_range(0..total);
    for &(a, b) in ranges {
        let len = b as u32 - a as u32 + 1;
        if pick < len {
            return a + pick as u16;
        }
        pick -= len;
    }
    ranges[0].0
}

/// Parse a Hysteria2 bandwidth string into bytes/sec (same units as
/// `hysteria app/internal/utils/bpsconv.go`). A bare number is treated as Mbps
/// (share-link shorthand); the upstream client rejects it without a unit.
fn bandwidth_bps(spec: &str) -> io::Result<u64> {
    let s = spec.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("hysteria2 bandwidth: {spec:?}"),
        )
    };
    if num.is_empty() {
        return Err(bad());
    }
    let value: u64 = num.parse().map_err(|_| bad())?;
    match unit.trim().to_ascii_lowercase().as_str() {
        "b" | "bps" => Ok(value / 8),
        "k" | "kb" | "kbps" => mul_bw(value, 125, spec),
        "" | "m" | "mb" | "mbps" => mul_bw(value, 125_000, spec),
        "g" | "gb" | "gbps" => mul_bw(value, 125_000_000, spec),
        "t" | "tb" | "tbps" => mul_bw(value, 125_000_000_000, spec),
        _ => Err(bad()),
    }
}

fn mul_bw(value: u64, factor: u64, spec: &str) -> io::Result<u64> {
    value.checked_mul(factor).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("hysteria2 bandwidth too large: {spec:?}"),
        )
    })
}

fn random_alnum(min: usize, max: usize) -> String {
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(min..=max);
    (0..len)
        .map(|_| ALNUM[rng.gen_range(0..ALNUM.len())] as char)
        .collect()
}

/// BLAKE2b-256(PSK || salt), the Salamander per-packet XOR key.
fn salamander_key(psk: &[u8], salt: &[u8; 8]) -> [u8; 32] {
    let mut hasher = Blake2b256::new();
    hasher.update(psk);
    hasher.update(salt);
    hasher.finalize().into()
}

/// Write an obfuscated Salamander datagram: 8-byte salt + payload XOR key.
fn salamander_obfuscate_into(psk: &[u8], salt: [u8; 8], payload: &[u8], out: &mut Vec<u8>) {
    let key = salamander_key(psk, &salt);
    out.extend_from_slice(&salt);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 32]));
}

/// Deobfuscate a Salamander datagram into `out`; `None` if invalid/too small.
fn salamander_deobfuscate_into(psk: &[u8], packet: &[u8], out: &mut [u8]) -> Option<usize> {
    if packet.len() <= 8 || packet.len() - 8 > out.len() {
        return None;
    }
    let salt: [u8; 8] = packet[..8].try_into().ok()?;
    let key = salamander_key(psk, &salt);
    for (i, b) in packet[8..].iter().enumerate() {
        out[i] = b ^ key[i % 32];
    }
    Some(packet.len() - 8)
}

struct SalamanderUdpSocket {
    inner: tokio::net::UdpSocket,
    psk: Vec<u8>,
    scratch: Mutex<Vec<u8>>,
}

impl SalamanderUdpSocket {
    fn new(inner: tokio::net::UdpSocket, psk: Vec<u8>) -> Self {
        Self {
            inner,
            psk,
            scratch: Mutex::new(vec![0u8; 65535]),
        }
    }
}

impl fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpSocket")
            .field("local_addr", &self.inner.local_addr().ok())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct SalamanderPoller {
    sock: Arc<SalamanderUdpSocket>,
}

impl UdpPoller for SalamanderPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sock.inner.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SalamanderPoller { sock: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if transmit.segment_size.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "salamander obfs does not support UDP segmentation",
            ));
        }
        let mut salt = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut wire = Vec::with_capacity(8 + transmit.contents.len());
        salamander_obfuscate_into(&self.psk, salt, transmit.contents, &mut wire);
        let sent = self.inner.try_io(Interest::WRITABLE, || {
            self.inner.try_send_to(&wire, transmit.destination)
        })?;
        if sent != wire.len() {
            return Err(io::Error::other("salamander: short UDP send"));
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.inner.poll_recv_ready(cx))?;
            let mut scratch = self.scratch.lock().unwrap_or_else(|e| e.into_inner());
            let res = self.inner.try_io(Interest::READABLE, || {
                self.inner.try_recv_from(&mut scratch[..])
            });
            let (n, addr) = match res {
                Ok(v) => v,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            };
            if n <= 8 {
                // Invalid salamander packet: discard and keep reading.
                continue;
            }
            let Some(len) = salamander_deobfuscate_into(&self.psk, &scratch[..n], &mut bufs[0])
            else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "salamander: received datagram larger than QUIC buffer",
                )));
            };
            meta[0] = RecvMeta {
                addr,
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

/// Raw QUIC bidirectional stream kept alive by its connection/endpoint/h3 driver.
struct QuicStream {
    send: SendStream,
    recv: RecvStream,
    _conn: Connection,
    _endpoint: Endpoint,
    _send_request: SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for QuicStream {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn varint_rfc9000_known_answers() {
        let cases: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (37, &[0x25]),
            (63, &[0x3f]),
            (64, &[0x40, 0x40]),
            (15293, &[0x7b, 0xbd]),
            (16383, &[0x7f, 0xff]),
            (16384, &[0x80, 0x00, 0x40, 0x00]),
            (494878333, &[0x9d, 0x7f, 0x3e, 0x7d]),
            (
                151288809941952652,
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
            ),
            (MAX_VARINT, &[0xff; 8]),
        ];
        for (value, expected) in cases {
            let mut out = Vec::new();
            encode_varint(*value, &mut out);
            assert_eq!(&out[..], *expected, "encode {value}");
            let (decoded, used) = decode_varint(expected).unwrap();
            assert_eq!(decoded, *value, "decode {value}");
            assert_eq!(used, expected.len(), "consumed {value}");
        }
    }

    #[test]
    fn varint_decode_errors() {
        assert!(decode_varint(&[]).is_err());
        assert!(decode_varint(&[0x7b]).is_err());
        assert!(decode_varint(&[0x80, 0x00]).is_err());
        assert!(decode_varint(&[0xc0, 0, 0, 0]).is_err());
    }

    #[test]
    #[should_panic(expected = "62 bits")]
    fn varint_encode_overflow_panics() {
        encode_varint(1 << 62, &mut Vec::new());
    }

    #[test]
    fn tcp_request_known_answer() {
        let mut out = Vec::new();
        write_tcp_request("example.com:443", b"pad", &mut out).unwrap();
        let mut expected = vec![0x44, 0x01, 0x0f];
        expected.extend_from_slice(b"example.com:443");
        expected.extend_from_slice(&[0x03, b'p', b'a', b'd']);
        assert_eq!(out, expected);
        assert_eq!(FRAME_TYPE_TCP_REQUEST, 0x401);
    }

    #[test]
    fn target_address_known_answers() {
        assert_eq!(
            target_address(&Target::Domain("example.org".to_string(), 443)),
            "example.org:443"
        );
        assert_eq!(
            target_address(&Target::Socket("127.0.0.1:8080".parse().unwrap())),
            "127.0.0.1:8080"
        );
        assert_eq!(
            target_address(&Target::Socket("[::1]:443".parse().unwrap())),
            "[::1]:443"
        );
    }

    #[test]
    fn mport_parse_and_normalize() {
        assert_eq!(
            parse_port_union("20000-20005,443").unwrap(),
            vec![(443, 443), (20000, 20005)]
        );
        assert_eq!(
            parse_port_union("443,600-500,443-444").unwrap(),
            vec![(443, 444), (500, 600)]
        );
        assert_eq!(parse_port_union("all").unwrap(), vec![(1, 65535)]);
        assert_eq!(parse_port_union("*").unwrap(), vec![(1, 65535)]);
        assert_eq!(parse_port_union("5-3").unwrap(), vec![(3, 5)]);
        for bad in ["", "abc", "0", "70000", "100-", "1,,2"] {
            assert!(parse_port_union(bad).is_err(), "mport {bad:?}");
        }
    }

    #[test]
    fn mport_sample_in_range() {
        let ranges = parse_port_union("100-102,500").unwrap();
        let mut rng = rand::thread_rng();
        for _ in 0..200 {
            let p = sample_port(&ranges, &mut rng);
            assert!((100..=102).contains(&p) || p == 500, "sampled {p}");
        }
    }

    #[test]
    fn bandwidth_units() {
        assert_eq!(bandwidth_bps("100").unwrap(), 12_500_000);
        assert_eq!(bandwidth_bps("1m").unwrap(), 125_000);
        assert_eq!(bandwidth_bps("100 Mbps").unwrap(), 12_500_000);
        assert_eq!(bandwidth_bps("800 kbps").unwrap(), 100_000);
        assert_eq!(bandwidth_bps("8 bps").unwrap(), 1);
        assert_eq!(bandwidth_bps("1g").unwrap(), 125_000_000);
        assert_eq!(bandwidth_bps("0").unwrap(), 0);
        for bad in ["", "fast", "10 xbps", "-5m"] {
            assert!(bandwidth_bps(bad).is_err(), "bandwidth {bad:?}");
        }
    }

    #[test]
    fn salamander_known_answer() {
        let psk = b"testpass";
        let salt = [0u8, 1, 2, 3, 4, 5, 6, 7];
        let expected =
            hex::decode("79fd37b948ec25b86471f2f9cda50f64ce05bd602c3bc1b40d7cdf469c909627")
                .unwrap();
        assert_eq!(salamander_key(psk, &salt).as_slice(), expected.as_slice());

        let mut wire = Vec::new();
        salamander_obfuscate_into(psk, salt, b"hello", &mut wire);
        assert_eq!(&wire[..8], &salt);
        assert_eq!(wire.len(), 8 + 5);
        for (i, &b) in wire[8..].iter().enumerate() {
            assert_eq!(b, b"hello"[i] ^ expected[i % 32]);
        }
        let mut out = [0u8; 5];
        assert_eq!(salamander_deobfuscate_into(psk, &wire, &mut out), Some(5));
        assert_eq!(&out, b"hello");
        // Invalid packets (<= 8 bytes) are rejected.
        assert_eq!(salamander_deobfuscate_into(psk, &[1, 2, 3], &mut out), None);
        assert_eq!(salamander_deobfuscate_into(psk, &[0u8; 8], &mut out), None);
    }

    #[test]
    fn auth_headers_carry_down_and_padding() {
        let parts = crate::uri::parse("hy2://authpw@srv:443?down=1m").unwrap();
        let h2 = Hysteria2::new(parts).unwrap();
        let hdrs = h2.auth_headers().unwrap();
        let get = |name: &str| {
            hdrs.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("Hysteria-Auth"), Some("authpw"));
        assert_eq!(get("Hysteria-CC-RX"), Some("125000"));
        let pad = get("Hysteria-Padding").unwrap();
        assert!((256..=2048).contains(&pad.len()));
        assert!(pad.bytes().all(|b| b.is_ascii_alphanumeric()));

        let parts = crate::uri::parse("hy2://authpw@srv:443").unwrap();
        let h2 = Hysteria2::new(parts).unwrap();
        let hdrs = h2.auth_headers().unwrap();
        assert!(hdrs.iter().any(|(k, v)| k == "Hysteria-CC-RX" && v == "0"));
    }

    #[test]
    fn debug_masks_secrets() {
        let parts =
            crate::uri::parse("hy2://authpw@srv:443?obfs=salamander&obfs-password=salamanderpsk")
                .unwrap();
        let h2 = Hysteria2::new(parts).unwrap();
        let dbg = format!("{h2:?}");
        assert!(!dbg.contains("authpw"), "{dbg}");
        assert!(!dbg.contains("salamanderpsk"), "{dbg}");
    }

    #[test]
    fn salamander_without_password_rejected() {
        assert!(crate::uri::parse("hy2://a@s:443?obfs=salamander").is_err());
        let parts = crate::uri::parse("hy2://a@s:443?obfs=salamander&obfs-password=op").unwrap();
        Hysteria2::new(parts).unwrap();
    }

    #[test]
    fn unknown_obfs_rejected() {
        let parts = crate::uri::parse("hy2://a@s:443?obfs=tls").unwrap();
        assert!(Hysteria2::new(parts).is_err());
    }

    #[test]
    fn invalid_mport_and_bandwidth_rejected_in_new() {
        let parts = crate::uri::parse("hy2://a@s:443?mport=99999").unwrap();
        assert!(Hysteria2::new(parts).is_err());
        let parts = crate::uri::parse("hy2://a@s:443?down=fast").unwrap();
        assert!(Hysteria2::new(parts).is_err());
    }

    fn server_tls_config() -> quinn::ServerConfig {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key_der),
            )
            .unwrap();
        tls.alpn_protocols = vec![ALPN_H3.to_vec()];
        quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ))
    }

    fn mock_endpoint(obfs_password: Option<&str>) -> (Endpoint, SocketAddr) {
        let cfg = server_tls_config();
        let endpoint = match obfs_password {
            None => Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap(),
            Some(psk) => {
                let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                udp.set_nonblocking(true).unwrap();
                let tokio_udp = tokio::net::UdpSocket::from_std(udp).unwrap();
                let sock = Arc::new(SalamanderUdpSocket::new(tokio_udp, psk.as_bytes().to_vec()));
                Endpoint::new_with_abstract_socket(
                    EndpointConfig::default(),
                    Some(cfg),
                    sock,
                    quinn::default_runtime().unwrap(),
                )
                .unwrap()
            }
        };
        let addr = endpoint.local_addr().unwrap();
        (endpoint, addr)
    }

    async fn serve_mock(endpoint: Endpoint, auth_status: u16) {
        let incoming = endpoint.accept().await.expect("incoming connection");
        let conn = incoming.await.expect("QUIC handshake");
        let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
            h3::server::builder()
                .build(h3_quinn::Connection::new(conn.clone()))
                .await
                .expect("h3 server handshake");
        let resolver = h3_conn
            .accept()
            .await
            .expect("h3 accept")
            .expect("request resolver");
        let (req, mut stream) = resolver.resolve_request().await.expect("resolve request");
        assert_eq!(req.method(), Method::POST);
        assert_eq!(req.uri().path(), "/auth");
        let headers = req.headers();
        assert_eq!(
            headers.get("hysteria-auth").and_then(|v| v.to_str().ok()),
            Some("authpw")
        );
        let cc = headers
            .get("hysteria-cc-rx")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            cc.parse::<u64>().is_ok(),
            "Hysteria-CC-RX not numeric: {cc:?}"
        );
        let padding = headers
            .get("hysteria-padding")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(padding.len() >= 256, "padding too short: {}", padding.len());
        let response = http::Response::builder()
            .status(auth_status)
            .body(())
            .unwrap();
        stream
            .send_response(response)
            .await
            .expect("send auth response");
        stream.finish().await.expect("finish auth stream");
        if auth_status != HY_AUTH_OK {
            // Keep the connection open until the client gives up, so the error
            // response is not raced by a CONNECTION_CLOSE.
            let _ = conn.closed().await;
            return;
        }
        // Keep the HTTP/3 connection alive while using a raw QUIC stream.
        let _keep_h3 = h3_conn;
        let (mut send, mut recv) = conn.accept_bi().await.expect("raw QUIC stream");
        assert_eq!(
            read_varint_async(&mut recv).await.unwrap(),
            FRAME_TYPE_TCP_REQUEST
        );
        let addr_len = read_varint_async(&mut recv).await.unwrap() as usize;
        let mut addr = vec![0u8; addr_len];
        read_exact_quic(&mut recv, &mut addr).await.unwrap();
        assert_eq!(String::from_utf8(addr).unwrap(), "example.org:443");
        let pad_len = read_varint_async(&mut recv).await.unwrap() as usize;
        assert!(
            (64..=512).contains(&pad_len),
            "TCPRequest padding {pad_len}"
        );
        let mut pad = vec![0u8; pad_len];
        read_exact_quic(&mut recv, &mut pad).await.unwrap();
        assert!(pad.iter().all(|b| b.is_ascii_alphanumeric()));
        // TCPResponse: OK, empty message, 5-byte padding.
        send.write_all(&[0x00, 0x00, 0x05, b'p', b'p', b'p', b'p', b'p'])
            .await
            .unwrap();
        let mut buf = vec![0u8; 1024];
        loop {
            match recv.read(&mut buf).await {
                Ok(Some(n)) if n > 0 => send.write_all(&buf[..n]).await.unwrap(),
                _ => break,
            }
        }
        let _ = send.finish();
    }

    async fn connect_client(addr: SocketAddr, extra_query: &str) -> io::Result<Stream> {
        let uri = format!(
            "hy2://authpw@{}:{}?sni=localhost&allowInsecure=1{extra_query}",
            addr.ip(),
            addr.port()
        );
        let parts = crate::uri::parse(&uri).unwrap();
        let h2 = Hysteria2::new(parts).unwrap();
        h2.connect(Target::Domain("example.org".to_string(), 443))
            .await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_auth_tcp_echo() {
        let (endpoint, addr) = mock_endpoint(None);
        let server = tokio::spawn(serve_mock(endpoint, HY_AUTH_OK));
        let extra = format!("&mport={}&down=1m", addr.port());
        let mut stream = connect_client(addr, &extra).await.unwrap();
        stream.write_all(b"ping-hysteria2").await.unwrap();
        let mut reply = [0u8; 14];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping-hysteria2");
        drop(stream);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("mock server exited")
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_salamander_echo() {
        let psk = "salamanderpsk";
        let (endpoint, addr) = mock_endpoint(Some(psk));
        let server = tokio::spawn(serve_mock(endpoint, HY_AUTH_OK));
        let mut stream = connect_client(addr, &format!("&obfs=salamander&obfs-password={psk}"))
            .await
            .unwrap();
        stream.write_all(b"hello-salamander").await.unwrap();
        let mut reply = [0u8; 16];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hello-salamander");
        drop(stream);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("mock server exited")
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_rejected_403() {
        let (endpoint, addr) = mock_endpoint(None);
        let server = tokio::spawn(serve_mock(endpoint, 403));
        let err = match connect_client(addr, "").await {
            Ok(_) => panic!("expected auth rejection"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let msg = err.to_string();
        assert!(msg.contains("403"), "{msg}");
        assert!(!msg.contains("authpw"), "{msg}");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("mock server exited")
            .unwrap();
    }
}
