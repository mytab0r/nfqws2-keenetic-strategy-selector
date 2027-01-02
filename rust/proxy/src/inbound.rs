//! Inbound: SOCKS5 (no-auth, CONNECT TCP) on loopback, HTTP CONNECT on
//! loopback, TPROXY (TCP, 0.0.0.0:7893) with IP_TRANSPARENT + getsockname
//! IP_ORIGDSTADDR for the original destination.

use crate::config::Config;
use crate::protocols::{Dial, Hysteria2, Shadowsocks, Stream, Target, Trojan, Vless};
use crate::state::State;
use crate::uri::UriParts;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock};

#[allow(dead_code)]
const BUF_LIMIT: usize = 16 * 1024;
/// Outbound factory: given parsed URI parts, produce a Dial for the target.
#[derive(Debug, Clone)]
pub enum OutboundKind {
    Vless(Vless),
    Trojan(Trojan),
    Shadowsocks(Shadowsocks),
    Hysteria2(Hysteria2),
}

impl OutboundKind {
    pub fn from_parts(parts: UriParts) -> io::Result<Self> {
        Ok(match parts.protocol {
            crate::uri::Protocol::Vless => OutboundKind::Vless(Vless::new(parts)?),
            crate::uri::Protocol::Trojan => OutboundKind::Trojan(Trojan::new(parts)?),
            crate::uri::Protocol::Shadowsocks => {
                OutboundKind::Shadowsocks(Shadowsocks::new(parts)?)
            }
            crate::uri::Protocol::Hysteria2 => OutboundKind::Hysteria2(Hysteria2::new(parts)?),
        })
    }

    pub fn dial(&self) -> Box<dyn Dial + Send + Sync> {
        match self {
            OutboundKind::Vless(v) => Box::new(v.clone()),
            OutboundKind::Trojan(t) => Box::new(t.clone()),
            OutboundKind::Shadowsocks(s) => Box::new(s.clone()),
            OutboundKind::Hysteria2(h) => Box::new(h.clone()),
        }
    }
}

// Implement Dial for each cloned outbound (connect(addr)->Stream).
macro_rules! impl_dial_clone {
    ($ty:ty) => {
        impl Dial for $ty {
            fn connect(
                &self,
                target: Target,
            ) -> Pin<Box<dyn std::future::Future<Output = io::Result<Stream>> + Send>> {
                let me = self.clone();
                Box::pin(async move { me.connect(target).await })
            }
        }
    };
}

impl_dial_clone!(Vless);
impl_dial_clone!(Trojan);
impl_dial_clone!(Shadowsocks);
impl_dial_clone!(Hysteria2);

/// Run all inbound listeners from config. `config` is shared and re-read on
/// SIGHUP so new connections use the new active connection. `state` is shared
/// mutable state.
pub async fn run(config: Arc<RwLock<Config>>, state: Arc<Mutex<State>>) -> io::Result<()> {
    let cfg = config.read().await;
    let socks5 =
        cfg.inbound.socks5.parse::<SocketAddr>().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("socks5 addr: {e}"))
        })?;
    let http = cfg
        .inbound
        .http
        .parse::<SocketAddr>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("http addr: {e}")))?;
    let tproxy =
        cfg.inbound.tproxy.parse::<SocketAddr>().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("tproxy addr: {e}"))
        })?;
    drop(cfg);

    let socks5_listener = TcpListener::bind(socks5).await?;
    let http_listener = TcpListener::bind(http).await?;
    let tproxy_listener = bind_tproxy(tproxy)?;

    let s1 = state.clone();
    let s2 = state.clone();
    let s3 = state.clone();

    tokio::try_join!(
        accept_loop(socks5_listener, config.clone(), s1, "socks5"),
        accept_loop(http_listener, config.clone(), s2, "http"),
        accept_loop(tproxy_listener, config.clone(), s3, "tproxy"),
    )?;
    Ok(())
}

async fn accept_loop(
    listener: TcpListener,
    config: Arc<RwLock<Config>>,
    state: Arc<Mutex<State>>,
    kind: &'static str,
) -> io::Result<()> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                log_error(&state, format!("accept {kind}: {e}")).await;
                continue;
            }
        };
        let cfg = config.clone();
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, peer, cfg, st.clone(), kind).await {
                log_error(&st, format!("{kind} {peer}: {e}")).await;
            }
        });
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    _peer: SocketAddr,
    config: Arc<RwLock<Config>>,
    _state: Arc<Mutex<State>>,
    kind: &'static str,
) -> io::Result<()> {
    let cfg = config.read().await;
    let active_id = match &cfg.active {
        Some(id) => id.clone(),
        None => return Err(io::Error::other("no active connection")),
    };
    let outbound = cfg
        .connections
        .iter()
        .find(|c| c.id == active_id && c.enabled)
        .and_then(|c| OutboundKind::from_parts(crate::uri::parse(&c.uri).ok()?).ok())
        .map(|o| o.dial())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "active outbound not found"))?;
    drop(cfg);

    // Determine target: for TPROXY use getsockname ORIGDST; for
    // SOCKS5/HTTP read the CONNECT request. Success reply is sent only after
    // the upstream connection and protocol handshake have succeeded.
    let (target, reply) = match kind {
        "tproxy" => (Target::Socket(original_destination(&stream)?), Reply::None),
        "socks5" => read_socks5_target(&mut stream).await?,
        "http" => read_http_connect_target(&mut stream).await?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown inbound kind",
            ))
        }
    };

    let mut remote = match outbound.connect(target).await {
        Ok(r) => r,
        Err(e) => {
            let _ = send_reply_error(&mut stream, reply).await;
            return Err(e);
        }
    };
    send_reply(&mut stream, reply).await?;
    tokio::io::copy_bidirectional(&mut stream, &mut remote)
        .await
        .ok();
    Ok(())
}

#[derive(Clone, Copy)]
enum Reply {
    None,
    Socks5,
    Http,
}

async fn send_reply(stream: &mut TcpStream, reply: Reply) -> io::Result<()> {
    match reply {
        Reply::None => Ok(()),
        Reply::Socks5 => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
        }
        Reply::Http => {
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
        }
    }
}

async fn send_reply_error(stream: &mut TcpStream, reply: Reply) -> io::Result<()> {
    match reply {
        Reply::None => Ok(()),
        Reply::Socks5 => {
            stream
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
        }
        Reply::Http => stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await,
    }
}

async fn read_socks5_target(stream: &mut TcpStream) -> io::Result<(Target, Reply)> {
    // Greeting: ver(1) nmethods(1) methods(n). We support no-auth (0x00).
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad socks5 version",
        ));
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no no-auth method",
        ));
    }
    stream.write_all(&[0x05, 0x00]).await?;

    // CONNECT request: ver cmd rsv atyp addr port
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not socks5 CONNECT",
        ));
    }
    let atyp = req[3];
    let target = read_socks5_addr(stream, atyp).await?;
    Ok((target, Reply::Socks5))
}

async fn read_socks5_addr(stream: &mut TcpStream, atyp: u8) -> io::Result<Target> {
    match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            let addr = SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip)),
                u16::from_be_bytes(port),
            );
            Ok(Target::Socket(addr))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut host = vec![0u8; len[0] as usize];
            stream.read_exact(&mut host).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            Ok(Target::Domain(
                String::from_utf8_lossy(&host).to_string(),
                u16::from_be_bytes(port),
            ))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            let addr = SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip)),
                u16::from_be_bytes(port),
            );
            Ok(Target::Socket(addr))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad atyp {other}"),
        )),
    }
}

async fn read_http_connect_target(stream: &mut TcpStream) -> io::Result<(Target, Reply)> {
    // Read until \r\n\r\n
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1];
    loop {
        stream.read_exact(&mut tmp).await?;
        buf.push(tmp[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        if buf.len() > 8 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "http header too large",
            ));
        }
    }
    let header = String::from_utf8_lossy(&buf);
    let first_line = header.lines().next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 || parts[0] != "CONNECT" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not HTTP CONNECT",
        ));
    }
    let hostport = parts[1];
    let (host, port) = hostport
        .rsplit_once(':')
        .and_then(|(h, p)| {
            p.parse::<u16>().ok().map(|p| {
                (
                    h.trim_start_matches('[').trim_end_matches(']').to_string(),
                    p,
                )
            })
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad connect target"))?;
    let target = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => Target::Socket(SocketAddr::new(ip, port)),
        Err(_) => Target::Domain(host, port),
    };
    Ok((target, Reply::Http))
}

/// TPROXY: bind 0.0.0.0:7893 with IP_TRANSPARENT + SO_REUSEADDR. Original
/// destination via getsockname IP_ORIGDSTADDR/IPV6_ORIGDSTADDR.
fn bind_tproxy(addr: SocketAddr) -> io::Result<TcpListener> {
    use socket2::{Domain, Socket, Type};
    use std::os::unix::io::AsRawFd;

    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, None)?;
    socket.set_reuse_address(true)?;
    // IP_TRANSPARENT (IPv4) / IPV6_TRANSPARENT (IPv6); bind fails loudly if
    // the option is unavailable (needs CAP_NET_ADMIN/root).
    match addr {
        SocketAddr::V4(_) => unsafe {
            let rc = libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_TRANSPARENT,
                &1i32 as *const _ as *const libc::c_void,
                std::mem::size_of::<i32>() as u32,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        },
        SocketAddr::V6(_) => unsafe {
            let rc = libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_TRANSPARENT,
                &1i32 as *const _ as *const libc::c_void,
                std::mem::size_of::<i32>() as u32,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        },
    }
    let sockaddr = socket2::SockAddr::from(addr);
    socket.bind(&sockaddr)?;
    socket.listen(128)?;
    TcpListener::from_std(socket.into())
}

/// Read original destination from a TPROXY-accepted stream via getsockname
/// IP_ORIGDSTADDR (IPv4) / IPV6_ORIGDSTADDR (IPv6).
fn original_destination(stream: &TcpStream) -> io::Result<SocketAddr> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    // IP_ORIGDSTADDR (IPv4) / IPV6_ORIGDSTADDR
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len: libc::socklen_t = std::mem::size_of::<libc::sockaddr_storage>() as u32;
    let rc =
        unsafe { libc::getsockname(fd, &mut storage as *mut _ as *mut libc::sockaddr, &mut len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    match storage.ss_family as i32 {
        libc::AF_INET => {
            let sa: libc::sockaddr_in = unsafe { std::ptr::read(&storage as *const _ as *const _) };
            let port = u16::from_be(sa.sin_port);
            let ip = std::net::Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
            Ok(SocketAddr::new(std::net::IpAddr::V4(ip), port))
        }
        libc::AF_INET6 => {
            let sa: libc::sockaddr_in6 =
                unsafe { std::ptr::read(&storage as *const _ as *const _) };
            let port = u16::from_be(sa.sin6_port);
            let ip = std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr);
            Ok(SocketAddr::new(std::net::IpAddr::V6(ip), port))
        }
        _ => Err(io::Error::other("unknown sa family")),
    }
}

async fn log_error(state: &Arc<Mutex<State>>, msg: String) {
    let mut s = state.lock().await;
    s.last_error = Some(msg);
    // updated_at would be set here; kept minimal for now.
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn socks5_domain_target_is_forwarded_unresolved() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // Client greeting -> server method reply.
            s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut m = [0u8; 2];
            s.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x00]);
            // CONNECT to domain example.org:443.
            let req = [
                0x05, 0x01, 0x00, 0x03, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'o',
                b'r', b'g', 0x01, 0xbb,
            ];
            s.write_all(&req).await.unwrap();
        });
        let mut inbound = TcpStream::connect(addr).await.unwrap();
        let (target, _) = read_socks5_target(&mut inbound).await.unwrap();
        assert_eq!(target, Target::Domain("example.org".into(), 443));
        server.abort();
    }

    #[tokio::test]
    async fn original_destination_matches_listener_addr() {
        // Without IP_TRANSPARENT/TPROXY getsockname reports the socket's local
        // bound address, i.e. the listener addr — a valid round-trip check.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let got = original_destination(&stream).unwrap();
        assert_eq!(got.ip(), addr.ip());
        assert_eq!(got.port(), addr.port());
        drop(client);
    }

    #[tokio::test]
    async fn original_destination_ipv6_if_loopback() {
        if TcpListener::bind("[::1]:0").await.is_err() {
            return; // IPv6 loopback unavailable in this environment.
        }
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let got = original_destination(&stream).unwrap();
        assert_eq!(got.ip(), addr.ip());
        assert_eq!(got.port(), addr.port());
        drop(client);
    }
}
