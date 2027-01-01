//! Outbound protocol modules: VLESS (TLS/REALITY), Trojan, Shadowsocks AEAD,
//! Hysteria2. Common trait: `connect(&self, target) -> io::Result<Stream>`.

use std::fmt;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::pin::Pin;

pub use hysteria2::Hysteria2;
pub use shadowsocks::Shadowsocks;
pub use trojan::Trojan;
pub use vless::Vless;

/// Outbound stream: a connected, protocol-ready bidirectional byte stream.
pub type Stream = Box<dyn AsyncReadWrite + Send + Sync + 'static>;

/// Destination requested by an inbound client. Domains are forwarded to the
/// proxy server unresolved so DNS happens at the remote end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Domain(String, u16),
    Socket(SocketAddr),
}

impl Target {
    pub fn port(&self) -> u16 {
        match self {
            Target::Domain(_, p) => *p,
            Target::Socket(a) => a.port(),
        }
    }
    /// Host string plus port for text-based protocols (Trojan, Hysteria2, SS).
    pub fn host_port(&self) -> (String, u16) {
        match self {
            Target::Domain(h, p) => (h.clone(), *p),
            Target::Socket(a) => (a.ip().to_string(), a.port()),
        }
    }
    pub fn to_socket(&self) -> io::Result<SocketAddr> {
        match self {
            Target::Socket(a) => Ok(*a),
            Target::Domain(h, p) => addr_to_socket(h, *p),
        }
    }
}

/// Dial the configured proxy server and open a stream to `target`.
pub trait Dial: fmt::Debug + Send + Sync {
    fn connect(
        &self,
        target: Target,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<Stream>> + Send>>;
}

pub trait AsyncReadWrite:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static
{
}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static> AsyncReadWrite
    for T
{
}

/// Resolve host:port to a SocketAddr (IP literal or system DNS via ToSocketAddrs).
pub fn addr_to_socket(host: &str, port: u16) -> io::Result<SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("lookup {host}:{port}: {e}")))?;
    addrs
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no address for {host}")))
}

mod hysteria2;
pub mod reality;
mod shadowsocks;
mod trojan;
mod vless;
