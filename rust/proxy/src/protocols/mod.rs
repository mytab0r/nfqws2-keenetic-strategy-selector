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

/// Dial a target host:port and perform the protocol handshake.
pub trait Dial: fmt::Debug + Send + Sync {
    fn connect(
        &self,
        addr: SocketAddr,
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
mod shadowsocks;
mod trojan;
mod vless;
