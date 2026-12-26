use super::{cancelled, trace_ip, AtomicBool, Service};
use crate::invalid;
use http_body_util::{BodyExt, Empty};
use hyper::{body::Bytes, client::conn::http1, header, Request, StatusCode};
use hyper_util::rt::TokioIo;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpSocket, time::timeout};
use tokio_rustls::{rustls, TlsConnector};

mod routes;
const ADDRESS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const MARK: u32 = 0x60000000;
const MAX_BODY: usize = 4096;

#[derive(Clone, Copy)]
struct Target<'a> {
    ip: Ipv4Addr,
    host: &'a str,
    path: &'a str,
    trace: bool,
}

fn service_status(status: StatusCode) -> bool {
    status.is_success() || status.is_redirection()
}

async fn http(
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    target: Target<'_>,
) -> io::Result<Option<IpAddr>> {
    let (mut send, conn) = http1::Builder::new()
        .max_buf_size(16 * 1024)
        .handshake(TokioIo::new(io))
        .await
        .map_err(io::Error::other)?;
    let request = Request::get(target.path)
        .header(header::HOST, target.host)
        .header(header::CONNECTION, "close")
        .header(header::USER_AGENT, "nfqws2-strategy/connection-test")
        .body(Empty::<Bytes>::new())
        .map_err(io::Error::other)?;
    let response = async {
        let mut response = send.send_request(request).await.map_err(io::Error::other)?;
        if !target.trace {
            if !service_status(response.status()) {
                return Err(invalid(&format!(
                    "HTTPS: статус {}",
                    response.status().as_u16()
                )));
            }
            return Ok(None);
        }
        if response.status() != StatusCode::OK {
            return Err(invalid(&format!(
                "HTTPS: статус {}",
                response.status().as_u16()
            )));
        }
        let mut body = Vec::new();
        while let Some(frame) = response.body_mut().frame().await {
            if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                if body.len() + data.len() > MAX_BODY {
                    return Err(invalid("слишком большой ответ HTTPS-проверки"));
                }
                body.extend_from_slice(&data);
            }
        }
        trace_ip(std::str::from_utf8(&body).map_err(io::Error::other)?).map(Some)
    };
    // Keep the request and its driver inside the cancellation scope.
    tokio::pin!(response, conn);
    tokio::select! {
        result = &mut response => result,
        _ = &mut conn => response.await,
    }
}

async fn sample(
    iface: &str,
    config: Arc<rustls::ClientConfig>,
    target: Target<'_>,
) -> io::Result<Option<IpAddr>> {
    let socket = TcpSocket::new_v4()?;
    let options = socket2::SockRef::from(&socket);
    options.bind_device(Some(iface.as_bytes()))?;
    options.set_mark(MARK)?;
    let stream = timeout(
        Duration::from_secs(3),
        socket.connect(SocketAddr::from((target.ip, 443))),
    )
    .await??;
    let server = rustls::pki_types::ServerName::try_from(target.host.to_owned())
        .map_err(io::Error::other)?;
    let tls = TlsConnector::from(config).connect(server, stream).await?;
    http(tls, target).await
}

fn usable_ipv4(ip: Ipv4Addr) -> io::Result<Ipv4Addr> {
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
    {
        return Err(invalid("сервис не имеет пригодного IPv4 адреса"));
    }
    Ok(ip)
}

async fn resolve_ipv4(
    iface: &str,
    host: &str,
    cancel: Option<&AtomicBool>,
) -> io::Result<Ipv4Addr> {
    let query = nfqws2_dns::build_query(host, 1, nfqws2_dns::transaction_id()?)?;
    let mut routes = routes::Lease::install(iface, ADDRESS)?;
    let result = async {
        let std_socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let options = socket2::SockRef::from(&std_socket);
        options.bind_device(Some(iface.as_bytes()))?;
        options.set_mark(MARK)?;
        std_socket.set_nonblocking(true)?;
        let socket = tokio::net::UdpSocket::from_std(std_socket)?;
        socket.connect(SocketAddr::from((ADDRESS, 53))).await?;
        let exchange = async {
            if socket.send(&query).await? != query.len() {
                return Err(io::Error::other("DNS-запрос отправлен не полностью"));
            }
            let mut reply = [0u8; 4096];
            let n = socket.recv(&mut reply).await?;
            nfqws2_dns::validate_answer(&query, &reply[..n])?;
            usable_ipv4(nfqws2_dns::first_ipv4(&reply[..n])?)
        };
        tokio::select! {
            biased;
            result = wait_for_cancel(cancel) => { result?; unreachable!() }
            result = timeout(Duration::from_secs(3), exchange) => result?,
        }
    }
    .await;
    match (result, routes.release()) {
        (Ok(ip), Ok(())) => Ok(ip),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(io::Error::other(format!(
            "{error}. Снятие маршрутов DNS-проверки: {cleanup}"
        ))),
    }
}

async fn wait_for_cancel(cancel: Option<&AtomicBool>) -> io::Result<()> {
    let Some(cancel) = cancel else {
        return std::future::pending().await;
    };
    loop {
        cancelled(cancel)?;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn probe(
    iface: &str,
    host: &'static str,
    path: &'static str,
    trace: bool,
    cancel: Option<&AtomicBool>,
) -> io::Result<Option<IpAddr>> {
    if let Some(cancel) = cancel {
        cancelled(cancel)?;
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_root_certificates(nfqws2_tls_roots::load()?)
    .with_no_client_auth();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let ip = if trace {
        ADDRESS
    } else {
        runtime.block_on(resolve_ipv4(iface, host, cancel))?
    };
    let target = Target {
        ip,
        host,
        path,
        trace,
    };
    let mut routes = routes::Lease::install(iface, ip)?;
    let result = runtime.block_on(async {
        tokio::select! {
            biased;
            result = wait_for_cancel(cancel) => { result?; Ok(None) }
            result = timeout(Duration::from_secs(6), sample(iface, Arc::new(config), target)) => result?,
        }
    });
    match (result, routes.release()) {
        (Ok(ip), Ok(())) => Ok(ip),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(io::Error::other(format!(
            "{error}. Снятие маршрутов проверки: {cleanup}"
        ))),
    }
}

pub(super) fn run(iface: &str, cancel: Option<&AtomicBool>) -> io::Result<IpAddr> {
    probe(iface, "1.1.1.1", "/cdn-cgi/trace", true, cancel)?
        .ok_or_else(|| invalid("HTTPS-проверка не вернула внешний IP"))
}

pub(super) fn service(
    iface: &str,
    service: &Service,
    cancel: Option<&AtomicBool>,
) -> io::Result<()> {
    probe(iface, service.host, service.path, false, cancel).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_probe_accepts_only_reachable_http_statuses() {
        for code in [200, 204, 301, 302] {
            assert!(service_status(StatusCode::from_u16(code).unwrap()));
        }
        for code in [400, 403, 404, 429, 500, 503] {
            assert!(!service_status(StatusCode::from_u16(code).unwrap()));
        }
    }

    #[test]
    fn dns_probe_rejects_unusable_and_malformed_answers() {
        for ip in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(169, 254, 1, 1),
        ] {
            assert!(usable_ipv4(ip).is_err());
        }
        let query = nfqws2_dns::build_query("example.com", 1, 0x1234).unwrap();
        assert!(nfqws2_dns::validate_answer(&query, &[0; 12]).is_err());
    }
}
