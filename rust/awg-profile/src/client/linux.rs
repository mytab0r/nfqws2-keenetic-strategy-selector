use super::{
    conf, invalid, nested, resolve_endpoint, supervisor, uapi_message, ActiveReplacementPeer,
    Managed, NativeRemovalSeal, NestedOuter, Runtime, Spec, Tunnel,
};
use crate::runtime::{request, select_engine_ordered, EngineChoice};
use n2s_awg_engine::iface_check::check_interface;
use nfqws2_router_command::{reported_failure, Runner, System};
use nfqws2_store::Store;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::{
    collections::{HashMap, HashSet},
    fs, io,
    net::{IpAddr, SocketAddr},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

/// Type alias for the complex pinned route type to reduce clippy::type_complexity
type PinnedRoute = Arc<Mutex<Option<(IpAddr, Option<IpAddr>, String, bool)>>>;

fn call(program: &str, args: &[&str]) -> io::Result<String> {
    System.run(program, args, Instant::now() + Duration::from_secs(4))
}
struct FreeWhenMissing<'a>(&'a dyn Runner);
impl Runner for FreeWhenMissing<'_> {
    fn run(&self, program: &str, args: &[&str], deadline: Instant) -> io::Result<String> {
        match self.0.run(program, args, deadline) {
            Err(e) if reported_failure(&e) => Err(io::ErrorKind::NotFound.into()),
            other => other,
        }
    }
}

fn direct_socket_mark(ip: IpAddr, wan: &[String]) -> io::Result<Option<u32>> {
    let tool = if Path::new("/opt/libexec/ip-full").is_file() {
        "/opt/libexec/ip-full"
    } else {
        "ip"
    };
    let (tables, xt) = if ip.is_ipv4() {
        ("/proc/net/ip_tables_names", "iptables")
    } else {
        ("/proc/net/ip6_tables_names", "ip6tables")
    };
    let grouped = match fs::read_to_string(tables) {
        Ok(names) if names.lines().any(|t| t == "mangle") => super::transport::grouped_output(
            &call(xt, &["-w", "-t", "mangle", "-S", "OUTPUT"])?,
            ip.is_ipv4(),
        )?,
        Ok(_) => false,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    super::transport::direct_socket_mark(ip, wan, tool, grouped, call)
}

pub(super) fn verify_direct_wan(
    runtime: &Runtime,
    endpoint: SocketAddr,
    wan: &[String],
) -> io::Result<()> {
    let mark = direct_socket_mark(endpoint.ip(), wan)?.unwrap_or(0);
    if !runtime.verifies_live_wan_path(endpoint, mark, wan, true) {
        return Err(invalid(
            "не подтверждён прямой маршрут WAN для зависимого AWG",
        ));
    }
    verify_transport_path(endpoint)
}

fn check_path(endpoint: SocketAddr, addresses: &[String], target_iface: &str) -> io::Result<()> {
    let addr_out = call("ip", &["-o", "addr", "show"])?;
    let link_out = call("ip", &["-o", "link", "show"])?;
    let route_out = call("ip", &["-o", "route", "show"])?;
    let route6_out = call("ip", &["-o", "-6", "route", "show"])?;
    check_path_parsed(
        endpoint,
        addresses,
        target_iface,
        &addr_out,
        &link_out,
        &route_out,
        &route6_out,
    )?;
    verify_transport_path(endpoint)
}

fn check_path_parsed(
    endpoint: SocketAddr,
    addresses: &[String],
    target_iface: &str,
    addr_out: &str,
    link_out: &str,
    route_out: &str,
    route6_out: &str,
) -> io::Result<()> {
    let ip = endpoint.ip();
    let mut links = HashMap::new();
    for line in link_out.lines() {
        let mut tokens = line.split_ascii_whitespace();
        let (Some(_), Some(dev)) = (tokens.next(), tokens.next()) else {
            continue;
        };
        let up = tokens
            .find(|t| t.starts_with('<') && t.ends_with('>'))
            .is_some_and(|flags| {
                flags[1..flags.len() - 1]
                    .split(',')
                    .any(|flag| flag == "UP")
            });
        links.insert(dev.trim_end_matches(':'), up);
    }
    let routed: HashSet<&str> = route_out
        .lines()
        .chain(route6_out.lines())
        .flat_map(|line| {
            let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
            tokens
                .windows(2)
                .filter(|pair| pair[0] == "dev")
                .map(|pair| pair[1])
                .collect::<Vec<_>>()
        })
        .collect();
    let assigned: Vec<(&str, IpAddr)> = addr_out
        .lines()
        .filter_map(|line| {
            let mut tokens = line.split_ascii_whitespace();
            tokens.next()?;
            let dev = tokens.next()?.trim_end_matches(':');
            let dev = dev.split('@').next()?;
            let mut rest = line
                .split_ascii_whitespace()
                .skip_while(|t| *t != "inet" && *t != "inet6");
            rest.next()?;
            let host = rest.next()?.split('/').next()?.parse::<IpAddr>().ok()?;
            Some((dev, host))
        })
        .collect();
    for addr in addresses {
        let host = addr
            .split('/')
            .next()
            .unwrap()
            .parse::<IpAddr>()
            .map_err(|_| invalid("неверный адрес туннеля"))?;
        if host == ip || host.is_loopback() || host.is_multicast() || host.is_unspecified() {
            return Err(invalid("адрес туннеля уже занят или зарезервирован"));
        }
        // An address on a down interface with no routes is left over from a
        // stopped firmware tunnel, not a live conflict.
        let busy = assigned.iter().any(|(dev, host_on_dev)| {
            *host_on_dev == host
                && *dev != target_iface
                && match links.get(dev) {
                    Some(up) => *up || routed.contains(dev),
                    None => true,
                }
        });
        if busy {
            return Err(invalid("адрес туннеля уже занят или зарезервирован"));
        }
    }
    Ok(())
}

fn verify_transport_path(endpoint: SocketAddr) -> io::Result<()> {
    // Read the installed transport exclusions before handing UDP to the engine.
    let names = if endpoint.is_ipv4() {
        "/proc/net/ip_tables_names"
    } else {
        "/proc/net/ip6_tables_names"
    };
    let nft = Path::new("/sys/module/nf_tables").try_exists()?;
    super::transport::verify(endpoint, fs::read_to_string(names), nft, call)
}
mod launcher;
mod nested_transport;
mod receipt;
pub use launcher::run_launcher;
use nested_transport::NestedTransport;
pub(super) use nested_transport::{
    check_ip_names, check_names as check_nested_names, ip as nested_ip, lock_table,
};

pub(super) fn preflight_nested_mtu(
    runtime: &Runtime,
    spec: &Spec,
    endpoint: SocketAddr,
    shared_wan: Option<&[String]>,
) -> io::Result<()> {
    if runtime.root != Path::new("/") {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let outer = spec
        .outer
        .as_ref()
        .ok_or_else(|| invalid("нет выбранного внешнего туннеля"))?;
    let cfg = conf::parse(&spec.conf, 0)?;
    let peer = NestedTransport::preflight_mtu(outer, endpoint.ip(), &cfg)?;
    if let Some(wan) = shared_wan {
        nested::verify_shared_outer_wan(endpoint, peer, |udp, mark| {
            runtime.verifies_live_wan(udp, mark, wan)
        })?;
    }
    Ok(())
}
struct Owner {
    root: PathBuf,
    warp_endpoint: Option<String>,
    socket: PathBuf,
    tx_packets: PathBuf,
    pid: u32,
    peer_hex: String,
    interval: String,
    proof: Option<receipt::Receipt>,
    resumed: bool,
    temporary: Option<launcher::Launch>,
    marker: Option<fs::File>,
    nested: Option<NestedTransport>,
    /// Currently pinned endpoint route (gw, dev) for cleanup on stop/endpoint change.
    pinned_route: PinnedRoute,
}
fn read_hex_flags(path: &Path) -> io::Result<u32> {
    fs::read_to_string(path)?
        .trim()
        .strip_prefix("0x")
        .and_then(|flags| u32::from_str_radix(flags, 16).ok())
        .ok_or_else(|| invalid("не подтверждены параметры интерфейса полного туннеля AWG"))
}

fn require_active_iface(root: &Path, iface: &str) -> io::Result<()> {
    let device = root.join("sys/class/net").join(iface);
    let flags = read_hex_flags(&device.join("flags"))?;
    if flags & libc::IFF_UP as u32 == 0 {
        return Err(invalid(
            "не подтверждён активный интерфейс полного туннеля AWG",
        ));
    }
    Ok(())
}

impl Owner {
    fn native_peer_sample(
        &self,
        spec: &Spec,
        config: &serde_json::Value,
        provisional: bool,
        expected_outer: Option<&NestedOuter>,
        require_handshake: bool,
    ) -> io::Result<(ActiveReplacementPeer, Option<nested::OuterPeer>, u64)> {
        let changed = || invalid("не подтверждён владелец работающего AWG");
        let r = self.proof.as_ref().ok_or_else(changed)?;
        if self.root != Path::new("/")
            || self.temporary.is_some() != provisional
            || self.nested.is_some() != expected_outer.is_some()
            || self.nested.as_ref().map(NestedTransport::snapshot) != r.nested
            || !r.matches_spec(spec)
            || receipt::read(&self.socket)?.as_ref() != Some(r)
        {
            return Err(changed());
        }
        r.owner(&self.root, &self.socket)?;
        let bytes = request(
            &self.socket,
            b"get=1\n\n",
            Duration::from_millis(700),
            Some(r.pid),
        )?;
        if !r.matches_keys(&bytes) {
            return Err(changed());
        }
        let mut mark = None;
        let mut last_handshake = 0;
        let (endpoint, allowed) = crate::runtime::routing_peer_sample(
            &bytes,
            config,
            crate::now(),
            require_handshake,
            |s| {
                mark = s["socket_mark"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok());
                last_handshake = s["last_handshake"].as_u64().unwrap_or_default();
            },
        )?;
        // Userspace engine omits fwmark for an unmarked socket.
        // A nested owner must still report its exact nonzero mark.
        let socket_mark = match (mark, expected_outer) {
            (Some(mark), _) => mark,
            (None, None) => 0,
            (None, Some(_)) => return Err(changed()),
        };
        let (mtu, outer) = match (&self.nested, expected_outer) {
            (Some(nested), Some(outer)) if !provisional => {
                let cfg = conf::parse(&spec.conf, 0)?;
                let (mtu, observed) =
                    nested.verified_mtu(outer, endpoint.ip(), socket_mark, &cfg)?;
                (mtu, Some(observed))
            }
            (None, None) if matches!(socket_mark, 0 | crate::DIRECT_SOCKET_MARK) => {
                let mtu = fs::read_to_string(
                    self.root
                        .join("sys/class/net")
                        .join(&spec.iface)
                        .join("mtu"),
                )?
                .trim()
                .parse::<u16>()
                .map_err(|_| changed())?;
                (mtu, None)
            }
            _ => return Err(changed()),
        };
        r.owner(&self.root, &self.socket)?;
        if receipt::read(&self.socket)?.as_ref() != Some(r) {
            return Err(changed());
        }
        Ok((
            ActiveReplacementPeer {
                owner: r.removal_seal()?,
                fingerprint: Sha256::digest(spec.conf.as_bytes()).into(),
                endpoint: SocketAddr::new(endpoint.ip().to_canonical(), endpoint.port()),
                socket_mark,
                mtu,
                allowed,
                underlay: None,
                nested_only: false,
            },
            outer,
            last_handshake,
        ))
    }

    fn require_live_tun(&self, spec: &Spec) -> io::Result<()> {
        let device = self.root.join("sys/class/net").join(&spec.iface);
        let flags = read_hex_flags(&device.join("flags"))?;
        let tun = read_hex_flags(&device.join("tun_flags"))?;
        if flags & libc::IFF_UP as u32 == 0 || tun & 3 != libc::IFF_TUN as u32 {
            return Err(invalid("не подтверждён активный TUN-интерфейс AWG"));
        }
        Ok(())
    }
}

impl Tunnel for Owner {
    fn resumed(&self) -> bool {
        self.resumed
    }
    fn warp_endpoint(&self) -> Option<String> {
        self.warp_endpoint.clone()
    }
    fn rotate_warp_endpoint(
        &mut self,
        db: &Store,
        doc: &serde_json::Value,
        spec: &Spec,
    ) -> io::Result<Option<String>> {
        rotate_warp_endpoint_live(self, db, doc, spec)
    }
    fn detach(&mut self) -> io::Result<()> {
        if self.temporary.is_some() {
            return self.stop();
        }
        // The guardian has already transferred the engine to init. On an
        // ambiguous identity leave both the process and its recovery record.
        let result = self.proof.as_ref().map_or(Ok(()), |r| {
            if receipt::read(&self.socket)?.as_ref() != Some(r) {
                return Err(invalid("заменена запись владения клиентом"));
            }
            r.verify(&self.root, &self.socket)
        });
        self.proof = None;
        self.nested.take();
        self.marker.take();
        result
    }
    fn matches_response(&self, bytes: &[u8]) -> bool {
        self.proof
            .as_ref()
            .is_some_and(|r| r.matches_keys(bytes) && r.owner(&self.root, &self.socket).is_ok())
    }
    fn alive(&mut self) -> bool {
        self.proof
            .as_ref()
            .is_some_and(|r| r.owner(&self.root, &self.socket).is_ok())
    }
    fn stop(&mut self) -> io::Result<()> {
        let Some(r) = &self.proof else {
            return Ok(());
        };
        match (&self.nested, &r.nested) {
            (Some(nested), Some(saved)) if self.root == Path::new("/") => {
                nested.verify_retirement(saved)?;
            }
            (None, None) => (),
            _ => return Err(invalid("запись владельца вложенного AWG изменилась")),
        }
        if let Some(launch) = &self.temporary {
            if launch.pid() != r.pid || receipt::read(&self.socket)?.as_ref() != Some(r) {
                return Err(invalid("запись временного владельца AWG изменилась"));
            }
            // The guardian still owns this child. Closing its private control
            // socket also waits for it to reap the engine.
            drop(self.temporary.take());
        }
        // Clean up pinned endpoint route on stop
        if let Ok(Some((ip, gw, dev, added))) = self.pinned_route.lock().map(|mut g| g.take()) {
            if added {
                let _ = del_endpoint_route(ip, gw, &dev);
            }
        }
        terminate_receipt(&self.root, &self.socket, r)?;
        if let Some(n) = &self.nested {
            n.release()?;
        }
        r.remove_stale_socket(&self.socket)?;
        r.remove(&self.socket)?;
        self.nested.take();
        self.proof = None;
        self.marker.take();
        Ok(())
    }
    fn active_replacement_peer(
        &self,
        spec: &Spec,
        config: &serde_json::Value,
        provisional: bool,
        expected_outer: Option<&NestedOuter>,
    ) -> io::Result<(ActiveReplacementPeer, Option<nested::OuterPeer>)> {
        self.native_peer_sample(spec, config, provisional, expected_outer, true)
            .map(|(peer, outer, _)| (peer, outer))
    }

    fn configured_cold_replacement_peer(
        &self,
        spec: &Spec,
        config: &serde_json::Value,
        provisional: bool,
        before_first_handshake: bool,
    ) -> io::Result<ActiveReplacementPeer> {
        let (peer, _, last_handshake) =
            self.native_peer_sample(spec, config, provisional, None, false)?;
        if before_first_handshake && last_handshake != 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.require_live_tun(spec)?;
        Ok(peer)
    }

    fn go_full_primary_peer(
        &self,
        spec: &Spec,
        config: &serde_json::Value,
    ) -> io::Result<ActiveReplacementPeer> {
        let (peer, _, _) = self.native_peer_sample(spec, config, false, None, false)?;
        let device = self.root.join("sys/class/net").join(&spec.iface);
        let flags = read_hex_flags(&device.join("flags"))?;
        let tun = read_hex_flags(&device.join("tun_flags"))?;
        if flags & libc::IFF_UP as u32 == 0 || tun & libc::IFF_TUN as u32 == 0 {
            return Err(invalid(
                "не подтверждён активный интерфейс полного туннеля AWG",
            ));
        }
        Ok(peer)
    }

    fn commit_temporary_replacement(&mut self, expected: &NativeRemovalSeal) -> io::Result<()> {
        let changed = || invalid("запись временного владельца AWG изменилась");
        let record = self.proof.as_ref().ok_or_else(changed)?;
        if record.nested.is_some()
            || record.removal_seal()?.ne(expected)
            || receipt::read(&self.socket)?.as_ref() != Some(record)
        {
            return Err(changed());
        }
        record.verify(&self.root, &self.socket)?;
        self.temporary.take().ok_or_else(changed)?.commit()?;
        record.owner(&self.root, &self.socket)
    }

    fn native_removal_seal(&self) -> io::Result<NativeRemovalSeal> {
        self.proof
            .as_ref()
            .ok_or_else(|| invalid("нет записи владельца AWG"))?
            .removal_seal()
    }
    fn nested_iface(&self) -> Option<&str> {
        self.nested.as_ref().map(|n| n.routes.outer.as_str())
    }
    fn verified_routed_mtu(
        &self,
        spec: &Spec,
        outer: Option<&NestedOuter>,
        connected: bool,
    ) -> io::Result<super::settings::RoutedMtuSample> {
        let stale = || invalid("не подтверждено владение работающим AWG после правки профиля");
        if self.root != Path::new("/") || self.temporary.is_some() {
            return Err(stale());
        }
        let proof = self.proof.as_ref().ok_or_else(stale)?;
        if !proof.matches_spec(spec)
            || proof.nested != self.nested.as_ref().map(NestedTransport::snapshot)
            || receipt::read(&self.socket)?.as_ref() != Some(proof)
        {
            return Err(stale());
        }
        let status = self.snapshot()?;
        if connected && status["connected"] != true {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let endpoint = supervisor::live_transport_endpoint(&status).ok_or_else(stale)?;
        let socket_mark = match status.get("socket_mark") {
            Some(mark) => mark
                .as_u64()
                .and_then(|m| u32::try_from(m).ok())
                .ok_or_else(stale)?,
            // The official engine omits fwmark for an unmarked direct socket.
            None if outer.is_none() && self.nested.is_none() => 0,
            None => return Err(stale()),
        };
        let (effective_mtu, outer_endpoint) = match (outer, &self.nested) {
            (Some(outer), Some(nested)) => {
                let cfg = conf::parse(&spec.conf, 0)?;
                let (mtu, outer_peer) =
                    nested.verified_mtu(outer, endpoint.ip(), socket_mark, &cfg)?;
                (mtu, outer_peer.endpoint)
            }
            (None, None) if [0, crate::DIRECT_SOCKET_MARK].contains(&socket_mark) => {
                let mtu = fs::read_to_string(
                    self.root
                        .join("sys/class/net")
                        .join(&spec.iface)
                        .join("mtu"),
                )?
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|mtu| (576..=9000).contains(mtu))
                .ok_or_else(stale)?;
                (mtu, None)
            }
            _ => return Err(stale()),
        };
        proof.owner(&self.root, &self.socket)?;
        if receipt::read(&self.socket)?.as_ref() != Some(proof) {
            return Err(stale());
        }
        Ok(super::settings::RoutedMtuSample {
            endpoint,
            effective_mtu,
            socket_mark,
            connected: status["connected"] == true,
            outer_endpoint,
        })
    }
    fn repair_nested(&mut self) -> io::Result<()> {
        let n = self.nested.as_ref().ok_or(io::ErrorKind::Unsupported)?;
        let buf = request(
            &self.socket,
            b"get=1\n\n",
            Duration::from_secs(1),
            Some(self.pid),
        )?;
        let mark = n.routes.mark()?.to_string();
        let mut status = serde_json::json!({});
        crate::runtime::uapi(&buf, crate::now(), &mut status)?;
        if std::str::from_utf8(&buf).ok().is_some_and(|s| {
            s.lines()
                .any(|l| l.strip_prefix("fwmark=") == Some(mark.as_str()))
                && s.lines()
                    .any(|l| l.strip_prefix("public_key=") == Some(self.peer_hex.as_str()))
        }) {
            n.repair()
        } else {
            Err(invalid("движок не подтвердил метку вложенного туннеля"))
        }
    }
    fn snapshot(&self) -> io::Result<serde_json::Value> {
        if let Some(r) = &self.proof {
            r.owner(&self.root, &self.socket)?;
        }
        let bytes = request(
            &self.socket,
            b"get=1\n\n",
            Duration::from_millis(700),
            Some(self.pid),
        )?;
        let mut status = serde_json::json!({});
        if self.proof.as_ref().is_some_and(|r| !r.matches_keys(&bytes))
            || !std::str::from_utf8(&bytes)
                .unwrap_or_default()
                .lines()
                .filter_map(|line| line.strip_prefix("public_key="))
                .any(|key| key.eq_ignore_ascii_case(&self.peer_hex))
        {
            return Err(invalid("UAPI подтвердил другого пира, проверьте профиль"));
        }
        crate::runtime::uapi(&bytes, crate::now(), &mut status)?;
        // TUN TX counts inner packets. UAPI TX includes encrypted keepalives
        // and handshake retries, even when the router is completely idle.
        if let Some(count) = fs::read_to_string(&self.tx_packets)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            status["tun_tx_packets"] = count.into();
        }
        Ok(status)
    }
    fn probe(&mut self) -> io::Result<()> {
        if let Some(r) = &self.proof {
            r.verify(&self.root, &self.socket)?;
        }
        use std::fmt::Write;
        let peer = &self.peer_hex;
        let interval = if self.interval == "0" {
            "25"
        } else {
            &self.interval
        };
        let mut msg = format!(
            "set=1\npublic_key={peer}\nupdate_only=true\npersistent_keepalive_interval=0\npersistent_keepalive_interval={interval}\n"
        );
        if self.interval == "0" {
            // Beginning the next peer stanza flushes the pending keepalive.
            // Restore disabled keepalives within the same UAPI transaction.
            writeln!(
                msg,
                "public_key={peer}\nupdate_only=true\npersistent_keepalive_interval=0"
            )
            .unwrap();
        }
        msg.push('\n');
        if request(
            &self.socket,
            msg.as_bytes(),
            Duration::from_secs(2),
            Some(self.pid),
        )? != b"errno=0\n\n"
        {
            return Err(invalid("движок отклонил проверку keepalive"));
        }
        Ok(())
    }
}
pub(super) fn observed_warm_direct_peer(
    runtime: &Runtime,
    spec: &Spec,
    config: &serde_json::Value,
    expected: &NativeRemovalSeal,
) -> io::Result<ActiveReplacementPeer> {
    let changed = || io::Error::from(io::ErrorKind::WouldBlock);
    if runtime.root != Path::new("/") || spec.outer.is_some() || spec.permanent {
        return Err(changed());
    }
    let socket = socket_path(&runtime.root, &spec.iface);
    let saved = receipt::read(&socket)?.ok_or_else(changed)?;
    if saved.nested.is_some() || !saved.matches_spec(spec) || saved.removal_seal()? != *expected {
        return Err(changed());
    }
    saved.owner(&runtime.root, &socket)?;
    let bytes = request(
        &socket,
        b"get=1\n\n",
        Duration::from_millis(700),
        Some(saved.pid),
    )?;
    if !saved.matches_keys(&bytes) {
        return Err(changed());
    }
    let mut mark = None;
    let (endpoint, allowed) =
        crate::runtime::routing_peer_sample(&bytes, config, crate::now(), true, |status| {
            mark = status["socket_mark"].as_u64()
        })?;
    if !endpoint.is_ipv6() || mark != Some(u64::from(crate::DIRECT_SOCKET_MARK)) {
        return Err(changed());
    }
    let mtu = fs::read_to_string(
        runtime
            .root
            .join("sys/class/net")
            .join(&spec.iface)
            .join("mtu"),
    )?
    .trim()
    .parse::<u16>()
    .map_err(|_| changed())?;
    saved.owner(&runtime.root, &socket)?;
    if receipt::read(&socket)?.as_ref() != Some(&saved) {
        return Err(changed());
    }
    Ok(ActiveReplacementPeer {
        owner: saved.removal_seal()?,
        fingerprint: Sha256::digest(spec.conf.as_bytes()).into(),
        endpoint: SocketAddr::new(endpoint.ip().to_canonical(), endpoint.port()),
        socket_mark: crate::DIRECT_SOCKET_MARK,
        mtu,
        allowed,
        underlay: None,
        nested_only: false,
    })
}

impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn soft_limit() -> (&'static str, &'static str) {
    let kb = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|v| {
            v.lines().find_map(|l| {
                l.strip_prefix("MemTotal:")?
                    .split_ascii_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        })
        .unwrap_or(0);
    match kb {
        0 => ("64MiB", "50"),
        1..=262144 => ("48MiB", "50"),
        262145..=524288 => ("64MiB", "50"),
        524289..=1048576 => ("96MiB", "75"),
        _ => ("128MiB", "100"),
    }
}
fn identity(path: &Path) -> io::Result<String> {
    let m = fs::symlink_metadata(path)?;
    use std::os::unix::fs::FileTypeExt;
    if !m.file_type().is_socket() {
        return Err(invalid("путь UAPI занят другим файлом"));
    }
    Ok(format!(
        "{}:{}:{}:{}",
        m.dev(),
        m.ino(),
        m.ctime(),
        m.ctime_nsec()
    ))
}
pub(super) fn lock_marker(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};
    let marker = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = marker.metadata()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
    {
        return Err(invalid("неверный файл владельца AWG"));
    }
    if unsafe { libc::flock(marker.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(invalid("интерфейс занят другим менеджером"));
    }
    Ok(marker)
}
fn lock_interface(socket: &Path, iface: &str) -> io::Result<fs::File> {
    use std::io::Read;
    let mut marker = lock_marker(&socket.with_extension("n2s-owner"))?;
    if Path::new("/sys/class/net").join(iface).try_exists()? {
        return Err(invalid("интерфейс AWG уже существует"));
    }
    match identity(socket) {
        Ok(id) => {
            let mut saved = String::new();
            (&mut marker).take(256).read_to_string(&mut saved)?;
            let probe = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
            if id != saved
                || !matches!(probe.connect_timeout(&socket2::SockAddr::unix(socket)?,Duration::from_millis(100)),Err(ref e) if e.kind()==io::ErrorKind::ConnectionRefused)
                || identity(socket)? != id
            {
                return Err(invalid(
                    "существующий сокет AWG не принадлежит завершённому клиенту панели",
                ));
            }
            fs::remove_file(socket)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    Ok(marker)
}
fn terminate(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    // The child handle has not been reaped, so this PID cannot have been reused.
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    for _ in 0..25 {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(40));
    }
    child.kill()?;
    child.wait().map(|_| ())
}
fn configure(
    launch: &mut launcher::Launch,
    socket: &Path,
    iface: &str,
    addresses: &[String],
    mtu: u64,
    message: &str,
    marker: &mut fs::File,
) -> io::Result<()> {
    use std::io::{Seek, Write};
    let timeout = Instant::now() + Duration::from_secs(5);
    loop {
        if !launch.running()? {
            return Err(invalid("движок AWG завершился до настройки"));
        }
        if socket.try_exists()? {
            let before = identity(socket)?;
            if let Ok(response) = request(
                socket,
                b"get=1\n\n",
                Duration::from_secs(1),
                Some(launch.pid()),
            ) {
                if identity(socket)? != before
                    || !response
                        .split(|b| *b == b'\n')
                        .any(|line| line == b"errno=0")
                {
                    return Err(invalid("сокет UAPI был заменён или вернул ошибку"));
                }
                marker.set_len(0)?;
                marker.rewind()?;
                marker.write_all(before.as_bytes())?;
                marker.sync_data()?;
                break;
            }
        }
        if Instant::now() >= timeout {
            return Err(invalid("движок не открыл свой сокет UAPI"));
        }
        thread::sleep(Duration::from_millis(50));
    }
    for address in addresses {
        call(
            "ip",
            &["address", "add", address, "dev", iface, "noprefixroute"],
        )?;
    }
    call(
        "ip",
        &["link", "set", "dev", iface, "mtu", &mtu.to_string(), "up"],
    )?;
    if request(
        socket,
        message.as_bytes(),
        Duration::from_secs(3),
        Some(launch.pid()),
    )? != b"errno=0\n\n"
    {
        return Err(invalid("движок отклонил настройки WireGuard/AWG"));
    }
    Ok(())
}
fn socket_path(root: &Path, iface: &str) -> PathBuf {
    root.join("var/run/amneziawg").join(format!("{iface}.sock"))
}
/// awgtun binds `/var/run/wireguard/<iface>.sock`; the panel owns receipts and
/// locks under `/var/run/amneziawg`, so point the engine directory there.
fn ensure_wireguard_socket_link() -> io::Result<()> {
    link_socket_dir(
        Path::new("/var/run/amneziawg"),
        Path::new("/var/run/wireguard"),
    )
}
fn link_socket_dir(dir: &Path, link: &Path) -> io::Result<()> {
    use std::os::unix::fs::symlink;
    match fs::symlink_metadata(link) {
        Ok(meta) if meta.file_type().is_symlink() => Ok(()),
        Ok(meta) if meta.is_dir() && fs::read_dir(link)?.next().is_none() => {
            fs::remove_dir(link)?;
            symlink(dir, link)
        }
        Ok(_) => Err(invalid("каталог /var/run/wireguard занят чужим содержимым")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => symlink(dir, link),
        Err(e) => Err(e),
    }
}

fn terminate_receipt(root: &Path, socket: &Path, r: &receipt::Receipt) -> io::Result<()> {
    let confirmed = || {
        if receipt::read(socket)?.as_ref() != Some(r) {
            return Err(invalid("заменена запись владения клиентом"));
        }
        Ok(())
    };
    confirmed()?;
    if !r.vacant(root, socket)? {
        let target = super::legacy::SignalTarget::open(r.pid as i32)?;
        r.verify(root, socket)?;
        confirmed()?;
        target.terminate()?;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !r.vacant(root, socket)? {
            if Instant::now() >= deadline {
                return Err(invalid("движок ещё не освободил интерфейс"));
            }
            thread::sleep(Duration::from_millis(40));
        }
    }
    Ok(())
}

fn stop_receipt_process(
    root: &Path,
    socket: &Path,
    iface: &str,
    r: &receipt::Receipt,
) -> io::Result<()> {
    let nested = match &r.nested {
        Some(saved) => {
            if root != Path::new("/") {
                return Err(invalid(
                    "маршруты вложенного AWG доступны только в рабочей системе роутера",
                ));
            }
            let nested = NestedTransport::resume(socket, iface, saved.clone())?;
            nested.verify_retirement(saved)?;
            Some(nested)
        }
        None => None,
    };
    terminate_receipt(root, socket, r)?;
    if let Some(nested) = &nested {
        nested.release()?;
    }
    r.remove_stale_socket(socket)?;
    r.remove(socket)
}

fn foreign_owner(iface: &str, pid: u32, error: io::Error) -> io::Error {
    invalid(&format!(
        "процесс AWG {iface} (pid {pid}) не принадлежит панели: {error}"
    ))
}

/// Stop the panel-owned receipt process on `iface` regardless of how the
/// profile in `awg.json` changed. Foreign processes are left untouched.
pub(super) fn stop_owned_receipt(root: &Path, iface: &str) -> io::Result<bool> {
    let socket = socket_path(root, iface);
    let record = match receipt::read(&socket) {
        Ok(Some(record)) => record,
        Ok(None) => return Ok(false),
        Err(error) => {
            return Err(invalid(&format!(
                "процесс AWG {iface} не принадлежит панели: {error}"
            )));
        }
    };
    record
        .owner(root, &socket)
        .map_err(|error| foreign_owner(iface, record.pid, error))?;
    let _marker = lock_marker(&socket.with_extension("n2s-owner"))?;
    if receipt::read(&socket)?.as_ref() != Some(&record) {
        return Err(invalid("запись клиента изменилась во время остановки"));
    }
    record
        .owner(root, &socket)
        .map_err(|error| foreign_owner(iface, record.pid, error))?;
    stop_receipt_process(root, &socket, iface, &record)?;
    Ok(true)
}

pub(super) fn socket_owned(root: &Path, iface: &str) -> io::Result<bool> {
    let socket = socket_path(root, iface);
    Ok(match receipt::read(&socket) {
        Ok(Some(record)) => record.owner(root, &socket).is_ok(),
        Ok(None) | Err(_) => false,
    })
}

pub(super) fn retire_sealed(runtime: &Runtime, seal: &NativeRemovalSeal) -> io::Result<()> {
    let socket = socket_path(&runtime.root, &seal.iface);
    let Some(record) = receipt::read(&socket)? else {
        if runtime.present(&seal.iface)? {
            return Err(invalid("интерфейс управляется другим процессом"));
        }
        if let Some(scope) = &seal.nested {
            if runtime.root != Path::new("/") {
                return Err(invalid(
                    "маршруты вложенного AWG доступны только в рабочей системе роутера",
                ));
            }
            fs::create_dir_all(socket.parent().ok_or_else(|| invalid("нет каталога AWG"))?)?;
            let _marker = lock_marker(&socket.with_extension("n2s-owner"))?;
            if receipt::read(&socket)?.is_some()
                || runtime.present(&seal.iface)?
                || !matches!(fs::symlink_metadata(&socket), Err(e) if e.kind() == io::ErrorKind::NotFound)
            {
                return Err(invalid("интерфейс управляется другим процессом"));
            }
            NestedTransport::vacant_retirement(&socket, &seal.iface, scope)?;
        }
        return Ok(());
    };
    if runtime.root != Path::new("/") || record.removal_seal()? != *seal {
        return Err(invalid("личность удаляемого AWG не подтверждена"));
    }
    let _marker = lock_marker(&socket.with_extension("n2s-owner"))?;
    let nested = record
        .nested
        .as_ref()
        .map(|saved| {
            NestedTransport::prepare_saved_retirement(
                &socket,
                &seal.iface,
                saved,
                record.same_boot(&runtime.root)?,
            )
        })
        .transpose()?;
    terminate_receipt(&runtime.root, &socket, &record)?;
    if let Some(nested) = nested {
        nested.release()?;
    }
    record.remove_stale_socket(&socket)?;
    record.remove(&socket)
}

pub(super) fn has_receipt(root: &Path, iface: &str, id: &str) -> io::Result<bool> {
    Ok(receipt::read(&socket_path(root, iface))?.is_some_and(|r| r.id == id))
}

pub(super) fn retire_vacant_plain_delete(
    runtime: &Runtime,
    doc: &serde_json::Value,
    row: &serde_json::Value,
    iface: &str,
) -> io::Result<()> {
    let socket = socket_path(&runtime.root, iface);
    if let Some(receipt) = receipt::read(&socket)? {
        let spec = Runtime::spec_for_release(doc, row)?;
        if !receipt.matches_spec(&spec) {
            return Err(invalid("запись удаляемого клиента AWG изменилась"));
        }
        retire_sealed(runtime, &receipt.removal_seal()?)?;
    }
    ensure_plain_delete_scope_vacant(runtime, iface)
}

pub(super) fn ensure_plain_delete_scope_vacant(runtime: &Runtime, iface: &str) -> io::Result<()> {
    let socket = socket_path(&runtime.root, iface);
    for ext in ["n2s-native.json", "n2s-nested.json", "double-tunnel.json"] {
        match fs::symlink_metadata(socket.with_extension(ext)) {
            Ok(_) => return Err(invalid("не завершена очистка маршрутов удаляемого AWG")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(super) fn owns_nested_socket(
    root: &Path,
    spec: &Spec,
    outer: &NestedOuter,
    endpoint: SocketAddr,
    deadline: Instant,
) -> io::Result<bool> {
    let socket = socket_path(root, &spec.iface);
    let Some(record) = receipt::read(&socket)? else {
        return Ok(false);
    };
    let Some(nested) = &record.nested else {
        return Ok(false);
    };
    if !record.matches_spec(spec)
        || !nested.owns_socket_routes(&socket, outer, &spec.iface, endpoint.ip())?
    {
        return Ok(false);
    }
    record.owner(root, &socket)?;
    let budget = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(io::ErrorKind::TimedOut)?
        .min(Duration::from_millis(200));
    let bytes = request(&socket, b"get=1\n\n", budget, Some(record.pid))?;
    if !record.matches_keys(&bytes) {
        return Ok(false);
    }
    let mut status = serde_json::json!({});
    crate::runtime::uapi(&bytes, crate::now(), &mut status)?;
    let (mark, _) = super::nested_socket_selector(&spec.iface)?;
    if status["socket_mark"] != mark
        || crate::s(&status, "endpoint")
            .parse()
            .ok()
            .and_then(super::supervisor::canonical_transport)
            != Some(endpoint)
    {
        return Ok(false);
    }
    record.owner(root, &socket)?;
    Ok(receipt::read(&socket)?.as_ref() == Some(&record)
        && nested.owns_socket_routes(&socket, outer, &spec.iface, endpoint.ip())?)
}

pub(super) fn owned_interfaces(root: &Path) -> io::Result<Vec<(String, String)>> {
    let dir = root.join("var/run/amneziawg");
    let entries = match fs::read_dir(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        result => result?,
    };
    let mut claims = vec![];
    for entry in entries {
        let name = entry?.file_name();
        let Some(iface) = name
            .to_str()
            .and_then(|s| s.strip_suffix(".n2s-native.json"))
        else {
            continue;
        };
        if let Some(r) = receipt::read(&socket_path(root, iface))? {
            claims.push((r.id, iface.to_owned()));
        }
    }
    Ok(claims)
}
pub(super) fn resume(runtime: &Runtime, spec: &Spec) -> io::Result<Option<Box<dyn Tunnel>>> {
    Ok(resume_after_edit(runtime, spec, None)?.map(|managed| managed.tunnel))
}
pub(super) fn resume_after_edit(
    runtime: &Runtime,
    spec: &Spec,
    previous: Option<[u8; 32]>,
) -> io::Result<Option<Managed>> {
    let socket = socket_path(&runtime.root, &spec.iface);
    let Some(seen) = receipt::read(&socket)? else {
        return Ok(None);
    };
    let marker = lock_marker(&socket.with_extension("n2s-owner"))?;
    if receipt::read(&socket)?.as_ref() != Some(&seen) {
        return Err(invalid("запись клиента изменилась во время восстановления"));
    }
    // Stale proofs may only be discarded after verifying the interface is vacant.
    if seen.vacant(&runtime.root, &socket)? {
        if let Some(saved) = &seen.nested {
            if runtime.root != Path::new("/") {
                return Err(invalid(
                    "маршруты вложенного AWG доступны только в рабочей системе роутера",
                ));
            }
            NestedTransport::retire_saved(
                &socket,
                &spec.iface,
                saved,
                seen.same_boot(&runtime.root)?,
            )?;
            seen.remove_stale_socket(&socket)?;
        } else {
            seen.remove_stale_socket(&socket)?;
            NestedTransport::recover(&socket, &spec.iface)?;
        }
        seen.remove(&socket)?;
        return Ok(None);
    }
    let fingerprint = if seen.matches_spec(spec) {
        if let Err(error) = seen.verify(&runtime.root, &socket) {
            if let Err(owner_error) = seen.owner(&runtime.root, &socket) {
                return Err(foreign_owner(&spec.iface, seen.pid, owner_error));
            }
            return Err(error);
        }
        Sha256::digest(spec.conf.as_bytes()).into()
    } else if let Some(previous) = previous.filter(|hash| seen.matches_config(spec, *hash)) {
        // A pending profile replacement may inherit only the proved daemon it
        // superseded. The unchanged client keys must also match the new spec.
        if seen.verify_for_spec(&runtime.root, &socket, spec).is_err() {
            if let Err(owner_error) = seen.owner(&runtime.root, &socket) {
                return Err(foreign_owner(&spec.iface, seen.pid, owner_error));
            }
            stop_receipt_process(&runtime.root, &socket, &spec.iface, &seen)?;
            return Ok(None);
        }
        previous
    } else {
        seen.owner(&runtime.root, &socket)
            .map_err(|error| foreign_owner(&spec.iface, seen.pid, error))?;
        stop_receipt_process(&runtime.root, &socket, &spec.iface, &seen)?;
        return Ok(None);
    };
    let key = spec
        .conf
        .lines()
        .find_map(|l| l.strip_prefix("PublicKey = "))
        .ok_or_else(|| invalid("нет ключа пира"))?;
    let peer_hex = conf::key(key, false)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let interval = spec
        .conf
        .lines()
        .find_map(|l| l.strip_prefix("PersistentKeepalive = "))
        .unwrap_or("0")
        .to_string();
    let nested = seen
        .nested
        .clone()
        .map(|n| NestedTransport::resume(&socket, &spec.iface, n))
        .transpose()?;
    let owner = Owner {
        root: runtime.root.clone(),
        warp_endpoint: None,
        tx_packets: runtime
            .root
            .join("sys/class/net")
            .join(&spec.iface)
            .join("statistics/tx_packets"),
        pid: seen.pid,
        peer_hex,
        interval,
        proof: Some(seen),
        resumed: true,
        temporary: None,
        marker: Some(marker),
        socket,
        nested,
        pinned_route: Arc::new(Mutex::new(None)),
    };
    Ok(Some(Managed {
        tunnel: Box::new(owner),
        iface: spec.iface.clone(),
        fingerprint,
        recovery: Default::default(),
    }))
}
/// A kernel `kmod-amneziawg` device configured with `ip`/`awg setconf`.
/// There is no userspace engine and no UAPI socket behind it.
struct Kernel {
    root: PathBuf,
    iface: String,
    public_key: String,
    seal: NativeRemovalSeal,
    marker: PathBuf,
    runner: Box<dyn Runner>,
    remove_link: bool,
}

fn kernel_marker(root: &Path, iface: &str) -> PathBuf {
    root.join("var/run/amneziawg")
        .join(format!("{iface}.n2s-kernel"))
}

fn kernel_seal(root: &Path, spec: &Spec) -> NativeRemovalSeal {
    let boot = fs::read_to_string(root.join("proc/sys/kernel/random/boot_id"))
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| value.len() == 36)
        .unwrap_or_else(|| "00000000-0000-0000-0000-000000000000".into());
    let started = crate::now().max(1);
    let mut digest = Sha256::new();
    digest.update(spec.id.as_bytes());
    digest.update(spec.iface.as_bytes());
    digest.update(started.to_be_bytes());
    NativeRemovalSeal {
        id: spec.id.clone(),
        iface: spec.iface.clone(),
        boot,
        pid: std::process::id().max(2),
        started,
        receipt_sha256: digest.finalize().into(),
        nested: None,
    }
}

impl Kernel {
    fn kernel_mode(&self) -> bool {
        crate::kernel::mode(&self.root) == crate::kernel::Mode::Kernel
    }

    fn run(&self, program: &str, args: &[&str]) -> io::Result<String> {
        self.runner
            .run(program, args, Instant::now() + Duration::from_secs(4))
    }

    fn mtu(&self, iface: &str) -> io::Result<u16> {
        fs::read_to_string(self.root.join("sys/class/net").join(iface).join("mtu"))?
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|mtu| (576..=9000).contains(mtu))
            .ok_or_else(|| invalid("не подтверждено владение работающим AWG после правки профиля"))
    }

    fn require_owned_iface(&self, spec: &Spec) -> io::Result<()> {
        if spec.iface != self.iface || !self.root.join("sys/class/net").join(&self.iface).exists() {
            return Err(invalid("не подтверждён владелец работающего AWG"));
        }
        Ok(())
    }

    fn assemble_peer(
        &self,
        spec: &Spec,
        endpoint: SocketAddr,
        allowed: Vec<String>,
    ) -> io::Result<ActiveReplacementPeer> {
        let mtu = self.mtu(&self.iface)?;
        Ok(ActiveReplacementPeer {
            owner: self.seal.clone(),
            fingerprint: Sha256::digest(spec.conf.as_bytes()).into(),
            endpoint: SocketAddr::new(endpoint.ip().to_canonical(), endpoint.port()),
            socket_mark: 0,
            mtu,
            allowed,
            underlay: None,
            nested_only: false,
        })
    }

    fn peer(&self, spec: &Spec, config: &serde_json::Value) -> io::Result<ActiveReplacementPeer> {
        self.require_owned_iface(spec)?;
        let (endpoint, allowed) = crate::runtime::dump_peer(
            self.runner.as_ref(),
            config,
            &self.iface,
            Duration::from_secs(1),
            self.kernel_mode(),
        )?;
        self.assemble_peer(spec, endpoint, allowed)
    }
}

impl Tunnel for Kernel {
    fn alive(&mut self) -> bool {
        self.root.join("sys/class/net").join(&self.iface).exists()
    }

    fn stop(&mut self) -> io::Result<()> {
        if self.alive() && self.remove_link {
            self.run("ip", &["link", "del", "dev", &self.iface])?;
        }
        match fs::remove_file(&self.marker) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn probe(&mut self) -> io::Result<()> {
        let status = self.snapshot()?;
        if status["status_unavailable"] == true {
            return Err(io::Error::other(
                status["error"]
                    .as_str()
                    .unwrap_or("ошибка чтения ядерного интерфейса AWG"),
            ));
        }
        if status["connected"] == true {
            Ok(())
        } else {
            Err(invalid("у ядерного интерфейса AWG нет свежего рукопожатия"))
        }
    }

    fn snapshot(&self) -> io::Result<serde_json::Value> {
        let v = json!({"iface_present": true, "running": false, "connected": false,
            "last_handshake": 0, "rx_bytes": 0, "tx_bytes": 0, "endpoint": ""});
        let dump = crate::firmware::get_dump_from_cache(&self.root, &self.iface)
            .map(Ok)
            .unwrap_or_else(|| {
                crate::firmware::show_dump_mode(
                    self.runner.as_ref(),
                    &self.iface,
                    Duration::from_secs(4),
                    self.kernel_mode(),
                )
            });
        Ok(crate::runtime::firmware_detail_from(
            dump,
            &self.public_key,
            v,
            crate::now(),
        ))
    }

    fn active_replacement_peer(
        &self,
        spec: &Spec,
        config: &serde_json::Value,
        provisional: bool,
        expected_outer: Option<&NestedOuter>,
    ) -> io::Result<(ActiveReplacementPeer, Option<nested::OuterPeer>)> {
        if provisional {
            return Err(invalid("временный резерв AWG недоступен в ядерном режиме"));
        }
        if expected_outer.is_some() {
            return Err(invalid(
                "вложенный транспорт AWG недоступен в ядерном режиме",
            ));
        }
        Ok((self.peer(spec, config)?, None))
    }

    fn go_full_primary_peer(
        &self,
        spec: &Spec,
        config: &serde_json::Value,
    ) -> io::Result<ActiveReplacementPeer> {
        require_active_iface(&self.root, &spec.iface)?;
        self.peer(spec, config)
    }

    fn configured_cold_replacement_peer(
        &self,
        spec: &Spec,
        config: &serde_json::Value,
        provisional: bool,
        before_first_handshake: bool,
    ) -> io::Result<ActiveReplacementPeer> {
        if provisional {
            return Err(invalid("временный резерв AWG недоступен в ядерном режиме"));
        }
        self.require_owned_iface(spec)?;
        let (endpoint, allowed, handshake) = crate::runtime::cold_dump_peer(
            self.runner.as_ref(),
            config,
            &self.iface,
            Duration::from_secs(1),
            self.kernel_mode(),
        )?;
        if before_first_handshake && handshake != 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        require_active_iface(&self.root, &spec.iface)?;
        self.assemble_peer(spec, endpoint, allowed)
    }

    fn native_removal_seal(&self) -> io::Result<NativeRemovalSeal> {
        Ok(self.seal.clone())
    }

    fn verified_routed_mtu(
        &self,
        spec: &Spec,
        outer: Option<&NestedOuter>,
        connected: bool,
    ) -> io::Result<super::settings::RoutedMtuSample> {
        if outer.is_some() {
            return Err(invalid(
                "вложенный транспорт AWG недоступен в ядерном режиме",
            ));
        }
        let status = self.snapshot()?;
        if status["status_unavailable"] == true {
            return Err(io::Error::other(
                status["error"]
                    .as_str()
                    .unwrap_or("ошибка чтения ядерного интерфейса AWG"),
            ));
        }
        if connected && status["connected"] != true {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let endpoint = status["endpoint"]
            .as_str()
            .and_then(|value| value.parse::<SocketAddr>().ok())
            .filter(|endpoint| !endpoint.ip().is_unspecified() && endpoint.port() != 0)
            .ok_or_else(|| {
                invalid("не подтверждено владение работающим AWG после правки профиля")
            })?;
        let effective_mtu = self.mtu(&spec.iface)?;
        Ok(super::settings::RoutedMtuSample {
            endpoint,
            effective_mtu,
            socket_mark: 0,
            connected: status["connected"] == true,
            outer_endpoint: None,
        })
    }
}

/// Drop wg-quick directives that `awg setconf` does not accept; addressing and
/// MTU are applied to the link separately.
fn kernel_conf(conf: &str) -> String {
    conf.lines()
        .filter(|line| {
            !["Address = ", "DNS = ", "MTU = "]
                .iter()
                .any(|key| line.starts_with(key))
        })
        .fold(String::new(), |mut out, line| {
            out.push_str(line);
            out.push('\n');
            out
        })
}

fn kernel_mode_active(root: &Path, spec: &Spec, require_direct_mark: bool) -> bool {
    spec.outer.is_none() && !require_direct_mark && crate::kernel::native_usable(root)
}

/// Load the bundled amneziawg module when the native path is usable but the
/// module is not loaded yet. Only valid after `native_usable` is true.
fn load_native_module(root: &Path, run: &dyn Runner) -> io::Result<()> {
    let native = crate::kernel::native_awg(root);
    if native["usable"] != true || native["amneziawg_loaded"] == true {
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_secs(6);
    let loaded = match native["module_path"].as_str() {
        Some(path) => run
            .run("insmod", &[path], deadline)
            .map_err(|error| format!("insmod {path}: {error}")),
        None => run
            .run("modprobe", &["amneziawg"], deadline)
            .map_err(|error| format!("modprobe amneziawg: {error}")),
    };
    loaded.map(|_| ()).map_err(|error| {
        io::Error::other(format!("не удалось загрузить модуль amneziawg: {error}"))
    })
}

fn engine_unavailable_text() -> String {
    format!(
        "движок недоступен для {}: нужен kmod-amneziawg или awgtun-cli из сборки под версию OpenWrt",
        std::env::consts::ARCH
    )
}

fn kernel_unsupported_error(root: &Path, run: &dyn Runner) -> io::Error {
    invalid(&format!(
        "ядро не поддерживает требуемый профиль AWG (kmod-amneziawg {}); {}",
        crate::kernel::version(root, run),
        engine_unavailable_text(),
    ))
}

fn remove_kernel_link(
    run: &dyn Runner,
    name: &str,
    marker: &Path,
    remove_link: bool,
) -> io::Result<()> {
    if remove_link {
        run.run(
            "ip",
            &["link", "del", "dev", name],
            Instant::now() + Duration::from_secs(4),
        )?;
    }
    match fs::remove_file(marker) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn rollback_kernel_link(
    run: &dyn Runner,
    name: &str,
    marker: &Path,
    remove_link: bool,
    error: io::Error,
) -> io::Error {
    match remove_kernel_link(run, name, marker, remove_link) {
        Ok(()) => error,
        Err(cleanup) => {
            io::Error::other(format!("{error}; не удалось удалить линк AWG: {cleanup}"))
        }
    }
}

fn conf_private_key(conf: &str) -> Option<&str> {
    conf.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        let value = value.trim();
        (key.trim() == "PrivateKey" && !value.is_empty()).then_some(value)
    })
}

/// A firmware `nwgN` device already created by KeeneticOS and owned by the
/// kernel amneziawg module with the same private key. It is adopted as-is and
/// never deleted, because its configuration lives in `ndmc`.
pub(super) fn kernel_reusable(runtime: &Runtime, spec: &Spec, run: &dyn Runner) -> bool {
    let name = &spec.iface;
    if !crate::firmware::firmware_name(name)
        || !runtime.root.join("sys/class/net").join(name).exists()
        || crate::kernel::mode(&runtime.root) != crate::kernel::Mode::Kernel
    {
        return false;
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    let Ok(link) = run.run("ip", &["-d", "link", "show", "dev", name], deadline) else {
        return false;
    };
    if !link.contains("amneziawg") {
        return false;
    }
    let Some(want) = conf_private_key(&spec.conf) else {
        return false;
    };
    let Ok(dump) = run.run("awg", &["show", name, "dump"], deadline) else {
        return false;
    };
    dump.lines()
        .next()
        .and_then(|line| line.split_ascii_whitespace().next())
        .is_some_and(|key| key == want)
}

pub(super) fn kernel_reusable_system(runtime: &Runtime, spec: &Spec) -> bool {
    kernel_reusable(runtime, spec, &System)
}

/// Kernel mode: configure the loaded module and start no daemon. `Ok(None)`
/// means the kernel rejected the profile and userspace must be used instead.
fn start_kernel(
    runtime: &Runtime,
    spec: &Spec,
    cfg: &serde_json::Value,
    run: Box<dyn Runner>,
) -> io::Result<Option<Box<dyn Tunnel>>> {
    let name = &spec.iface;
    let device = runtime.root.join("sys/class/net").join(name);
    let created = !device.exists();
    let marker = kernel_marker(&runtime.root, name);
    let mut remove_link = true;
    let addresses: Vec<String> = super::s(&cfg["peers"][0], "address")
        .split(',')
        .map(str::trim)
        .filter(|address| !address.is_empty())
        .map(str::to_owned)
        .collect();
    for address in &addresses {
        let host = address
            .split('/')
            .next()
            .unwrap_or("")
            .parse::<IpAddr>()
            .map_err(|_| invalid("неверный адрес туннеля"))?;
        if host.is_loopback() || host.is_multicast() || host.is_unspecified() {
            return Err(invalid("адрес туннеля уже занят или зарезервирован"));
        }
    }
    if created {
        run.run(
            "ip",
            &["link", "add", "dev", name, "type", "amneziawg"],
            Instant::now() + Duration::from_secs(4),
        )?;
        let owned = fs::create_dir_all(marker.parent().expect("marker has parent"))
            .and_then(|_| fs::write(&marker, &spec.id));
        if let Err(error) = owned {
            return Err(rollback_kernel_link(
                run.as_ref(),
                name,
                &marker,
                remove_link,
                error,
            ));
        }
    } else {
        let owned = fs::read_to_string(&marker).is_ok_and(|saved| saved.trim() == spec.id);
        if !owned {
            if kernel_reusable(runtime, spec, run.as_ref()) {
                remove_link = false;
            } else {
                return Err(invalid("интерфейс управляется другим процессом"));
            }
        }
    }
    let applied = (|| -> io::Result<bool> {
        if !crate::kernel::apply(
            run.as_ref(),
            name,
            &kernel_conf(&spec.conf),
            Duration::from_secs(6),
        )? {
            return Ok(false);
        }
        for address in &addresses {
            run.run(
                "ip",
                &["addr", "replace", address, "dev", name, "noprefixroute"],
                Instant::now() + Duration::from_secs(4),
            )?;
        }
        let mtu = cfg["mtu"].as_u64().unwrap_or(1420).to_string();
        run.run(
            "ip",
            &["link", "set", "dev", name, "mtu", &mtu, "up"],
            Instant::now() + Duration::from_secs(4),
        )?;
        Ok(true)
    })();
    match applied {
        Ok(true) => Ok(Some(Box::new(Kernel {
            root: runtime.root.clone(),
            iface: name.clone(),
            public_key: super::s(cfg, "public_key").to_owned(),
            seal: kernel_seal(&runtime.root, spec),
            marker,
            runner: run,
            remove_link,
        }))),
        Ok(false) => {
            remove_kernel_link(run.as_ref(), name, &marker, remove_link)?;
            Ok(None)
        }
        Err(error) => Err(rollback_kernel_link(
            run.as_ref(),
            name,
            &marker,
            remove_link,
            error,
        )),
    }
}

/// Select default route gateway and device.
/// Mirrors Go's selectDefaultRoute in util_linux.go: skips only the awgIface
/// and valid AWG client interface names (awg*), not wg* or nwg*.
fn select_default_route(
    ip: IpAddr,
    awg_iface: &str,
) -> io::Result<Option<(Option<IpAddr>, String)>> {
    let route_cmd = if ip.is_ipv4() {
        "ip route show default"
    } else {
        "ip -6 route show default"
    };
    let output = Command::new("sh").args(["-c", route_cmd]).output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut fallback_dev = None;
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() || parts[0] != "default" {
            continue;
        }
        let mut gw = None;
        let mut dev = None;
        for i in 1..parts.len().saturating_sub(1) {
            match parts[i] {
                "via" if i + 1 < parts.len() => {
                    gw = parts[i + 1].parse::<IpAddr>().ok();
                }
                "dev" if i + 1 < parts.len() => {
                    dev = Some(parts[i + 1].to_owned());
                }
                _ => {}
            }
        }
        let Some(dev) = dev else {
            continue;
        };
        // Skip only awgIface and valid AWG client interfaces (awg*)
        if dev == awg_iface || dev.starts_with("awg") {
            continue;
        }
        if gw.is_some() {
            return Ok(Some((gw, dev)));
        }
        if fallback_dev.is_none() {
            fallback_dev = Some(dev);
        }
    }
    Ok(fallback_dev.map(|dev| (None, dev)))
}

/// Add a /32 (v6 /128) route to endpoint IP via default gateway.
/// Uses `ip route add` (not replace) to avoid overwriting pre-existing foreign routes.
/// Returns (gateway_ip, device, added_by_us) for cleanup; gateway_ip is None if no via.
/// If route already exists (foreign), returns added_by_us=false so we don't delete it.
fn add_endpoint_route(
    ip: IpAddr,
    awg_iface: &str,
) -> io::Result<Option<(Option<IpAddr>, String, bool)>> {
    let Some((gw, dev)) = select_default_route(ip, awg_iface)? else {
        return Ok(None);
    };
    let (prefix, command) = if ip.is_ipv4() {
        (32, "ip -4 route add")
    } else {
        (128, "ip -6 route add")
    };
    let cmd = if let Some(gw) = gw {
        format!("{} {}/{} via {} dev {}", command, ip, prefix, gw, dev)
    } else {
        format!("{} {}/{} dev {}", command, ip, prefix, dev)
    };
    // Check if route already exists
    let check_cmd = if ip.is_ipv4() {
        format!("ip -4 route show {}/{} dev {}", ip, prefix, dev)
    } else {
        format!("ip -6 route show {}/{} dev {}", ip, prefix, dev)
    };
    let exists = Command::new("sh")
        .args(["-c", &check_cmd])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if exists {
        // Route already exists (possibly foreign), don't add and don't delete on cleanup
        return Ok(Some((gw, dev, false)));
    }
    let output = Command::new("sh").args(["-c", &cmd]).output()?;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(Some((gw, dev, true)))
}

/// Remove the /32 route added by add_endpoint_route.
fn del_endpoint_route(ip: IpAddr, gw: Option<IpAddr>, dev: &str) -> io::Result<()> {
    let prefix = if ip.is_ipv4() { 32 } else { 128 };
    let cmd = if let Some(gw) = gw {
        if ip.is_ipv4() {
            format!("ip -4 route del {}/{} via {} dev {}", ip, prefix, gw, dev)
        } else {
            format!("ip -6 route del {}/{} via {} dev {}", ip, prefix, gw, dev)
        }
    } else {
        if ip.is_ipv4() {
            format!("ip -4 route del {}/{} dev {}", ip, prefix, dev)
        } else {
            format!("ip -6 route del {}/{} dev {}", ip, prefix, dev)
        }
    };
    let _ = Command::new("sh").args(["-c", &cmd]).output();
    Ok(())
}

/// RAII guard for endpoint route pin.
struct EndpointRouteGuard {
    ip: IpAddr,
    gw: Option<IpAddr>,
    dev: String,
    active: bool,
    added_by_us: bool,
}

impl Drop for EndpointRouteGuard {
    fn drop(&mut self) {
        if self.active && self.added_by_us {
            let _ = del_endpoint_route(self.ip, self.gw, &self.dev);
        }
    }
}

impl EndpointRouteGuard {
    fn new(ip: IpAddr, gw: Option<IpAddr>, dev: String, added_by_us: bool) -> Self {
        Self {
            ip,
            gw,
            dev,
            active: true,
            added_by_us,
        }
    }
    /// Keep the route pinned (don't cleanup on drop).
    fn keep_pinned(mut self) {
        self.active = false;
    }
}

fn apply_warp_endpoint(socket: &Path, pid: u32, conf: &str, addr: SocketAddr) -> io::Result<()> {
    let message = uapi_message(conf, addr)?;
    let since = crate::now();
    let response = request(
        socket,
        message.as_bytes(),
        Duration::from_secs(3),
        Some(pid),
    )
    .map_err(|e| invalid(&format!("{addr}: uapi: {e}")))?;
    if response != b"errno=0\n\n" {
        return Err(invalid(&format!(
            "{addr}: reject {}",
            String::from_utf8_lossy(&response).trim()
        )));
    }
    let deadline = Instant::now() + Duration::from_millis(1800);
    let mut observed = (None, 0u64);
    loop {
        thread::sleep(Duration::from_millis(180));
        if let Ok(response) = request(socket, b"get=1\n\n", Duration::from_millis(700), Some(pid)) {
            let text = String::from_utf8_lossy(&response);
            let endpoint = text
                .lines()
                .find_map(|line| line.strip_prefix("endpoint="))
                .and_then(|value| value.parse::<SocketAddr>().ok());
            let handshake = text
                .lines()
                .find_map(|line| line.strip_prefix("last_handshake_time_sec="))
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            observed = (endpoint, handshake);
            if endpoint == Some(addr) && handshake >= since && handshake > 0 {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    Err(invalid(&format!(
        "{addr}: no fresh handshake endpoint={:?} hs={} since={since}",
        observed.0, observed.1
    )))
}

pub(super) fn probe_warp_endpoint(
    spec: &Spec,
    socket: &Path,
    pid: u32,
    doc: &serde_json::Value,
    pinned_route: PinnedRoute,
    awg_iface: &str,
) -> io::Result<String> {
    let mut attempts = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for candidate in super::warp_endpoint_candidates(&spec.endpoint, doc) {
        let addr = match resolve_endpoint(&candidate) {
            Ok(addr) => addr,
            Err(e) => {
                failures.push(format!("{candidate}: resolve: {e}"));
                continue;
            }
        };
        // Pin /32 route to endpoint before UAPI
        let route_guard = match add_endpoint_route(addr.ip(), awg_iface) {
            Ok(Some((gw, dev, added_by_us))) => {
                Some(EndpointRouteGuard::new(addr.ip(), gw, dev, added_by_us))
            }
            Ok(None) => None,
            Err(e) => {
                failures.push(format!("{addr}: route pin: {e}"));
                continue;
            }
        };
        attempts += 1;
        if let Err(e) = apply_warp_endpoint(socket, pid, &spec.conf, addr) {
            failures.push(e.to_string());
            continue;
        }
        eprintln!("WARP endpoint selected: {addr}");
        if let Some(guard) = route_guard {
            let added = guard.added_by_us;
            let (ip, gw, dev) = (guard.ip, guard.gw, guard.dev.clone());
            guard.keep_pinned(); // keep /32 route for tunnel lifetime
            let mut pr = pinned_route.lock().unwrap();
            *pr = Some((ip, gw, dev, added));
        }
        return Ok(addr.to_string());
    }
    let detail = failures.join("; ");
    Err(invalid(&format!(
        "WARP endpoint: no fresh handshake after {attempts} probes: {detail}"
    )))
}

fn canonical_warp_endpoint(endpoint: &str) -> Option<String> {
    super::normalize_warp_endpoint(endpoint)
        .map(|(host, port)| super::join_warp_endpoint(&host, port))
}

fn restore_warp_endpoint(
    owner: &Owner,
    spec: &Spec,
    old: Option<SocketAddr>,
    route_guard: &mut Option<EndpointRouteGuard>,
) -> io::Result<()> {
    let old =
        old.ok_or_else(|| invalid("не удалось определить прежний WARP endpoint для возврата"))?;
    match apply_warp_endpoint(&owner.socket, owner.pid, &spec.conf, old) {
        Ok(()) => Ok(()),
        Err(error) => {
            if let Some(guard) = route_guard.take() {
                let added = guard.added_by_us;
                let (ip, gw, dev) = (guard.ip, guard.gw, guard.dev.clone());
                guard.keep_pinned();
                *owner.pinned_route.lock().unwrap() = Some((ip, gw, dev, added));
            }
            Err(error)
        }
    }
}

fn rotate_warp_endpoint_live(
    owner: &mut Owner,
    db: &Store,
    doc: &serde_json::Value,
    spec: &Spec,
) -> io::Result<Option<String>> {
    if owner.temporary.is_some() || owner.nested.is_some() || spec.outer.is_some() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let current = owner
        .warp_endpoint
        .as_deref()
        .unwrap_or(spec.endpoint.as_str())
        .trim()
        .to_owned();
    let current_key = canonical_warp_endpoint(&current);
    let old_port = super::normalize_warp_endpoint(&current)
        .map(|(_, port)| port)
        .unwrap_or(2408);
    let old_route = owner.pinned_route.lock().unwrap().clone();
    let old_addr = resolve_endpoint(&current).ok();
    let old_endpoint = old_route
        .as_ref()
        .map(|(ip, _, _, _)| {
            SocketAddr::new(*ip, old_addr.map(|addr| addr.port()).unwrap_or(old_port))
        })
        .or(old_addr);
    let mut failures = Vec::new();
    let mut attempts = 0usize;
    let candidates =
        super::prioritize_warp_endpoints(&current, super::known_warp_endpoints(doc), Vec::new());
    for candidate in candidates {
        if attempts >= 4 {
            break;
        }
        if canonical_warp_endpoint(&candidate).as_deref() == current_key.as_deref() {
            continue;
        }
        let addr = match resolve_endpoint(&candidate) {
            Ok(addr) => addr,
            Err(e) => {
                failures.push(format!("{candidate}: resolve: {e}"));
                continue;
            }
        };
        if old_addr == Some(addr) || old_endpoint == Some(addr) {
            continue;
        }
        let mut route_guard = match add_endpoint_route(addr.ip(), &spec.iface) {
            Ok(Some((gw, dev, added_by_us))) => {
                Some(EndpointRouteGuard::new(addr.ip(), gw, dev, added_by_us))
            }
            Ok(None) => None,
            Err(e) => {
                failures.push(format!("{addr}: route pin: {e}"));
                continue;
            }
        };
        attempts += 1;
        if let Err(e) = apply_warp_endpoint(&owner.socket, owner.pid, &spec.conf, addr) {
            failures.push(e.to_string());
            continue;
        }
        let selected = addr.to_string();
        let new_conf = match super::set_conf_endpoint(&spec.conf, &selected) {
            Ok(conf) => conf,
            Err(e) => {
                let rollback = restore_warp_endpoint(owner, spec, old_endpoint, &mut route_guard);
                return Err(match rollback {
                    Ok(()) => e,
                    Err(rollback) => {
                        io::Error::other(format!("{e}. Возврат прежнего WARP endpoint: {rollback}"))
                    }
                });
            }
        };
        if let Err(e) = super::persist_warp_endpoint(db, &spec.id, &spec.endpoint, &selected) {
            let rollback = restore_warp_endpoint(owner, spec, old_endpoint, &mut route_guard);
            return Err(match rollback {
                Ok(()) => e,
                Err(rollback) => {
                    io::Error::other(format!("{e}. Возврат прежнего WARP endpoint: {rollback}"))
                }
            });
        }
        if let Some(proof) = owner.proof.as_mut() {
            if let Err(e) = proof.update_config(&owner.socket, &new_conf) {
                let db_rollback =
                    super::persist_warp_endpoint(db, &spec.id, &selected, &spec.endpoint);
                let rollback = restore_warp_endpoint(owner, spec, old_endpoint, &mut route_guard);
                return Err(io::Error::other(format!(
                    "{e}; откат конфига: {:?}; откат endpoint: {rollback:?}",
                    db_rollback.err()
                )));
            }
        }
        let same_ip = old_route
            .as_ref()
            .is_some_and(|(ip, _, _, _)| *ip == addr.ip());
        if let Some(guard) = route_guard {
            let added = guard.added_by_us;
            let (ip, gw, dev) = (guard.ip, guard.gw, guard.dev.clone());
            let keep_added = if same_ip {
                old_route.as_ref().is_some_and(|r| r.3) || added
            } else {
                added
            };
            guard.keep_pinned();
            if !same_ip {
                if let Some((old_ip, old_gw, old_dev, old_added)) = old_route {
                    if old_added {
                        let _ = del_endpoint_route(old_ip, old_gw, &old_dev);
                    }
                }
            }
            *owner.pinned_route.lock().unwrap() = Some((ip, gw, dev, keep_added));
        } else if !same_ip {
            if let Some((old_ip, old_gw, old_dev, old_added)) = old_route {
                if old_added {
                    let _ = del_endpoint_route(old_ip, old_gw, &old_dev);
                }
            }
            *owner.pinned_route.lock().unwrap() = None;
        }
        owner.warp_endpoint = Some(selected.clone());
        return Ok(Some(selected));
    }
    let rollback = if attempts == 0 {
        Ok(())
    } else if let Some(old) = old_endpoint {
        apply_warp_endpoint(&owner.socket, owner.pid, &spec.conf, old)
    } else {
        Err(invalid(
            "не удалось определить прежний WARP endpoint для возврата",
        ))
    };
    let detail = failures.join("; ");
    Err(match rollback {
        Ok(()) => invalid(&format!(
            "WARP endpoint не заменён после {attempts} попыток: {detail}"
        )),
        Err(rollback) => invalid(&format!(
            "WARP endpoint не заменён после {attempts} попыток: {detail}; возврат прежнего endpoint: {rollback}"
        )),
    })
}

pub(super) fn start(
    runtime: &Runtime,
    spec: Spec,
    wan: &[String],
    temporary: bool,
    require_direct_mark: bool,
    transport: Option<supervisor::TransportPreparation<'_>>,
    db: &Store,
) -> io::Result<Box<dyn Tunnel>> {
    if runtime.root != Path::new("/") {
        return Err(invalid(
            "клиент AWG доступен только в рабочей системе роутера",
        ));
    }
    start_router(
        runtime,
        spec,
        wan,
        temporary,
        require_direct_mark,
        transport,
        Box::new(System),
        db,
    )
}

/// Testable variant of [`start`] accepting the runner used for the native path.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn start_router(
    runtime: &Runtime,
    mut spec: Spec,
    wan: &[String],
    temporary: bool,
    require_direct_mark: bool,
    transport: Option<supervisor::TransportPreparation<'_>>,
    kernel_run: Box<dyn Runner>,
    db: &Store,
) -> io::Result<Box<dyn Tunnel>> {
    let cfg = conf::parse(&spec.conf, 0)?;
    let doc = crate::read(db).unwrap_or_else(|_| json!({}));
    let order = runtime.engine_order(&doc);
    let engine = runtime.engine_for(&doc);
    let reusable = crate::firmware::firmware_name(&spec.iface)
        && kernel_reusable(runtime, &spec, kernel_run.as_ref());
    let firmware_capable =
        reusable || kernel_mode_active(&runtime.root, &spec, require_direct_mark);
    let native = crate::kernel::native_awg(&runtime.root);
    let probe_key = crate::kernel::probe_key(&runtime.root, &native, &spec.conf);
    let probe_supported = runtime.probe_cached(&probe_key);
    let firmware_ordered = order
        .iter()
        .any(|name| name == crate::engine_order::ENGINE_FIRMWARE);
    let firmware_pos = order
        .iter()
        .position(|name| name == crate::engine_order::ENGINE_FIRMWARE)
        .filter(|_| firmware_capable && probe_supported != Some(false));
    let userspace_pos = order
        .iter()
        .position(|name| matches!(name.as_str(), crate::engine_order::ENGINE_AWGTUN))
        .filter(|_| engine["installed"] == true && engine["disabled"] != true);
    // 2.4.1: перед созданием awgN userspace-движком проверить, что имя свободно —
    // sysfs, занятость сокета и маркер владельца. nwg* движок не трогает никогда.
    // Вызов здесь (до any move `kernel_run`), только если пойдём по userspace.
    if userspace_pos.is_some() {
        // `ip link show` exits 1 for an absent device; RouterCommand reports
        // any nonzero exit as CommandExit, not NotFound.
        check_interface(
            &runtime.root,
            &spec.iface,
            &FreeWhenMissing(kernel_run.as_ref()),
        )?;
    }

    if firmware_pos.is_some_and(|pos| userspace_pos.is_none_or(|userspace| pos < userspace)) {
        load_native_module(&runtime.root, kernel_run.as_ref())?;
        match start_kernel(runtime, &spec, &cfg, kernel_run)? {
            Some(tunnel) => {
                runtime.remember_probe(probe_key, true);
                // 4.1.1: профиль ушёл на путь прошивки — фиксируем iface_source.
                // Документ может не содержать профиль (early-path тесты) — тогда просто пропускаем.
                let id = spec.id.clone();
                crate::edit_document(db, move |doc| {
                    if let Some(row) = doc["servers"]
                        .as_array_mut()
                        .and_then(|rows| rows.iter_mut().find(|r| r["id"] == id))
                    {
                        row["config"]["iface_source"] = json!("firmware");
                    }
                    Ok(())
                })?;
                return Ok(tunnel);
            }
            None if reusable => return Err(kernel_unsupported_error(&runtime.root, &System)),
            None => {
                // 3.2.2: ядро отклонило профиль (EINVAL/EOPNOTSUPP). Явно
                // выбираем следующий движок: RustUserspace при артефакте, иначе
                // возвращаем причину None вместо невнятного падения.
                runtime.remember_probe(probe_key, false);
                if !runtime.engine_enabled() {
                    return Err(invalid(
                        "модуль отключён: движок AWG отключён в модулях панели",
                    ));
                }
                let artifact = runtime.engine_artifact();
                match select_engine_ordered(&native, true, artifact, &[], &order, false) {
                    EngineChoice::RustUserspace => {}
                    EngineChoice::None(reason) => {
                        return Err(invalid(&format!("движок недоступен: {reason}")));
                    }
                    other => {
                        return Err(invalid(&format!(
                            "после отказа ядра выбран неожиданный движок: {other:?}"
                        )));
                    }
                }
            }
        }
    }
    if userspace_pos.is_none() {
        if firmware_ordered && firmware_capable {
            return Err(kernel_unsupported_error(&runtime.root, &System));
        }
        if engine["disabled"] == true {
            return Err(invalid(
                "модуль отключён: движок AWG отключён в модулях панели",
            ));
        }
        if engine["installed"] != true {
            let arch = std::env::consts::ARCH;
            return Err(invalid(&format!(
                "движок недоступен для {arch}: артефакт awgtun-cli отсутствует, соберите выпуск для архитектуры {arch}"
            )));
        }
        return Err(invalid(&engine_unavailable_text()));
    }
    if engine["tun_ok"] != true {
        return Err(invalid(
            "требуется установленный userspace-движок AWG и /dev/net/tun",
        ));
    }
    if cfg["protocol_version"] == "3.1" && engine["awg3_supported"] != true {
        return Err(invalid("этому профилю требуется движок AWG 3.1"));
    }
    let endpoint = resolve_endpoint(&spec.endpoint)?;
    let socket = Path::new("/var/run/amneziawg").join(format!("{}.sock", spec.iface));
    let addresses: Vec<String> = super::s(&cfg["peers"][0], "address")
        .split(',')
        .map(|s| s.trim().to_owned())
        .collect();
    if addresses.len() > 32 {
        return Err(invalid("слишком много локальных адресов для интерфейса"));
    }
    supervisor::prepare_transport(transport, endpoint)?;
    let direct_mark = if spec.outer.is_none() {
        let normal_mark = direct_socket_mark(endpoint.ip(), wan)?;
        if require_direct_mark {
            if !temporary
                || !endpoint.is_ipv6()
                || !runtime.verifies_live_wan_path(endpoint, crate::DIRECT_SOCKET_MARK, wan, true)
            {
                return Err(invalid("не подтверждён маркированный IPv6-транспорт AWG"));
            }
            Some(crate::DIRECT_SOCKET_MARK)
        } else {
            normal_mark
        }
    } else if require_direct_mark {
        return Err(invalid("не подтверждён прямой IPv6-транспорт AWG"));
    } else {
        None
    };
    check_path(endpoint, &addresses, &spec.iface)?;
    fs::create_dir_all("/var/run/amneziawg")?;
    ensure_wireguard_socket_link()?;
    let marker = lock_interface(&socket, &spec.iface)?;
    NestedTransport::recover(&socket, &spec.iface)?;
    let mut message = uapi_message(&spec.conf, endpoint)?;
    let field = |name: &str| {
        message
            .lines()
            .find_map(|s| s.strip_prefix(name))
            .map(str::to_owned)
            .ok_or_else(|| invalid("неполная конфигурация UAPI"))
    };
    let peer_hex = field("public_key=")?;
    let interval = field("persistent_keepalive_interval=")?;
    let tx_packets = Path::new("/sys/class/net")
        .join(&spec.iface)
        .join("statistics/tx_packets");
    let nested = spec
        .outer
        .clone()
        .map(|outer| NestedTransport::prepare(&socket, &spec.iface, outer, endpoint.ip(), &cfg))
        .transpose()?;
    let mut mtu = cfg["mtu"].as_u64().unwrap_or(1420);
    if let Some(n) = &nested {
        // The socket mark precedes every peer stanza, including the first keepalive.
        message.insert_str("set=1\n".len(), &format!("fwmark={}\n", n.routes.mark()?));
        mtu = n.mtu;
    } else if let Some(mark) = direct_mark {
        message.insert_str("set=1\n".len(), &format!("fwmark={mark}\n"));
    }
    let mut marker = marker;
    // The launcher terminates an unclaimed engine on panel death. Publish the
    // boot-scoped proof before allowing the engine to outlive its launcher.
    let started = (|| {
        let mut launch = launcher::spawn(&runtime.engine, &spec.iface)?;
        configure(
            &mut launch,
            &socket,
            &spec.iface,
            &addresses,
            mtu,
            &message,
            &mut marker,
        )?;
        let r = receipt::Receipt::capture(
            runtime,
            &spec,
            launch.pid(),
            &socket,
            nested.as_ref().map(NestedTransport::snapshot),
        )?;
        r.persist(&socket)?;
        let launch_pid = launch.pid();
        let lease = if temporary {
            Some(launch)
        } else {
            launch.commit()?;
            None
        };
        Ok::<_, io::Error>((r, lease, launch_pid))
    })();
    let (proof, temporary, launch_pid) = match started {
        Ok(r) => r,
        Err(error) => {
            // A failed acknowledgement can follow detach. Preserve nested
            // guards if the engine still holds an interface.
            if !Path::new("/sys/class/net").join(&spec.iface).try_exists()? {
                if let Some(n) = nested {
                    n.release()?;
                }
            }
            return Err(error);
        }
    };
    let socket_for_probe = socket.clone();
    let mut owner = Owner {
        root: runtime.root.clone(),
        warp_endpoint: None,
        pid: proof.pid,
        socket,
        tx_packets,
        peer_hex,
        interval,
        proof: Some(proof),
        resumed: false,
        temporary,
        marker: Some(marker),
        nested,
        pinned_route: Arc::new(Mutex::new(None)),
    };
    if owner.nested.is_some() {
        owner.repair_nested()?;
    }
    if owner.interval == "0" {
        owner.probe()?;
    }
    if spec.warp_probe && spec.outer.is_none() {
        let doc = crate::read(db)?;
        let selected = probe_warp_endpoint(
            &spec,
            &socket_for_probe,
            launch_pid,
            &doc,
            owner.pinned_route.clone(),
            &spec.iface,
        )?;
        if selected != spec.endpoint.trim() {
            spec.conf = super::set_conf_endpoint(&spec.conf, &selected)?;
            spec.endpoint = selected.clone();
        }
        owner.warp_endpoint = Some(selected);
    }
    Ok(Box::new(owner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Seek, Write},
        os::unix::net::UnixListener,
    };
    #[test]
    #[ignore = "requires isolated Linux guest with no NIC and the synthetic UAPI worker"]
    fn confirmed_go_full_primary_checks_actual_linux_tun_receipt_and_peer() {
        assert!(Path::new("/synthetic-guest").is_file());
        for (kind, variable) in [("net", "N2S_PARENT_NET"), ("mnt", "N2S_PARENT_MNT")] {
            let parent = std::env::var(variable).unwrap();
            let current = fs::read_link(format!("/proc/self/ns/{kind}")).unwrap();
            assert!(parent.starts_with(&format!("{kind}:[")));
            assert_ne!(current.to_str(), Some(parent.as_str()));
        }
        let ip = |args: &[&str]| {
            let result = std::process::Command::new("ip")
                .args(args)
                .status()
                .unwrap();
            assert!(result.success());
        };
        ip(&["tuntap", "add", "dev", "awg0", "mode", "tun"]);
        ip(&["link", "set", "dev", "awg0", "mtu", "1420", "up"]);
        let temp = tempfile::tempdir().unwrap();
        let db = nfqws2_store::Store::open(temp.path().join("data")).unwrap();
        let cfg = crate::tests::input().replace("[2001:db8::1]:51820", "192.0.2.44:443");
        crate::import(&db, &cfg, "synthetic owned tunnel").unwrap();
        crate::edit_document(&db, |doc| {
            let row = doc["servers"].as_array_mut().unwrap().last_mut().unwrap();
            let cfg = &mut row["config"];
            cfg["enabled"] = true.into();
            cfg["client"]["enabled"] = true.into();
            cfg["client"]["rust_managed"] = true.into();
            cfg["client_iface"] = "awg0".into();
            cfg["routing"] = serde_json::json!({"mode":"full","active":true});
            Ok(())
        })
        .unwrap();
        let doc = crate::read(&db).unwrap();
        let row = doc["servers"].as_array().unwrap().last().unwrap();
        let spec = crate::client::enabled_spec_for_release(&doc, row).unwrap();
        let endpoint = spec.endpoint.parse().unwrap();
        let command = crate::client::uapi_message(&spec.conf, endpoint).unwrap();
        let keys: Vec<_> = command
            .lines()
            .filter(|line| line.starts_with("private_key=") || line.starts_with("public_key="))
            .collect();
        assert_eq!(keys.len(), 2);
        let write_reply = |handshake, address: &str, grant: &str, peer: &str| {
            fs::write(
                temp.path().join("reply"),
                format!("{}\nfwmark=0\n{peer}\nendpoint={address}\nallowed_ip={grant}\nlast_handshake_time_sec={handshake}\nerrno=0\n\n", keys[0]),
            ).unwrap();
        };
        write_reply(1, &spec.endpoint, "0.0.0.0/0", keys[1]);
        let socket = temp.path().join("awg0.sock");
        let engine = PathBuf::from(std::env::var_os("N2S_R104_UAPI_WORKER").unwrap());
        let runtime = Runtime::new(Path::new("/"), engine.clone());
        let mut child = std::process::Command::new(engine)
            .args(["-f", "awg0"])
            .env("N2S_R104_SOCKET", &socket)
            .env("N2S_R104_REPLY", temp.path().join("reply"))
            .spawn()
            .unwrap();
        for _ in 0..80 {
            if socket.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let proof = receipt::Receipt::capture(&runtime, &spec, child.id(), &socket, None).unwrap();
        proof.persist(&socket).unwrap();
        let owner = Owner {
            root: "/".into(),
            warp_endpoint: None,
            pid: child.id(),
            tx_packets: "/sys/class/net/awg0/statistics/tx_packets".into(),
            peer_hex: keys[1].trim_start_matches("public_key=").into(),
            interval: "0".into(),
            socket,
            proof: Some(proof),
            resumed: false,
            temporary: None,
            marker: None,
            nested: None,
            pinned_route: Arc::new(Mutex::new(None)),
        };
        assert!(owner
            .active_replacement_peer(&spec, &row["config"], false, None)
            .is_err());
        let id = spec.id.clone();
        runtime.clients.0.lock().unwrap().insert(
            id.clone(),
            crate::client::Managed {
                fingerprint: Sha256::digest(spec.conf.as_bytes()).into(),
                iface: spec.iface.clone(),
                tunnel: Box::new(owner),
                recovery: Default::default(),
            },
        );
        let checked = runtime.routing_go_full_primary(&db, &id).unwrap().unwrap();
        assert_eq!(checked.endpoint, endpoint);
        assert_eq!(checked.mtu, 1420);
        assert_eq!(checked.allowed, ["0.0.0.0/0"]);
        write_reply(crate::now(), &spec.endpoint, "0.0.0.0/0", keys[1]);
        assert!(runtime.routing_go_full_primary(&db, &id).unwrap().is_some());
        write_reply(1, &spec.endpoint, "203.0.113.0/24", keys[1]);
        assert!(runtime.routing_go_full_primary(&db, &id).is_err());
        write_reply(1, "192.0.2.70:443", "0.0.0.0/0", keys[1]);
        assert!(runtime.routing_go_full_primary(&db, &id).is_err());
        write_reply(
            1,
            &spec.endpoint,
            "0.0.0.0/0",
            &format!("public_key={}", "32".repeat(32)),
        );
        assert!(runtime.routing_go_full_primary(&db, &id).is_err());
        write_reply(1, &spec.endpoint, "0.0.0.0/0", keys[1]);
        ip(&["link", "set", "dev", "awg0", "down"]);
        assert!(runtime.routing_go_full_primary(&db, &id).is_err());
        ip(&["link", "set", "dev", "awg0", "up"]);
        ip(&["tuntap", "del", "dev", "awg0", "mode", "tun"]);
        ip(&["link", "add", "awg0", "type", "dummy"]);
        assert!(runtime.routing_go_full_primary(&db, &id).is_err());
        ip(&["link", "del", "awg0"]);
        let _ = child.kill();
        child.wait().unwrap();
        assert!(runtime.routing_go_full_primary(&db, &id).is_err());
    }
    #[test]
    fn owned_peer_reads_tun_demand_and_restores_keepalive_in_one_request() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("peer.sock");
        let tx_packets = dir.path().join("tx_packets");
        fs::write(&tx_packets, "125\n").unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        let worker = thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let mut request = String::new();
            client.read_to_string(&mut request).unwrap();
            assert_eq!(request, "get=1\n\n");
            client.write_all(b"public_key=test-peer\nendpoint=192.0.2.1:1000\nlast_handshake_time_sec=100\nrx_bytes=10\ntx_bytes=20\nerrno=0\n\n").unwrap();
            drop(client);
            for interval in ["0", "30"] {
                let (mut client, _) = listener.accept().unwrap();
                request.clear();
                client.read_to_string(&mut request).unwrap();
                let header = "public_key=test-peer\nupdate_only=true\n";
                let mut expected = format!("set=1\n{header}persistent_keepalive_interval=0\n");
                if interval == "0" {
                    expected.push_str("persistent_keepalive_interval=25\n");
                    expected.push_str(header);
                    expected.push_str("persistent_keepalive_interval=0\n\n");
                } else {
                    expected.push_str("persistent_keepalive_interval=30\n\n");
                }
                assert_eq!(request, expected);
                client.write_all(b"errno=0\n\n").unwrap();
            }
        });
        let mut owner = Owner {
            socket,
            warp_endpoint: None,
            tx_packets,
            pid: std::process::id(),
            peer_hex: "test-peer".into(),
            interval: "0".into(),
            root: dir.path().to_owned(),
            proof: None,
            resumed: false,
            temporary: None,
            nested: None,
            marker: None,
            pinned_route: Arc::new(Mutex::new(None)),
        };
        assert_eq!(owner.snapshot().unwrap()["tun_tx_packets"], 125);
        owner.probe().unwrap();
        owner.interval = "30".into();
        owner.probe().unwrap();
        worker.join().unwrap();
    }
    #[test]
    fn exclusive_owner_recovers_only_its_stale_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("fixture.sock");
        let unavailable_iface = "n2s-missing-iface-test";
        let mut marker = lock_interface(&socket, unavailable_iface).unwrap();
        assert!(lock_interface(&socket, unavailable_iface).is_err());
        let listener = UnixListener::bind(&socket).unwrap();
        let token = identity(&socket).unwrap();
        marker.rewind().unwrap();
        marker.write_all(token.as_bytes()).unwrap();
        drop(marker);
        assert!(lock_interface(&socket, unavailable_iface).is_err());
        assert!(socket.exists());
        drop(listener);
        drop(lock_interface(&socket, unavailable_iface).unwrap());
        assert!(!socket.exists());
        fs::write(&socket, b"foreign").unwrap();
        assert!(lock_interface(&socket, unavailable_iface).is_err());
        assert_eq!(fs::read(&socket).unwrap(), b"foreign");
    }

    mod kernel_tests {
        use super::*;
        use nfqws2_router_command::Diagnostic;
        use std::{
            collections::VecDeque,
            sync::{Arc, Mutex},
        };

        const OWN: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        type Calls = Arc<Mutex<Vec<(String, Vec<String>)>>>;

        struct KernelMock {
            calls: Calls,
            replies: Mutex<VecDeque<io::Result<String>>>,
            input: Mutex<VecDeque<io::Result<Diagnostic>>>,
        }

        impl KernelMock {
            fn new(
                replies: Vec<io::Result<String>>,
                input: Vec<io::Result<Diagnostic>>,
            ) -> (Self, Calls) {
                let calls = Arc::new(Mutex::new(Vec::new()));
                (
                    Self {
                        calls: calls.clone(),
                        replies: Mutex::new(replies.into()),
                        input: Mutex::new(input.into()),
                    },
                    calls,
                )
            }
        }

        impl Runner for KernelMock {
            fn run(&self, program: &str, args: &[&str], _: Instant) -> io::Result<String> {
                self.calls.lock().unwrap().push((
                    program.to_owned(),
                    args.iter().map(|v| (*v).to_owned()).collect(),
                ));
                self.replies
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected runner command")
            }

            fn run_input_diagnostic(
                &self,
                program: &str,
                args: &[&str],
                _: &[u8],
                _: Instant,
            ) -> io::Result<Diagnostic> {
                self.calls.lock().unwrap().push((
                    program.to_owned(),
                    args.iter().map(|v| (*v).to_owned()).collect(),
                ));
                self.input
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected input command")
            }
        }

        fn calls_text(calls: &Calls) -> Vec<String> {
            calls
                .lock()
                .unwrap()
                .iter()
                .map(|(program, args)| format!("{program} {}", args.join(" ")))
                .collect()
        }

        fn ok_input() -> io::Result<Diagnostic> {
            Ok(Diagnostic {
                stdout: String::new(),
                stderr: String::new(),
                success: true,
            })
        }

        fn refused_input() -> io::Result<Diagnostic> {
            Ok(Diagnostic {
                stdout: String::new(),
                stderr: "Unable to modify interface: Invalid argument".into(),
                success: false,
            })
        }

        fn kernel_spec(iface: &str) -> Spec {
            Spec {
                id: "profile1".into(),
                iface: iface.into(),
                conf: format!(
                    "[Interface]\nPrivateKey = {OWN}\nAddress = 10.9.0.2/24\nDNS = 1.1.1.1\nMTU = 1420\nListenPort = 51820\n[Peer]\nPublicKey = {OWN}\nEndpoint = 192.0.2.10:443\nAllowedIPs = 0.0.0.0/0\n"
                ),
                endpoint: "192.0.2.10:443".into(),
                outer: None,
                permanent: false,
                warp_probe: false,
            }
        }

        fn kernel_cfg() -> serde_json::Value {
            json!({
                "mtu": 1420,
                "public_key": OWN,
                "peers": [{"address": "10.9.0.2/24"}],
            })
        }

        fn dump(public_key: &str, handshake: u64, allowed: &str) -> String {
            format!(
                "private\theader\n{public_key}\tpsk=\t192.0.2.10:443\t{allowed}\t{handshake}\t7\t8\toff\n"
            )
        }

        #[test]
        fn kernel_conf_strips_wg_quick_directives() {
            let out = kernel_conf(&kernel_spec("awg3").conf);
            assert!(!out.contains("Address = "));
            assert!(!out.contains("DNS = "));
            assert!(!out.contains("MTU = "));
            assert!(out.contains(&format!("PrivateKey = {OWN}")));
            assert!(out.contains("ListenPort = 51820"));
        }

        #[test]
        fn start_kernel_creates_link_and_applies_noprefixroute() {
            let root = tempfile::tempdir().unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let cfg = kernel_cfg();
            let (mock, calls) = KernelMock::new(
                vec![Ok(String::new()), Ok(String::new()), Ok(String::new())],
                vec![ok_input()],
            );
            let tunnel = start_kernel(&runtime, &spec, &cfg, Box::new(mock))
                .unwrap()
                .expect("kernel tunnel");
            let rendered = calls_text(&calls);
            assert_eq!(
                rendered[0], "ip link add dev awg3 type amneziawg",
                "{rendered:?}"
            );
            assert!(
                rendered
                    .iter()
                    .any(|call| call == "awg setconf awg3 /dev/stdin"),
                "{rendered:?}"
            );
            assert!(
                rendered
                    .iter()
                    .any(|call| call == "ip addr replace 10.9.0.2/24 dev awg3 noprefixroute"),
                "{rendered:?}"
            );
            assert!(
                rendered
                    .iter()
                    .any(|call| call == "ip link set dev awg3 mtu 1420 up"),
                "{rendered:?}"
            );
            assert_eq!(
                fs::read_to_string(kernel_marker(root.path(), "awg3"))
                    .unwrap()
                    .trim(),
                "profile1"
            );
            assert_eq!(tunnel.as_ref().native_removal_seal().unwrap().id, spec.id);
        }

        #[test]
        fn start_kernel_rolls_back_created_link_on_apply_error() {
            let root = tempfile::tempdir().unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let cfg = kernel_cfg();
            let (mock, calls) = KernelMock::new(
                vec![Ok(String::new()), Ok(String::new())],
                vec![Err(io::Error::other("таймаут awg setconf"))],
            );
            let error = match start_kernel(&runtime, &spec, &cfg, Box::new(mock)) {
                Err(error) => error,
                Ok(_) => panic!("expected start_kernel error"),
            };
            assert!(error.to_string().contains("таймаут"), "{error}");
            let rendered = calls_text(&calls);
            assert!(
                rendered.iter().any(|call| call == "ip link del dev awg3"),
                "{rendered:?}"
            );
            assert!(!kernel_marker(root.path(), "awg3").exists());
        }

        #[test]
        fn start_kernel_rolls_back_created_link_on_address_error() {
            let root = tempfile::tempdir().unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let cfg = kernel_cfg();
            let (mock, calls) = KernelMock::new(
                vec![
                    Ok(String::new()),
                    Err(io::Error::other("ip addr failed")),
                    Ok(String::new()),
                ],
                vec![ok_input()],
            );
            assert!(start_kernel(&runtime, &spec, &cfg, Box::new(mock)).is_err());
            let rendered = calls_text(&calls);
            assert!(
                rendered.iter().any(|call| call == "ip link del dev awg3"),
                "{rendered:?}"
            );
            assert!(!kernel_marker(root.path(), "awg3").exists());
        }

        #[test]
        fn start_kernel_rolls_back_created_link_on_kernel_refusal() {
            let root = tempfile::tempdir().unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let cfg = kernel_cfg();
            let (mock, calls) = KernelMock::new(
                vec![Ok(String::new()), Ok(String::new())],
                vec![refused_input()],
            );
            assert!(start_kernel(&runtime, &spec, &cfg, Box::new(mock))
                .unwrap()
                .is_none());
            let rendered = calls_text(&calls);
            assert!(
                rendered.iter().any(|call| call == "ip link del dev awg3"),
                "{rendered:?}"
            );
            assert!(!kernel_marker(root.path(), "awg3").exists());
        }

        #[test]
        fn start_kernel_reports_failed_rollback() {
            let root = tempfile::tempdir().unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let cfg = kernel_cfg();
            let (mock, _) = KernelMock::new(
                vec![Ok(String::new()), Err(io::Error::other("link still busy"))],
                vec![Err(io::Error::other("apply failed"))],
            );
            let error = match start_kernel(&runtime, &spec, &cfg, Box::new(mock)) {
                Err(error) => error,
                Ok(_) => panic!("expected start_kernel error"),
            };
            let message = error.to_string();
            assert!(message.contains("apply failed"), "{message}");
            assert!(message.contains("не удалось удалить линк AWG"), "{message}");
        }

        #[test]
        fn start_kernel_rejects_foreign_existing_link() {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir_all(root.path().join("sys/class/net/awg3")).unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let cfg = kernel_cfg();
            let (mock, calls) = KernelMock::new(vec![], vec![]);
            let error = match start_kernel(&runtime, &spec, &cfg, Box::new(mock)) {
                Err(error) => error,
                Ok(_) => panic!("expected start_kernel error"),
            };
            assert!(
                error.to_string().contains("управляется другим процессом"),
                "{error}"
            );
            assert!(calls.lock().unwrap().is_empty());
        }

        #[test]
        fn start_kernel_reuses_owned_existing_link_without_creating() {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir_all(root.path().join("sys/class/net/awg3")).unwrap();
            let marker = kernel_marker(root.path(), "awg3");
            fs::create_dir_all(marker.parent().unwrap()).unwrap();
            fs::write(&marker, "profile1").unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let cfg = kernel_cfg();
            let (mock, calls) =
                KernelMock::new(vec![Ok(String::new()), Ok(String::new())], vec![ok_input()]);
            assert!(start_kernel(&runtime, &spec, &cfg, Box::new(mock))
                .unwrap()
                .is_some());
            let rendered = calls_text(&calls);
            assert!(
                !rendered.iter().any(|call| call.contains("link add")),
                "{rendered:?}"
            );
            assert!(
                rendered
                    .iter()
                    .any(|call| call == "ip addr replace 10.9.0.2/24 dev awg3 noprefixroute"),
                "{rendered:?}"
            );
        }

        #[test]
        fn start_kernel_attaches_rollback_failure_when_marker_write_fails() {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir_all(root.path().join("var")).unwrap();
            fs::write(root.path().join("var/run"), "not a directory").unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let cfg = kernel_cfg();
            let (mock, calls) = KernelMock::new(
                vec![Ok(String::new()), Err(io::Error::other("del failed"))],
                vec![],
            );
            let error = match start_kernel(&runtime, &spec, &cfg, Box::new(mock)) {
                Err(error) => error,
                Ok(_) => panic!("expected start_kernel error"),
            };
            let message = error.to_string();
            assert!(message.contains("не удалось удалить линк AWG"), "{message}");
            assert!(message.contains("del failed"), "{message}");
            assert!(
                calls_text(&calls)
                    .iter()
                    .any(|call| call == "ip link del dev awg3"),
                "{:?}",
                calls_text(&calls)
            );
        }

        #[test]
        fn start_kernel_removes_owned_existing_link_on_refusal() {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir_all(root.path().join("sys/class/net/awg3")).unwrap();
            let marker = kernel_marker(root.path(), "awg3");
            fs::create_dir_all(marker.parent().unwrap()).unwrap();
            fs::write(&marker, "profile1").unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let cfg = kernel_cfg();
            let (mock, calls) = KernelMock::new(vec![Ok(String::new())], vec![refused_input()]);
            assert!(start_kernel(&runtime, &spec, &cfg, Box::new(mock))
                .unwrap()
                .is_none());
            assert!(!marker.exists());
            assert!(
                calls_text(&calls)
                    .iter()
                    .any(|call| call == "ip link del dev awg3"),
                "{:?}",
                calls_text(&calls)
            );
        }

        #[test]
        fn start_kernel_removes_owned_existing_link_on_apply_error() {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir_all(root.path().join("sys/class/net/awg3")).unwrap();
            let marker = kernel_marker(root.path(), "awg3");
            fs::create_dir_all(marker.parent().unwrap()).unwrap();
            fs::write(&marker, "profile1").unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let cfg = kernel_cfg();
            let (mock, calls) = KernelMock::new(
                vec![
                    Ok(String::new()),
                    Err(io::Error::other("link set failed")),
                    Ok(String::new()),
                ],
                vec![ok_input()],
            );
            let error = match start_kernel(&runtime, &spec, &cfg, Box::new(mock)) {
                Err(error) => error,
                Ok(_) => panic!("expected start_kernel error"),
            };
            assert!(error.to_string().contains("link set failed"), "{error}");
            assert!(!marker.exists());
            assert!(
                calls_text(&calls)
                    .iter()
                    .any(|call| call == "ip link del dev awg3"),
                "{:?}",
                calls_text(&calls)
            );
        }

        #[test]
        fn kernel_cold_replacement_peer_uses_dump_without_handshake_requirement() {
            let now = crate::now();
            let (_root, kernel, spec, cfg) = kernel_fixture(vec![
                Ok(dump(OWN, 0, "10.9.0.0/24")),
                Ok(dump(OWN, now - 5, "10.9.0.0/24")),
                Ok(dump(OWN, now - 5, "10.9.0.0/24")),
                Ok(dump(OWN, now - 5, "10.9.0.0/24")),
            ]);
            assert!(kernel
                .configured_cold_replacement_peer(&spec, &cfg, true, false)
                .is_err());
            let cold = kernel
                .configured_cold_replacement_peer(&spec, &cfg, false, true)
                .unwrap();
            assert_eq!(cold.endpoint.to_string(), "192.0.2.10:443");
            assert_eq!(cold.allowed, ["10.9.0.0/24"]);
            let blocked = match kernel.configured_cold_replacement_peer(&spec, &cfg, false, true) {
                Err(error) => error,
                Ok(_) => panic!("expected WouldBlock"),
            };
            assert_eq!(blocked.kind(), io::ErrorKind::WouldBlock);
            let warm = kernel
                .configured_cold_replacement_peer(&spec, &cfg, false, false)
                .unwrap();
            assert_eq!(warm.endpoint, cold.endpoint);

            let device = kernel.root.join("sys/class/net/awg3");
            fs::write(device.join("flags"), "0x1002\n").unwrap();
            assert!(kernel
                .configured_cold_replacement_peer(&spec, &cfg, false, false)
                .is_err());
        }

        fn native_fixture(root: &Path, vermagic: Option<&str>, loaded: bool) {
            fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
            fs::write(
                root.join("proc/version"),
                "Linux version 4.9-ndm-6 (builder@host) #1\n",
            )
            .unwrap();
            fs::write(
                root.join("proc/modules"),
                "wireguard 123 0 - Live 0x0\nxt_WGOBFS 12 0 - Live 0x0\n",
            )
            .unwrap();
            fs::write(root.join("proc/sys/kernel/osrelease"), "4.9-ndm-6\n").unwrap();
            if loaded {
                fs::create_dir_all(root.join("sys/module/amneziawg")).unwrap();
            } else if let Some(vermagic) = vermagic {
                let dir = root.join("opt/etc/awg-manager/modules");
                fs::create_dir_all(&dir).unwrap();
                fs::write(
                    dir.join("amneziawg.ko"),
                    format!("vermagic={vermagic} SMP mod_unload\n"),
                )
                .unwrap();
            }
        }

        #[test]
        fn kernel_mode_selection_precedes_engine_requirement() {
            let root = tempfile::tempdir().unwrap();
            let spec = kernel_spec("awg3");
            assert!(!kernel_mode_active(root.path(), &spec, false));
            native_fixture(root.path(), None, true);
            assert!(kernel_mode_active(root.path(), &spec, false));
            assert!(!kernel_mode_active(root.path(), &spec, true));
            let mut nested = kernel_spec("awg3");
            nested.outer = Some(NestedOuter {
                iface: "awg4".into(),
                peer_hex: "00".repeat(32),
            });
            assert!(!kernel_mode_active(root.path(), &nested, false));
        }

        #[test]
        fn native_path_loads_matching_module_and_skips_userspace() {
            let root = tempfile::tempdir().unwrap();
            native_fixture(root.path(), Some("4.9-ndm-6"), false);
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let (mock, calls) = KernelMock::new(
                vec![
                    Ok(String::new()),
                    Ok(String::new()),
                    Ok(String::new()),
                    Ok(String::new()),
                ],
                vec![ok_input()],
            );
            let db = nfqws2_store::Store::open(root.path().join("data")).unwrap();
            let mut tunnel =
                start_router(&runtime, spec, &[], false, false, None, Box::new(mock), &db)
                    .expect("native tunnel");
            let rendered = calls_text(&calls);
            assert!(
                rendered
                    .iter()
                    .any(|call| call == "insmod opt/etc/awg-manager/modules/amneziawg.ko"),
                "{rendered:?}"
            );
            assert!(
                rendered
                    .iter()
                    .any(|call| call == "ip link add dev awg3 type amneziawg"),
                "{rendered:?}"
            );
            assert!(
                !rendered.iter().any(|call| call.contains("n2s-awg-engine")),
                "{rendered:?}"
            );
            assert!(!root.path().join("var/run/amneziawg/awg3.sock").exists());
            assert!(!tunnel.alive());
        }

        #[test]
        fn kernel_refusal_without_engine_artifact_reports_selection_reason() {
            let root = tempfile::tempdir().unwrap();
            native_fixture(root.path(), Some("4.9-ndm-6"), false);
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let (mock, calls) = KernelMock::new(
                vec![Ok(String::new()), Ok(String::new()), Ok(String::new())],
                vec![refused_input()],
            );
            let db = nfqws2_store::Store::open(root.path().join("data")).unwrap();
            let error =
                match start_router(&runtime, spec, &[], false, false, None, Box::new(mock), &db) {
                    Err(error) => error,
                    Ok(_) => panic!("expected engine selection error"),
                };
            let message = error.to_string();
            assert!(
                message.contains("артефакт Rust-движка отсутствует"),
                "{message}"
            );
            let rendered = calls_text(&calls);
            assert!(
                rendered.iter().any(|call| call == "ip link del dev awg3"),
                "{rendered:?}"
            );
            assert!(
                !rendered.iter().any(|call| call.contains("n2s-awg-engine")),
                "{rendered:?}"
            );
        }

        #[test]
        fn foreign_vermagic_falls_back_to_userspace_without_insmod() {
            let root = tempfile::tempdir().unwrap();
            native_fixture(root.path(), Some("4.9-ndm-5"), false);
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let (mock, calls) = KernelMock::new(vec![], vec![]);
            let db = nfqws2_store::Store::open(root.path().join("data")).unwrap();
            let error =
                match start_router(&runtime, spec, &[], false, false, None, Box::new(mock), &db) {
                    Err(error) => error,
                    Ok(_) => panic!("expected engine-unavailable error"),
                };
            let message = error.to_string();
            assert!(message.contains("движок недоступен"), "{message}");
            let rendered = calls_text(&calls);
            assert!(
                !rendered.iter().any(|call| call.starts_with("insmod ")),
                "{rendered:?}"
            );
            assert!(
                !rendered.iter().any(|call| call.starts_with("ip link add")),
                "{rendered:?}"
            );
        }

        #[test]
        fn native_module_load_failure_is_explicit() {
            let root = tempfile::tempdir().unwrap();
            native_fixture(root.path(), Some("4.9-ndm-6"), false);
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let (mock, calls) =
                KernelMock::new(vec![Err(io::Error::other("Invalid module format"))], vec![]);
            let db = nfqws2_store::Store::open(root.path().join("data")).unwrap();
            let error =
                match start_router(&runtime, spec, &[], false, false, None, Box::new(mock), &db) {
                    Err(error) => error,
                    Ok(_) => panic!("expected insmod error"),
                };
            let message = error.to_string();
            assert!(
                message.contains("не удалось загрузить модуль amneziawg"),
                "{message}"
            );
            assert!(message.contains("Invalid module format"), "{message}");
            let rendered = calls_text(&calls);
            assert!(
                rendered.iter().any(|call| call.starts_with("insmod ")),
                "{rendered:?}"
            );
            assert!(
                !rendered.iter().any(|call| call.starts_with("ip link add")),
                "{rendered:?}"
            );
        }

        #[test]
        fn kernel_unsupported_message_names_profile_and_engine() {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir_all(root.path().join("sys/module/amneziawg")).unwrap();
            fs::write(root.path().join("sys/module/amneziawg/version"), "3.1.0\n").unwrap();
            let (mock, _) = KernelMock::new(vec![], vec![]);
            let message = kernel_unsupported_error(root.path(), &mock).to_string();
            assert!(
                message
                    .contains("ядро не поддерживает требуемый профиль AWG (kmod-amneziawg 3.1.0)"),
                "{message}"
            );
            assert!(
                message.contains("движок недоступен для")
                    && message.contains(
                        "нужен kmod-amneziawg или awgtun-cli из сборки под версию OpenWrt"
                    ),
                "{message}"
            );
        }

        fn kernel_fixture(
            replies: Vec<io::Result<String>>,
        ) -> (tempfile::TempDir, Kernel, Spec, serde_json::Value) {
            let root = tempfile::tempdir().unwrap();
            let device = root.path().join("sys/class/net/awg3");
            fs::create_dir_all(&device).unwrap();
            fs::write(device.join("mtu"), "1400\n").unwrap();
            fs::write(device.join("flags"), "0x1003\n").unwrap();
            let spec = kernel_spec("awg3");
            let cfg = kernel_cfg();
            let marker = kernel_marker(root.path(), "awg3");
            let (mock, _) = KernelMock::new(replies, vec![]);
            let kernel = Kernel {
                root: root.path().to_path_buf(),
                iface: "awg3".into(),
                public_key: OWN.into(),
                seal: kernel_seal(root.path(), &spec),
                marker,
                runner: Box::new(mock),
                remove_link: true,
            };
            (root, kernel, spec, cfg)
        }

        #[test]
        fn kernel_routed_methods_use_dump_and_sysfs() {
            let now = crate::now();
            let sample = dump(OWN, now - 5, "10.9.0.0/24");
            let (_root, mut kernel, spec, cfg) = kernel_fixture(vec![
                Ok(sample.clone()),
                Ok(sample.clone()),
                Ok(sample.clone()),
                Ok(sample),
            ]);
            let seal = kernel.native_removal_seal().unwrap();
            assert!(seal.valid());
            assert_eq!(seal.id, spec.id);
            assert_eq!(seal.iface, "awg3");

            let mtu = kernel.verified_routed_mtu(&spec, None, true).unwrap();
            assert_eq!(mtu.endpoint.to_string(), "192.0.2.10:443");
            assert_eq!(mtu.effective_mtu, 1400);
            assert_eq!(mtu.socket_mark, 0);
            assert!(mtu.connected);
            assert!(mtu.outer_endpoint.is_none());

            let (peer, outer) = kernel
                .active_replacement_peer(&spec, &cfg, false, None)
                .unwrap();
            assert!(outer.is_none());
            assert_eq!(peer.owner, seal);
            assert_eq!(peer.endpoint.to_string(), "192.0.2.10:443");
            assert_eq!(peer.mtu, 1400);
            assert_eq!(peer.allowed, ["10.9.0.0/24"]);

            let full = kernel.go_full_primary_peer(&spec, &cfg).unwrap();
            assert_eq!(full.owner, seal);
            assert_eq!(full.endpoint, peer.endpoint);
            kernel.probe().unwrap();
        }

        #[test]
        fn kernel_routed_methods_refuse_nested_and_down_interface() {
            let now = crate::now();
            let (_root, kernel, spec, cfg) =
                kernel_fixture(vec![Ok(dump(OWN, now - 5, "10.9.0.0/24"))]);
            let outer = NestedOuter {
                iface: "awg4".into(),
                peer_hex: "00".repeat(32),
            };
            assert!(kernel
                .verified_routed_mtu(&spec, Some(&outer), false)
                .is_err());
            assert!(kernel
                .active_replacement_peer(&spec, &cfg, false, Some(&outer))
                .is_err());
            assert!(kernel
                .active_replacement_peer(&spec, &cfg, true, None)
                .is_err());

            let device = kernel.root.join("sys/class/net/awg3");
            fs::write(device.join("flags"), "0x1002\n").unwrap();
            assert!(kernel.go_full_primary_peer(&spec, &cfg).is_err());
        }

        #[test]
        fn kernel_probe_surfaces_dump_error_and_stop_removes_owner_marker() {
            let root = tempfile::tempdir().unwrap();
            let device = root.path().join("sys/class/net/awg3");
            fs::create_dir_all(&device).unwrap();
            let spec = kernel_spec("awg3");
            let marker = kernel_marker(root.path(), "awg3");
            fs::create_dir_all(marker.parent().unwrap()).unwrap();
            fs::write(&marker, "profile1").unwrap();
            let (mock, calls) = KernelMock::new(
                vec![
                    Err(io::Error::new(io::ErrorKind::NotFound, "missing awg")),
                    Ok(String::new()),
                ],
                vec![],
            );
            let mut kernel = Kernel {
                root: root.path().to_path_buf(),
                iface: "awg3".into(),
                public_key: OWN.into(),
                seal: kernel_seal(root.path(), &spec),
                marker: marker.clone(),
                runner: Box::new(mock),
                remove_link: true,
            };
            let error = kernel.probe().unwrap_err().to_string();
            assert!(error.contains("инструмент awg не найден"), "{error}");
            kernel.stop().unwrap();
            assert!(!marker.exists());
            assert!(calls_text(&calls)
                .iter()
                .any(|call| call == "ip link del dev awg3"));
        }

        const ROUTER_ADDR: &str = "\
50: nwg2    inet 10.77.5.92/32 scope global nwg2\\       valid_lft forever preferred_lft forever
51: nwg3    inet 10.77.3.214/32 scope global nwg3\\       valid_lft forever preferred_lft forever
52: nwg4    inet 10.77.16.137/32 scope global nwg4\\       valid_lft forever preferred_lft forever
";
        const ROUTER_DOWN_LINKS: &str = "\
50: nwg2: <POINTOPOINT,NOARP> mtu 1280 qdisc noqueue state DOWN mode DEFAULT group default
51: nwg3: <POINTOPOINT,NOARP> mtu 1280 qdisc noqueue state DOWN mode DEFAULT group default
52: nwg4: <POINTOPOINT,NOARP> mtu 1280 qdisc noqueue state DOWN mode DEFAULT group default
";
        const ROUTER_ROUTES: &str = "default via 10.228.64.1 dev eth3 metric 1000\n";

        #[test]
        fn check_path_ignores_down_firmware_addresses_without_routes() {
            let endpoint = "192.0.2.10:51820".parse().unwrap();
            let addresses = [
                "10.77.16.137/32".to_owned(),
                "10.77.5.92/32".to_owned(),
                "10.77.3.214/32".to_owned(),
            ];
            check_path_parsed(
                endpoint,
                &addresses,
                "awg4",
                ROUTER_ADDR,
                ROUTER_DOWN_LINKS,
                ROUTER_ROUTES,
                "",
            )
            .unwrap();
        }

        #[test]
        fn check_path_rejects_busy_addresses() {
            let endpoint = "192.0.2.10:51820".parse().unwrap();
            let message = "адрес туннеля уже занят или зарезервирован";
            // UP device holds the address.
            let up_addr = "50: awg1    inet 172.16.0.2/24 scope global awg1\n";
            let up_link =
                "50: awg1: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UP\n";
            let error = check_path_parsed(
                endpoint,
                &["172.16.0.2/24".into()],
                "awg4",
                up_addr,
                up_link,
                ROUTER_ROUTES,
                "",
            )
            .unwrap_err();
            assert_eq!(error.to_string(), message);
            // DOWN device, but a route uses it.
            let routed = "10.77.0.0/16 dev nwg2 scope link\n";
            let error = check_path_parsed(
                endpoint,
                &["10.77.5.92/32".into()],
                "awg4",
                ROUTER_ADDR,
                ROUTER_DOWN_LINKS,
                ROUTER_ROUTES,
                routed,
            )
            .unwrap_err();
            assert_eq!(error.to_string(), message);
            // Unknown device in `addr` (missing from `link`) is treated as busy.
            let error = check_path_parsed(
                endpoint,
                &["10.77.5.92/32".into()],
                "awg4",
                ROUTER_ADDR,
                "",
                ROUTER_ROUTES,
                "",
            )
            .unwrap_err();
            assert_eq!(error.to_string(), message);
        }

        #[test]
        fn missing_artifact_reports_build_for_architecture() {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir_all(root.path().join("proc/sys/kernel")).unwrap();
            fs::write(
                root.path().join("proc/version"),
                "Linux version 6.6.144 (openwrt@builder) #1 SMP\n",
            )
            .unwrap();
            fs::write(
                root.path().join("proc/modules"),
                "xt_other 12345 0 - Live 0x00000000\n",
            )
            .unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("awg3");
            let db = nfqws2_store::Store::open(root.path().join("data")).unwrap();
            let (mock, calls) = KernelMock::new(vec![], vec![]);
            let error =
                match start_router(&runtime, spec, &[], false, false, None, Box::new(mock), &db) {
                    Err(error) => error,
                    Ok(_) => panic!("expected engine-unavailable error"),
                };
            let message = error.to_string();
            let arch = std::env::consts::ARCH;
            assert!(message.contains("движок недоступен"), "{message}");
            assert!(
                message.contains("артефакт awgtun-cli отсутствует"),
                "{message}"
            );
            assert!(message.contains(arch), "{message}");
            assert!(calls.lock().unwrap().is_empty(), "{calls:?}");
        }

        #[test]
        fn check_path_allows_address_on_target_interface() {
            let endpoint = "192.0.2.10:51820".parse().unwrap();
            let addr = "2: awg4    inet 10.9.0.2/24 scope global awg4\n";
            let link = "2: awg4: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UP\n";
            let route = "10.9.0.0/24 dev awg4 scope link\n";
            check_path_parsed(
                endpoint,
                &["10.9.0.2/24".into()],
                "awg4",
                addr,
                link,
                route,
                "",
            )
            .unwrap();
        }

        fn reusable_nwg_fixture() -> (tempfile::TempDir, Runtime, Spec, serde_json::Value) {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir_all(root.path().join("sys/class/net/nwg4")).unwrap();
            fs::create_dir_all(root.path().join("sys/module/amneziawg")).unwrap();
            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let spec = kernel_spec("nwg4");
            let cfg = kernel_cfg();
            (root, runtime, spec, cfg)
        }

        const AMNEZIAWG_LINK: &str =
            "52: nwg4: <POINTOPOINT,NOARP> mtu 1280 amneziawg state DOWN\n";
        const NWG4_DUMP: &str =
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\tpubkey\t51820\toff\npubkey\tpsk\t192.0.2.10:443\t0.0.0.0/0\t0\t0\t0\toff\n";

        #[test]
        fn start_kernel_adopts_matching_nwg_without_creating_or_deleting() {
            let (root, runtime, spec, cfg) = reusable_nwg_fixture();
            let (mock, calls) = KernelMock::new(
                vec![
                    Ok(AMNEZIAWG_LINK.into()),
                    Ok(NWG4_DUMP.into()),
                    Ok(String::new()),
                    Ok(String::new()),
                ],
                vec![ok_input()],
            );
            let mut tunnel = start_kernel(&runtime, &spec, &cfg, Box::new(mock))
                .unwrap()
                .expect("adopted kernel tunnel");
            let rendered = calls_text(&calls);
            assert!(
                !rendered.iter().any(|call| call.contains("link add")),
                "{rendered:?}"
            );
            assert!(
                !rendered.iter().any(|call| call.contains("link del")),
                "{rendered:?}"
            );
            assert!(!kernel_marker(root.path(), "nwg4").exists());
            tunnel.stop().unwrap();
            let rendered = calls_text(&calls);
            assert!(
                !rendered.iter().any(|call| call.contains("link del")),
                "{rendered:?}"
            );
            assert!(root.path().join("sys/class/net/nwg4").exists());
        }

        #[test]
        fn start_kernel_rejects_nwg_with_foreign_key_or_wireguard_kind() {
            let (_root, runtime, spec, cfg) = reusable_nwg_fixture();
            let (mock, _) = KernelMock::new(
                vec![
                    Ok(AMNEZIAWG_LINK.into()),
                    Ok(NWG4_DUMP.replacen(
                        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                        "OTHER",
                        1,
                    )),
                ],
                vec![],
            );
            let error = start_kernel(&runtime, &spec, &cfg, Box::new(mock))
                .err()
                .expect("foreign key must be rejected");
            assert!(
                error.to_string().contains("управляется другим процессом"),
                "{error}"
            );

            let (mock, _) = KernelMock::new(
                vec![Ok(
                    "52: nwg4: <POINTOPOINT,NOARP> mtu 1280 wireguard state DOWN\n".into(),
                )],
                vec![],
            );
            let error = start_kernel(&runtime, &spec, &cfg, Box::new(mock))
                .err()
                .expect("non-amneziawg link must be rejected");
            assert!(
                error.to_string().contains("управляется другим процессом"),
                "{error}"
            );
        }

        #[test]
        fn start_kernel_rollback_keeps_adopted_nwg_link() {
            let (root, runtime, spec, cfg) = reusable_nwg_fixture();
            let (mock, calls) = KernelMock::new(
                vec![
                    Ok(AMNEZIAWG_LINK.into()),
                    Ok(NWG4_DUMP.into()),
                    Err(io::Error::other("ip addr failed")),
                ],
                vec![ok_input()],
            );
            let error = match start_kernel(&runtime, &spec, &cfg, Box::new(mock)) {
                Err(error) => error,
                Ok(_) => panic!("expected start_kernel error"),
            };
            assert!(error.to_string().contains("ip addr failed"), "{error}");
            let rendered = calls_text(&calls);
            assert!(
                !rendered.iter().any(|call| call.contains("link del")),
                "{rendered:?}"
            );
            assert!(!kernel_marker(root.path(), "nwg4").exists());
            assert!(root.path().join("sys/class/net/nwg4").exists());
        }

        /// 4.1.1: capability-проба прошла, выбран путь прошивки — `iface_source`
        /// фиксируется в документе профиля (`firmware`, не `awgtun`/`awg*`).
        #[test]
        fn start_router_records_firmware_iface_source_when_native_used() {
            let root = tempfile::tempdir().unwrap();
            native_fixture(root.path(), None, true);
            std::fs::create_dir_all(root.path().join("sys/class/net/nwg4")).unwrap();

            let spec = kernel_spec("nwg4");
            let _cfg = kernel_cfg();
            let db = nfqws2_store::Store::open(root.path().join("data")).unwrap();

            crate::edit_document(&db, |doc| {
                let rows = doc["servers"].as_array_mut().unwrap();
                rows.push(json!({
                    "id": "profile1",
                    "name": "Test",
                    "config": {
                        "client_iface": "nwg4",
                        "public_key": OWN,
                        "peers": [{"address": "10.9.0.2/24"}],
                        "mtu": 1420,
                        "endpoint": "192.0.2.10:443",
                    }
                }));
                Ok(())
            })
            .unwrap();

            let runtime = Runtime::new(root.path(), root.path().join("engine"));
            let (mock, _calls) = KernelMock::new(
                vec![
                    Ok(AMNEZIAWG_LINK.into()), // kernel_reusable: ip -d link show
                    Ok(NWG4_DUMP.into()),      // kernel_reusable: awg show dump
                    Ok(AMNEZIAWG_LINK.into()), // start_kernel: ip -d link show
                    Ok(NWG4_DUMP.into()),      // start_kernel: awg show dump
                    Ok(String::new()),         // apply: awg showconf
                    Ok(String::new()),         // verify_parameters readback (unused)
                ],
                vec![ok_input()], // apply: awg setconf ok
            );

            let _tunnel =
                start_router(&runtime, spec, &[], false, false, None, Box::new(mock), &db)
                    .expect("native tunnel");

            let doc = crate::read(&db).unwrap();
            let row = doc["servers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == "profile1")
                .unwrap();
            assert_eq!(row["config"]["iface_source"], "firmware");
        }
    }
    #[test]
    fn socket_dir_link_replaces_empty_dir_and_refuses_foreign_content() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("amneziawg");
        let link = root.path().join("wireguard");
        std::fs::create_dir_all(&dir).unwrap();
        link_socket_dir(&dir, &link).unwrap();
        assert_eq!(std::fs::read_link(&link).unwrap(), dir);
        link_socket_dir(&dir, &link).unwrap();
        std::fs::remove_file(&link).unwrap();
        std::fs::create_dir(&link).unwrap();
        link_socket_dir(&dir, &link).unwrap();
        assert_eq!(std::fs::read_link(&link).unwrap(), dir);
        std::fs::remove_file(&link).unwrap();
        std::fs::create_dir(&link).unwrap();
        std::fs::write(link.join("foreign"), b"x").unwrap();
        assert!(link_socket_dir(&dir, &link).is_err());
    }
    #[test]
    fn missing_interface_command_exit_counts_as_free() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sys/class/net")).unwrap();
        let runner = FreeWhenMissing(&System);
        let name = format!("awgno{}", std::process::id());
        check_interface(root.path(), &name, &runner).unwrap();
    }
}
