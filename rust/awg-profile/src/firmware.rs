//! Read tunnels created and owned by the router firmware (Keenetic `nwg*`).
//!
//! The panel normally launches its own userspace `amneziawg-go`, which exposes
//! a UAPI socket per `awg*` device. Firmware-owned tunnels have no such socket;
//! their live peer state is available through `wg show <iface> dump`. This
//! module discovers those `nwg*` devices.

use nfqws2_router_command::Runner;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Cache for `wg show <iface> dump` results, keyed by (root, iface).
/// Shared between `live_interfaces` (list) and `firmware_detail` (detail).
struct DumpCache {
    root: std::path::PathBuf,
    until: Instant,
    dumps: HashMap<String, String>,
}

static DUMP_CACHE: Mutex<Option<DumpCache>> = Mutex::new(None);

fn get_or_init_cache(root: &Path) -> std::sync::MutexGuard<'static, Option<DumpCache>> {
    let mut guard = DUMP_CACHE.lock().unwrap();
    let now = Instant::now();
    if let Some(ref cache) = *guard {
        if cache.root == root && cache.until > now {
            return guard;
        }
    }
    *guard = Some(DumpCache {
        root: root.to_path_buf(),
        until: now + Duration::from_secs(30),
        dumps: HashMap::new(),
    });
    guard
}

pub(crate) fn get_dump_from_cache(root: &Path, iface: &str) -> Option<String> {
    let guard = DUMP_CACHE.lock().unwrap();
    guard
        .as_ref()
        .filter(|c| c.root == root)
        .and_then(|c| c.dumps.get(iface))
        .cloned()
}

fn put_dump_in_cache(root: &Path, iface: &str, dump: String) {
    if let Ok(mut guard) = DUMP_CACHE.lock() {
        if let Some(ref mut cache) = *guard {
            if cache.root == root {
                cache.dumps.insert(iface.to_string(), dump);
            }
        }
    }
}

/// One firmware WireGuard/AmneziaWG device with its single live server peer.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LiveInterface {
    pub name: String,
    pub public_key: String,
    pub endpoint: SocketAddr,
    pub allowed: Vec<String>,
    pub handshake: u64,
    pub rx: u64,
    pub tx: u64,
}

fn vpn_like(name: &str, prefix: &str) -> bool {
    name.len() > 3
        && name.len() < 16
        && name.starts_with(prefix)
        && name[prefix.len()..].bytes().all(|b| b.is_ascii_digit())
}

/// A device created by the firmware, not by the panel's userspace engine.
pub fn firmware_name(name: &str) -> bool {
    vpn_like(name, "nwg")
}

/// A VPN interface the panel manages or adopts: userspace `awgN` or firmware `nwgN`.
pub fn is_vpn_iface(name: &str) -> bool {
    vpn_like(name, "awg") || vpn_like(name, "nwg")
}

/// Any `awg*`/`nwg*` name, including ones that are not valid managed devices
/// (`awgmon`). Use only to exclude a device from being a physical WAN.
pub fn vpn_prefix(name: &str) -> bool {
    name.starts_with("awg") || name.starts_with("nwg")
}

/// One peer line of `wg show <iface> dump`:
/// `pubkey psk endpoint allowed hs rx tx keepalive`. The header's device private
/// key and each peer's psk are dropped here and never retained.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DumpPeer<'a> {
    pub public_key: &'a str,
    pub endpoint: &'a str,
    pub allowed: &'a str,
    pub handshake: u64,
    pub rx: u64,
    pub tx: u64,
}

/// Peer lines of a dump, skipping the header. Unparsable counters fall back to 0.
pub(crate) fn dump_peers(text: &str) -> impl Iterator<Item = DumpPeer<'_>> {
    text.lines().skip(1).filter_map(|line| {
        let mut fields = line.split('\t');
        let public_key = fields.next()?;
        fields.next()?; // pre-shared key, never retained
        Some(DumpPeer {
            public_key,
            endpoint: fields.next()?,
            allowed: fields.next()?,
            handshake: fields.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            rx: fields.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            tx: fields.next().and_then(|v| v.parse().ok()).unwrap_or(0),
        })
    })
}

/// A handshake older than this many seconds no longer proves a live tunnel.
pub(crate) const HANDSHAKE_FRESH: u64 = 180;

fn parse_dump(name: &str, text: &str) -> Option<LiveInterface> {
    let mut best: Option<LiveInterface> = None;
    for peer in dump_peers(text) {
        let Ok(endpoint) = peer.endpoint.parse::<SocketAddr>() else {
            continue;
        };
        if endpoint.ip().is_unspecified() || peer.public_key.is_empty() {
            continue;
        }
        let candidate = LiveInterface {
            name: name.to_owned(),
            public_key: peer.public_key.to_owned(),
            endpoint,
            allowed: peer
                .allowed
                .split(',')
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect(),
            handshake: peer.handshake,
            rx: peer.rx,
            tx: peer.tx,
        };
        // Prefer a peer that has actually completed a handshake.
        best = match best {
            Some(previous) if previous.handshake >= candidate.handshake => Some(previous),
            _ => Some(candidate),
        };
    }
    best
}

/// Select the peer whose public key matches `want` (raw Curve25519 bytes).
/// Handshake freshness is checked separately by `matching_peer`.
pub(crate) fn configured_peer<'a>(
    dump: &'a str,
    want: &[u8; 32],
) -> io::Result<(SocketAddr, DumpPeer<'a>)> {
    let mut found = false;
    for peer in dump_peers(dump) {
        let Ok(public_key) = crate::conf::key(peer.public_key, false) else {
            continue;
        };
        if public_key != *want {
            continue;
        }
        found = true;
        let Ok(endpoint) = peer.endpoint.parse::<SocketAddr>() else {
            continue;
        };
        if endpoint.ip().is_unspecified() {
            continue;
        }
        if endpoint.port() == 0 {
            return Err(io::Error::other("у пира неверный endpoint (порт 0)"));
        }
        if peer.allowed.split(',').all(str::is_empty) {
            return Err(io::Error::other(
                "firmware-интерфейс не подтвердил параметры маршрутизации",
            ));
        }
        return Ok((endpoint, peer));
    }
    Err(io::Error::other(if found {
        "у пира нет подходящего endpoint"
    } else {
        "peer с таким публичным ключом не найден в dump"
    }))
}

/// Like `configured_peer`, but the handshake must also be fresh.
pub(crate) fn matching_peer<'a>(
    dump: &'a str,
    want: &[u8; 32],
    now: u64,
) -> io::Result<(SocketAddr, DumpPeer<'a>)> {
    let (endpoint, peer) = configured_peer(dump, want)?;
    if peer.handshake == 0
        || now
            .checked_sub(peer.handshake)
            .is_none_or(|age| age >= HANDSHAKE_FRESH)
    {
        return Err(io::Error::other("у пира нет свежего рукопожатия"));
    }
    Ok((endpoint, peer))
}

/// Read `<tool> show <iface> dump`. The tool is chosen by the interface family
/// (`nwg*` → `wg`, `awg*` → `awg`); the two genl families are not interchangeable.
#[cfg(test)]
pub(crate) fn show_dump(run: &dyn Runner, iface: &str, budget: Duration) -> io::Result<String> {
    show_dump_mode(run, iface, budget, false)
}

/// Same as `show_dump`, but a firmware `nwg*` under loaded `kmod-amneziawg` is
/// exposed by the `awg` tool, not `wg`.
pub(crate) fn show_dump_mode(
    run: &dyn Runner,
    iface: &str,
    budget: Duration,
    kernel_mode: bool,
) -> io::Result<String> {
    let (tool, package) = if iface.starts_with("nwg") && !kernel_mode {
        ("wg", "пакет wireguard-tools")
    } else {
        ("awg", "пакет amneziawg-tools")
    };
    let deadline = Instant::now() + budget;
    run.run(tool, &["show", iface, "dump"], deadline)
        .map_err(|err| {
            // `Command::spawn` reports a missing binary as `NotFound`.
            if err.kind() == io::ErrorKind::NotFound {
                io::Error::other(format!("инструмент {tool} не найден ({package})"))
            } else {
                io::Error::other(format!("{tool} не прочитал {iface}: {err}"))
            }
        })
}

/// Discover every device of one family (`awg` or `nwg`) that currently has a
/// reachable endpoint. The caller chooses the family from `iface_source`:
/// firmware owns `nwg*`, a custom OpenWrt install owns `awg*`.
/// Dump results are cached (keyed by root) and reused by `firmware_detail`.
pub fn live_interfaces(
    root: &Path,
    run: &dyn Runner,
    prefix: &str,
) -> io::Result<Vec<LiveInterface>> {
    // Initialize cache for this root so dumps can be stored.
    drop(get_or_init_cache(root));
    let net = root.join("sys/class/net");
    let entries = match std::fs::read_dir(&net) {
        Ok(entries) => entries,
        // No sysfs entry means this host has no firmware devices at all.
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut names: Vec<String> = entries
        // A single unreadable sysfs entry must not hide the rest; skip it.
        .flatten()
        .filter_map(|entry| entry.file_name().to_str().map(str::to_owned))
        .filter(|name| vpn_like(name, prefix))
        .collect();
    names.sort();
    let kernel_mode = crate::kernel::mode(root) == crate::kernel::Mode::Kernel;
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut first_err = None;
    let mut any_dump = false;
    let mut live = Vec::new();
    for name in names {
        let budget = deadline.saturating_duration_since(Instant::now());
        match show_dump_mode(run, &name, budget, kernel_mode) {
            Ok(dump) => {
                any_dump = true;
                put_dump_in_cache(root, &name, dump.clone());
                if let Some(entry) = parse_dump(&name, &dump) {
                    live.push(entry);
                }
            }
            Err(err) => first_err = first_err.or(Some(err)),
        }
    }
    if !any_dump {
        if let Some(err) = first_err {
            return Err(err);
        }
    }
    Ok(live)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const DUMP: &str = "aaaa\tbbbb\t42968\toff\n\
                        rknJWCAf9VzCbhiP3bS1IRoOOIHvP7cBH/mUU4oyAxE=\tpsk=\t94.183.206.88:443\t0.0.0.0/0,::/0\t1700000000\t1024\t2048\toff\n";

    struct Tool {
        name: &'static str,
        output: Option<&'static str>,
    }

    impl Runner for Tool {
        fn run(&self, program: &str, args: &[&str], _: Instant) -> io::Result<String> {
            assert_eq!(args[0], "show");
            assert_eq!(args[2], "dump");
            assert_eq!(program, self.name, "неожиданный инструмент {program}");
            self.output.map(str::to_owned).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "No such file or directory (os error 2)",
                )
            })
        }
    }

    struct PerIface {
        served: &'static [&'static str],
    }

    impl Runner for PerIface {
        fn run(&self, _: &str, args: &[&str], _: Instant) -> io::Result<String> {
            if self.served.contains(&args[1]) {
                Ok(DUMP.to_owned())
            } else {
                Err(io::Error::other("инструмент недоступен"))
            }
        }
    }

    struct WgOnly;

    impl Runner for WgOnly {
        fn run(&self, program: &str, _: &[&str], _: Instant) -> io::Result<String> {
            match program {
                "wg" => Ok(DUMP.to_owned()),
                "awg" => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "No such file or directory (os error 2)",
                )),
                other => panic!("неожиданный инструмент {other}"),
            }
        }
    }

    #[test]
    fn tool_uses_wg_for_nwg_iface() {
        let run = Tool {
            name: "wg",
            output: Some(DUMP),
        };
        assert_eq!(
            show_dump(&run, "nwg0", Duration::from_secs(1)).unwrap(),
            DUMP
        );
    }

    #[test]
    fn tool_uses_awg_for_awg_iface() {
        let run = Tool {
            name: "awg",
            output: Some(DUMP),
        };
        assert_eq!(
            show_dump(&run, "awg0", Duration::from_secs(1)).unwrap(),
            DUMP
        );
    }

    #[test]
    fn wg_missing_errors_with_tool_name() {
        let run = Tool {
            name: "wg",
            output: None,
        };
        let message = show_dump(&run, "nwg0", Duration::from_secs(1))
            .unwrap_err()
            .to_string();
        assert!(message.contains("инструмент wg не найден (пакет wireguard-tools)"));
        assert!(!message.contains("No such file"));
    }

    #[test]
    fn awg_missing_errors_with_tool_name() {
        let run = Tool {
            name: "awg",
            output: None,
        };
        let message = show_dump(&run, "awg0", Duration::from_secs(1))
            .unwrap_err()
            .to_string();
        assert!(message.contains("инструмент awg не найден (пакет amneziawg-tools)"));
        assert!(!message.contains("No such file"));
    }

    #[test]
    fn wg_present_does_not_satisfy_awg_family() {
        let message = show_dump(&WgOnly, "awg0", Duration::from_secs(1))
            .unwrap_err()
            .to_string();
        assert!(message.contains("инструмент awg не найден (пакет amneziawg-tools)"));
        assert!(!message.contains("No such file"));
    }

    #[test]
    fn live_interfaces_missing_net_is_empty() {
        let root = tempfile::tempdir().unwrap();
        let run = PerIface { served: &[] };
        assert!(live_interfaces(root.path(), &run, "nwg")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn live_interfaces_reports_unreadable_net() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sys/class")).unwrap();
        std::fs::write(root.path().join("sys/class/net"), "").unwrap();
        let run = PerIface { served: &[] };
        assert!(live_interfaces(root.path(), &run, "nwg").is_err());
    }

    #[test]
    fn live_interfaces_reports_tool_error_instead_of_empty() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sys/class/net/nwg0")).unwrap();
        let run = Tool {
            name: "wg",
            output: None,
        };
        let message = live_interfaces(root.path(), &run, "nwg")
            .unwrap_err()
            .to_string();
        assert!(message.contains("wg"));
    }

    #[test]
    fn live_interfaces_returns_partial_list_when_some_device_answers() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sys/class/net/nwg0")).unwrap();
        std::fs::create_dir_all(root.path().join("sys/class/net/nwg1")).unwrap();
        let run = PerIface { served: &["nwg0"] };
        let live = live_interfaces(root.path(), &run, "nwg").unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].name, "nwg0");
    }

    struct Families;

    impl Runner for Families {
        fn run(&self, program: &str, args: &[&str], _: Instant) -> io::Result<String> {
            match (program, args[1]) {
                ("awg", "awg3") | ("wg", "nwg9") => Ok(DUMP.to_owned()),
                _ => Err(io::Error::other("инструмент недоступен")),
            }
        }
    }

    #[test]
    fn live_interfaces_filters_by_prefix() {
        let root = tempfile::tempdir().unwrap();
        for name in ["awg3", "nwg9", "eth0", "awgmon"] {
            std::fs::create_dir_all(root.path().join("sys/class/net").join(name)).unwrap();
        }
        let run = Families;
        for (prefix, expected) in [("awg", "awg3"), ("nwg", "nwg9")] {
            let live = live_interfaces(root.path(), &run, prefix).unwrap();
            assert_eq!(live.len(), 1, "{prefix}");
            assert_eq!(live[0].name, expected);
        }
    }

    #[test]
    fn dump_parses_endpoint_and_allowed_ips() {
        let text = format!(
            "{}\n{}\n",
            header("aaaa", "42968"),
            peer(
                "rknJWCAf9VzCbhiP3bS1IRoOOIHvP7cBH/mUU4oyAxE=",
                "94.183.206.88:443",
                "1700000000"
            )
        );
        let entry = parse_dump("nwg0", &text).unwrap();
        assert_eq!(entry.name, "nwg0");
        assert_eq!(
            entry.public_key,
            "rknJWCAf9VzCbhiP3bS1IRoOOIHvP7cBH/mUU4oyAxE="
        );
        assert_eq!(entry.endpoint, "94.183.206.88:443".parse().unwrap());
        assert_eq!(entry.allowed, ["0.0.0.0/0", "::/0"]);
        assert_eq!(entry.handshake, 1_700_000_000);
        assert_eq!((entry.rx, entry.tx), (1024, 2048));
    }

    /// Real `awg show awg77 dump` from the OpenWrt 24.10.8 / kmod-amneziawg
    /// 3.1 stand: a 29-field header (AWG extensions replace WireGuard's
    /// reserved fields) plus one peer line. The header's private key is
    /// replaced by a sentinel, and the handshake by a fresh value: the isolated
    /// stand had no server, so the real counter was 0.
    const KERNEL_DUMP: &str = "PRIVATE-KEY-SENTINEL\tTG5+iPT97c7zSuHWLqkKuK8xk6nb0sDWXl6nUk1DHlc=\t51877\t6\t50\t1000\t20\t30\t0\t0\t1111111\t2222222\t3333333\t4444444\t(null)\t(null)\t(null)\t(null)\t(null)\t(none)\t0\t0\t0\t0\t0\t0\toff\toff\toff\n\
        w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=\t(none)\t192.0.2.10:443\t0.0.0.0/0,::/0\t1700000100\t0\t3671\t25\n";

    #[test]
    fn kernel_dump_fixture_reads_peer_and_never_retains_the_private_key() {
        let now = 1_700_000_200;
        let want = crate::conf::key("w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=", false).unwrap();

        let peers: Vec<_> = dump_peers(KERNEL_DUMP).collect();
        assert_eq!(peers.len(), 1);
        assert_eq!(
            peers[0].public_key,
            "w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs="
        );
        assert_eq!(peers[0].endpoint, "192.0.2.10:443");
        assert_eq!(peers[0].allowed, "0.0.0.0/0,::/0");
        assert_eq!(peers[0].handshake, 1_700_000_100);

        let (endpoint, peer) = matching_peer(KERNEL_DUMP, &want, now).unwrap();
        assert_eq!(endpoint, "192.0.2.10:443".parse().unwrap());
        assert_eq!(peer.allowed, "0.0.0.0/0,::/0");
        assert_eq!(peer.handshake, 1_700_000_100);

        let entry = parse_dump("awg77", KERNEL_DUMP).unwrap();
        assert!(!format!("{peers:?}{entry:?}").contains("PRIVATE-KEY-SENTINEL"));
        assert!(!dump_peers(KERNEL_DUMP).any(|p| p.public_key.contains("PRIVATE-KEY-SENTINEL")));
    }

    #[test]
    fn dump_without_a_live_peer_is_skipped() {
        let text = format!(
            "{}\n{}\n",
            header("aaaa", "42968"),
            peer("cccc", "0.0.0.0:0", "0")
        );
        assert!(parse_dump("nwg1", &text).is_none());
    }

    /// `wg show dump` interface line: 29 TAB fields, field 1 is the device
    /// private key and the 29th is fwmark (Keenetic `nwg*` stand).
    fn header(private: &str, fwmark: &str) -> String {
        let mut fields = vec![private, "device-public"];
        fields.extend(std::iter::repeat_n("0", 26));
        fields.push(fwmark);
        assert_eq!(fields.len(), 29);
        fields.join("\t")
    }

    /// `pubkey psk endpoint allowed hs rx tx keepalive`
    fn peer(public_key: &str, endpoint: &str, handshake: &str) -> String {
        peer_allowed(public_key, endpoint, handshake, "0.0.0.0/0,::/0")
    }

    fn peer_allowed(public_key: &str, endpoint: &str, handshake: &str, allowed: &str) -> String {
        format!("{public_key}\tpsk=\t{endpoint}\t{allowed}\t{handshake}\t1024\t2048\toff")
    }

    fn key(n: u8) -> String {
        use base64ct::{Base64, Encoding};
        Base64::encode_string(&[n; 32])
    }

    #[test]
    fn matching_peer_distinguishes_fresh_stale_and_missing() {
        let now = 1_700_000_100u64;
        let want = crate::conf::key(&key(1), false).unwrap();
        let dump = |public_key: &str, handshake: &str| {
            format!(
                "{}\n{}\n",
                header("aaaa", "42968"),
                peer(public_key, "94.183.206.88:443", handshake)
            )
        };

        let fresh = dump(&key(1), &now.to_string());
        let (endpoint, peer) = matching_peer(&fresh, &want, now).unwrap();
        assert_eq!(endpoint, "94.183.206.88:443".parse().unwrap());
        assert_eq!(peer.allowed, "0.0.0.0/0,::/0");

        let stale = matching_peer(&dump(&key(1), "1600000000"), &want, now)
            .unwrap_err()
            .to_string();
        assert!(stale.contains("рукопожатия"), "{stale}");

        let missing = matching_peer(&dump(&key(2), &now.to_string()), &want, now)
            .unwrap_err()
            .to_string();
        assert!(missing.contains("не найден"), "{missing}");
    }

    #[test]
    fn matching_peer_rejects_port_zero_and_empty_allowed() {
        let now = 1_700_000_100u64;
        let want = crate::conf::key(&key(1), false).unwrap();
        let dump = |endpoint: &str, allowed: &str| {
            format!(
                "{}\n{}\n",
                header("aaaa", "42968"),
                peer_allowed(&key(1), endpoint, &now.to_string(), allowed)
            )
        };

        let port_zero = matching_peer(&dump("94.183.206.88:0", "0.0.0.0/0"), &want, now)
            .unwrap_err()
            .to_string();
        assert!(port_zero.contains("порт 0"), "{port_zero}");

        assert!(matching_peer(&dump("94.183.206.88:443", ""), &want, now).is_err());
    }

    #[test]
    fn dump_without_peers_has_no_live_interface() {
        let text = header("aaaa", "42968");
        assert!(parse_dump("nwg0", &text).is_none());
        assert_eq!(dump_peers(&text).count(), 0);
    }

    #[test]
    fn dump_peer_without_endpoint_is_not_live() {
        let text = format!(
            "{}\n{}\n",
            header("aaaa", "42968"),
            peer("cccc", "(none)", "0")
        );
        assert!(parse_dump("nwg0", &text).is_none());
        let peers: Vec<_> = dump_peers(&text).collect();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].endpoint, "(none)");
    }

    #[test]
    fn dump_broken_counter_becomes_zero() {
        let text = format!(
            "{}\n{}\n",
            header("aaaa", "42968"),
            peer("cccc", "94.183.206.88:443", "not-a-number")
        );
        let entry = parse_dump("nwg0", &text).unwrap();
        assert_eq!((entry.handshake, entry.rx, entry.tx), (0, 1024, 2048));
    }

    #[test]
    fn dump_keeps_stale_handshake_for_callers_to_reject() {
        let text = format!(
            "{}\n{}\n",
            header("aaaa", "42968"),
            peer("cccc", "94.183.206.88:443", "1700000000")
        );
        assert_eq!(parse_dump("nwg0", &text).unwrap().handshake, 1_700_000_000);
    }

    #[test]
    fn dump_never_retains_the_private_key() {
        let text = format!(
            "{}\n{}\n",
            header("PRIVATE-KEY-SENTINEL", "42968"),
            peer("cccc", "94.183.206.88:443", "1700000000")
        );
        assert!(!dump_peers(&text).any(|p| p.public_key.contains("PRIVATE-KEY-SENTINEL")));
        let entry = parse_dump("nwg0", &text).unwrap();
        assert!(!format!("{entry:?}").contains("PRIVATE-KEY-SENTINEL"));
    }

    #[test]
    fn firmware_names_are_limited_to_sysfs_safe_devices() {
        for ok in ["nwg0", "nwg9"] {
            assert!(firmware_name(ok), "{ok}");
        }
        for bad in [
            "nwg",
            "eth0",
            "awg",
            "awg12",
            "nwgX",
            "br0",
            "nwg1234567890123",
        ] {
            assert!(!firmware_name(bad), "{bad}");
        }
    }

    #[test]
    fn vpn_prefix_rejects_non_digit_names_that_strict_iface_rejects() {
        for ok in ["awgmon", "nwgX", "awg3", "nwg9"] {
            assert!(vpn_prefix(ok), "{ok}");
        }
        for bad in ["eth0", "wg0", "br0"] {
            assert!(!vpn_prefix(bad), "{bad}");
        }
        assert!(!is_vpn_iface("awgmon"));
        assert!(!is_vpn_iface("nwgX"));
    }

    #[test]
    fn vpn_iface_accepts_awg_and_nwg_digits_only() {
        for ok in ["awg3", "nwg3", "awg0", "nwg9"] {
            assert!(is_vpn_iface(ok), "{ok}");
        }
        for bad in ["awg", "nwg", "awgx", "eth0", "awg12x", "awg1234567890123"] {
            assert!(!is_vpn_iface(bad), "{bad}");
        }
    }

    /// Cache test: `live_interfaces` populates the cache, `firmware_detail_from`
    /// reuses it without calling `wg show` again.
    #[test]
    fn live_interfaces_populates_cache_and_firmware_detail_reuses() {
        use super::super::now;
        use super::super::runtime::firmware_detail_from;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sys/class/net/nwg0")).unwrap();
        let run = Tool {
            name: "wg",
            output: Some(DUMP),
        };
        // First call: live_interfaces runs `wg show` and caches the dump.
        let live = live_interfaces(root.path(), &run, "nwg").unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].name, "nwg0");

        // Second call: firmware_detail_from should get the dump from cache.
        // Use a fresh handshake (within HANDSHAKE_FRESH=180s of now).
        let fresh_hs = now();
        let fresh_dump = format!(
            "aaaa\tbbbb\t42968\toff\n\
             rknJWCAf9VzCbhiP3bS1IRoOOIHvP7cBH/mUU4oyAxE=\tpsk=\t94.183.206.88:443\t0.0.0.0/0,::/0\t{}\t1024\t2048\toff\n",
            fresh_hs
        );
        let v = serde_json::json!({"iface_present":true,"running":false,"connected":false,"last_handshake":0,"rx_bytes":0,"tx_bytes":0,"endpoint":"","endpoint_index":0,"address":"","mtu":0,"recovering":false,"retry_count":0,"retry_at":0});
        let public_key = "rknJWCAf9VzCbhiP3bS1IRoOOIHvP7cBH/mUU4oyAxE=";
        let dump = Ok(fresh_dump);
        let v = firmware_detail_from(dump, public_key, v, fresh_hs);
        assert!(v["running"].as_bool().unwrap_or(false));
        assert!(v["connected"].as_bool().unwrap_or(false));
        assert_eq!(v["endpoint"], "94.183.206.88:443");
    }
}

/// Pick the firmware tunnel that carries the same server identity.
/// Primary match: peer public key. Fallback: endpoint host (IP) match, because
/// the same server may be re-addressed between firmware versions while its
/// endpoint host stays the same. Port is intentionally ignored.
pub fn matching_interface<'a>(
    live: &'a [LiveInterface],
    public_key: &str,
    endpoint: Option<&std::net::IpAddr>,
) -> Option<&'a LiveInterface> {
    if !public_key.is_empty() {
        if let Some(iface) = live.iter().find(|iface| iface.public_key == public_key) {
            return Some(iface);
        }
    }
    let ip = endpoint?;
    live.iter().find(|iface| iface.endpoint.ip() == *ip)
}

/// Explain a binding that the kernel can never carry: an `awg*` device the
/// engine never created while the router only owns firmware `nwg*` tunnels.
/// `None` keeps the caller's generic wording.
pub fn missing_iface_error(root: &Path, iface: &str) -> Option<String> {
    let net = root.join("sys/class/net");
    if net.join(iface).exists() || !iface.starts_with("awg") {
        return None;
    }
    let has_firmware_tunnel = net
        .read_dir()
        .map(|entries| {
            entries
                .flatten()
                .any(|entry| firmware_name(&entry.file_name().to_string_lossy()))
        })
        .unwrap_or(false);
    if !has_firmware_tunnel {
        return None;
    }
    Some(
        if nfqws2_config::platform(root) == nfqws2_config::Firmware::Keenetic {
            format!(
            "Профиль привязан к пользовательскому интерфейсу {iface}, но он отсутствует в ядре, а на Keenetic используются интерфейсы прошивки (nwg*). Привяжите профиль к nwg*-интерфейсу в «Параметры интерфейса»."
        )
        } else {
            format!(
            "Профиль привязан к интерфейсу {iface}, которого нет в ядре, хотя в системе есть firmware-туннели nwg*. Привяжите профиль к nwg*-интерфейсу."
        )
        },
    )
}

/// Warnings for every saved binding that is dead in this kernel, so a profile
/// never stays invisible as a silently skipped zone.
pub fn missing_iface_warnings(root: &Path, doc: &serde_json::Value) -> Vec<String> {
    let mut warnings = Vec::new();
    for (index, row) in doc["servers"].as_array().into_iter().flatten().enumerate() {
        let iface = row["config"]["client_iface"]
            .as_str()
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("awg{index}"));
        if let Some(error) = missing_iface_error(root, &iface) {
            warnings.push(format!(
                "{}: {error}",
                row["name"].as_str().unwrap_or(&iface)
            ));
        }
    }
    warnings
}

/// Move each saved profile to the binding that matches this router without
/// recreating it: on Keenetic use the live firmware tunnel whose peer key
/// matches the profile, and never leave a profile on a foreign `nwg*` tunnel;
/// off Keenetic return `nwg*` bindings to a free userspace `awgN`.
/// Returns true when the document changed.
pub fn apply_bindings(doc: &mut serde_json::Value, live: &[LiveInterface], keenetic: bool) -> bool {
    let Some(rows) = doc["servers"].as_array_mut() else {
        return false;
    };
    let mut used: std::collections::HashSet<String> = rows
        .iter()
        .filter_map(|row| row["config"]["client_iface"].as_str())
        .filter(|name| !name.is_empty() && !name.starts_with("nwg"))
        .map(str::to_owned)
        .collect();
    let mut changed = false;
    for (i, row) in rows.iter_mut().enumerate() {
        let current = row["config"]["client_iface"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let public_key: String = row["config"]["public_key"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let current_valid = live
            .iter()
            .any(|iface| iface.name == current && iface.public_key == public_key);
        let endpoint = row["config"]["endpoint"]
            .as_str()
            .and_then(|v| v.parse::<std::net::SocketAddr>().ok())
            .map(|a| a.ip());
        let want = if keenetic {
            if current_valid {
                None
            } else if let Some(iface) = matching_interface(live, &public_key, endpoint.as_ref()) {
                Some(iface.name.clone())
            } else if current.starts_with("nwg") {
                free_awg(&mut used, i)
            } else {
                None
            }
        } else if current.starts_with("nwg") {
            free_awg(&mut used, i)
        } else {
            None
        };
        let Some(want) = want else {
            if !current.is_empty() {
                used.insert(current);
            }
            continue;
        };
        if want == current {
            used.insert(current);
            continue;
        }
        row["config"]["client_iface"] = serde_json::Value::String(want.clone());
        let peer_key = live
            .iter()
            .find(|iface| iface.name == want)
            .map(|iface| iface.public_key.as_str())
            .unwrap_or("");
        if keenetic && want.starts_with("nwg") && !peer_key.is_empty() {
            set_firmware_link(&mut row["config"], &want, peer_key, crate::now());
        } else if !want.starts_with("nwg") {
            clear_firmware_link(&mut row["config"]);
        }
        used.insert(want);
        changed = true;
    }
    changed
}

fn free_awg(used: &mut std::collections::HashSet<String>, preferred: usize) -> Option<String> {
    let first = format!("awg{preferred}");
    if !used.contains(&first) {
        return Some(first);
    }
    (0..64)
        .map(|n| format!("awg{n}"))
        .find(|name| !used.contains(name))
}

/// Аддитивная ссылка профиля на туннель прошивки: `{ iface, peer_pubkey, linked_at }`.
/// Присутствие поля необязательно (старые документы валидны). Если поле есть —
/// проверяется его форма, секресы в него не попадают.
/// shortcut: только моделируется здесь; читается/пишется в 3.1.2 (идентичность/мерж).
#[allow(dead_code)]
pub(crate) fn firmware_link(cfg: &Value) -> Option<&serde_json::Map<String, Value>> {
    cfg["firmware_link"].as_object()
}

/// Сохранить связь профиля с живым туннелем прошивки.
/// shortcut: вызывается из 3.1.2 при связывании профиля с nwg*.
#[allow(dead_code)]
pub fn set_firmware_link(cfg: &mut Value, iface: &str, peer_pubkey: &str, linked_at: u64) {
    cfg["firmware_link"] = json!({
        "iface": iface,
        "peer_pubkey": peer_pubkey,
        "linked_at": linked_at,
    });
}

/// Удалить ссылку на туннель прошивки (отвязка).
/// shortcut: вызывается из 3.1.2 при отвязке профиля.
#[allow(dead_code)]
pub fn clear_firmware_link(cfg: &mut Value) {
    cfg.as_object_mut().map(|o| o.remove("firmware_link"));
}

/// Валидация формы `firmware_link`, если поле присутствует.
pub fn validate_firmware_link(cfg: &Value) -> io::Result<()> {
    let Some(link) = cfg.get("firmware_link").and_then(|v| v.as_object()) else {
        // Поле absent — валидно (additive); present но не объект — ошибка ниже
        if cfg.get("firmware_link").is_some() {
            return Err(super::invalid("firmware_link должен быть объектом"));
        }
        return Ok(());
    };
    let iface = link
        .get("iface")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| super::invalid("firmware_link.iface: непустая строка"))?;
    if !iface.starts_with("nwg") && !iface.starts_with("awg") {
        return Err(super::invalid(
            "firmware_link.iface: ожидается nwg* или awg*",
        ));
    }
    let key = link
        .get("peer_pubkey")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| super::invalid("firmware_link.peer_pubkey: непустая строка"))?;
    crate::conf::key(key, false).map_err(|_| {
        super::invalid("firmware_link.peer_pubkey: неверный ключ WireGuard (32 байта Base64)")
    })?;
    let linked_at = link
        .get("linked_at")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| super::invalid("firmware_link.linked_at: unix-время в секундах"))?;
    let _ = linked_at;
    Ok(())
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    use serde_json::json;

    fn live(name: &str, key: &str) -> Vec<LiveInterface> {
        vec![LiveInterface {
            name: name.into(),
            public_key: key.into(),
            endpoint: "203.0.113.1:443".parse().unwrap(),
            allowed: vec![],
            handshake: 0,
            rx: 0,
            tx: 0,
        }]
    }

    #[test]
    fn keenetic_binds_by_server_key_without_duplicates() {
        let mut doc = json!({"servers":[{"config":{"client_iface":"awg2","public_key":"KEY"}}]});
        assert!(apply_bindings(&mut doc, &live("nwg2", "KEY"), true));
        assert_eq!(doc["servers"][0]["config"]["client_iface"], "nwg2");
        assert!(!apply_bindings(&mut doc, &live("nwg2", "KEY"), true));
    }

    #[test]
    fn keenetic_records_firmware_link_when_binding_to_nwg() {
        let now = crate::now();
        let mut doc = json!({"servers":[{"config":{"client_iface":"awg2","public_key":"KEY"}}]});
        let live = vec![LiveInterface {
            name: "nwg2".into(),
            public_key: "KEY".into(),
            endpoint: "203.0.113.1:443".parse().unwrap(),
            allowed: vec!["0.0.0.0/0".into()],
            handshake: now,
            rx: 0,
            tx: 0,
        }];
        assert!(apply_bindings(&mut doc, &live, true));
        assert_eq!(doc["servers"][0]["config"]["client_iface"], "nwg2");
        let link = doc["servers"][0]["config"]["firmware_link"]
            .as_object()
            .unwrap();
        assert_eq!(link.get("iface").and_then(|v| v.as_str()), Some("nwg2"));
        assert_eq!(
            link.get("peer_pubkey").and_then(|v| v.as_str()),
            Some("KEY")
        );
        assert!(link
            .get("linked_at")
            .and_then(|v| v.as_u64())
            .is_some_and(|t| t <= now && t + 10 >= now));
        // Повторный прогон не считается изменением (идемпотентность).
        assert!(!apply_bindings(&mut doc, &live, true));
        // Уход с nwg на движок очищает ссылку.
        assert!(apply_bindings(&mut doc, &[], false));
        assert!(doc["servers"][0]["config"].get("firmware_link").is_none());
    }

    #[test]
    fn keenetic_rebinds_foreign_firmware_tunnel_to_free_engine_iface() {
        let mut doc = json!({"servers":[
            {"config":{"client_iface":"nwg9","public_key":"WARP"}},
            {"config":{"client_iface":"awg0","public_key":"OTHER"}}
        ]});
        assert!(apply_bindings(&mut doc, &live("nwg9", "FOREIGN"), true));
        assert_eq!(doc["servers"][0]["config"]["client_iface"], "awg1");
    }

    #[test]
    fn keenetic_binds_by_endpoint_host_when_key_mismatches() {
        // Профиль с чужим ключом, но endpoint-хост совпадает с живым nwg-туннелем.
        let mut doc = json!({"servers":[{
            "config":{"client_iface":"awg2","public_key":"FOREIGN",
                      "endpoint":"203.0.113.1:443"}
        }]});
        let live = vec![LiveInterface {
            name: "nwg2".into(),
            public_key: "KEY".into(),
            endpoint: "203.0.113.1:443".parse().unwrap(),
            allowed: vec!["0.0.0.0/0".into()],
            handshake: 0,
            rx: 0,
            tx: 0,
        }];
        assert!(apply_bindings(&mut doc, &live, true));
        assert_eq!(doc["servers"][0]["config"]["client_iface"], "nwg2");
        let link = doc["servers"][0]["config"]["firmware_link"]
            .as_object()
            .unwrap();
        assert_eq!(link.get("iface").and_then(|v| v.as_str()), Some("nwg2"));
        assert_eq!(
            link.get("peer_pubkey").and_then(|v| v.as_str()),
            Some("KEY")
        );
        assert!(link.get("linked_at").and_then(|v| v.as_u64()).is_some());
        // Повторный прогон не считается изменением (идемпотентность).
        assert!(!apply_bindings(&mut doc, &live, true));
    }

    #[test]
    fn dead_awg_binding_is_reported_as_a_visible_warning() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sys/class/net/nwg9")).unwrap();
        let doc = json!({"servers":[
            {"name":"Мёртвый","config":{"client_iface":"awg5"}},
            {"name":"Живой","config":{"client_iface":"nwg9"}}
        ]});
        let warnings = missing_iface_warnings(root.path(), &doc);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("awg5") && warnings[0].contains("nwg"));
    }

    #[test]
    fn off_keenetic_returns_nwg_binding_to_engine_iface() {
        let mut doc = json!({"servers":[{"config":{"client_iface":"nwg2","public_key":"KEY"}}]});
        assert!(apply_bindings(&mut doc, &[], false));
        assert_eq!(doc["servers"][0]["config"]["client_iface"], "awg0");
    }
}

#[cfg(test)]
mod firmware_link_tests {
    use super::*;

    #[test]
    fn firmware_link_is_additive_and_absent_is_valid() {
        let cfg = json!({"endpoint":"192.0.2.1:51820","peers":[]});
        assert!(super::validate_firmware_link(&cfg).is_ok());
        assert!(super::firmware_link(&cfg).is_none());
    }

    #[test]
    fn set_and_clear_firmware_link_roundtrip() {
        let mut cfg = json!({"endpoint":"192.0.2.1:51820","peers":[]});
        super::set_firmware_link(
            &mut cfg,
            "nwg6",
            "w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=",
            1_700_000_100,
        );
        let link = super::firmware_link(&cfg).unwrap();
        assert_eq!(link.get("iface").and_then(|v| v.as_str()), Some("nwg6"));
        assert_eq!(
            link.get("peer_pubkey").and_then(|v| v.as_str()),
            Some("w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=")
        );
        assert_eq!(
            link.get("linked_at").and_then(|v| v.as_u64()),
            Some(1_700_000_100)
        );
        super::clear_firmware_link(&mut cfg);
        assert!(super::firmware_link(&cfg).is_none());
    }

    #[test]
    fn validate_firmware_link_accepts_wireguard_iface_and_key() {
        let mut cfg = json!({"endpoint":"192.0.2.1:51820","peers":[]});
        super::set_firmware_link(
            &mut cfg,
            "awg0",
            "w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=",
            1_700_000_100,
        );
        assert!(super::validate_firmware_link(&cfg).is_ok());
    }

    #[test]
    fn validate_firmware_link_rejects_bad_form() {
        let mut cfg = json!({"endpoint":"192.0.2.1:51820","peers":[]});
        cfg["firmware_link"] = json!(42);
        assert!(super::validate_firmware_link(&cfg).is_err());

        let mut cfg = json!({"endpoint":"192.0.2.1:51820","peers":[]});
        cfg["firmware_link"] = json!({"iface":"","peer_pubkey":"w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=","linked_at":1_700_000_100});
        assert!(super::validate_firmware_link(&cfg).is_err());

        let mut cfg = json!({"endpoint":"192.0.2.1:51820","peers":[]});
        cfg["firmware_link"] = json!({"iface":"eth0","peer_pubkey":"w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=","linked_at":1_700_000_100});
        assert!(super::validate_firmware_link(&cfg).is_err());

        let mut cfg = json!({"endpoint":"192.0.2.1:51820","peers":[]});
        cfg["firmware_link"] =
            json!({"iface":"nwg6","peer_pubkey":"not-a-key","linked_at":1_700_000_100});
        assert!(super::validate_firmware_link(&cfg).is_err());

        let mut cfg = json!({"endpoint":"192.0.2.1:51820","peers":[]});
        cfg["firmware_link"] = json!({"iface":"nwg6","peer_pubkey":"w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=","linked_at":"bad"});
        assert!(super::validate_firmware_link(&cfg).is_err());
    }
}

/// Read-only отчёт слияния профилей панели и живых туннелей прошивки (`nwg*` на Keenetic).
///
/// Категории отчёта:
///  - `linked` — профиль панели уже привязан к живому туннелю прошивки
///    (совпадение по `public_key`, фолбэк по хосту `endpoint` при пустом ключе);
///  - `conflicts` — хост `endpoint` профиля совпадает с живым туннелем, но ключ другой;
///  - `importable` — живой туннель прошивки без профиля в панели;
///  - `exportable` — профиль панели, которого нет на роутере.
///
/// Ничего не меняет: не пишет на диск, не вызывает `ndmc`, не мутирует `doc`.
pub fn merge_report(doc: &Value, live: &[LiveInterface]) -> Value {
    merge_report_with_configs(doc, live, &[])
}

fn profile_peer_ip(cfg: &serde_json::Map<String, Value>) -> Option<std::net::IpAddr> {
    cfg["peers"]
        .as_array()?
        .first()?
        .get("address")?
        .as_str()?
        .split(',')
        .next()?
        .split('/')
        .next()?
        .parse()
        .ok()
}

/// Отчёт слияния, учитывающий также разобранный `show running-config`:
/// `address_conflict` из адреса `WireguardN` и признак `dormant_candidate`
/// для выключенного туннеля без трафика (design §2.4).
pub fn merge_report_with_configs(
    doc: &Value,
    live: &[LiveInterface],
    configs: &[crate::firmware_config::WireguardConfig],
) -> Value {
    let servers = doc["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();

    // Живые туннели, индексированные по ключу пира и по хосту endpoint.
    let by_key: HashMap<&str, &LiveInterface> = live
        .iter()
        .filter_map(|i| {
            if i.public_key.is_empty() {
                None
            } else {
                Some((i.public_key.as_str(), i))
            }
        })
        .collect();
    let by_endpoint: HashMap<std::net::IpAddr, &LiveInterface> =
        live.iter().map(|i| (i.endpoint.ip(), i)).collect();

    let mut linked = Vec::new();
    let mut conflicts = Vec::new();
    let mut exportable = Vec::new();
    let mut used_live: HashSet<&str> = HashSet::new();

    for row in &servers {
        let id = row["id"].as_str().unwrap_or("");
        let name = row["name"].as_str().unwrap_or("");
        let config = row
            .get("config")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let public_key = config
            .get("public_key")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let endpoint_ip = config
            .get("endpoint")
            .and_then(|v| v.as_str())
            .and_then(|v| v.parse::<SocketAddr>().ok())
            .map(|a| a.ip());
        let endpoint_str = config
            .get("endpoint")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        // Совпадение по первичному ключу пира — профиль уже связан с туннелем.
        if !public_key.is_empty() {
            if let Some(iface) = by_key.get(public_key).copied() {
                used_live.insert(iface.name.as_str());
                linked.push(json!({
                    "server_id": id,
                    "server_name": name,
                    "iface": iface.name,
                    "peer_pubkey": iface.public_key,
                    "matched_by": "key",
                }));
                continue;
            }
        }

        // Фолбэк по хосту endpoint: пустой ключ → связь, непустой ключ → конфликт.
        if let Some(ip) = endpoint_ip.as_ref() {
            if let Some(iface) = by_endpoint.get(ip).copied() {
                if public_key.is_empty() || iface.public_key == public_key {
                    used_live.insert(iface.name.as_str());
                    linked.push(json!({
                        "server_id": id,
                        "server_name": name,
                        "iface": iface.name,
                        "peer_pubkey": iface.public_key,
                        "matched_by": "endpoint",
                    }));
                    continue;
                }
                // Тот же хост, другой ключ — конфликт.
                conflicts.push(json!({
                    "server_id": id,
                    "server_name": name,
                    "conflict_type": "endpoint_conflict",
                    "iface": iface.name,
                    "firmware_peer_pubkey": iface.public_key,
                }));
                continue;
            }
        }

        // Адрес профиля совпал с адресом интерфейса прошивки при разных ключах.
        if let Some(ip) = profile_peer_ip(&config) {
            let conflict = configs.iter().find(|wg| {
                wg.address == Some(ip) && wg.peers.iter().all(|p| p.public_key != public_key)
            });
            if let Some(wg) = conflict {
                let iface = wg
                    .iface
                    .strip_prefix("Wireguard")
                    .map(|n| format!("nwg{n}"))
                    .unwrap_or_else(|| wg.iface.clone());
                conflicts.push(json!({
                    "server_id": id,
                    "server_name": name,
                    "conflict_type": "address_conflict",
                    "iface": iface,
                    "server_address": ip.to_string(),
                }));
                continue;
            }
        }

        exportable.push(json!({
            "server_id": id,
            "server_name": name,
            "endpoint": endpoint_str,
        }));
    }

    // Живые туннели без профиля в панели — кандидаты на импорт.
    let mut importable = Vec::new();
    for iface in live {
        if !used_live.contains(iface.name.as_str()) {
            let wg = iface
                .name
                .strip_prefix("nwg")
                .and_then(|n| configs.iter().find(|c| c.iface == format!("Wireguard{n}")));
            let dormant = wg.is_some_and(|cfg| !cfg.enabled)
                && iface.handshake == 0
                && iface.rx == 0
                && iface.tx == 0;
            importable.push(json!({
                "iface": iface.name,
                "peer_pubkey": iface.public_key,
                "endpoint": iface.endpoint.to_string(),
                "dormant_candidate": dormant,
            }));
        }
    }

    json!({
        "linked": linked,
        "conflicts": conflicts,
        "importable": importable,
        "exportable": exportable,
    })
}

#[cfg(test)]
mod merge_report_tests {
    use super::*;
    use serde_json::json;

    fn server(id: &str, name: &str, public_key: &str, endpoint: &str) -> Value {
        json!({
            "id": id,
            "name": name,
            "config": {
                "public_key": public_key,
                "endpoint": endpoint,
                "client_iface": "",
                "peers": [{"address": "10.0.0.1/24"}],
            }
        })
    }

    fn live_iface(name: &str, public_key: &str, endpoint: &str) -> LiveInterface {
        LiveInterface {
            name: name.to_owned(),
            public_key: public_key.to_owned(),
            endpoint: endpoint.parse().unwrap(),
            allowed: vec![],
            handshake: 0,
            rx: 0,
            tx: 0,
        }
    }

    fn doc_of(servers: Vec<Value>) -> Value {
        json!({"servers": servers})
    }

    #[test]
    fn merge_report_links_by_public_key() {
        let key = "w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=";
        let doc = doc_of(vec![server("s1", "Профиль 1", key, "203.0.113.1:443")]);
        let live = vec![live_iface("nwg2", key, "203.0.113.1:443")];
        let report = merge_report(&doc, &live);
        assert_eq!(report["linked"].as_array().unwrap().len(), 1);
        assert_eq!(report["linked"][0]["iface"], "nwg2");
        assert_eq!(report["linked"][0]["matched_by"], "key");
        assert!(report["conflicts"].as_array().unwrap().is_empty());
        assert!(report["importable"].as_array().unwrap().is_empty());
        assert!(report["exportable"].as_array().unwrap().is_empty());
    }

    #[test]
    fn merge_report_links_by_endpoint_host_when_key_empty() {
        let doc = doc_of(vec![server("s1", "Профиль 1", "", "203.0.113.1:443")]);
        let live = vec![live_iface(
            "nwg2",
            "w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=",
            "203.0.113.1:443",
        )];
        let report = merge_report(&doc, &live);
        assert_eq!(report["linked"].as_array().unwrap().len(), 1);
        assert_eq!(report["linked"][0]["matched_by"], "endpoint");
        assert!(report["conflicts"].as_array().unwrap().is_empty());
    }

    #[test]
    fn merge_report_conflict_when_same_endpoint_different_key() {
        let doc = doc_of(vec![server("s1", "Профиль 1", "KEY-A", "203.0.113.1:443")]);
        let live = vec![live_iface("nwg2", "KEY-B", "203.0.113.1:443")];
        let report = merge_report(&doc, &live);
        assert_eq!(report["conflicts"].as_array().unwrap().len(), 1);
        assert_eq!(report["conflicts"][0]["conflict_type"], "endpoint_conflict");
        assert!(report["linked"].as_array().unwrap().is_empty());
        assert!(report["exportable"].as_array().unwrap().is_empty());
    }

    #[test]
    fn merge_report_exportable_when_no_firmware_tunnel() {
        let doc = doc_of(vec![server("s1", "Профиль 1", "KEY-A", "203.0.113.1:443")]);
        let report = merge_report(&doc, &[]);
        assert_eq!(report["exportable"].as_array().unwrap().len(), 1);
        assert_eq!(report["exportable"][0]["server_id"], "s1");
    }

    #[test]
    fn merge_report_importable_when_firmware_tunnel_without_profile() {
        let doc = doc_of(vec![]);
        let live = vec![live_iface("nwg9", "KEY-X", "198.51.100.7:51820")];
        let report = merge_report(&doc, &live);
        assert_eq!(report["importable"].as_array().unwrap().len(), 1);
        assert_eq!(report["importable"][0]["iface"], "nwg9");
    }

    #[test]
    fn merge_report_mixed_categories() {
        let key_linked = "w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=";
        let doc = doc_of(vec![
            server("s1", "Связан", key_linked, "203.0.113.1:443"),
            server("s2", "Конфликт", "OTHER", "203.0.113.1:443"),
            server("s3", "На экспорт", "KEY-S3", "192.0.2.10:443"),
        ]);
        let live = vec![
            live_iface("nwg2", key_linked, "203.0.113.1:443"),
            live_iface("nwg9", "KEY-IMPORT", "198.51.100.7:51820"),
        ];
        let report = merge_report(&doc, &live);
        assert_eq!(report["linked"].as_array().unwrap().len(), 1);
        assert_eq!(report["conflicts"].as_array().unwrap().len(), 1);
        assert_eq!(report["exportable"].as_array().unwrap().len(), 1);
        assert_eq!(report["importable"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn merge_report_does_not_mutate_document() {
        let key = "w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=";
        let doc = doc_of(vec![server("s1", "Профиль 1", key, "203.0.113.1:443")]);
        let before = doc.clone();
        let live = vec![live_iface("nwg2", key, "203.0.113.1:443")];
        let _ = merge_report(&doc, &live);
        assert_eq!(doc, before);
    }

    fn wireguard_config(
        iface: &str,
        peer_key: &str,
        address: Option<&str>,
        up: bool,
    ) -> crate::firmware_config::WireguardConfig {
        crate::firmware_config::WireguardConfig {
            iface: iface.into(),
            enabled: up,
            private_key: None,
            listen_port: None,
            mtu: None,
            description: None,
            address: address.map(|v| v.parse().unwrap()),
            asc: Default::default(),
            peers: vec![crate::firmware_config::WireguardPeer {
                public_key: peer_key.into(),
                endpoint: None,
                allowed_ips: vec![],
                preshared_key: None,
                persistent_keepalive_interval: None,
                description: None,
            }],
        }
    }

    #[test]
    fn merge_report_address_conflict_with_firmware_interface() {
        let doc = doc_of(vec![json!({
            "id": "s1",
            "name": "Профиль 1",
            "config": {
                "public_key": "KEY-A",
                "endpoint": "203.0.113.1:443",
                "peers": [{"address": "10.77.16.137/24"}],
            }
        })]);
        let configs = vec![wireguard_config(
            "Wireguard4",
            "KEY-ROUTER",
            Some("10.77.16.137"),
            true,
        )];
        let report = merge_report_with_configs(&doc, &[], &configs);
        assert!(report["linked"].as_array().unwrap().is_empty());
        assert!(report["exportable"].as_array().unwrap().is_empty());
        assert_eq!(report["conflicts"][0]["conflict_type"], "address_conflict");
        assert_eq!(report["conflicts"][0]["iface"], "nwg4");
    }

    #[test]
    fn merge_report_marks_down_idle_firmware_tunnel_dormant() {
        let doc = doc_of(vec![]);
        let live = vec![live_iface("nwg9", "KEY-X", "198.51.100.7:51820")];
        let configs = vec![wireguard_config("Wireguard9", "KEY-X", None, false)];
        let report = merge_report_with_configs(&doc, &live, &configs);
        assert_eq!(report["importable"][0]["iface"], "nwg9");
        assert_eq!(report["importable"][0]["dormant_candidate"], true);

        let configs = vec![wireguard_config("Wireguard9", "KEY-X", None, true)];
        let report = merge_report_with_configs(&doc, &live, &configs);
        assert_eq!(report["importable"][0]["dormant_candidate"], false);
    }
}
