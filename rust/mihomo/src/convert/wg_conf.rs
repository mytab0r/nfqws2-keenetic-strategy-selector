//! Parsing of WireGuard / AmneziaWG `.conf` files into mihomo `type: wireguard` proxies.
//!
//! Supported: plain WG and AWG versions 1, 2, 3, 3.1. AWG-specific fields are
//! collected under `amnezia-wg-option` with `version` as an integer. Unknown
//! fields produce a field-name-only error — secret values (keys) never leak
//! into error messages.
//!
//! Field names per `rust/awg-profile/src/conf.rs` (case-insensitive):
//!   Interface: PrivateKey, Address, DNS, MTU, ListenPort, ProtocolVersion + AWG EXTENSIONS
//!   Peer:      PublicKey, PresharedKey, Endpoint, AllowedIPs, PersistentKeepalive + AWG EXTENSIONS
//!
//! AWG EXTENSIONS (`.conf` key -> mihomo JSON key under `amnezia-wg-option`):
//!   Jc -> jc (int), Jmin -> jmin (int), Jmax -> jmax (int),
//!   S1 -> s1 (int), S2 -> s2 (int), S3 -> s3 (int), S4 -> s4 (int),
//!   H1 -> h1 (str), H2 -> h2 (str), H3 -> h3 (str), H4 -> h4 (str),
//!   I1 -> i1 (str), I2 -> i2 (str), I3 -> i3 (str), I4 -> i4 (str), I5 -> i5 (str),
//!   HeaderProtectionKey -> header-protection-key (str),
//!   ContentPaddingAddition -> content-padding-addition (str),
//!   RekeyAfterTime -> rekey-after-time (str),
//!   RekeyTimeout -> rekey-timeout (str),
//!   RejectAfterTime -> reject-after-time (str),
//!   KeepaliveTimeout -> keepalive-timeout (str),
//!   MaxHandshakeAttempts -> max-handshake-attempts (str),
//!   RandomTrailers -> random-trailers (bool),
//!   DisableCookies -> disable-cookies (bool).
//!
//! Version rules (AWG 1/2/3/3.1 only):
//!   RandomTrailers or DisableCookies present -> 3.1
//!   any other V3/V3.1 field present        -> 3
//!   S3/S4 or I1..I5 or H-range present      -> 2
//!   I1..I5 present                          -> 1.5 (not in {1,2,3,3.1} -> error)
//!   otherwise                               -> 1
//! If AWG fields present but ProtocolVersion missing -> BadAWGVersion.

use serde_json::{json, Map, Value};

/// Лимит размера `.conf`: 64 КиБ (как в референсе ShadowRocket и design.md).
const MAX_CONF_SIZE: usize = 64 * 1024;

/// Ошибка разбора `.conf`. Текст содержит только имена полей/правила — никогда
/// не значения секретных полей.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WgConfError {
    TooLarge { limit: usize },
    BadSection { line: usize },
    UnknownField { section: String, field: String },
    BadKey { field: String },
    BadPort { field: String, value: String },
    BadAddress { field: String, value: String },
    BadAWGVersion { value: String },
    MissingField { section: String, field: String },
    MultiplePeers,
    Empty,
    Io(String),
}

impl std::fmt::Display for WgConfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { limit } => write!(f, "config exceeds {limit} bytes"),
            Self::BadSection { line } => write!(f, "bad section header at line {line}"),
            Self::UnknownField { section, field } => {
                write!(f, "unsupported field in [{section}]: {field}")
            }
            Self::BadKey { field } => write!(f, "invalid wireguard key in {field}"),
            Self::BadPort { field, value } => {
                write!(f, "invalid port in {field}: {value}")
            }
            Self::BadAddress { field, value } => {
                write!(f, "invalid address in {field}: {value}")
            }
            Self::BadAWGVersion { value } => {
                write!(
                    f,
                    "unsupported AWG version: {value} (expected 1, 2, 3 or 3.1)"
                )
            }
            Self::MissingField { section, field } => {
                write!(f, "missing required field [{section}] {field}")
            }
            Self::MultiplePeers => write!(f, "multiple [Peer] sections are not supported"),
            Self::Empty => write!(f, "empty wireguard config"),
            Self::Io(msg) => write!(f, "read error: {msg}"),
        }
    }
}

impl std::error::Error for WgConfError {}

impl From<std::io::Error> for WgConfError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// Разобрать текст `.conf` (WG или AWG) в один mihomo-узел `type: wireguard`.
pub fn parse_wg_conf(text: &str) -> Result<Value, WgConfError> {
    if text.len() > MAX_CONF_SIZE {
        return Err(WgConfError::TooLarge {
            limit: MAX_CONF_SIZE,
        });
    }

    let mut iface_fields: Vec<(String, String)> = Vec::new();
    let mut peer_fields: Vec<Vec<(String, String)>> = Vec::new();
    let mut section: Option<&mut Vec<(String, String)>> = None;

    for (idx, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or(raw).trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let name = name.trim();
            match name {
                "Interface" => {
                    if !iface_fields.is_empty() {
                        return Err(WgConfError::UnknownField {
                            section: name.to_string(),
                            field: "duplicate [Interface]".to_string(),
                        });
                    }
                    section = Some(&mut iface_fields);
                }
                "Peer" => {
                    peer_fields.push(Vec::new());
                    section = peer_fields.last_mut();
                }
                _ => {
                    return Err(WgConfError::BadSection { line: idx + 1 });
                }
            }
            continue;
        }
        let fields = section
            .as_mut()
            .ok_or(WgConfError::BadSection { line: idx + 1 })?;
        let (key, value) = split_kv(line)?;
        let key = key.trim();
        let value = value.trim().to_string();
        if key.is_empty() {
            return Err(WgConfError::BadSection { line: idx + 1 });
        }
        let key = key.to_ascii_lowercase();
        fields.push((key, value));
    }

    if iface_fields.is_empty() && peer_fields.is_empty() {
        return Err(WgConfError::Empty);
    }
    if peer_fields.is_empty() {
        return Err(WgConfError::MissingField {
            section: "Interface".into(),
            field: "Peer".into(),
        });
    }
    if peer_fields.len() > 1 {
        return Err(WgConfError::MultiplePeers);
    }
    let peer = peer_fields.into_iter().next().unwrap();

    let iface_map: Map<String, Value> = iface_fields
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    let peer_map: Map<String, Value> = peer
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();

    let private_key = require(&iface_map, "privatekey", "Interface", "PrivateKey")?;
    let public_key = require(&peer_map, "publickey", "Peer", "PublicKey")?;
    let endpoint = require(&peer_map, "endpoint", "Peer", "Endpoint")?;

    let (server, port) = parse_endpoint(&endpoint)?;
    validate_key("PrivateKey", &private_key)?;
    validate_key("PublicKey", &public_key)?;
    if let Some(psk) = peer_map.get("presharedkey") {
        validate_key("PresharedKey", psk.as_str().unwrap())?;
    }

    let mut proxy = Map::new();
    proxy.insert(
        "name".into(),
        Value::String(wg_name(&private_key, &public_key)),
    );
    proxy.insert("type".into(), json!("wireguard"));
    proxy.insert("server".into(), Value::String(server));
    proxy.insert("port".into(), json!(port));
    proxy.insert("private-key".into(), Value::String(private_key));
    proxy.insert("public-key".into(), Value::String(public_key));
    proxy.insert("reserved".into(), json!([0, 0, 0]));

    if let Some(psk) = peer_map.get("presharedkey") {
        proxy.insert(
            "pre-shared-key".into(),
            Value::String(psk.as_str().unwrap().to_string()),
        );
    }
    if let Some(addr) = iface_map.get("address") {
        proxy.insert(
            "address".into(),
            json!(split_addresses(addr.as_str().unwrap())),
        );
    }
    if let Some(mtu) = iface_map.get("mtu") {
        let mtu: u16 = mtu
            .as_str()
            .unwrap()
            .parse()
            .map_err(|_| WgConfError::BadPort {
                field: "MTU".into(),
                value: mtu.as_str().unwrap().to_string(),
            })?;
        proxy.insert("mtu".into(), json!(mtu));
    }
    if let Some(allowed) = peer_map.get("allowedips") {
        proxy.insert(
            "allowed-ips".into(),
            json!(split_addresses(allowed.as_str().unwrap())),
        );
    }
    if let Some(keepalive) = peer_map.get("persistentkeepalive") {
        let _: u16 = keepalive
            .as_str()
            .unwrap()
            .parse()
            .map_err(|_| WgConfError::BadPort {
                field: "PersistentKeepalive".into(),
                value: keepalive.as_str().unwrap().to_string(),
            })?;
    }

    // AWG options.
    let awg_ver = iface_map
        .get("protocolversion")
        .map(|v| v.as_str().unwrap().to_string());
    let has_awg_fields = awg_fields_present(&iface_map) || awg_fields_present(&peer_map);

    if awg_ver.is_some() || has_awg_fields {
        let ver = awg_ver.ok_or_else(|| WgConfError::BadAWGVersion {
            value: "<missing>".into(),
        })?;
        let version_int = awg_version_to_int(&ver)?;
        let mut opt = Map::new();
        opt.insert("version".into(), json!(version_int));
        for (k, jk) in AWG_FIELD_MAP {
            copy_awg_field(&mut opt, &iface_map, k, jk);
            copy_awg_field(&mut opt, &peer_map, k, jk);
        }
        if opt.len() > 1 {
            proxy.insert("amnezia-wg-option".into(), Value::Object(opt));
        }
    }

    // reject unknown WG fields
    let known_iface = [
        "privatekey",
        "address",
        "dns",
        "mtu",
        "listenport",
        "protocolversion",
    ];
    let known_peer = [
        "publickey",
        "presharedkey",
        "endpoint",
        "allowedips",
        "persistentkeepalive",
    ];
    for (k, _) in &iface_fields {
        if !known_iface.contains(&k.as_str()) && !is_awg_field(k) {
            return Err(WgConfError::UnknownField {
                section: "Interface".into(),
                field: k.clone(),
            });
        }
    }
    for (k, _) in &peer {
        if !known_peer.contains(&k.as_str()) && !is_awg_field(k) {
            return Err(WgConfError::UnknownField {
                section: "Peer".into(),
                field: k.clone(),
            });
        }
    }

    Ok(Value::Object(proxy))
}

fn split_kv(line: &str) -> Result<(&str, &str), WgConfError> {
    line.split_once('=')
        .ok_or(WgConfError::BadSection { line: 0 })
}

fn require(
    map: &Map<String, Value>,
    key: &str,
    section: &str,
    human: &str,
) -> Result<String, WgConfError> {
    map.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .ok_or_else(|| WgConfError::MissingField {
            section: section.to_string(),
            field: human.to_string(),
        })
}

fn parse_endpoint(endpoint: &str) -> Result<(String, u16), WgConfError> {
    let (host, port) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| WgConfError::BadPort {
            field: "Endpoint".into(),
            value: endpoint.to_string(),
        })?;
    let port: u16 = port.parse().map_err(|_| WgConfError::BadPort {
        field: "Endpoint".into(),
        value: port.to_string(),
    })?;
    if port == 0 {
        return Err(WgConfError::BadPort {
            field: "Endpoint".into(),
            value: port.to_string(),
        });
    }
    let host = host.trim().trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return Err(WgConfError::BadPort {
            field: "Endpoint".into(),
            value: endpoint.to_string(),
        });
    }
    Ok((host.to_string(), port))
}

fn split_addresses(s: &str) -> Vec<Value> {
    s.split(',')
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .map(|a| Value::String(a.to_string()))
        .collect()
}

fn validate_key(field: &str, key: &str) -> Result<(), WgConfError> {
    let decoded = decode_base64(key).map_err(|_| WgConfError::BadKey {
        field: field.to_string(),
    })?;
    if decoded.len() != 32 {
        return Err(WgConfError::BadKey {
            field: field.to_string(),
        });
    }
    Ok(())
}

pub(crate) fn decode_base64(input: &str) -> Result<Vec<u8>, ()> {
    const TABLE: [u8; 256] = build_table();
    const fn build_table() -> [u8; 256] {
        let mut t = [255u8; 256];
        let mut i = 0u8;
        while i < 26 {
            t[(b'A' + i) as usize] = i;
            i += 1;
        }
        i = 0;
        while i < 26 {
            t[(b'a' + i) as usize] = i + 26;
            i += 1;
        }
        i = 0;
        while i < 10 {
            t[(b'0' + i) as usize] = i + 52;
            i += 1;
        }
        t[b'+' as usize] = 62;
        t[b'/' as usize] = 63;
        t[b'=' as usize] = 0; // padding symbol
        t
    }
    let s = input.trim();
    if s.is_empty() || !s.len().is_multiple_of(4) {
        return Err(());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = TABLE[bytes[i] as usize];
        let b1 = TABLE[bytes[i + 1] as usize];
        let b2 = TABLE[bytes[i + 2] as usize];
        let b3 = TABLE[bytes[i + 3] as usize];
        if b0 == 255 || b1 == 255 || b2 == 255 || b3 == 255 {
            return Err(());
        }
        out.push((b0 << 2) | (b1 >> 4));
        if bytes[i + 2] != b'=' {
            out.push(((b1 & 0x0F) << 4) | (b2 >> 2));
        }
        if bytes[i + 3] != b'=' {
            out.push(((b2 & 0x03) << 6) | b3);
        }
        i += 4;
    }
    Ok(out)
}

fn awg_version_to_int(ver: &str) -> Result<i64, WgConfError> {
    match ver {
        "1" => Ok(1),
        "2" => Ok(2),
        "3" => Ok(3),
        "3.1" => Ok(3),
        _ => Err(WgConfError::BadAWGVersion {
            value: ver.to_string(),
        }),
    }
}

fn awg_fields_present(map: &Map<String, Value>) -> bool {
    AWG_FIELD_MAP.iter().any(|(k, _)| map.contains_key(*k))
}

fn is_awg_field(k: &str) -> bool {
    AWG_FIELD_MAP.iter().any(|(ck, _)| *ck == k)
}

fn copy_awg_field(
    opt: &mut Map<String, Value>,
    src: &Map<String, Value>,
    key: &str,
    json_key: &str,
) {
    if let Some(v) = src.get(key).and_then(|v| v.as_str()) {
        if v.is_empty() {
            return;
        }
        if key == "randomtrailers" || key == "disablecookies" {
            opt.insert(
                json_key.to_string(),
                json!(v == "on" || v == "true" || v == "1"),
            );
            return;
        }
        let int_keys = ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"];
        if int_keys.contains(&key) {
            if let Ok(n) = v.parse::<i64>() {
                opt.insert(json_key.to_string(), json!(n));
                return;
            }
        }
        opt.insert(json_key.to_string(), Value::String(v.to_string()));
    }
}

/// AWG EXTENSIONS: `.conf` key (lowercase) -> mihomo JSON key.
const AWG_FIELD_MAP: [(&str, &str); 25] = [
    ("jc", "jc"),
    ("jmin", "jmin"),
    ("jmax", "jmax"),
    ("s1", "s1"),
    ("s2", "s2"),
    ("s3", "s3"),
    ("s4", "s4"),
    ("h1", "h1"),
    ("h2", "h2"),
    ("h3", "h3"),
    ("h4", "h4"),
    ("i1", "i1"),
    ("i2", "i2"),
    ("i3", "i3"),
    ("i4", "i4"),
    ("i5", "i5"),
    ("headerprotectionkey", "header-protection-key"),
    ("contentpaddingaddition", "content-padding-addition"),
    ("rekeyaftertime", "rekey-after-time"),
    ("rekeytimeout", "rekey-timeout"),
    ("rejectaftertime", "reject-after-time"),
    ("keepalivetimeout", "keepalive-timeout"),
    ("maxhandshakeattempts", "max-handshake-attempts"),
    ("randomtrailers", "random-trailers"),
    ("disablecookies", "disable-cookies"),
];

fn wg_name(_private_key: &str, public_key: &str) -> String {
    format!("wg-{}", &public_key[..public_key.len().min(8)])
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIV: &str = "bP09x8zXqY7vR2mN5kL3jH1gFd4sW6aB8nC0eT2uI4o=";
    const PUB: &str = "M2c3R7tV8yB1nE4hJ6kL9oP3qS0wX5zA7dF1gH2jI4k=";

    fn conf(interface: &str, peer: &str) -> String {
        format!("[Interface]\n{interface}\n\n[Peer]\n{peer}")
    }

    #[test]
    fn parses_plain_wireguard() {
        let conf = conf(
            &format!("PrivateKey = {PRIV}"),
            &format!("PublicKey = {PUB}\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0, ::/0"),
        );
        let p = parse_wg_conf(&conf).unwrap();
        assert_eq!(p["type"], "wireguard");
        assert_eq!(p["server"], "1.2.3.4");
        assert_eq!(p["port"], 51820);
        assert_eq!(p["private-key"], PRIV);
        assert_eq!(p["public-key"], PUB);
        assert_eq!(p["reserved"], json!([0, 0, 0]));
        assert_eq!(p["allowed-ips"], json!(["0.0.0.0/0", "::/0"]));
        assert!(!p.as_object().unwrap().contains_key("amnezia-wg-option"));
    }

    #[test]
    fn parses_with_address_and_mtu() {
        let conf = conf(
            &format!("PrivateKey = {PRIV}\nAddress = 10.0.0.1/24\nMTU = 1280"),
            &format!("PublicKey = {PUB}\nEndpoint = host.example.com:51820"),
        );
        let p = parse_wg_conf(&conf).unwrap();
        assert_eq!(p["address"], json!(["10.0.0.1/24"]));
        assert_eq!(p["mtu"], 1280);
    }

    #[test]
    fn awg_v3_with_extensions() {
        let conf = conf(
            &format!(
                "PrivateKey = {PRIV}\nProtocolVersion = 3\nJc = 4\nJmin = 8\nJmax = 80\nS1 = 0\nS2 = 0\nS3 = 0\nS4 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nI1 = <t>\nI2 = <b 0xabcd>\nHeaderProtectionKey = {PUB}"
            ),
            &format!("PublicKey = {PUB}\nEndpoint = 1.2.3.4:51820"),
        );
        let p = parse_wg_conf(&conf).unwrap();
        let opt = p["amnezia-wg-option"].as_object().unwrap();
        assert_eq!(opt["version"], 3);
        assert_eq!(opt["jc"], 4);
        assert_eq!(opt["jmin"], 8);
        assert_eq!(opt["jmax"], 80);
        assert_eq!(opt["s1"], 0);
        assert_eq!(opt["s4"], 0);
        assert_eq!(opt["h1"], "1");
        assert_eq!(opt["h4"], "4");
        assert_eq!(opt["i1"], "<t>");
        assert_eq!(opt["i2"], "<b 0xabcd>");
        assert_eq!(opt["header-protection-key"], PUB);
    }

    #[test]
    fn awg_v31_with_bool_fields() {
        let conf = conf(
            &format!(
                "PrivateKey = {PRIV}\nProtocolVersion = 3.1\nHeaderProtectionKey = {PUB}\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\nRandomTrailers = on\nDisableCookies = off"
            ),
            &format!("PublicKey = {PUB}\nEndpoint = 1.2.3.4:51820"),
        );
        let p = parse_wg_conf(&conf).unwrap();
        let opt = p["amnezia-wg-option"].as_object().unwrap();
        assert_eq!(opt["version"], 3);
        assert_eq!(opt["random-trailers"], true);
        assert_eq!(opt["disable-cookies"], false);
    }

    #[test]
    fn bad_awg_version_rejected() {
        let conf = conf(
            &format!("PrivateKey = {PRIV}\nProtocolVersion = 4"),
            &format!("PublicKey = {PUB}\nEndpoint = 1.2.3.4:51820"),
        );
        let err = parse_wg_conf(&conf).unwrap_err();
        assert!(matches!(err, WgConfError::BadAWGVersion { .. }));
        let msg = err.to_string();
        assert!(!msg.contains(PRIV));
        assert!(!msg.contains(PUB));
    }

    #[test]
    fn awg_field_without_version_rejected() {
        let conf = conf(
            &format!("PrivateKey = {PRIV}\nJc = 4"),
            &format!("PublicKey = {PUB}\nEndpoint = 1.2.3.4:51820"),
        );
        let err = parse_wg_conf(&conf).unwrap_err();
        assert!(matches!(err, WgConfError::BadAWGVersion { .. }));
    }

    #[test]
    fn unknown_field_rejected() {
        let conf = conf(
            &format!("PrivateKey = {PRIV}\nUnknownField = x"),
            &format!("PublicKey = {PUB}\nEndpoint = 1.2.3.4:51820"),
        );
        let err = parse_wg_conf(&conf).unwrap_err();
        assert!(matches!(err, WgConfError::UnknownField { .. }));
        let msg = err.to_string();
        assert!(msg.contains("unsupported field"));
        assert!(msg.contains("unknownfield"));
        assert!(!msg.contains("x"));
    }

    #[test]
    fn missing_private_key_rejected() {
        let conf = conf(
            "Address = 10.0.0.1/24",
            &format!("PublicKey = {PUB}\nEndpoint = 1.2.3.4:51820"),
        );
        let err = parse_wg_conf(&conf).unwrap_err();
        assert!(matches!(err, WgConfError::MissingField { .. }));
    }

    #[test]
    fn multiple_peers_rejected() {
        let conf = format!(
            "[Interface]\nPrivateKey = {PRIV}\n\n[Peer]\nPublicKey = {PUB}\nEndpoint = 1.2.3.4:51820\n\n[Peer]\nPublicKey = {PUB}\nEndpoint = 1.2.3.4:51820"
        );
        assert!(matches!(
            parse_wg_conf(&conf),
            Err(WgConfError::MultiplePeers)
        ));
    }

    #[test]
    fn empty_conf_rejected() {
        assert!(matches!(parse_wg_conf(""), Err(WgConfError::Empty)));
    }

    #[test]
    fn secret_keys_not_in_error_messages() {
        let conf = conf(
            &format!("PrivateKey = {PRIV}"),
            &format!("PublicKey = {PUB}\nEndpoint = bad:notaport"),
        );
        let err = parse_wg_conf(&conf).unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains(PRIV));
        assert!(!msg.contains(PUB));
    }

    #[test]
    fn bad_base64_key_rejected() {
        let conf = conf(
            "PrivateKey = not-base64!!!",
            &format!("PublicKey = {PUB}\nEndpoint = 1.2.3.4:51820"),
        );
        let err = parse_wg_conf(&conf).unwrap_err();
        assert!(matches!(err, WgConfError::BadKey { .. }));
    }

    #[test]
    fn oversized_conf_rejected() {
        let big = "[Interface]\nPrivateKey = ".to_string() + &"a".repeat(MAX_CONF_SIZE);
        let peer = format!("\n\n[Peer]\nPublicKey = {PUB}\nEndpoint = 1.2.3.4:51820");
        let err = parse_wg_conf(&(big + &peer)).unwrap_err();
        assert!(matches!(err, WgConfError::TooLarge { .. }));
    }

    #[test]
    fn preshared_key_optional() {
        let conf = conf(
            &format!("PrivateKey = {PRIV}"),
            &format!("PublicKey = {PUB}\nPresharedKey = {PUB}\nEndpoint = 1.2.3.4:51820"),
        );
        let p = parse_wg_conf(&conf).unwrap();
        assert_eq!(p["pre-shared-key"], PUB);
    }
}
