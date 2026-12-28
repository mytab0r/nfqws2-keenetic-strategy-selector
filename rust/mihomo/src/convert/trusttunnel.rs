//! Parsing of TrustTunnel `.vpn` files and `trusttunnel://` links into mihomo
//! `type: trusttunnel` proxies.
//!
//! `.vpn` — INI-подобный конфиг с секциями и ключами (`server`, `port`,
//! `username`, `password`, `fingerprint`, `alpn`, `quic`, ...).
//! `trusttunnel://` — URI вида `trusttunnel://<username>:<password>@<server>:<port>?...#<name>`.
//!
//! Whitelisted ключи/параметры: server, port, username, password, fingerprint,
//! alpn, quic, udp, tls, allowinsecure, mux.
//! Пароль — секрет, не попадает в текст ошибок. Лимит 2 MiB.

use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// Лимит размера `.vpn`: 2 MiB.
const MAX_VPN_SIZE: usize = 2 * 1024 * 1024;

/// Ошибка разбора TrustTunnel. Секреты не попадают в текст.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustTunnelError {
    TooLarge { limit: usize },
    BadUri,
    MissingParam { param: String },
    BadParam { param: String },
    UnsupportedParam { param: String },
    BadPort { value: String },
    Empty,
    Io(String),
}

impl std::fmt::Display for TrustTunnelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { limit } => write!(f, "config exceeds {limit} bytes"),
            Self::BadUri => write!(f, "invalid trusttunnel URI"),
            Self::MissingParam { param } => {
                write!(f, "missing required parameter: {param}")
            }
            Self::BadParam { param } => write!(f, "invalid parameter: {param}"),
            Self::UnsupportedParam { param } => {
                write!(f, "unsupported parameter: {param}")
            }
            Self::BadPort { value } => write!(f, "invalid port: {value}"),
            Self::Empty => write!(f, "empty trusttunnel config"),
            Self::Io(msg) => write!(f, "read error: {msg}"),
        }
    }
}

impl std::error::Error for TrustTunnelError {}

/// Разобрать текст `.vpn` в mihomo-узел `type: trusttunnel`.
pub fn parse_trusttunnel_conf(text: &str) -> Result<Value, TrustTunnelError> {
    if text.len() > MAX_VPN_SIZE {
        return Err(TrustTunnelError::TooLarge {
            limit: MAX_VPN_SIZE,
        });
    }
    if text.trim().is_empty() {
        return Err(TrustTunnelError::Empty);
    }

    let mut server: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut username: Option<String> = None;
    let mut password: Option<String> = None;
    let mut fingerprint: Option<String> = None;
    let mut alpn: Option<String> = None;
    let mut quic: Option<bool> = None;
    let mut udp: Option<bool> = None;
    let mut tls: Option<bool> = None;
    let mut allowinsecure: Option<bool> = None;
    let mut mux: Option<bool> = None;

    let mut section: Option<&str> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        // Заголовок секции [Section].
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = Some(name.trim());
            continue;
        }

        let (key, value) = split_kv(line)?;
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() {
            return Err(TrustTunnelError::BadParam {
                param: key.to_string(),
            });
        }
        let key_lower = key.to_ascii_lowercase();

        match key_lower.as_str() {
            "server" => {
                if value.is_empty() {
                    return Err(TrustTunnelError::MissingParam {
                        param: "server".into(),
                    });
                }
                server = Some(value.to_string());
            }
            "port" => {
                if value.is_empty() {
                    return Err(TrustTunnelError::MissingParam {
                        param: "port".into(),
                    });
                }
                let p: u16 = value.parse().map_err(|_| TrustTunnelError::BadPort {
                    value: value.to_string(),
                })?;
                if p == 0 {
                    return Err(TrustTunnelError::BadPort {
                        value: value.to_string(),
                    });
                }
                port = Some(p);
            }
            "username" => {
                if value.is_empty() {
                    return Err(TrustTunnelError::MissingParam {
                        param: "username".into(),
                    });
                }
                username = Some(value.to_string());
            }
            "password" => {
                if value.is_empty() {
                    return Err(TrustTunnelError::MissingParam {
                        param: "password".into(),
                    });
                }
                password = Some(value.to_string());
            }
            "fingerprint" => fingerprint = Some(value.to_string()),
            "alpn" => alpn = Some(value.to_string()),
            "quic" => quic = Some(parse_bool(value)?),
            "udp" => udp = Some(parse_bool(value)?),
            "tls" => tls = Some(parse_bool(value)?),
            "allowinsecure" => allowinsecure = Some(parse_bool(value)?),
            "mux" => mux = Some(parse_bool(value)?),
            other => {
                return Err(TrustTunnelError::UnsupportedParam {
                    param: other.to_string(),
                });
            }
        }
        let _ = section;
    }

    let server = server.ok_or(TrustTunnelError::MissingParam {
        param: "server".into(),
    })?;
    let port = port.ok_or(TrustTunnelError::MissingParam {
        param: "port".into(),
    })?;

    let name = format!("trusttunnel-{server}");

    let mut proxy = Map::new();
    proxy.insert("name".into(), Value::String(name));
    proxy.insert("type".into(), json!("trusttunnel"));
    proxy.insert("server".into(), Value::String(server));
    proxy.insert("port".into(), json!(port));
    if let Some(u) = username {
        proxy.insert("username".into(), Value::String(u));
    }
    if let Some(p) = password {
        proxy.insert("password".into(), Value::String(p));
    }
    if let Some(fp) = fingerprint {
        proxy.insert("fingerprint".into(), Value::String(fp));
    }
    if let Some(a) = alpn {
        proxy.insert("alpn".into(), Value::String(a));
    }
    if let Some(q) = quic {
        proxy.insert("quic".into(), json!(q));
    }
    if let Some(u) = udp {
        proxy.insert("udp".into(), json!(u));
    }
    if let Some(t) = tls {
        proxy.insert("tls".into(), json!(t));
    }
    if let Some(a) = allowinsecure {
        proxy.insert("allowinsecure".into(), json!(a));
    }
    if let Some(m) = mux {
        proxy.insert("mux".into(), json!(m));
    }

    Ok(Value::Object(proxy))
}

/// Разобрать `trusttunnel://` URI в mihomo-узел `type: trusttunnel`.
pub fn parse_trusttunnel_uri(raw: &str) -> Result<Value, TrustTunnelError> {
    let scheme_end = raw.find("://").ok_or(TrustTunnelError::BadUri)?;
    if &raw[..scheme_end] != "trusttunnel" {
        return Err(TrustTunnelError::BadUri);
    }
    let rest = &raw[scheme_end + 3..];

    let (userinfo, at_rest) = rest.split_once('@').ok_or(TrustTunnelError::BadUri)?;
    let (username, password) = match userinfo.split_once(':') {
        Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
        None => (Some(userinfo.to_string()), None),
    };
    if username.as_deref().map(|u| u.is_empty()).unwrap_or(true) {
        return Err(TrustTunnelError::MissingParam {
            param: "username".into(),
        });
    }

    let (authority_query, fragment) = match at_rest.split_once('#') {
        Some((aq, f)) => (aq, Some(f)),
        None => (at_rest, None),
    };
    let (authority, query) = match authority_query.split_once('?') {
        Some((a, q)) => (a, q),
        None => (authority_query, ""),
    };

    let (server, port_str) = split_host_port(authority)?;
    let server = server.trim().trim_matches(|c| c == '[' || c == ']');
    if server.is_empty() {
        return Err(TrustTunnelError::BadUri);
    }
    let port: u16 = port_str.parse().map_err(|_| TrustTunnelError::BadPort {
        value: port_str.to_string(),
    })?;
    if port == 0 {
        return Err(TrustTunnelError::BadPort {
            value: port_str.to_string(),
        });
    }

    let params = parse_query(query)?;
    for k in params.keys() {
        if !TRUSTTUNNEL_PARAMS.contains(&k.as_str()) {
            return Err(TrustTunnelError::UnsupportedParam { param: k.clone() });
        }
    }

    let name = fragment
        .map(percent_decode)
        .unwrap_or_else(|| format!("trusttunnel-{server}"));

    let mut proxy = Map::new();
    proxy.insert("name".into(), Value::String(name));
    proxy.insert("type".into(), json!("trusttunnel"));
    proxy.insert("server".into(), Value::String(server.to_string()));
    proxy.insert("port".into(), json!(port));
    if let Some(u) = username {
        proxy.insert("username".into(), Value::String(u));
    }
    if let Some(p) = password {
        proxy.insert("password".into(), Value::String(p));
    }

    for (k, v) in &params {
        let _ = match k.as_str() {
            "fingerprint" => proxy.insert("fingerprint".into(), Value::String(v.clone())),
            "alpn" => proxy.insert("alpn".into(), Value::String(v.clone())),
            "quic" => proxy.insert("quic".into(), Value::Bool(parse_bool_uri(v)?)),
            "udp" => proxy.insert("udp".into(), Value::Bool(parse_bool_uri(v)?)),
            "tls" => proxy.insert("tls".into(), Value::Bool(parse_bool_uri(v)?)),
            "allowinsecure" => {
                proxy.insert("skip-cert-verify".into(), Value::Bool(parse_bool_uri(v)?))
            }
            "mux" => proxy.insert("mux".into(), Value::Bool(parse_bool_uri(v)?)),
            _ => None,
        };
    }

    Ok(Value::Object(proxy))
}

fn split_kv(line: &str) -> Result<(&str, &str), TrustTunnelError> {
    line.split_once('=').ok_or(TrustTunnelError::BadParam {
        param: line.to_string(),
    })
}

fn split_host_port(authority: &str) -> Result<(&str, &str), TrustTunnelError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']').ok_or(TrustTunnelError::BadUri)?;
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        let port = tail.strip_prefix(':').ok_or(TrustTunnelError::BadUri)?;
        Ok((host, port))
    } else {
        authority.rsplit_once(':').ok_or(TrustTunnelError::BadUri)
    }
}

fn parse_bool(value: &str) -> Result<bool, TrustTunnelError> {
    match value.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Ok(true),
        "off" | "false" | "0" | "no" => Ok(false),
        _ => Err(TrustTunnelError::BadParam {
            param: value.to_string(),
        }),
    }
}

fn parse_bool_uri(value: &str) -> Result<bool, TrustTunnelError> {
    match value.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Ok(true),
        "off" | "false" | "0" | "no" => Ok(false),
        _ => Err(TrustTunnelError::BadParam {
            param: value.to_string(),
        }),
    }
}

fn parse_query(query: &str) -> Result<HashMap<String, String>, TrustTunnelError> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(k);
        let v = percent_decode(v);
        if out.insert(k.clone(), v).is_some() {
            return Err(TrustTunnelError::UnsupportedParam { param: k });
        }
    }
    Ok(out)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Разрешённые query-параметры trusttunnel.
const TRUSTTUNNEL_PARAMS: [&str; 8] = [
    "fingerprint",
    "alpn",
    "quic",
    "udp",
    "tls",
    "allowinsecure",
    "mux",
    "security",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_trusttunnel_conf() {
        let conf = "server=vpn.example.com\n\
                    port=443\n\
                    username=myuser\n\
                    password=mypassword\n\
                    fingerprint=ABC123\n\
                    alpn=h3\n\
                    quic=on\n\
                    udp=on\n\
                    tls=on\n\
                    allowinsecure=1\n\
                    mux=on\n";
        let p = parse_trusttunnel_conf(conf).unwrap();
        assert_eq!(p["type"], "trusttunnel");
        assert_eq!(p["server"], "vpn.example.com");
        assert_eq!(p["port"], 443);
        assert_eq!(p["username"], "myuser");
        assert_eq!(p["password"], "mypassword");
        assert_eq!(p["name"], "trusttunnel-vpn.example.com");
        assert_eq!(p["fingerprint"], "ABC123");
        assert_eq!(p["alpn"], "h3");
        assert_eq!(p["quic"], true);
        assert_eq!(p["udp"], true);
        assert_eq!(p["tls"], true);
        assert_eq!(p["allowinsecure"], true);
        assert_eq!(p["mux"], true);
    }

    #[test]
    fn trusttunnel_conf_with_sections() {
        let conf = "[Connection]\n\
                    server=vpn.example.com\n\
                    port=443\n\
                    [Auth]\n\
                    username=myuser\n\
                    password=secret\n";
        let p = parse_trusttunnel_conf(conf).unwrap();
        assert_eq!(p["server"], "vpn.example.com");
        assert_eq!(p["port"], 443);
        assert_eq!(p["username"], "myuser");
        assert_eq!(p["password"], "secret");
    }

    #[test]
    fn trusttunnel_uri() {
        let uri =
            "trusttunnel://user:pass@vpn.example.com:443?fingerprint=ABC123&alpn=h3&quic=on#my-node";
        let p = parse_trusttunnel_uri(uri).unwrap();
        assert_eq!(p["type"], "trusttunnel");
        assert_eq!(p["server"], "vpn.example.com");
        assert_eq!(p["port"], 443);
        assert_eq!(p["username"], "user");
        assert_eq!(p["password"], "pass");
        assert_eq!(p["name"], "my-node");
        assert_eq!(p["fingerprint"], "ABC123");
        assert_eq!(p["alpn"], "h3");
        assert_eq!(p["quic"], true);
    }

    #[test]
    fn trusttunnel_missing_server_rejected() {
        let conf = "port=443\nusername=u\npassword=p\n";
        let err = parse_trusttunnel_conf(conf).unwrap_err();
        assert!(matches!(err, TrustTunnelError::MissingParam { .. }));
    }

    #[test]
    fn trusttunnel_bad_port_rejected() {
        let conf = "server=x\nport=notaport\n";
        let err = parse_trusttunnel_conf(conf).unwrap_err();
        assert!(matches!(err, TrustTunnelError::BadPort { .. }));
    }

    #[test]
    fn trusttunnel_unsupported_param_rejected() {
        let conf = "server=x\nport=443\nevil=y\n";
        let err = parse_trusttunnel_conf(conf).unwrap_err();
        assert!(matches!(err, TrustTunnelError::UnsupportedParam { .. }));
        assert!(!err.to_string().contains("evil=y"));
    }

    #[test]
    fn trusttunnel_empty_rejected() {
        assert!(matches!(
            parse_trusttunnel_conf(""),
            Err(TrustTunnelError::Empty)
        ));
    }

    #[test]
    fn trusttunnel_password_not_in_error_messages() {
        // Пароль не попадает в текст ошибки при неверном порте.
        let err =
            parse_trusttunnel_uri("trusttunnel://user:secret123@host:notaport").unwrap_err();
        assert!(!err.to_string().contains("secret123"));
    }

    #[test]
    fn trusttunnel_bad_scheme_rejected() {
        let err = parse_trusttunnel_uri("vless://x@y:443").unwrap_err();
        assert!(matches!(err, TrustTunnelError::BadUri));
    }
}
