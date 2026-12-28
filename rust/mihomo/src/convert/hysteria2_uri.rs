//! Parsing of Shadowrocket `hysteria2://` URI links into mihomo `type: hysteria2` proxies.
//!
//! Per the reference converter (`Simonerrror/ShadowRocket`):
//!   `hysteria2://<password>@<server>:<port>?sni=...&alpn=...&...#<name>`
//!
//! Whitelisted query params: sni, alpn, fp, obfs, obfs-host, up, down, udp,
//! allowinsecure, mux, fast-open. Пароль — секрет, не попадает в текст ошибок.

use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// Ошибка разбора `hysteria2://` URI. Секреты не попадают в текст.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hysteria2Error {
    BadUri,
    MissingParam { param: String },
    BadParam { param: String },
    UnsupportedParam { param: String },
}

impl std::fmt::Display for Hysteria2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadUri => write!(f, "invalid hysteria2 URI"),
            Self::MissingParam { param } => {
                write!(f, "missing required parameter: {param}")
            }
            Self::BadParam { param } => write!(f, "invalid parameter: {param}"),
            Self::UnsupportedParam { param } => {
                write!(f, "unsupported parameter: {param}")
            }
        }
    }
}

impl std::error::Error for Hysteria2Error {}

/// Разобрать `hysteria2://` URI в mihomo-узел `type: hysteria2`.
pub fn parse_hysteria2_uri(raw: &str) -> Result<Value, Hysteria2Error> {
    let scheme_end = raw.find("://").ok_or(Hysteria2Error::BadUri)?;
    if &raw[..scheme_end] != "hysteria2" {
        return Err(Hysteria2Error::BadUri);
    }
    let rest = &raw[scheme_end + 3..];

    let (password, at_rest) = rest.split_once('@').ok_or(Hysteria2Error::BadUri)?;
    if password.is_empty() {
        return Err(Hysteria2Error::MissingParam {
            param: "password".into(),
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
        return Err(Hysteria2Error::BadUri);
    }
    let port: u16 = port_str.parse().map_err(|_| Hysteria2Error::BadParam {
        param: "port".into(),
    })?;
    if port == 0 {
        return Err(Hysteria2Error::BadParam {
            param: "port".into(),
        });
    }

    let params = parse_query(query)?;
    for k in params.keys() {
        if !HYSTERIA2_PARAMS.contains(&k.as_str()) {
            return Err(Hysteria2Error::UnsupportedParam { param: k.clone() });
        }
    }

    let name = fragment
        .map(percent_decode)
        .unwrap_or_else(|| format!("hysteria2-{server}"));

    let mut proxy = Map::new();
    proxy.insert("name".into(), Value::String(name));
    proxy.insert("type".into(), json!("hysteria2"));
    proxy.insert("server".into(), Value::String(server.to_string()));
    proxy.insert("port".into(), json!(port));
    proxy.insert("password".into(), Value::String(password.to_string()));

    // Hysteria2 requires TLS when sni is present.
    if params.contains_key("sni") {
        proxy.insert("tls".into(), json!(true));
    }

    for (k, v) in &params {
        let _ = match k.as_str() {
            "sni" => proxy.insert("sni".into(), Value::String(v.clone())),
            "alpn" => proxy.insert("alpn".into(), Value::String(v.clone())),
            "fp" => proxy.insert("client-fingerprint".into(), Value::String(v.clone())),
            "obfs" => proxy.insert("obfs".into(), Value::String(v.clone())),
            "obfs-host" => proxy.insert("obfs-host".into(), Value::String(v.clone())),
            "up" => {
                if let Ok(n) = v.parse::<u64>() {
                    proxy.insert("up".into(), json!(n))
                } else {
                    None
                }
            }
            "down" => {
                if let Ok(n) = v.parse::<u64>() {
                    proxy.insert("down".into(), json!(n))
                } else {
                    None
                }
            }
            "udp" => proxy.insert("udp".into(), Value::Bool(v == "true" || v == "1")),
            "allowinsecure" => proxy.insert(
                "skip-cert-verify".into(),
                Value::Bool(v == "true" || v == "1"),
            ),
            "mux" => proxy.insert("mux".into(), Value::Bool(v == "true" || v == "1")),
            "fast-open" => proxy.insert("fast-open".into(), Value::Bool(v == "true" || v == "1")),
            _ => None, // tls handled above
        };
    }

    Ok(Value::Object(proxy))
}

fn split_host_port(authority: &str) -> Result<(&str, &str), Hysteria2Error> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']').ok_or(Hysteria2Error::BadUri)?;
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        let port = tail.strip_prefix(':').ok_or(Hysteria2Error::BadUri)?;
        Ok((host, port))
    } else {
        authority.rsplit_once(':').ok_or(Hysteria2Error::BadUri)
    }
}

fn parse_query(query: &str) -> Result<HashMap<String, String>, Hysteria2Error> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(k);
        let v = percent_decode(v);
        if out.insert(k.clone(), v).is_some() {
            return Err(Hysteria2Error::UnsupportedParam { param: k });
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

/// Разрешённые query-параметры hysteria2.
const HYSTERIA2_PARAMS: [&str; 11] = [
    "sni",
    "alpn",
    "fp",
    "obfs",
    "obfs-host",
    "up",
    "down",
    "udp",
    "allowinsecure",
    "mux",
    "fast-open",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_hysteria2_uri() {
        let uri =
            "hysteria2://password@1.2.3.4:443?sni=example.com&alpn=h3&up=100&down=200#my-node";
        let p = parse_hysteria2_uri(uri).unwrap();
        assert_eq!(p["type"], "hysteria2");
        assert_eq!(p["server"], "1.2.3.4");
        assert_eq!(p["port"], 443);
        assert_eq!(p["password"], "password");
        assert_eq!(p["name"], "my-node");
        assert_eq!(p["sni"], "example.com");
        assert_eq!(p["alpn"], "h3");
        assert_eq!(p["up"], 100);
        assert_eq!(p["down"], 200);
        assert_eq!(p["tls"], true);
    }

    #[test]
    fn hysteria2_with_allowinsecure() {
        let uri = "hysteria2://pass@host.example.com:443?sni=example.com&allowinsecure=1#n";
        let p = parse_hysteria2_uri(uri).unwrap();
        assert_eq!(p["skip-cert-verify"], true);
    }

    #[test]
    fn hysteria2_unsupported_param_rejected() {
        let uri = "hysteria2://pass@1.2.3.4:443?evil=x";
        let err = parse_hysteria2_uri(uri).unwrap_err();
        assert!(matches!(err, Hysteria2Error::UnsupportedParam { .. }));
        assert!(err.to_string().contains("evil"));
    }

    #[test]
    fn hysteria2_missing_password_rejected() {
        let uri = "hysteria2://@1.2.3.4:443";
        let err = parse_hysteria2_uri(uri).unwrap_err();
        assert!(matches!(err, Hysteria2Error::MissingParam { .. }));
    }

    #[test]
    fn hysteria2_password_not_in_error_messages() {
        let uri = "hysteria2://secret-password@1.2.3.4:0";
        let err = parse_hysteria2_uri(uri).unwrap_err();
        assert!(!err.to_string().contains("secret-password"));
    }

    #[test]
    fn hysteria2_bad_scheme_rejected() {
        let err = parse_hysteria2_uri("vless://x@y:443").unwrap_err();
        assert!(matches!(err, Hysteria2Error::BadUri));
    }
}
