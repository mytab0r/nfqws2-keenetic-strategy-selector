//! Parsing of Shadowrocket `mieru://` URI links into mihomo `type: mieru` proxies.
//!
//! Per the reference converter (`Simonerrror/ShadowRocket`):
//!   `mieru://<password>@<server>:<port>?sni=...&alpn=...#<name>`
//!
//! Whitelisted query params: sni, alpn, fp, type, path, host, udp, allowinsecure, mux.
//! Пароль — секрет, не попадает в текст ошибок.

use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// Ошибка разбора `mieru://` URI. Секреты не попадают в текст.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MieruError {
    BadUri,
    MissingParam { param: String },
    BadParam { param: String },
    UnsupportedParam { param: String },
}

impl std::fmt::Display for MieruError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadUri => write!(f, "invalid mieru URI"),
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

impl std::error::Error for MieruError {}

/// Разобрать `mieru://` URI в mihomo-узел `type: mieru`.
pub fn parse_mieru_uri(raw: &str) -> Result<Value, MieruError> {
    let scheme_end = raw.find("://").ok_or(MieruError::BadUri)?;
    if &raw[..scheme_end] != "mieru" {
        return Err(MieruError::BadUri);
    }
    let rest = &raw[scheme_end + 3..];

    let (password, at_rest) = rest.split_once('@').ok_or(MieruError::BadUri)?;
    if password.is_empty() {
        return Err(MieruError::MissingParam {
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
        return Err(MieruError::BadUri);
    }
    let port: u16 = port_str.parse().map_err(|_| MieruError::BadParam {
        param: "port".into(),
    })?;
    if port == 0 {
        return Err(MieruError::BadParam {
            param: "port".into(),
        });
    }

    let params = parse_query(query)?;
    for k in params.keys() {
        if !MIERU_PARAMS.contains(&k.as_str()) {
            return Err(MieruError::UnsupportedParam { param: k.clone() });
        }
    }

    let name = fragment
        .map(percent_decode)
        .unwrap_or_else(|| format!("mieru-{server}"));

    let mut proxy = Map::new();
    proxy.insert("name".into(), Value::String(name));
    proxy.insert("type".into(), json!("mieru"));
    proxy.insert("server".into(), Value::String(server.to_string()));
    proxy.insert("port".into(), json!(port));
    proxy.insert("password".into(), Value::String(password.to_string()));

    for (k, v) in &params {
        let _ = match k.as_str() {
            "sni" => proxy.insert("sni".into(), Value::String(v.clone())),
            "alpn" => proxy.insert("alpn".into(), Value::String(v.clone())),
            "fp" => proxy.insert("client-fingerprint".into(), Value::String(v.clone())),
            "type" => proxy.insert("network".into(), Value::String(v.clone())),
            "path" => proxy.insert("path".into(), Value::String(v.clone())),
            "host" => proxy.insert("host".into(), Value::String(v.clone())),
            "udp" => proxy.insert("udp".into(), Value::Bool(v == "true" || v == "1")),
            "allowinsecure" => proxy.insert(
                "skip-cert-verify".into(),
                Value::Bool(v == "true" || v == "1"),
            ),
            "mux" => proxy.insert("mux".into(), Value::Bool(v == "true" || v == "1")),
            _ => None,
        };
    }

    Ok(Value::Object(proxy))
}

fn split_host_port(authority: &str) -> Result<(&str, &str), MieruError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']').ok_or(MieruError::BadUri)?;
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        let port = tail.strip_prefix(':').ok_or(MieruError::BadUri)?;
        Ok((host, port))
    } else {
        authority.rsplit_once(':').ok_or(MieruError::BadUri)
    }
}

fn parse_query(query: &str) -> Result<HashMap<String, String>, MieruError> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(k);
        let v = percent_decode(v);
        if out.insert(k.clone(), v).is_some() {
            return Err(MieruError::UnsupportedParam { param: k });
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

/// Разрешённые query-параметры mieru.
const MIERU_PARAMS: [&str; 9] = [
    "sni",
    "alpn",
    "fp",
    "type",
    "path",
    "host",
    "udp",
    "allowinsecure",
    "mux",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_mieru_uri() {
        let uri = "mieru://password@1.2.3.4:443?sni=example.com&alpn=h3#my-node";
        let p = parse_mieru_uri(uri).unwrap();
        assert_eq!(p["type"], "mieru");
        assert_eq!(p["server"], "1.2.3.4");
        assert_eq!(p["port"], 443);
        assert_eq!(p["password"], "password");
        assert_eq!(p["name"], "my-node");
        assert_eq!(p["sni"], "example.com");
        assert_eq!(p["alpn"], "h3");
    }

    #[test]
    fn mieru_with_allowinsecure() {
        let uri = "mieru://pass@host.example.com:443?sni=example.com&allowinsecure=1#n";
        let p = parse_mieru_uri(uri).unwrap();
        assert_eq!(p["skip-cert-verify"], true);
    }

    #[test]
    fn mieru_unsupported_param_rejected() {
        let uri = "mieru://pass@1.2.3.4:443?evil=x";
        let err = parse_mieru_uri(uri).unwrap_err();
        assert!(matches!(err, MieruError::UnsupportedParam { .. }));
        assert!(err.to_string().contains("evil"));
    }

    #[test]
    fn mieru_missing_password_rejected() {
        let uri = "mieru://@1.2.3.4:443";
        let err = parse_mieru_uri(uri).unwrap_err();
        assert!(matches!(err, MieruError::MissingParam { .. }));
    }

    #[test]
    fn mieru_password_not_in_error_messages() {
        let uri = "mieru://secret-password@1.2.3.4:0";
        let err = parse_mieru_uri(uri).unwrap_err();
        assert!(!err.to_string().contains("secret-password"));
    }

    #[test]
    fn mieru_bad_scheme_rejected() {
        let err = parse_mieru_uri("vless://x@y:443").unwrap_err();
        assert!(matches!(err, MieruError::BadUri));
    }
}
