//! Parsing of Shadowrocket `vless://` URI links into mihomo `type: vless` proxies.
//!
//! Per the reference converter (`Simonerrror/ShadowRocket`):
//!   `vless://<uuid>@<server>:<port>?type=...&security=...&...#<name>`
//!
//! Whitelisted query params: type, security, encryption, flow, host, path,
//! sni, alpn, fp, pbk, sid, spx, tfo, mux, udp, allowinsecure.
//! Secret values never appear in error texts — only field names/rules.

use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// Ошибка разбора `vless://` URI. Секреты не попадают в текст.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VlessError {
    BadUri,
    MissingParam { param: String },
    BadParam { param: String },
    UnsupportedParam { param: String },
    BadUuid,
}

impl std::fmt::Display for VlessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadUri => write!(f, "invalid vless URI"),
            Self::MissingParam { param } => {
                write!(f, "missing required parameter: {param}")
            }
            Self::BadParam { param } => write!(f, "invalid parameter: {param}"),
            Self::UnsupportedParam { param } => {
                write!(f, "unsupported parameter: {param}")
            }
            Self::BadUuid => write!(f, "invalid UUID"),
        }
    }
}

impl std::error::Error for VlessError {}

/// Разобрать `vless://` URI в mihomo-узел `type: vless`.
pub fn parse_vless_uri(raw: &str) -> Result<Value, VlessError> {
    let scheme_end = raw.find("://").ok_or(VlessError::BadUri)?;
    if &raw[..scheme_end] != "vless" {
        return Err(VlessError::BadUri);
    }
    let rest = &raw[scheme_end + 3..];

    let (userinfo, at_rest) = rest.split_once('@').ok_or(VlessError::BadUri)?;
    let uuid = userinfo;
    validate_uuid(uuid)?;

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
        return Err(VlessError::BadUri);
    }
    let port: u16 = port_str.parse().map_err(|_| VlessError::BadParam {
        param: "port".into(),
    })?;
    if port == 0 {
        return Err(VlessError::BadParam {
            param: "port".into(),
        });
    }

    let params = parse_query(query)?;
    for k in params.keys() {
        if !VLESS_PARAMS.contains(&k.as_str()) {
            return Err(VlessError::UnsupportedParam { param: k.clone() });
        }
    }

    let name = fragment
        .map(percent_decode)
        .unwrap_or_else(|| format!("vless-{uuid}"));

    let mut proxy = Map::new();
    proxy.insert("name".into(), Value::String(name));
    proxy.insert("type".into(), json!("vless"));
    proxy.insert("server".into(), Value::String(server.to_string()));
    proxy.insert("port".into(), json!(port));
    proxy.insert("uuid".into(), Value::String(uuid.to_string()));

    // Encryption is optional for vless; default none.
    if let Some(enc) = params.get("encryption") {
        let enc = enc.as_str();
        if !matches!(enc, "none" | "chacha20-poly1305" | "aes-128-gcm") {
            return Err(VlessError::BadParam {
                param: "encryption".into(),
            });
        }
        proxy.insert("encryption".into(), Value::String(enc.to_string()));
    }

    // Copy whitelisted scalar params.
    for (k, v) in &params {
        let _ = match k.as_str() {
            "type" => proxy.insert("network".into(), Value::String(v.clone())),
            "security" => proxy.insert("tls".into(), Value::Bool(!v.is_empty())),
            "flow" => proxy.insert("flow".into(), Value::String(v.clone())),
            "host" => proxy.insert("host".into(), Value::String(v.clone())),
            "path" => proxy.insert("path".into(), Value::String(v.clone())),
            "sni" => proxy.insert("sni".into(), Value::String(v.clone())),
            "alpn" => proxy.insert("alpn".into(), Value::String(v.clone())),
            "fp" => proxy.insert("client-fingerprint".into(), Value::String(v.clone())),
            "pbk" => proxy.insert("public-key".into(), Value::String(v.clone())),
            "sid" => proxy.insert("short-id".into(), Value::String(v.clone())),
            "spx" => proxy.insert("spx".into(), Value::String(v.clone())),
            "tfo" => proxy.insert("tcp-fast-open".into(), Value::Bool(v == "true" || v == "1")),
            "mux" => proxy.insert("mux".into(), Value::Bool(v == "true" || v == "1")),
            "udp" => proxy.insert("udp".into(), Value::Bool(v == "true" || v == "1")),
            "allowinsecure" => proxy.insert(
                "skip-cert-verify".into(),
                Value::Bool(v == "true" || v == "1"),
            ),
            _ => None, // encryption handled above
        };
    }

    Ok(Value::Object(proxy))
}

/// Валидация UUID (8-4-4-4-12 hex).
fn validate_uuid(uuid: &str) -> Result<(), VlessError> {
    if uuid.len() != 36 {
        return Err(VlessError::BadUuid);
    }
    let groups = [8, 4, 4, 4, 12];
    let mut pos = 0usize;
    for (i, &len) in groups.iter().enumerate() {
        if i > 0 {
            if uuid.as_bytes()[pos] != b'-' {
                return Err(VlessError::BadUuid);
            }
            pos += 1;
        }
        for b in uuid.as_bytes()[pos..pos + len].iter() {
            if !b.is_ascii_hexdigit() {
                return Err(VlessError::BadUuid);
            }
        }
        pos += len;
    }
    Ok(())
}

fn split_host_port(authority: &str) -> Result<(&str, &str), VlessError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']').ok_or(VlessError::BadUri)?;
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        let port = tail.strip_prefix(':').ok_or(VlessError::BadUri)?;
        Ok((host, port))
    } else {
        authority.rsplit_once(':').ok_or(VlessError::BadUri)
    }
}

fn parse_query(query: &str) -> Result<HashMap<String, String>, VlessError> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(k);
        let v = percent_decode(v);
        if out.insert(k.clone(), v).is_some() {
            return Err(VlessError::UnsupportedParam { param: k });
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

/// Разрешённые query-параметры vless.
const VLESS_PARAMS: [&str; 19] = [
    "type",
    "security",
    "encryption",
    "flow",
    "host",
    "path",
    "sni",
    "alpn",
    "fp",
    "pbk",
    "sid",
    "spx",
    "tfo",
    "mux",
    "udp",
    "allowinsecure",
    "service",
    "fp",
    "type",
];

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "a419983f-6b5e-4c2a-9d1e-7f3b8c2a1d4e";

    #[test]
    fn plain_vless_uri() {
        let uri =
            format!("vless://{UUID}@1.2.3.4:443?security=tls&type=tcp&sni=example.com#my-node");
        let p = parse_vless_uri(&uri).unwrap();
        assert_eq!(p["type"], "vless");
        assert_eq!(p["server"], "1.2.3.4");
        assert_eq!(p["port"], 443);
        assert_eq!(p["uuid"], UUID);
        assert_eq!(p["name"], "my-node");
        assert_eq!(p["network"], "tcp");
        assert_eq!(p["sni"], "example.com");
        assert_eq!(p["tls"], true);
    }

    #[test]
    fn vless_with_flow_and_udp() {
        let uri = format!("vless://{UUID}@host.example.com:8443?security=reality&flow=xtls-rprx-vision&udp=true&allowinsecure=1#n");
        let p = parse_vless_uri(&uri).unwrap();
        assert_eq!(p["flow"], "xtls-rprx-vision");
        assert_eq!(p["udp"], true);
        assert_eq!(p["skip-cert-verify"], true);
    }

    #[test]
    fn vless_unsupported_param_rejected() {
        let uri = format!("vless://{UUID}@1.2.3.4:443?evil=x");
        let err = parse_vless_uri(&uri).unwrap_err();
        assert!(matches!(err, VlessError::UnsupportedParam { .. }));
        assert!(err.to_string().contains("evil"));
    }

    #[test]
    fn vless_bad_uuid_rejected() {
        let uri = "vless://not-a-uuid@1.2.3.4:443";
        let err = parse_vless_uri(uri).unwrap_err();
        assert!(matches!(err, VlessError::BadUuid));
        assert!(!err.to_string().contains("not-a-uuid"));
    }

    #[test]
    fn vless_secret_not_in_error_messages() {
        let uri = format!("vless://{UUID}@1.2.3.4:0");
        let err = parse_vless_uri(&uri).unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains(UUID));
    }

    #[test]
    fn vless_bad_scheme_rejected() {
        let err = parse_vless_uri("trojan://x@y:443").unwrap_err();
        assert!(matches!(err, VlessError::BadUri));
    }
}
