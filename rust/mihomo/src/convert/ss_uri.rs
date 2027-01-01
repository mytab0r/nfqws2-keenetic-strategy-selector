//! Parsing of Shadowrocket `ss://` URI links into mihomo `type: ss` proxies.
//!
//! Per the reference converter (`Simonerrror/ShadowRocket`):
//!   `ss://<base64(method:password)>@<server>:<port>#<name>` (classic)
//!   `ss://<base64(method:password)>@<server>:<port>?plugin=...&obfs=...#<name>` (with plugin)
//!
//! Whitelisted query params: plugin, plugin-opts, obfs, obfs-host, udp, uot, mux.
//! Password — секрет, не попадает в текст ошибок.

use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// Ошибка разбора `ss://` URI. Секреты не попадают в текст.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsError {
    BadUri,
    BadCipherPayload,
    MissingParam { param: String },
    BadParam { param: String },
    UnsupportedParam { param: String },
    BadCipher { cipher: String },
}

impl std::fmt::Display for SsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadUri => write!(f, "invalid ss URI"),
            Self::BadCipherPayload => write!(f, "invalid cipher:password payload"),
            Self::MissingParam { param } => {
                write!(f, "missing required parameter: {param}")
            }
            Self::BadParam { param } => write!(f, "invalid parameter: {param}"),
            Self::UnsupportedParam { param } => {
                write!(f, "unsupported parameter: {param}")
            }
            Self::BadCipher { cipher } => write!(f, "unsupported cipher: {cipher}"),
        }
    }
}

impl std::error::Error for SsError {}

/// Разобрать `ss://` URI в mihomo-узел `type: ss`.
pub fn parse_ss_uri(raw: &str) -> Result<Value, SsError> {
    let scheme_end = raw.find("://").ok_or(SsError::BadUri)?;
    if &raw[..scheme_end] != "ss" {
        return Err(SsError::BadUri);
    }
    let rest = &raw[scheme_end + 3..];

    // ss://<base64(method:password)>@host:port#name
    let (creds_b64, at_rest) = rest.split_once('@').ok_or(SsError::BadUri)?;
    let creds = base64_decode(creds_b64).ok_or(SsError::BadCipherPayload)?;
    let creds_str = String::from_utf8(creds).map_err(|_| SsError::BadCipherPayload)?;
    let (method, password) = creds_str.split_once(':').ok_or(SsError::BadCipherPayload)?;
    validate_cipher(method)?;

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
        return Err(SsError::BadUri);
    }
    let port: u16 = port_str.parse().map_err(|_| SsError::BadParam {
        param: "port".into(),
    })?;
    if port == 0 {
        return Err(SsError::BadParam {
            param: "port".into(),
        });
    }

    let params = parse_query(query)?;
    for k in params.keys() {
        if !SS_PARAMS.contains(&k.as_str()) {
            return Err(SsError::UnsupportedParam { param: k.clone() });
        }
    }

    let name = fragment
        .map(percent_decode)
        .unwrap_or_else(|| format!("ss-{server}"));

    let mut proxy = Map::new();
    proxy.insert("name".into(), Value::String(name));
    proxy.insert("type".into(), json!("ss"));
    proxy.insert("server".into(), Value::String(server.to_string()));
    proxy.insert("port".into(), json!(port));
    proxy.insert("cipher".into(), Value::String(method.to_string()));
    proxy.insert("password".into(), Value::String(password.to_string()));

    for (k, v) in &params {
        let _ = match k.as_str() {
            "plugin" => proxy.insert("plugin".into(), Value::String(v.clone())),
            "plugin-opts" => proxy.insert("plugin-opts".into(), Value::String(v.clone())),
            "obfs" => proxy.insert("obfs".into(), Value::String(v.clone())),
            "obfs-host" => proxy.insert("obfs-host".into(), Value::String(v.clone())),
            "udp" => proxy.insert("udp".into(), Value::Bool(v == "true" || v == "1")),
            "uot" => proxy.insert("uot".into(), Value::Bool(v == "true" || v == "1")),
            "mux" => proxy.insert("mux".into(), Value::Bool(v == "true" || v == "1")),
            _ => None,
        };
    }

    Ok(Value::Object(proxy))
}

/// Валидация поддерживаемого шифра Shadowsocks.
fn validate_cipher(cipher: &str) -> Result<(), SsError> {
    const ALLOWED: [&str; 12] = [
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "chacha20-ietf",
        "chacha20",
        "none",
        "plain",
    ];
    if ALLOWED.contains(&cipher) {
        Ok(())
    } else {
        Err(SsError::BadCipher {
            cipher: cipher.to_string(),
        })
    }
}

fn split_host_port(authority: &str) -> Result<(&str, &str), SsError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']').ok_or(SsError::BadUri)?;
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        let port = tail.strip_prefix(':').ok_or(SsError::BadUri)?;
        Ok((host, port))
    } else {
        authority.rsplit_once(':').ok_or(SsError::BadUri)
    }
}

fn parse_query(query: &str) -> Result<HashMap<String, String>, SsError> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(k);
        let v = percent_decode(v);
        if out.insert(k.clone(), v).is_some() {
            return Err(SsError::UnsupportedParam { param: k });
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

/// base64-decode стандартным алфавитом (с padding), без внешних зависимостей.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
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
        t[b'=' as usize] = 0;
        t
    }
    let s = input.trim();
    if s.is_empty() || !s.len().is_multiple_of(4) {
        return None;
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
            return None;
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
    Some(out)
}

/// Разрешённые query-параметры ss.
const SS_PARAMS: [&str; 7] = [
    "plugin",
    "plugin-opts",
    "obfs",
    "obfs-host",
    "udp",
    "uot",
    "mux",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_ss_uri() {
        // base64("aes-256-gcm:password") = "YWVzLTI1Ni1nY206cGFzc3dvcmQ="
        let uri = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:8388#my-node";
        let p = parse_ss_uri(uri).unwrap();
        assert_eq!(p["type"], "ss");
        assert_eq!(p["server"], "1.2.3.4");
        assert_eq!(p["port"], 8388);
        assert_eq!(p["cipher"], "aes-256-gcm");
        assert_eq!(p["password"], "password");
        assert_eq!(p["name"], "my-node");
    }

    #[test]
    fn ss_with_plugin() {
        let uri = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@host.example.com:8388?plugin=v2ray-plugin&obfs=websocket#n";
        let p = parse_ss_uri(uri).unwrap();
        assert_eq!(p["plugin"], "v2ray-plugin");
        assert_eq!(p["obfs"], "websocket");
    }

    #[test]
    fn ss_unsupported_param_rejected() {
        let uri = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:8388?evil=x";
        let err = parse_ss_uri(uri).unwrap_err();
        assert!(matches!(err, SsError::UnsupportedParam { .. }));
        assert!(err.to_string().contains("evil"));
    }

    #[test]
    fn ss_bad_cipher_rejected() {
        let uri = "ss://Y2lwaGVybGVzc29sZDpwYXNz@1.2.3.4:8388";
        let err = parse_ss_uri(uri).unwrap_err();
        assert!(matches!(err, SsError::BadCipher { .. }));
        // Пароль (секрет) не попадает в текст ошибки.
        assert!(!err.to_string().contains("pass"));
    }

    #[test]
    fn ss_password_not_in_error_messages() {
        let uri = "ss://YWVzLTI1Ni1nY206c2VjcmV0LXBhc3M=@1.2.3.4:0";
        let err = parse_ss_uri(uri).unwrap_err();
        assert!(!err.to_string().contains("secret-pass"));
    }

    #[test]
    fn ss_bad_scheme_rejected() {
        let err = parse_ss_uri("trojan://x@y:443").unwrap_err();
        assert!(matches!(err, SsError::BadUri));
    }

    #[test]
    fn ss_invalid_base64_rejected() {
        let uri = "ss://!!!not-base64!!!@1.2.3.4:8388";
        let err = parse_ss_uri(uri).unwrap_err();
        assert!(matches!(err, SsError::BadCipherPayload));
    }
}
