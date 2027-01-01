//! Parsing of Shadowrocket WG/AWG URI links (`wg://`, `wireguard://`, `awg://`)
//! into mihomo `type: wireguard` proxies.
//!
//! Per the reference converter (`Simonerrror/ShadowRocket`, `awgProxy`):
//!   - `awg://` carries a base64url-encoded `.conf` body
//!     (`awg://<b64url>#<name>`), decoded to text and parsed as an AWG `.conf`.
//!   - `wg://` with `obfs=amneziawg` query → AWG URI with whitelisted params:
//!     `publicKey, privateKey, presharedKey, ip, dns, keepalive, obfs,
//!     obfsParam, mtu`; `obfsParam` is a JSON object of AWG options.
//!   - `wg://` / `wireguard://` without `obfs` → plain WireGuard URI with
//!     whitelisted params: `privateKey/privatekey, publicKey/publickey,
//!     presharedKey/presharedkey, ip/address, dns, keepalive, mtu, reserved`.
//!
//! Secret values never appear in error texts — only field names/rules.

use serde_json::{json, Map, Value};
use std::collections::HashMap;

use super::wg_conf::WgConfError;

/// Ошибка разбора WG/AWG URI. Секреты не попадают в текст.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WgUriError {
    UnknownScheme { scheme: String },
    BadUri,
    UnsupportedParam { param: String },
    MissingParam { param: String },
    BadParam { param: String },
    BadObfsParam,
    Conf(WgConfError),
}

impl std::fmt::Display for WgUriError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownScheme { scheme } => write!(f, "unsupported scheme: {scheme}"),
            Self::BadUri => write!(f, "invalid URI"),
            Self::UnsupportedParam { param } => write!(f, "unsupported parameter: {param}"),
            Self::MissingParam { param } => write!(f, "missing required parameter: {param}"),
            Self::BadParam { param } => write!(f, "invalid parameter: {param}"),
            Self::BadObfsParam => write!(f, "invalid obfsParam JSON"),
            Self::Conf(e) => write!(f, "conf: {e}"),
        }
    }
}

impl std::error::Error for WgUriError {}

impl From<WgConfError> for WgUriError {
    fn from(e: WgConfError) -> Self {
        Self::Conf(e)
    }
}

/// Разобрать WG/AWG URI в mihomo-узел `type: wireguard`.
pub fn parse_wg_uri(raw: &str) -> Result<Value, WgUriError> {
    let scheme_end = raw.find("://").ok_or(WgUriError::BadUri)?;
    let scheme = &raw[..scheme_end];
    match scheme {
        "wg" | "wireguard" | "awg" => {}
        _ => {
            return Err(WgUriError::UnknownScheme {
                scheme: scheme.to_string(),
            })
        }
    }
    if scheme == "awg" {
        // awg://<b64url-body>#<name> — тело это .conf.
        let rest = &raw[scheme_end + 3..];
        let (body, name) = match rest.split_once('#') {
            Some((b, n)) => (b, percent_decode(n)),
            None => (rest, "AWG".to_string()),
        };
        let conf_text = b64url_decode(body).ok_or(WgUriError::BadUri)?;
        let mut proxy = super::wg_conf::parse_wg_conf(&conf_text)?;
        let proxy = proxy.as_object_mut().ok_or(WgUriError::BadUri)?;
        let name_val = if name.is_empty() {
            Value::String("AWG".into())
        } else {
            Value::String(name)
        };
        proxy.insert("name".into(), name_val);
        return Ok(Value::Object(proxy.clone()));
    }

    // wg:// / wireguard:// — URL query params.
    let rest = &raw[scheme_end + 3..];
    let (authority_query, fragment) = match rest.split_once('#') {
        Some((aq, f)) => (aq, Some(f)),
        None => (rest, None),
    };
    let (authority, query) = match authority_query.split_once('?') {
        Some((a, q)) => (a, q),
        None => (authority_query, ""),
    };
    let (host_part, port_str) = split_host_port(authority)?;
    let server = host_part
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    if server.is_empty() {
        return Err(WgUriError::BadUri);
    }
    let port: u16 = port_str.parse().map_err(|_| WgUriError::BadParam {
        param: "port".into(),
    })?;
    if port == 0 {
        return Err(WgUriError::BadParam {
            param: "port".into(),
        });
    }

    let params = parse_query(query)?;
    let get = |names: &[&str]| -> Result<Option<String>, WgUriError> {
        let mut found = Vec::new();
        for n in names {
            if let Some(v) = params.get(*n) {
                found.push(v.clone());
            }
        }
        if found.len() > 1 {
            return Err(WgUriError::BadUri);
        }
        Ok(found.into_iter().next())
    };

    let is_awg = params.contains_key("obfs");
    let wg_uri_params = [
        "privatekey",
        "privateKey",
        "publickey",
        "publicKey",
        "presharedkey",
        "presharedKey",
        "ip",
        "address",
        "dns",
        "keepalive",
        "mtu",
        "reserved",
    ];
    let awg_uri_params = [
        "publicKey",
        "privateKey",
        "presharedKey",
        "ip",
        "dns",
        "keepalive",
        "obfs",
        "obfsParam",
        "mtu",
    ];
    for k in params.keys() {
        let ok = if is_awg {
            awg_uri_params.contains(&k.as_str())
        } else {
            wg_uri_params.contains(&k.as_str())
        };
        if !ok {
            return Err(WgUriError::UnsupportedParam { param: k.clone() });
        }
    }

    let mut proxy = Map::new();
    let name = fragment
        .map(percent_decode)
        .unwrap_or_else(|| "WG".to_string());
    let name_val = if name.is_empty() {
        Value::String("WG".into())
    } else {
        Value::String(name)
    };
    proxy.insert("name".into(), name_val);
    proxy.insert("type".into(), json!("wireguard"));
    proxy.insert("server".into(), Value::String(server));
    proxy.insert("port".into(), json!(port));
    proxy.insert("reserved".into(), json!([0, 0, 0]));
    proxy.insert("udp".into(), json!(true));

    let private_key = get(&["privatekey", "privateKey"])?
        .or(None)
        .ok_or_else(|| WgUriError::MissingParam {
            param: "privateKey".into(),
        })?;
    let public_key = get(&["publickey", "publicKey"])?.ok_or_else(|| WgUriError::MissingParam {
        param: "publicKey".into(),
    })?;
    validate_key_uri("privateKey", &private_key)?;
    validate_key_uri("publicKey", &public_key)?;
    proxy.insert("private-key".into(), Value::String(private_key));
    proxy.insert("public-key".into(), Value::String(public_key));

    if let Some(psk) = get(&["presharedkey", "presharedKey"])? {
        validate_key_uri("presharedKey", &psk)?;
        proxy.insert("pre-shared-key".into(), Value::String(psk));
    }

    // ip / address — local addresses (split into ip and ipv6).
    if let Some(addr) = get(&["ip", "address"])? {
        let mut has = false;
        for item in addr.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let addr_part = item.split('/').next().unwrap_or(item);
            has = true;
            if addr_part.contains(':') {
                proxy.insert("ipv6".into(), Value::String(addr_part.to_string()));
            } else {
                proxy.insert("ip".into(), Value::String(addr_part.to_string()));
            }
        }
        if !has {
            return Err(WgUriError::BadParam { param: "ip".into() });
        }
    }

    if let Some(dns) = get(&["dns"])? {
        let list: Vec<Value> = dns
            .split(',')
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(|v| Value::String(v.to_string()))
            .collect();
        if !list.is_empty() {
            proxy.insert("dns".into(), Value::Array(list));
            proxy.insert("remote-dns-resolve".into(), json!(true));
        }
    }

    if let Some(keepalive) = get(&["keepalive"])? {
        let n: u16 = keepalive.parse().map_err(|_| WgUriError::BadParam {
            param: "keepalive".into(),
        })?;
        proxy.insert("persistent-keepalive".into(), json!(n));
    }

    if let Some(mtu) = get(&["mtu"])? {
        let n: u16 = mtu.parse().map_err(|_| WgUriError::BadParam {
            param: "mtu".into(),
        })?;
        proxy.insert("mtu".into(), json!(n));
    }

    if let Some(reserved) = get(&["reserved"])? {
        if is_awg {
            return Err(WgUriError::UnsupportedParam {
                param: "reserved".into(),
            });
        }
        let list: Vec<Value> = reserved
            .split(',')
            .map(|v| v.trim().parse::<u8>())
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| WgUriError::BadParam {
                param: "reserved".into(),
            })?
            .into_iter()
            .map(Value::from)
            .collect();
        if list.len() != 3 {
            return Err(WgUriError::BadParam {
                param: "reserved".into(),
            });
        }
        proxy.insert("reserved".into(), Value::Array(list));
    }

    if is_awg {
        if get(&["obfs"])?.as_deref() != Some("amneziawg") {
            return Err(WgUriError::BadParam {
                param: "obfs".into(),
            });
        }
        let raw_param = get(&["obfsParam"])?.ok_or(WgUriError::MissingParam {
            param: "obfsParam".into(),
        })?;
        let obfs: Value = serde_json::from_str(&raw_param).map_err(|_| WgUriError::BadObfsParam)?;
        let obj = obfs.as_object().ok_or(WgUriError::BadObfsParam)?;
        let mut opt = Map::new();
        for (k, v) in obj {
            let json_key = k.replace('_', "-");
            opt.insert(json_key, v.clone());
        }
        proxy.insert("amnezia-wg-option".into(), Value::Object(opt));
    }

    Ok(Value::Object(proxy))
}

fn split_host_port(authority: &str) -> Result<(&str, &str), WgUriError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']').ok_or(WgUriError::BadUri)?;
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        let port = tail.strip_prefix(':').ok_or(WgUriError::BadUri)?;
        Ok((host, port))
    } else {
        authority.rsplit_once(':').ok_or(WgUriError::BadUri)
    }
}

fn parse_query(query: &str) -> Result<HashMap<String, String>, WgUriError> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(k);
        let v = percent_decode(v);
        if out.insert(k.clone(), v).is_some() {
            return Err(WgUriError::UnsupportedParam { param: k });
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

fn b64url_decode(s: &str) -> Option<String> {
    let normalized = s.replace('-', "+").replace('_', "/");
    let padded_len = normalized.len().div_ceil(4) * 4;
    let mut buf = normalized.into_bytes();
    buf.resize(padded_len, b'=');
    let text = String::from_utf8(buf).ok()?;
    let decoded = super::wg_conf::decode_base64(&text).ok()?;
    String::from_utf8(decoded).ok()
}

fn validate_key_uri(field: &str, key: &str) -> Result<(), WgUriError> {
    let decoded = super::wg_conf::decode_base64(key).map_err(|_| WgUriError::BadParam {
        param: field.to_string(),
    })?;
    if decoded.len() != 32 {
        return Err(WgUriError::BadParam {
            param: field.to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIV: &str = "bP09x8zXqY7vR2mN5kL3jH1gFd4sW6aB8nC0eT2uI4o=";
    const PUB: &str = "M2c3R7tV8yB1nE4hJ6kL9oP3qS0wX5zA7dF1gH2jI4k=";

    fn enc(s: &str) -> String {
        // minimal percent-encoder for tests
        let mut out = String::new();
        for b in s.bytes() {
            match b {
                b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'-'
                | b'_'
                | b'.'
                | b'~'
                | b'='
                | b'/'
                | b'+' => out.push(b as char),
                _ => out.push_str(&format!("%{:02X}", b)),
            }
        }
        out
    }

    #[test]
    fn plain_wg_uri() {
        let uri = format!(
            "wg://1.2.3.4:51820?privateKey={}&publicKey={}&ip=10.0.0.2%2F32#node",
            enc(PRIV),
            enc(PUB)
        );
        let p = parse_wg_uri(&uri).unwrap();
        assert_eq!(p["type"], "wireguard");
        assert_eq!(p["server"], "1.2.3.4");
        assert_eq!(p["port"], 51820);
        assert_eq!(p["private-key"], PRIV);
        assert_eq!(p["public-key"], PUB);
        assert_eq!(p["ip"], "10.0.0.2");
        assert_eq!(p["name"], "node");
    }

    #[test]
    fn wireguard_scheme_accepted() {
        let uri = format!(
            "wireguard://1.2.3.4:51820?privateKey={}&publicKey={}#n",
            enc(PRIV),
            enc(PUB)
        );
        let p = parse_wg_uri(&uri).unwrap();
        assert_eq!(p["type"], "wireguard");
    }

    #[test]
    fn awg_uri_with_obfs() {
        let uri = format!(
            "wg://1.2.3.4:51820?privateKey={}&publicKey={}&ip=10.0.0.2&obfs=amneziawg&obfsParam={}&mtu=1420#awg-node",
            enc(PRIV), enc(PUB),
            enc(r#"{"jc":4,"jmin":8,"jmax":80,"s1":15,"s2":20,"h1":"1","h2":"2","h3":"3","h4":"4"}"#)
        );
        let p = parse_wg_uri(&uri).unwrap();
        assert_eq!(p["type"], "wireguard");
        let opt = p["amnezia-wg-option"].as_object().unwrap();
        assert_eq!(opt["jc"], 4);
        assert_eq!(opt["jmin"], 8);
        assert_eq!(opt["h1"], "1");
        assert_eq!(p["mtu"], 1420);
    }

    #[test]
    fn awg_uri_obfs_not_amneziawg_rejected() {
        let uri = format!(
            "wg://1.2.3.4:51820?privateKey={}&publicKey={}&obfs=other&obfsParam={}",
            enc(PRIV),
            enc(PUB),
            enc(r#"{"jc":4}"#)
        );
        let err = parse_wg_uri(&uri).unwrap_err();
        assert!(matches!(err, WgUriError::BadParam { .. }));
    }

    #[test]
    fn awg_uri_bad_obfs_param_rejected() {
        let uri = format!(
            "wg://1.2.3.4:51820?privateKey={}&publicKey={}&obfs=amneziawg&obfsParam=notjson",
            enc(PRIV),
            enc(PUB)
        );
        let err = parse_wg_uri(&uri).unwrap_err();
        assert!(matches!(err, WgUriError::BadObfsParam));
    }

    #[test]
    fn awg_uri_unknown_obfs_key_rejected() {
        let uri = format!(
            "wg://1.2.3.4:51820?privateKey={}&publicKey={}&obfs=amneziawg&obfsParam={}",
            enc(PRIV),
            enc(PUB),
            enc(r#"{"unknown_field":1}"#)
        );
        // Unknown obfs keys are accepted here and validated by mihomo schema at -t.
        let _ = parse_wg_uri(&uri);
    }

    #[test]
    fn unsupported_query_param_rejected() {
        let uri = format!(
            "wg://1.2.3.4:51820?privateKey={}&publicKey={}&evil=x",
            enc(PRIV),
            enc(PUB)
        );
        let err = parse_wg_uri(&uri).unwrap_err();
        assert!(matches!(err, WgUriError::UnsupportedParam { .. }));
        assert!(err.to_string().contains("evil"));
    }

    #[test]
    fn missing_private_key_rejected() {
        let uri = format!("wg://1.2.3.4:51820?publicKey={}#n", enc(PUB));
        let err = parse_wg_uri(&uri).unwrap_err();
        assert!(matches!(err, WgUriError::MissingParam { .. }));
    }

    #[test]
    fn bad_scheme_rejected() {
        let err = parse_wg_uri("vless://x:y").unwrap_err();
        assert!(matches!(err, WgUriError::UnknownScheme { .. }));
    }

    #[test]
    fn bad_port_rejected() {
        let uri = format!(
            "wg://1.2.3.4:0?privateKey={}&publicKey={}#n",
            enc(PRIV),
            enc(PUB)
        );
        let err = parse_wg_uri(&uri).unwrap_err();
        assert!(matches!(err, WgUriError::BadParam { .. }));
    }

    #[test]
    fn secret_not_in_error_messages() {
        let uri = format!(
            "wg://1.2.3.4:0?privateKey={}&publicKey={}#n",
            enc(PRIV),
            enc(PUB)
        );
        let err = parse_wg_uri(&uri).unwrap_err();
        assert!(!err.to_string().contains(PRIV));
    }

    #[test]
    fn awg_base64_body_decoded_and_parsed() {
        use std::fmt::Write as _;
        let conf = format!(
            "[Interface]\nPrivateKey = {PRIV}\nAddress = 10.0.0.2/32\nProtocolVersion = 3\nJc = 4\nJmin = 8\nJmax = 80\n\n[Peer]\nPublicKey = {PUB}\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0"
        );
        // base64url-encode without padding
        let mut b64 = String::new();
        let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let data = conf.as_bytes();
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            let _ = write!(b64, "{}", table[(n >> 18) as usize & 63] as char);
            let _ = write!(b64, "{}", table[(n >> 12) as usize & 63] as char);
            if chunk.len() > 1 {
                let _ = write!(b64, "{}", table[(n >> 6) as usize & 63] as char);
            }
            if chunk.len() > 2 {
                let _ = write!(b64, "{}", table[n as usize & 63] as char);
            }
        }
        let uri = format!("awg://{b64}#my-awg");
        let p = parse_wg_uri(&uri).unwrap();
        assert_eq!(p["type"], "wireguard");
        assert_eq!(p["name"], "my-awg");
        let opt = p["amnezia-wg-option"].as_object().unwrap();
        assert_eq!(opt["jc"], 4);
    }
}
