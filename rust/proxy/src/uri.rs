//! URI parsers for vless://, trojan://, ss:// (SIP002), hy2:// and hysteria2://.
//!
//! Secrets (UUID, password, keys) are never embedded in `Display`/`Debug`:
//! they are masked via [`UriParts::mask`] / [`mask_secret`].

use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use std::fmt;

/// Parsed connection URI. All secret fields live in `secret` and are masked
/// on any non-internal string representation.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UriParts {
    pub protocol: Protocol,
    pub server: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pbk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_insecure: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mport: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obfs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obfs_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub down: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl UriParts {
    /// Masked copy: secrets replaced with `***`, suitable for logs/API/state.
    pub fn mask(&self) -> Self {
        let mut out = self.clone();
        out.secret = out.secret.as_ref().map(|_| Secret::Masked);
        out
    }
}

/// Opaque secret: either the raw value (internal use only) or masked.
#[derive(Clone, Serialize, PartialEq, Eq)]
pub enum Secret {
    Raw(String),
    Masked,
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Secret::Raw(_) => write!(f, "Secret(**)"),
            Secret::Masked => write!(f, "Secret(**)"),
        }
    }
}

impl fmt::Display for UriParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Render masked directly without recursing through mask()/Display.
        write!(
            f,
            "{}://***@{}:{}",
            scheme(self.protocol),
            self.server,
            self.port
        )
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Vless,
    Trojan,
    Shadowsocks,
    Hysteria2,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::Vless => f.write_str("vless"),
            Protocol::Trojan => f.write_str("trojan"),
            Protocol::Shadowsocks => f.write_str("ss"),
            Protocol::Hysteria2 => f.write_str("hy2"),
        }
    }
}

/// Canonical URI scheme string for a protocol.
pub fn scheme(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Vless => "vless",
        Protocol::Trojan => "trojan",
        Protocol::Shadowsocks => "ss",
        Protocol::Hysteria2 => "hy2",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UriError {
    UnknownScheme(String),
    Invalid(String),
    Unsupported(String),
    InvalidPort(String),
    InvalidUuid(String),
    Missing(&'static str),
}

impl fmt::Display for UriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UriError::UnknownScheme(s) => write!(f, "unknown scheme: {s}"),
            UriError::Invalid(s) => write!(f, "invalid URI: {s}"),
            UriError::Unsupported(s) => write!(f, "unsupported feature: {s}"),
            UriError::InvalidPort(s) => write!(f, "invalid port: {s}"),
            UriError::InvalidUuid(s) => write!(f, "invalid uuid: {s}"),
            UriError::Missing(field) => write!(f, "missing {field}"),
        }
    }
}

impl std::error::Error for UriError {}

pub type UriResult<T> = Result<T, UriError>;

fn require_nonempty<'a>(s: &'a str, _field: &'static str) -> UriResult<&'a str> {
    if s.is_empty() {
        Err(UriError::Missing("missing field"))
    } else {
        Ok(s)
    }
}

fn parse_port(p: &str) -> UriResult<u16> {
    p.parse::<u16>()
        .map_err(|_| UriError::InvalidPort(p.to_string()))
}

fn split_host_port(hostport: &str) -> UriResult<(&str, u16)> {
    // Strip a trailing slash before port/query (e.g. `host:443/?x=1`).
    let hp = hostport.strip_suffix('/').unwrap_or(hostport);
    let (host, port_str) = if let Some(rest) = hp.strip_prefix('[') {
        // IPv6 in brackets: [addr]:port or [addr]
        let end = rest
            .find(']')
            .ok_or_else(|| UriError::Invalid("unclosed IPv6 bracket".to_string()))?;
        let host = &hp[1..1 + end];
        let rest = &rest[end + 1..];
        let port_str = rest.strip_prefix(':').unwrap_or("");
        (host, port_str)
    } else {
        match hp.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => (h, p),
            _ => (hp, ""),
        }
    };
    let host = require_nonempty(host, "server")?;
    let port = if port_str.is_empty() {
        443
    } else {
        parse_port(port_str)?
    };
    Ok((host, port))
}

fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((percent_decode_str(k), percent_decode_query(v)))
        })
        .collect()
}

/// Percent-decode to bytes then lossy UTF-8. `+` is not a space here (path
/// segment/userinfo); callers that need query `+`→space use `percent_decode_query`.
fn percent_decode_str(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_from(bytes[i + 1]);
            let lo = hex_from(bytes[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-decode a query component: bytes → UTF-8, `+` → space.
fn percent_decode_query(s: &str) -> String {
    percent_decode_str(&s.replace('+', " "))
}

/// Decode SIP002 ss:// userinfo: standard or URL-safe base64, with or without
/// padding.
fn decode_ss_b64(s: &str) -> Result<Vec<u8>, String> {
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::engine::Engine as _;
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|eng| eng.decode(s).ok())
        .ok_or_else(|| "ss: invalid base64".to_string())
}

fn hex_from(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strip a fragment `#name` (kept as `name` field).
fn strip_fragment(s: &str) -> (&str, Option<String>) {
    match s.find('#') {
        Some(i) => (&s[..i], Some(s[i + 1..].to_string())),
        None => (s, None),
    }
}

pub fn parse(uri: &str) -> UriResult<UriParts> {
    let (uri, name) = strip_fragment(uri);
    let (scheme, rest) = uri
        .split_once("://")
        .ok_or_else(|| UriError::Invalid("missing ://".to_string()))?;
    let protocol = match scheme {
        "vless" => Protocol::Vless,
        "trojan" => Protocol::Trojan,
        "ss" => Protocol::Shadowsocks,
        "hy2" | "hysteria2" => Protocol::Hysteria2,
        other => return Err(UriError::UnknownScheme(other.to_string())),
    };

    // userinfo@hostport?query
    let (userinfo, rest) = match rest.rsplit_once('@') {
        Some((u, r)) => (Some(u), r),
        None => (None, rest),
    };
    let (hostport, query) = match rest.split_once('?') {
        Some((h, q)) => (h, Some(q)),
        None => (rest, None),
    };
    let (server, port) = split_host_port(hostport)?;

    let query = query.unwrap_or("");
    let pairs = parse_query_pairs(query);
    let get = |key: &str| -> Option<String> {
        pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    };

    let mut parts = UriParts {
        protocol,
        server: server.to_string(),
        port,
        security: get("security").filter(|s| !s.is_empty()),
        secret: None,
        sni: get("sni").filter(|s| !s.is_empty()),
        fp: get("fp").filter(|s| !s.is_empty()),
        pbk: get("pbk").filter(|s| !s.is_empty()),
        sid: get("sid").filter(|s| !s.is_empty()),
        flow: get("flow").filter(|s| !s.is_empty()),
        type_: get("type").filter(|s| !s.is_empty()),
        allow_insecure: get("allowInsecure").map(|v| v == "1" || v == "true"),
        mport: get("mport").filter(|s| !s.is_empty()),
        obfs: get("obfs").filter(|s| !s.is_empty()),
        obfs_password: get("obfs-password").filter(|s| !s.is_empty()),
        up: get("up").filter(|s| !s.is_empty()),
        down: get("down").filter(|s| !s.is_empty()),
        name,
    };

    match protocol {
        Protocol::Vless => {
            let uuid = require_nonempty(userinfo.ok_or(UriError::Missing("uuid"))?, "uuid")?;
            let uuid = percent_decode_str(uuid);
            validate_uuid(&uuid)?;
            parts.secret = Some(Secret::Raw(uuid));
            let security = get("security").unwrap_or_default();
            match security.as_str() {
                "tls" | "reality" | "none" | "" => {
                    if security == "reality" {
                        let pbk = parts
                            .pbk
                            .as_deref()
                            .ok_or(UriError::Missing("vless security=reality requires pbk"))?;
                        validate_reality_pbk(pbk)?;
                        if let Some(sid) = parts.sid.as_deref() {
                            validate_reality_sid(sid)?;
                        }
                    }
                }
                other => return Err(UriError::Unsupported(format!("vless security: {other}"))),
            }
            // flow is parsed but vision/xtls-rprx framing is not implemented;
            // reject any non-empty/non-none flow explicitly rather than
            // silently ignore.
            match parts.flow.as_deref() {
                None | Some("") | Some("none") => {}
                Some(f) => {
                    return Err(UriError::Unsupported(format!(
                        "vless flow: {f} (vision not implemented)"
                    )));
                }
            }
            if parts.type_.as_deref() != Some("tcp") && parts.type_.is_some() {
                return Err(UriError::Unsupported(format!(
                    "vless type: {}",
                    parts.type_.as_deref().unwrap_or("")
                )));
            }
            Ok(parts)
        }
        Protocol::Trojan => {
            let password =
                require_nonempty(userinfo.ok_or(UriError::Missing("password"))?, "password")?;
            parts.secret = Some(Secret::Raw(percent_decode_str(password)));
            Ok(parts)
        }
        Protocol::Shadowsocks => {
            // SIP002: ss://base64(method:password)@host:port (userinfo@host:port).
            // Legacy form ss://base64(method:password@host:port): no `@`
            // separator outside the base64, so decode the whole rest and
            // re-parse host:port.
            let b64 = userinfo.unwrap_or(hostport.trim_end_matches('/'));
            let decoded =
                decode_ss_b64(b64).map_err(|e| UriError::Invalid(format!("ss base64: {e}")))?;
            let decoded = String::from_utf8(decoded)
                .map_err(|e| UriError::Invalid(format!("ss utf8: {e}")))?;
            let (method, rest) = decoded
                .split_once(':')
                .ok_or_else(|| UriError::Invalid("ss missing method:password".to_string()))?;
            require_nonempty(method, "method")?;
            let (password, hostport_legacy) = rest.split_once('@').unwrap_or((rest, ""));
            require_nonempty(password, "password")?;
            if !hostport_legacy.is_empty() {
                // Legacy form: re-parse host:port, override parsed values.
                let (server, port) = split_host_port(hostport_legacy)?;
                parts.server = server.to_string();
                parts.port = port;
            }
            if pairs.iter().any(|(k, _)| k == "plugin") {
                return Err(UriError::Unsupported(
                    "ss plugin= not supported".to_string(),
                ));
            }
            // Reject SS2022 methods explicitly.
            if method.starts_with("2022-") {
                return Err(UriError::Unsupported(format!(
                    "ss method {method} (SS2022 not supported)"
                )));
            }
            parts.secret = Some(Secret::Raw(percent_decode_str(password).to_string()));
            parts.fp = Some(method.to_string()); // reuse fp slot for method
            Ok(parts)
        }
        Protocol::Hysteria2 => {
            let auth = require_nonempty(userinfo.ok_or(UriError::Missing("auth"))?, "auth")?;
            parts.secret = Some(Secret::Raw(percent_decode_str(auth).to_string()));
            // hysteria2 supports `insecure=1` in addition to allowInsecure.
            parts.allow_insecure = Some(
                parts.allow_insecure.unwrap_or(false)
                    || get("insecure")
                        .map(|v| v == "1" || v == "true")
                        .unwrap_or(false),
            );
            if parts.obfs.as_deref() == Some("salamander") {
                require_nonempty(
                    parts.obfs_password.as_deref().unwrap_or(""),
                    "obfs-password",
                )?;
            }
            Ok(parts)
        }
    }
}

impl UriParts {
    /// Return the raw secret value (internal use only — never log this).
    pub fn secret_raw(&self) -> Option<&str> {
        match &self.secret {
            Some(crate::uri::Secret::Raw(s)) => Some(s),
            _ => None,
        }
    }

    pub fn security(&self) -> Option<&str> {
        self.security.as_deref()
    }
}

fn validate_uuid(s: &str) -> UriResult<()> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(UriError::InvalidUuid(format!("uuid length {}", hex.len())));
    }
    if hex.chars().all(|c: char| c.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(UriError::InvalidUuid(s.to_string()))
    }
}

/// Validate REALITY `pbk`: 32-byte key, base64url (43-44 chars) or hex (64 chars).
fn validate_reality_pbk(s: &str) -> UriResult<()> {
    let ok_hex = s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    let ok_b64 = (s.len() == 43 || s.len() == 44)
        && s.bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'));
    if ok_hex || ok_b64 {
        return Ok(());
    }
    Err(UriError::Invalid(format!(
        "vless pbk must be 32-byte base64url/hex, got {} chars",
        s.len()
    )))
}

/// Validate REALITY `sid`: hex up to 8 bytes (1-16 hex chars).
fn validate_reality_sid(s: &str) -> UriResult<()> {
    if s.is_empty() || s.len() > 16 || !s.len().is_multiple_of(2) {
        return Err(UriError::Invalid(
            "vless sid must be hex up to 8 bytes (even length 1-16)".to_string(),
        ));
    }
    if s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(UriError::Invalid("vless sid contains non-hex".to_string()))
    }
}

impl Protocol {
    pub fn from_uri(scheme: &str) -> UriResult<Protocol> {
        match scheme {
            "vless" => Ok(Protocol::Vless),
            "trojan" => Ok(Protocol::Trojan),
            "ss" => Ok(Protocol::Shadowsocks),
            "hy2" | "hysteria2" => Ok(Protocol::Hysteria2),
            other => Err(UriError::UnknownScheme(other.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::Engine as _;

    #[test]
    fn vless_tls_full() {
        // flow=vision now rejected.
        assert!(matches!(
            parse("vless://00112233445566778899aabbccddeeff@server.example:443?security=tls&sni=example.com&fp=chrome&pbk=deadbeef&sid=0123456789abcdef&flow=xtls-rprx-vision&type=tcp#name"),
            Err(UriError::Unsupported { .. })
        ));
    }

    #[test]
    fn vless_plain() {
        let p = parse("vless://00112233445566778899aabbccddeeff@1.2.3.4?security=none").unwrap();
        assert_eq!(p.port, 443);
        assert_eq!(
            p.secret,
            Some(Secret::Raw("00112233445566778899aabbccddeeff".to_string()))
        );
    }

    #[test]
    fn vless_bad_security() {
        assert!(parse("vless://u@h?security=grpc").is_err());
    }

    #[test]
    fn trojan() {
        let p = parse("trojan://pass@server:443?sni=example.com&allowInsecure=1#t").unwrap();
        assert_eq!(p.protocol, Protocol::Trojan);
        assert_eq!(p.secret, Some(Secret::Raw("pass".to_string())));
        assert_eq!(p.sni.as_deref(), Some("example.com"));
        assert_eq!(p.allow_insecure, Some(true));
        assert_eq!(p.name.as_deref(), Some("t"));
    }

    #[test]
    fn trojan_no_password() {
        assert!(parse("trojan://@h").is_err());
    }

    #[test]
    fn ss_sip002() {
        let b64 = base64::engine::general_purpose::STANDARD.encode("aes-128-gcm:pwd");
        let p = parse(&format!("ss://{b64}@server:8388#ss")).unwrap();
        assert_eq!(p.protocol, Protocol::Shadowsocks);
        assert_eq!(p.secret, Some(Secret::Raw("pwd".to_string())));
        assert_eq!(p.fp.as_deref(), Some("aes-128-gcm"));
        assert_eq!(p.name.as_deref(), Some("ss"));
    }

    #[test]
    fn ss_ss2022_rejected() {
        let b64 = base64::engine::general_purpose::STANDARD.encode("2022-blob:pwd");
        assert!(matches!(
            parse(&format!("ss://{b64}@h:8388")),
            Err(UriError::Unsupported { .. })
        ));
    }

    #[test]
    fn ss_plugin_rejected() {
        let b64 = base64::engine::general_purpose::STANDARD.encode("aes-128-gcm:pwd");
        // plugin= is passed as a query param; reject it explicitly.
        assert!(matches!(
            parse(&format!("ss://{b64}@h:8388?plugin=obfs")),
            Err(UriError::Unsupported { .. })
        ));
    }

    #[test]
    fn hysteria2() {
        let p = parse("hy2://auth@server:443?sni=example.com&insecure=1&obfs=salamander&obfs-password=op&up=100&down=50#h2").unwrap();
        assert_eq!(p.protocol, Protocol::Hysteria2);
        assert_eq!(p.secret, Some(Secret::Raw("auth".to_string())));
        assert_eq!(p.sni.as_deref(), Some("example.com"));
        assert_eq!(p.obfs.as_deref(), Some("salamander"));
        assert_eq!(p.obfs_password.as_deref(), Some("op"));
        assert_eq!(p.up.as_deref(), Some("100"));
    }

    #[test]
    fn unknown_scheme() {
        assert!(matches!(
            parse("vmess://u@h"),
            Err(UriError::UnknownScheme { .. })
        ));
    }

    #[test]
    fn masking_hides_secret() {
        let p = parse("trojan://topsecret@h:443").unwrap();
        let _raw = format!("{:?}", p.secret.as_ref().unwrap());
        let masked = format!("{}", p.mask());
        assert!(!masked.contains("topsecret"));
    }

    #[test]
    fn uri_ipv6_brackets() {
        let p = parse("vless://00112233445566778899aabbccddeeff@[::1]:443?security=tls").unwrap();
        assert_eq!(p.server, "::1");
        assert_eq!(p.port, 443);
    }

    #[test]
    fn uri_ipv6_no_port_defaults_443() {
        let p = parse("vless://00112233445566778899aabbccddeeff@[::1]?security=tls").unwrap();
        assert_eq!(p.server, "::1");
        assert_eq!(p.port, 443);
    }

    #[test]
    fn uri_trailing_slash_stripped() {
        let p = parse("hy2://auth@server:443/?insecure=1").unwrap();
        assert_eq!(p.server, "server");
        assert_eq!(p.port, 443);
        assert_eq!(p.allow_insecure, Some(true));
    }

    #[test]
    fn uri_query_plus_is_space() {
        let p =
            parse("vless://00112233445566778899aabbccddeeff@host?security=tls&sni=a+b").unwrap();
        assert_eq!(p.sni.as_deref(), Some("a b"));
    }

    #[test]
    fn ss_legacy_b64_host_port() {
        let legacy =
            base64::engine::general_purpose::STANDARD.encode("aes-128-gcm:pwd@1.2.3.4:8888");
        let p = parse(&format!("ss://{legacy}")).unwrap();
        assert_eq!(p.protocol, Protocol::Shadowsocks);
        assert_eq!(p.secret, Some(Secret::Raw("pwd".to_string())));
        assert_eq!(p.server, "1.2.3.4");
        assert_eq!(p.port, 8888);
    }

    #[test]
    fn ss_urlsafe_nopad() {
        let b64 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:pwd");
        let p = parse(&format!("ss://{b64}@server:8388")).unwrap();
        assert_eq!(p.secret, Some(Secret::Raw("pwd".to_string())));
    }

    #[test]
    fn hy2_insecure_param() {
        let p = parse("hy2://auth@server:443?insecure=1").unwrap();
        assert_eq!(p.allow_insecure, Some(true));
    }

    #[test]
    fn vless_reality_requires_pbk() {
        assert!(matches!(
            parse("vless://00112233445566778899aabbccddeeff@h:443?security=reality&sid=01"),
            Err(UriError::Missing { .. })
        ));
    }

    #[test]
    fn vless_reality_pbk_sid_valid() {
        let pbk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]);
        let p = parse(&format!(
            "vless://00112233445566778899aabbccddeeff@h:443?security=reality&pbk={pbk}&sid=0123456789abcdef"
        ))
        .unwrap();
        assert_eq!(p.pbk.as_deref(), Some(pbk.as_str()));
        assert_eq!(p.sid.as_deref(), Some("0123456789abcdef"));
    }

    #[test]
    fn vless_reality_bad_pbk() {
        assert!(matches!(
            parse("vless://00112233445566778899aabbccddeeff@h:443?security=reality&pbk=short"),
            Err(UriError::Invalid { .. })
        ));
    }

    #[test]
    fn vless_reality_bad_sid() {
        let pbk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]);
        assert!(matches!(
            parse(&format!(
                "vless://00112233445566778899aabbccddeeff@h:443?security=reality&pbk={pbk}&sid=zz"
            )),
            Err(UriError::Invalid { .. })
        ));
    }

    #[test]
    fn vless_flow_rejected() {
        assert!(matches!(
            parse(
                "vless://00112233445566778899aabbccddeeff@h:443?security=tls&flow=xtls-rprx-vision"
            ),
            Err(UriError::Unsupported { .. })
        ));
    }

    #[test]
    fn vless_flow_none_ok() {
        parse("vless://00112233445566778899aabbccddeeff@h:443?security=tls&flow=none").unwrap();
    }

    #[test]
    fn vless_security_none_plain_ok() {
        parse("vless://00112233445566778899aabbccddeeff@h:443?security=none").unwrap();
    }
}
