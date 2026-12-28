//! Parsing of OpenVPN `.ovpn` files into mihomo `type: openvpn` proxies.
//!
//! Per the reference converter (`Simonerrror/ShadowRocket`, OpenVPN):
//!   `.ovpn` — INI-подобный конфиг с директивами (`remote`, `proto`, `cipher`,
//!   `auth`) и встроенными блоками `<ca>`, `<cert>`, `<key>`, `<tls-crypt>`.
//!
//! Whitelisted directives: remote, proto, dev, cipher, auth, resolv-retry,
//! nobind, persist-key, persist-tun, remote-cert-tls, verb, comp-lzo.
//! Секретные блоки (<key>, <tls-crypt>) не попадают в текст ошибок.
//! Лимит размера документа: 2 MiB.

use serde_json::{json, Map, Value};

/// Лимит размера `.ovpn`: 2 MiB (как у Mihomo YAML).
const MAX_OVPN_SIZE: usize = 2 * 1024 * 1024;

/// Ошибка разбора `.ovpn`. Секреты не попадают в текст.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OVPNError {
    TooLarge { limit: usize },
    BadDirective { line: usize },
    MissingParam { param: String },
    BadParam { param: String },
    BadPort { value: String },
    Empty,
    Io(String),
}

impl std::fmt::Display for OVPNError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { limit } => write!(f, "config exceeds {limit} bytes"),
            Self::BadDirective { line } => {
                write!(f, "unsupported directive at line {line}")
            }
            Self::MissingParam { param } => {
                write!(f, "missing required parameter: {param}")
            }
            Self::BadParam { param } => write!(f, "invalid parameter: {param}"),
            Self::BadPort { value } => write!(f, "invalid port: {value}"),
            Self::Empty => write!(f, "empty openvpn config"),
            Self::Io(msg) => write!(f, "read error: {msg}"),
        }
    }
}

impl std::error::Error for OVPNError {}

/// Разобрать текст `.ovpn` в mihomo-узел `type: openvpn`.
pub fn parse_ovpn(text: &str) -> Result<Value, OVPNError> {
    if text.len() > MAX_OVPN_SIZE {
        return Err(OVPNError::TooLarge {
            limit: MAX_OVPN_SIZE,
        });
    }
    if text.trim().is_empty() {
        return Err(OVPNError::Empty);
    }

    let mut remote: Option<(String, u16)> = None;
    let mut proto: Option<String> = None;
    let mut dev: Option<String> = None;
    let mut cipher: Option<String> = None;
    let mut auth: Option<String> = None;
    let mut resolv_retry: Option<String> = None;
    let mut nobind = false;
    let mut persist_key = false;
    let mut persist_tun = false;
    let mut remote_cert_tls: Option<String> = None;
    let mut verb: Option<String> = None;
    let mut comp_lzo: Option<bool> = None;

    // Встроенные секретные блоки (хранятся в памяти, не выводятся в ошибки).
    let mut ca: Option<String> = None;
    let mut cert: Option<String> = None;
    let mut key: Option<String> = None;
    let mut tls_crypt: Option<String> = None;

    let mut in_block: Option<&str> = None;

    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        // Начало встроенного блока <ca>, <cert>, <key>, <tls-crypt>.
        if let Some(rest) = line.strip_prefix('<') {
            // Закрывающий тег </ca>, </cert>, </key>, </tls-crypt>.
            if let Some(inner) = rest.strip_prefix('/') {
                let tag = inner.split_once('>').map(|(t, _)| t).unwrap_or(inner);
                if in_block == Some(tag) {
                    in_block = None;
                    continue;
                }
                return Err(OVPNError::BadDirective { line: idx + 1 });
            }
            let tag = rest.split_once('>').map(|(t, _)| t).unwrap_or(rest);
            match tag {
                "ca" | "cert" | "key" | "tls-crypt" => {
                    in_block = Some(tag);
                    continue;
                }
                _ => {
                    return Err(OVPNError::BadDirective { line: idx + 1 });
                }
            }
        }

        // Содержимое встроенного блока — секрет, не парсим как директиву.
        if let Some(block) = in_block {
            match block {
                "ca" => ca = Some(append_block(ca, line)),
                "cert" => cert = Some(append_block(cert, line)),
                "key" => key = Some(append_block(key, line)),
                "tls-crypt" => tls_crypt = Some(append_block(tls_crypt, line)),
                _ => {}
            }
            continue;
        }

        // Директива: `ключ значение1 [значение2 ...]`
        let (key_part, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let key_lower = key_part.to_ascii_lowercase();
        let rest = rest.trim();

        match key_lower.as_str() {
            "remote" => {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.is_empty() {
                    return Err(OVPNError::MissingParam {
                        param: "remote".into(),
                    });
                }
                // remote host[:port] [port] — хост может быть в скобках [::1].
                let host;
                let port: u16;
                let first = parts[0];
                if let Some(colon_pos) = first.rfind(':') {
                    let (h, p_str) = first.split_at(colon_pos);
                    let p_str = &p_str[1..]; // пропускаем ':'
                    match p_str.parse::<u16>() {
                        Ok(p) => {
                            host = h.trim_matches(|c| c == '[' || c == ']');
                            port = p;
                        }
                        Err(_) => {
                            return Err(OVPNError::BadPort {
                                value: p_str.to_string(),
                            });
                        }
                    }
                } else {
                    host = first.trim_matches(|c| c == '[' || c == ']');
                    if parts.len() > 1 {
                        port = parts[1].parse::<u16>().map_err(|_| OVPNError::BadPort {
                            value: parts[1].to_string(),
                        })?;
                    } else {
                        port = 1194;
                    }
                };
                if port == 0 {
                    return Err(OVPNError::BadPort {
                        value: port.to_string(),
                    });
                }
                if host.is_empty() {
                    return Err(OVPNError::BadParam {
                        param: "remote".into(),
                    });
                }
                remote = Some((host.to_string(), port));
            }
            "proto" => {
                if rest.is_empty() {
                    return Err(OVPNError::MissingParam {
                        param: "proto".into(),
                    });
                }
                proto = Some(rest.to_string());
            }
            "dev" => {
                if rest.is_empty() {
                    return Err(OVPNError::MissingParam {
                        param: "dev".into(),
                    });
                }
                dev = Some(rest.to_string());
            }
            "cipher" => {
                if rest.is_empty() {
                    return Err(OVPNError::MissingParam {
                        param: "cipher".into(),
                    });
                }
                cipher = Some(rest.to_string());
            }
            "auth" => {
                if rest.is_empty() {
                    return Err(OVPNError::MissingParam {
                        param: "auth".into(),
                    });
                }
                auth = Some(rest.to_string());
            }
            "resolv-retry" => {
                resolv_retry = Some(rest.to_string());
            }
            "nobind" => nobind = true,
            "persist-key" => persist_key = true,
            "persist-tun" => persist_tun = true,
            "remote-cert-tls" => {
                remote_cert_tls = Some(rest.to_string());
            }
            "verb" => {
                verb = Some(rest.to_string());
            }
            "comp-lzo" => {
                comp_lzo = Some(rest != "disable");
            }
            "client" => {}
            _other => {
                return Err(OVPNError::BadDirective { line: idx + 1 });
            }
        }
    }

    let (server, port) = remote.ok_or(OVPNError::MissingParam {
        param: "remote".into(),
    })?;

    let name = format!("openvpn-{server}");

    let mut proxy = Map::new();
    proxy.insert("name".into(), Value::String(name));
    proxy.insert("type".into(), json!("openvpn"));
    proxy.insert("server".into(), Value::String(server));
    proxy.insert("port".into(), json!(port));
    if let Some(p) = proto {
        proxy.insert("protocol".into(), Value::String(p));
    }
    if let Some(d) = dev {
        proxy.insert("dev".into(), Value::String(d));
    }
    if let Some(c) = cipher {
        proxy.insert("cipher".into(), Value::String(c));
    }
    if let Some(a) = auth {
        proxy.insert("auth".into(), Value::String(a));
    }
    if let Some(r) = resolv_retry {
        proxy.insert("resolv-retry".into(), Value::String(r));
    }
    if nobind {
        proxy.insert("nobind".into(), json!(true));
    }
    if persist_key {
        proxy.insert("persist-key".into(), json!(true));
    }
    if persist_tun {
        proxy.insert("persist-tun".into(), json!(true));
    }
    if let Some(r) = remote_cert_tls {
        proxy.insert("remote-cert-tls".into(), Value::String(r));
    }
    if let Some(v) = verb {
        proxy.insert("verb".into(), Value::String(v));
    }
    if let Some(c) = comp_lzo {
        proxy.insert("comp-lzo".into(), json!(c));
    }

    // Встроенные секретные блоки добавляются для применения, но не выводятся
    // в предпросмотр/ошибки.
    if let Some(ca_val) = ca {
        proxy.insert("ca".into(), Value::String(ca_val));
    }
    if let Some(cert_val) = cert {
        proxy.insert("cert".into(), Value::String(cert_val));
    }
    if let Some(key_val) = key {
        proxy.insert("key".into(), Value::String(key_val));
    }
    if let Some(tls_crypt_val) = tls_crypt {
        proxy.insert("tls-crypt".into(), Value::String(tls_crypt_val));
    }

    Ok(Value::Object(proxy))
}

fn append_block(existing: Option<String>, line: &str) -> String {
    match existing {
        Some(prev) => format!("{prev}\n{line}"),
        None => line.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_ovpn() {
        let ovpn = "client\n\
                    dev tun\n\
                    proto udp\n\
                    remote 1.2.3.4 1194\n\
                    resolv-retry infinite\n\
                    nobind\n\
                    persist-key\n\
                    persist-tun\n\
                    remote-cert-tls server\n\
                    cipher AES-256-GCM\n\
                    auth SHA256\n\
                    verb 3\n";
        let p = parse_ovpn(ovpn).unwrap();
        assert_eq!(p["type"], "openvpn");
        assert_eq!(p["server"], "1.2.3.4");
        assert_eq!(p["port"], 1194);
        assert_eq!(p["name"], "openvpn-1.2.3.4");
        assert_eq!(p["protocol"], "udp");
        assert_eq!(p["dev"], "tun");
        assert_eq!(p["cipher"], "AES-256-GCM");
        assert_eq!(p["auth"], "SHA256");
        assert_eq!(p["nobind"], true);
        assert_eq!(p["persist-key"], true);
        assert_eq!(p["persist-tun"], true);
        assert_eq!(p["remote-cert-tls"], "server");
    }

    #[test]
    fn ovpn_with_inline_ca_key() {
        let ovpn = "client\n\
                    proto tcp\n\
                    remote host.example.com 443\n\
                    <ca>\n\
                    -----BEGIN CERTIFICATE-----\n\
                    MIIB...\n\
                    -----END CERTIFICATE-----\n\
                    </ca>\n\
                    <key>\n\
                    -----BEGIN PRIVATE KEY-----\n\
                    SECRET-KEY-DATA\n\
                    -----END PRIVATE KEY-----\n\
                    </key>\n";
        let p = parse_ovpn(ovpn).unwrap();
        assert_eq!(p["server"], "host.example.com");
        assert_eq!(p["port"], 443);
        assert_eq!(p["protocol"], "tcp");
        assert!(p.get("ca").is_some());
        assert!(p.get("key").is_some());
        // Секретное содержимое есть в узле (для применения), но не в ошибках.
        // Проверяем, что ошибка разбора не утекает секретами:
        let bad_ovpn = "remote bad:port\n<key>\nSECRET-KEY-DATA\n</key>\n";
        let err = parse_ovpn(bad_ovpn).unwrap_err();
        let err_msg = err.to_string();
        assert!(!err_msg.contains("SECRET-KEY-DATA"));
    }

    #[test]
    fn ovpn_missing_remote_rejected() {
        let ovpn = "client\nproto udp\n";
        let err = parse_ovpn(ovpn).unwrap_err();
        assert!(matches!(err, OVPNError::MissingParam { .. }));
    }

    #[test]
    fn ovpn_bad_port_rejected() {
        let ovpn = "remote 1.2.3.4:notaport\n";
        let err = parse_ovpn(ovpn).unwrap_err();
        assert!(matches!(err, OVPNError::BadPort { .. }));
    }

    #[test]
    fn ovpn_unsupported_directive_rejected() {
        let ovpn = "remote 1.2.3.4 1194\nevil-directive x\n";
        let err = parse_ovpn(ovpn).unwrap_err();
        assert!(matches!(err, OVPNError::BadDirective { .. }));
        assert!(!err.to_string().contains("evil-directive x"));
    }

    #[test]
    fn ovpn_empty_rejected() {
        assert!(matches!(parse_ovpn(""), Err(OVPNError::Empty)));
        assert!(matches!(parse_ovpn("   \n"), Err(OVPNError::Empty)));
    }

    #[test]
    fn ovpn_oversized_rejected() {
        let big = "remote ".to_string() + &"a".repeat(MAX_OVPN_SIZE);
        let err = parse_ovpn(&big).unwrap_err();
        assert!(matches!(err, OVPNError::TooLarge { .. }));
    }
}
