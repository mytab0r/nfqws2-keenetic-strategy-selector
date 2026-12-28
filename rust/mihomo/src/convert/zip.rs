//! ZIP-архив с михомо-конфигами и профилями: лимиты файлов/размера,
//! объединение узлов из нескольких файлов, политика конфликтов имён.
//! Секреты не попадают в текст ошибок — только имена файлов/правила.

use serde_json::Value;
use std::io::Read;

use super::{
    hysteria2_uri, mieru_uri, ovpn, parse_document, ss_uri, trojan_uri, trusttunnel, vless_uri,
    wg_conf, wg_uri, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH,
};
use crate::config::MihomoState;

/// Максимум файлов в архиве.
pub const MAX_ZIP_FILES: usize = 100;
/// Максимум суммарного распакованного размера всех файлов.
pub const MAX_ZIP_UNPACKED_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

/// Ошибка разбора ZIP. Текст не содержит значений секретных полей.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipError {
    NotZip,
    TooManyFiles { limit: usize },
    TooLarge { limit: usize },
    FileTooLarge { name: String, limit: usize },
    UnsupportedEntry { name: String },
    ParseError { name: String, reason: String },
    Io(String),
}

impl std::fmt::Display for ZipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotZip => write!(f, "not a ZIP archive"),
            Self::TooManyFiles { limit } => write!(f, "archive exceeds {limit} files"),
            Self::TooLarge { limit } => write!(f, "archive unpacked size exceeds {limit} bytes"),
            Self::FileTooLarge { name, limit } => {
                write!(f, "file {name} exceeds {limit} bytes")
            }
            Self::UnsupportedEntry { name } => write!(f, "unsupported entry: {name}"),
            Self::ParseError { name, reason } => {
                write!(f, "failed to parse {name}: {reason}")
            }
            Self::Io(msg) => write!(f, "read error: {msg}"),
        }
    }
}

impl std::error::Error for ZipError {}

impl From<std::io::Error> for ZipError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// ZIP-магические байты: локальный заголовок файла (`PK\x03\x04`) и
/// конец центрального каталога пустого архива (`PK\x05\x06`).
const ZIP_MAGIC_LOCAL: &[u8; 4] = b"PK\x03\x04";
const ZIP_MAGIC_EOCD: &[u8; 4] = b"PK\x05\x06";

/// Разобрать ZIP-архив в список mihomo-прокси.
/// Конфликты имён и дубликаты разрешаются вызывающей стороной через `merge_proxies`.
pub fn parse_zip(data: &[u8]) -> Result<Vec<Value>, ZipError> {
    if data.len() < 4 || (&data[..4] != ZIP_MAGIC_LOCAL && &data[..4] != ZIP_MAGIC_EOCD) {
        return Err(ZipError::NotZip);
    }

    let cursor = std::io::Cursor::new(data);
    let mut archive = zip::ZipArchive::new(cursor).map_err(|e| ZipError::Io(format!("{e:?}")))?;

    if archive.len() > MAX_ZIP_FILES {
        return Err(ZipError::TooManyFiles {
            limit: MAX_ZIP_FILES,
        });
    }

    let mut proxies = Vec::new();
    let mut unpacked_total: u64 = 0;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| ZipError::Io(e.to_string()))?;
        let name = entry
            .name()
            .map_err(|e| ZipError::Io(format!("{e:?}")))?
            .to_string();

        if entry.is_dir() {
            continue;
        }

        let size = entry.size();
        unpacked_total = unpacked_total.saturating_add(size);
        if unpacked_total > MAX_ZIP_UNPACKED_BYTES as u64 {
            return Err(ZipError::TooLarge {
                limit: MAX_ZIP_UNPACKED_BYTES,
            });
        }
        if size > DEFAULT_MAX_BYTES as u64 {
            return Err(ZipError::FileTooLarge {
                name: name.clone(),
                limit: DEFAULT_MAX_BYTES,
            });
        }

        let mut buf = Vec::with_capacity(size as usize);
        entry
            .read_to_end(&mut buf)
            .map_err(|e| ZipError::Io(e.to_string()))?;
        let text = String::from_utf8_lossy(&buf);

        let parsed = parse_entry(&name, &text)?;
        proxies.extend(parsed);
    }

    Ok(proxies)
}

/// Разобрать одну запись архива по расширению/содержимому.
fn parse_entry(name: &str, text: &str) -> Result<Vec<Value>, ZipError> {
    let lower = name.to_ascii_lowercase();

    if lower.ends_with(".yaml") || lower.ends_with(".yml") || lower.ends_with(".json") {
        let doc: Value =
            parse_document(text, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH).map_err(|e| {
                ZipError::ParseError {
                    name: name.to_string(),
                    reason: e.to_string(),
                }
            })?;
        // Массив на верхнем уровне — каждый элемент — отдельный узел.
        if doc.is_array() {
            return Ok(doc.as_array().unwrap().iter().cloned().collect());
        }
        // Полный MihomoState документ — берём его proxies.
        let state: MihomoState = serde_json::from_value(doc).map_err(|e| ZipError::ParseError {
            name: name.to_string(),
            reason: e.to_string(),
        })?;
        Ok(state.proxies)
    } else if lower.ends_with(".conf") {
        let p = wg_conf::parse_wg_conf(text).map_err(|e| ZipError::ParseError {
            name: name.to_string(),
            reason: e.to_string(),
        })?;
        Ok(vec![p])
    } else if lower.ends_with(".ovpn") {
        let p = ovpn::parse_ovpn(text).map_err(|e| ZipError::ParseError {
            name: name.to_string(),
            reason: e.to_string(),
        })?;
        Ok(vec![p])
    } else if lower.ends_with(".vpn") {
        let p = trusttunnel::parse_trusttunnel_conf(text).map_err(|e| ZipError::ParseError {
            name: name.to_string(),
            reason: e.to_string(),
        })?;
        Ok(vec![p])
    } else {
        // Попробовать как один URI-линк.
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(vec![]);
        }
        let proxy = parse_uri_link(trimmed).map_err(|e| ZipError::ParseError {
            name: name.to_string(),
            reason: e.to_string(),
        })?;
        Ok(vec![proxy])
    }
}

/// Попробовать разобрать текст как один из известных URI-форматов.
fn parse_uri_link(text: &str) -> Result<Value, ZipError> {
    let scheme = text.split("://").next().unwrap_or("");
    match scheme {
        "vless" => vless_uri::parse_vless_uri(text).map_err(|e| ZipError::ParseError {
            name: text.to_string(),
            reason: e.to_string(),
        }),
        "trojan" => trojan_uri::parse_trojan_uri(text).map_err(|e| ZipError::ParseError {
            name: text.to_string(),
            reason: e.to_string(),
        }),
        "ss" => ss_uri::parse_ss_uri(text).map_err(|e| ZipError::ParseError {
            name: text.to_string(),
            reason: e.to_string(),
        }),
        "hysteria2" => hysteria2_uri::parse_hysteria2_uri(text).map_err(|e| ZipError::ParseError {
            name: text.to_string(),
            reason: e.to_string(),
        }),
        "mieru" => mieru_uri::parse_mieru_uri(text).map_err(|e| ZipError::ParseError {
            name: text.to_string(),
            reason: e.to_string(),
        }),
        "wg" | "wireguard" | "awg" => {
            wg_uri::parse_wg_uri(text).map_err(|e| ZipError::ParseError {
                name: text.to_string(),
                reason: e.to_string(),
            })
        }
        "trusttunnel" => {
            trusttunnel::parse_trusttunnel_uri(text).map_err(|e| ZipError::ParseError {
                name: text.to_string(),
                reason: e.to_string(),
            })
        }
        _ => Err(ZipError::UnsupportedEntry {
            name: text.to_string(),
        }),
    }
}

/// Объединить списки прокси из нескольких источников:
/// - управляющие символы в именах удаляются;
/// - при конфликте имён — суффикс ` #2`, ` #3`…;
/// - дубликаты по значимым полям (без имени) не плодятся.
pub fn merge_proxies(proxies: Vec<Value>) -> Vec<Value> {
    let mut seen_names: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut seen_signatures: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut out: Vec<Value> = Vec::new();

    for mut proxy in proxies {
        let name = proxy
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let clean_name: String = name.chars().filter(|c| !c.is_control()).collect();

        let signature = proxy_signature(&proxy);
        if seen_signatures.contains(&signature) {
            continue;
        }
        seen_signatures.insert(signature);

        let count = seen_names.get(&clean_name).copied().unwrap_or(0);
        let final_name = if count > 0 {
            format!("{clean_name} #{}", count + 1)
        } else {
            clean_name.clone()
        };
        *seen_names.entry(clean_name).or_insert(0) += 1;

        if let Some(obj) = proxy.as_object_mut() {
            obj.insert("name".into(), Value::String(final_name));
        }
        out.push(proxy);
    }

    out
}

/// Сигнатура узла без имени для дедупликации: все поля кроме name.
fn proxy_signature(proxy: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(obj) = proxy.as_object() {
        for (k, v) in obj {
            if k == "name" {
                continue;
            }
            parts.push(format!("{k}={v}"));
        }
        parts.sort();
    }
    parts.join("|")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIV: &str = "bP09x8zXqY7vR2mN5kL3jH1gFd4sW6aB8nC0eT2uI4o=";
    const PUB: &str = "M2c3R7tV8yB1nE4hJ6kL9oP3qS0wX5zA7dF1gH2jI4k=";

    fn make_zip(entries: &[(&str, &str)]) -> Vec<u8> {
        let entries: Vec<(String, String)> = entries
            .iter()
            .map(|(n, c)| (n.to_string(), c.to_string()))
            .collect();
        let mut buf = Vec::new();
        {
            let mut zip = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let options: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default();
            for (name, content) in entries {
                zip.start_file(name, options).unwrap();
                use std::io::Write;
                zip.write_all(content.as_bytes()).unwrap();
            }
            zip.finish().unwrap();
        }
        buf
    }

    #[test]
    fn zip_merges_proxies_from_multiple_files() {
        let yaml1 =
            "proxies:\n  - name: node-a\n    type: ss\n    server: 1.1.1.1\n    port: 443\n";
        let yaml2 =
            "proxies:\n  - name: node-b\n    type: ss\n    server: 2.2.2.2\n    port: 8443\n";
        let data = make_zip(&[("a.yaml", yaml1), ("b.yaml", yaml2)]);
        let proxies = parse_zip(&data).unwrap();
        let merged = merge_proxies(proxies);
        assert_eq!(merged.len(), 2);
        let names: Vec<&str> = merged.iter().map(|p| p["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"node-a"));
        assert!(names.contains(&"node-b"));
    }

    #[test]
    fn zip_name_conflict_gets_suffix() {
        let yaml1 =
            "proxies:\n  - name: node-a\n    type: ss\n    server: 1.1.1.1\n    port: 443\n";
        let yaml2 =
            "proxies:\n  - name: node-a\n    type: ss\n    server: 2.2.2.2\n    port: 8443\n";
        let data = make_zip(&[("a.yaml", yaml1), ("b.yaml", yaml2)]);
        let proxies = parse_zip(&data).unwrap();
        let merged = merge_proxies(proxies);
        assert_eq!(merged.len(), 2);
        let names: Vec<&str> = merged.iter().map(|p| p["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"node-a"));
        assert!(names.contains(&"node-a #2"));
    }

    #[test]
    fn zip_duplicate_proxies_deduped() {
        let yaml = "proxies:\n  - name: node-a\n    type: ss\n    server: 1.1.1.1\n    port: 443\n";
        let data = make_zip(&[("a.yaml", yaml), ("b.yaml", yaml)]);
        let proxies = parse_zip(&data).unwrap();
        let merged = merge_proxies(proxies);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0]["name"], "node-a");
    }

    #[test]
    fn zip_not_a_zip_rejected() {
        let err = parse_zip(b"not a zip").unwrap_err();
        assert!(matches!(err, ZipError::NotZip));
    }

    #[test]
    fn zip_too_many_files_rejected() {
        let entries: Vec<_> = (0..MAX_ZIP_FILES + 1)
            .map(|i| (format!("f{i}.yaml"), "proxies: []\n"))
            .collect();
        let data = make_zip(
            &entries
                .iter()
                .map(|(n, c)| (n.as_str(), *c))
                .collect::<Vec<_>>(),
        );
        let err = parse_zip(&data).unwrap_err();
        assert!(matches!(err, ZipError::TooManyFiles { .. }));
    }

    #[test]
    fn zip_bomb_unpacked_size_rejected() {
        // Создаём архив с одним файлом, размер распаковки которого превышает лимит.
        let big = "x: ".to_string() + &"a".repeat(DEFAULT_MAX_BYTES + 1);
        let data = make_zip(&[("big.yaml", &big)]);
        let err = parse_zip(&data).unwrap_err();
        assert!(matches!(err, ZipError::FileTooLarge { .. }));
    }

    #[test]
    fn zip_wg_conf_parsed() {
        let conf = format!(
            "[Interface]\nPrivateKey = {PRIV}\n\n[Peer]\nPublicKey = {PUB}\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0",
        );
        let data = make_zip(&[("tunnel.conf", &conf)]);
        let proxies = parse_zip(&data).unwrap();
        let merged = merge_proxies(proxies);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0]["type"], "wireguard");
        assert_eq!(merged[0]["server"], "1.2.3.4");
    }

    #[test]
    fn zip_unsupported_entry_rejected() {
        let data = make_zip(&[("unknown.xyz", "some content")]);
        let err = parse_zip(&data).unwrap_err();
        assert!(matches!(err, ZipError::ParseError { .. }));
    }

    #[test]
    fn zip_uri_link_parsed() {
        let uri = format!(
            "vless://a419983f-6b5e-4c2a-9d1e-7f3b8c2a1d4e@1.2.3.4:443?security=tls&type=tcp#node"
        );
        let data = make_zip(&[("link.txt", &uri)]);
        let proxies = parse_zip(&data).unwrap();
        let merged = merge_proxies(proxies);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0]["type"], "vless");
        assert_eq!(merged[0]["name"], "node");
    }

    #[test]
    fn zip_empty_archive_ok() {
        let data = make_zip(&[]);
        let proxies = parse_zip(&data).unwrap();
        assert!(proxies.is_empty());
    }

    #[test]
    fn proxy_signature_excludes_name() {
        let p1 = serde_json::json!({"name": "a", "type": "ss", "server": "1.1.1.1"});
        let p2 = serde_json::json!({"name": "b", "type": "ss", "server": "1.1.1.1"});
        assert_eq!(proxy_signature(&p1), proxy_signature(&p2));
    }

    #[test]
    fn merge_proxies_strips_control_chars() {
        let yaml =
            "proxies:\n  - name: node\x1b-a\n    type: ss\n    server: 1.1.1.1\n    port: 443\n";
        let data = make_zip(&[("a.yaml", yaml)]);
        let proxies = parse_zip(&data).unwrap();
        let merged = merge_proxies(proxies);
        assert!(!merged[0]["name"].as_str().unwrap().contains('\u{1b}'));
    }

    #[test]
    fn zip_json_document_parsed() {
        let json = r#"{"proxies":[{"name":"node-a","type":"ss","server":"1.1.1.1","port":443}]}"#;
        let data = make_zip(&[("a.json", json)]);
        let proxies = parse_zip(&data).unwrap();
        let merged = merge_proxies(proxies);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0]["name"], "node-a");
    }
}
