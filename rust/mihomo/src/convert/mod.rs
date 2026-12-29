//! Безопасный разбор Mihomo/Clash YAML/JSON в `serde_json::Value`.
//!
//! Ограничения (защита от вредоносного/битого конфига):
//!   - лимит размера документа (по умолчанию 2 MiB);
//!   - лимит глубины вложенности (по умолчанию 32);
//!   - алиасы и анкоры YAML (`&alias`, `*alias`) запрещены;
//!   - парсит только подмножество YAML, достаточное для Mihomo/Clash:
//!     отображения, последовательности, скаляры, комментарии, пустые строки.
//!
//! Секретные значения не выводятся в текст ошибок — только имя ключа/правило.

//! Sub-modules (change 1.3.1 + 1.4.1):
//!   - `wg_conf` — WG/AWG `.conf` → `type: wireguard` proxy.
//!   - `wg_uri` — `wg://`/`wireguard://`/`awg://` URI → `type: wireguard` proxy.
//!   - `vless_uri` — `vless://` URI → `type: vless` proxy.
//!   - `trojan_uri` — `trojan://` URI → `type: trojan` proxy.
//!   - `ss_uri` — `ss://` URI → `type: ss` proxy.
//!   - `hysteria2_uri` — `hysteria2://` URI → `type: hysteria2` proxy.
//!   - `mieru_uri` — `mieru://` URI → `type: mieru` proxy.
//!   - `ovpn` — OpenVPN `.ovpn` → `type: openvpn` proxy.
//!   - `trusttunnel` — TrustTunnel `.vpn` / `trusttunnel://` → `type: trusttunnel` proxy.

pub mod hysteria2_uri;
pub mod mieru_uri;
pub mod ovpn;
pub mod ss_uri;
pub mod trojan_uri;
pub mod trusttunnel;
pub mod vless_uri;
pub mod wg_conf;
pub mod wg_uri;
pub mod zip;

pub use hysteria2_uri::{parse_hysteria2_uri, Hysteria2Error};
pub use mieru_uri::{parse_mieru_uri, MieruError};
pub use ovpn::{parse_ovpn, OVPNError};
pub use ss_uri::{parse_ss_uri, SsError};
pub use trojan_uri::{parse_trojan_uri, TrojanError};
pub use trusttunnel::{parse_trusttunnel_conf, parse_trusttunnel_uri, TrustTunnelError};
pub use vless_uri::{parse_vless_uri, VlessError};
pub use wg_conf::{parse_wg_conf, WgConfError};
pub use wg_uri::{parse_wg_uri, WgUriError};
pub use zip::{merge_proxies, parse_zip, ZipError};

use serde_json::{Map, Value};
use std::io::{self, Read};

/// Лимит размера документа по умолчанию: 2 MiB.
pub const DEFAULT_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Лимит глубины вложенности по умолчанию.
pub const DEFAULT_MAX_DEPTH: usize = 32;

/// Ошибка безопасного парсера. Текст не содержит значений полей — только
/// имя ключа (если применимо) и правило, поэтому безопасно для логов/UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Документ превышает лимит размера.
    TooLarge { limit: usize },
    /// Превышена глубина вложенности.
    TooDeep { limit: usize },
    /// Неподдерживаемый синтаксис YAML (алиасы, сложные ключи, тэги и т.п.).
    Unsupported { detail: String },
    /// Синтаксическая ошибка на строке/столбце.
    Syntax {
        line: usize,
        col: usize,
        detail: String,
    },
    /// IO ошибка чтения источника.
    Io(String),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { limit } => write!(f, "document exceeds {limit} bytes"),
            Self::TooDeep { limit } => write!(f, "document nesting exceeds {limit} levels"),
            Self::Unsupported { detail } => write!(f, "unsupported YAML: {detail}"),
            Self::Syntax { line, col, detail } => {
                write!(f, "YAML parse error at {line}:{col}: {detail}")
            }
            Self::Io(msg) => write!(f, "read error: {msg}"),
        }
    }
}

impl std::error::Error for ParseError {}

impl From<io::Error> for ParseError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// Безопасный разбор документа Mihomo/Clash YAML или JSON.
pub fn parse_document(
    input: &str,
    max_bytes: usize,
    max_depth: usize,
) -> Result<Value, ParseError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Value::Null);
    }
    if input.len() > max_bytes {
        return Err(ParseError::TooLarge { limit: max_bytes });
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let v: Value = serde_json::from_str(trimmed).map_err(|e| ParseError::Syntax {
            line: 1,
            col: 1,
            detail: format!("invalid JSON: {e}"),
        })?;
        return check_depth(&v, 0, max_depth);
    }
    parse_yaml(input, max_bytes, max_depth)
}

/// Разбор YAML-текста в `serde_json::Value`.
pub fn parse_yaml(input: &str, max_bytes: usize, max_depth: usize) -> Result<Value, ParseError> {
    if input.len() > max_bytes {
        return Err(ParseError::TooLarge { limit: max_bytes });
    }
    let parser = Parser::new(input, max_depth);
    let value = parser.parse_document()?;
    Ok(value)
}

/// Проверка глубины уже распарсенного значения (для JSON-ветки).
fn check_depth(v: &Value, depth: usize, max_depth: usize) -> Result<Value, ParseError> {
    if depth > max_depth {
        return Err(ParseError::TooDeep { limit: max_depth });
    }
    match v {
        Value::Array(items) => {
            for item in items {
                check_depth(item, depth + 1, max_depth)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                check_depth(v, depth + 1, max_depth)?;
            }
        }
        _ => {}
    }
    Ok(v.clone())
}

/// Читает источник с лимитом размера, возвращает String.
pub fn read_limited<R: Read>(reader: R, max_bytes: usize) -> Result<String, ParseError> {
    let mut buf = String::new();
    reader.take(max_bytes as u64 + 1).read_to_string(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(ParseError::TooLarge { limit: max_bytes });
    }
    Ok(buf)
}

/// Простой рекурсивный спуск по строкам YAML (блочный стиль, отступы).
struct Parser<'a> {
    lines: Vec<&'a str>,
    pos: usize,
    max_depth: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str, max_depth: usize) -> Self {
        let lines: Vec<&str> = input.lines().collect();
        Self {
            lines,
            pos: 0,
            max_depth,
            depth: 0,
        }
    }

    fn parse_document(mut self) -> Result<Value, ParseError> {
        self.skip_blank_and_comments();
        if self.pos >= self.lines.len() {
            return Ok(Value::Null);
        }
        if self.peek_line().starts_with("- ") {
            return self.parse_sequence(0);
        }
        self.parse_map(0)
    }

    fn peek_line(&self) -> &'a str {
        self.lines[self.pos].trim_start()
    }

    fn skip_blank_and_comments(&mut self) {
        while self.pos < self.lines.len() {
            let trimmed = self.lines[self.pos].trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn at_end(&self) -> bool {
        self.pos >= self.lines.len()
    }

    /// Разбор отображения на заданном базовом отступе.
    fn parse_map(&mut self, base_indent: usize) -> Result<Value, ParseError> {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(ParseError::TooDeep {
                limit: self.max_depth,
            });
        }
        let mut map = Map::new();
        while !self.at_end() {
            let trimmed = self.lines[self.pos].trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                self.pos += 1;
                continue;
            }
            let indent = self.lines[self.pos]
                .chars()
                .take_while(|c| *c == ' ')
                .count();
            if indent != base_indent {
                break;
            }
            let (key, rest) = split_key(trimmed).ok_or_else(|| ParseError::Syntax {
                line: self.pos + 1,
                col: 1,
                detail: "expected 'key: value'".to_string(),
            })?;
            self.check_no_alias(trimmed, self.pos + 1)?;
            self.pos += 1;
            let rest = rest.trim_start();
            if rest.is_empty() || rest.starts_with('#') {
                // Вложенное значение на следующих строках с отступом > base_indent.
                self.skip_blank_and_comments();
                if !self.at_end() {
                    let next_indent = self.lines[self.pos]
                        .chars()
                        .take_while(|c| *c == ' ')
                        .count();
                    if next_indent > base_indent {
                        let child = if self.peek_line().starts_with("- ") {
                            self.parse_sequence(next_indent)?
                        } else {
                            self.parse_map(next_indent)?
                        };
                        map.insert(key.to_string(), child);
                        continue;
                    }
                }
                map.insert(key.to_string(), Value::Null);
            } else {
                map.insert(key.to_string(), parse_scalar(rest)?);
            }
        }
        self.depth -= 1;
        Ok(Value::Object(map))
    }

    /// Разбор последовательности на заданном базовом отступе.
    fn parse_sequence(&mut self, base_indent: usize) -> Result<Value, ParseError> {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(ParseError::TooDeep {
                limit: self.max_depth,
            });
        }
        let mut items = Vec::new();
        while !self.at_end() {
            let trimmed = self.lines[self.pos].trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                self.pos += 1;
                continue;
            }
            let indent = self.lines[self.pos]
                .chars()
                .take_while(|c| *c == ' ')
                .count();
            if indent != base_indent {
                break;
            }
            if !trimmed.starts_with("- ") {
                break;
            }
            self.check_no_alias(trimmed, self.pos + 1)?;
            // Содержимое элемента списка начинается после "- " (отступ base_indent+2).
            let item_indent = base_indent + 2;
            let item_text = trimmed[2..].trim_start();
            self.pos += 1;
            let mut map = Map::new();
            let mut has_inline_key = false;
            if !item_text.is_empty() && !item_text.starts_with('#') {
                // `- key: value` — первый ключ элемента (отображение из одной пары).
                if let Some((key, rest)) = split_key(item_text) {
                    has_inline_key = true;
                    let rest = rest.trim_start();
                    if !rest.is_empty() && !rest.starts_with('#') {
                        map.insert(key.to_string(), parse_scalar(rest)?);
                    }
                }
            }
            if !has_inline_key && !item_text.is_empty() && !item_text.starts_with('#') {
                // Plain scalar item `- value`.
                items.push(parse_scalar(item_text)?);
                self.skip_blank_and_comments();
                continue;
            }
            // Дорабатываем остальные ключи элемента на отступе item_indent.
            self.skip_blank_and_comments();
            while !self.at_end() {
                let trimmed = self.lines[self.pos].trim_start();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    self.pos += 1;
                    continue;
                }
                let indent = self.lines[self.pos]
                    .chars()
                    .take_while(|c| *c == ' ')
                    .count();
                if indent != item_indent {
                    break;
                }
                if trimmed.starts_with("- ") {
                    break;
                }
                let (key, rest) = split_key(trimmed).ok_or_else(|| ParseError::Syntax {
                    line: self.pos + 1,
                    col: 1,
                    detail: "expected 'key: value'".to_string(),
                })?;
                self.check_no_alias(trimmed, self.pos + 1)?;
                self.pos += 1;
                let rest = rest.trim_start();
                if rest.is_empty() || rest.starts_with('#') {
                    self.skip_blank_and_comments();
                    if !self.at_end() {
                        let next_indent = self.lines[self.pos]
                            .chars()
                            .take_while(|c| *c == ' ')
                            .count();
                        if next_indent > item_indent {
                            let child = if self.peek_line().starts_with("- ") {
                                self.parse_sequence(next_indent)?
                            } else {
                                self.parse_map(next_indent)?
                            };
                            map.insert(key.to_string(), child);
                            continue;
                        }
                    }
                    map.insert(key.to_string(), Value::Null);
                } else {
                    map.insert(key.to_string(), parse_scalar(rest)?);
                }
            }
            if map.is_empty() {
                items.push(Value::Null);
            } else {
                items.push(Value::Object(map));
            }
        }
        self.depth -= 1;
        Ok(Value::Array(items))
    }

    fn check_no_alias(&self, line: &str, _line_no: usize) -> Result<(), ParseError> {
        let trimmed = line.trim_start();
        if trimmed.contains('&') || trimmed.contains('*') {
            return Err(ParseError::Unsupported {
                detail: "YAML aliases and anchors are not allowed".to_string(),
            });
        }
        Ok(())
    }
}

/// Разобрать скаляр в `serde_json::Value`.
fn parse_scalar(text: &str) -> Result<Value, ParseError> {
    let text = strip_comment(text.trim());
    let text = text.trim();
    if text.is_empty() {
        return Ok(Value::Null);
    }
    if let Some(rest) = text.strip_prefix('"') {
        if let Some((end, _)) = find_unescaped_quote(rest, '"') {
            return Ok(Value::String(unescape(&rest[..end])));
        }
        return Err(ParseError::Syntax {
            line: 0,
            col: 0,
            detail: "unterminated double-quoted string".to_string(),
        });
    }
    if let Some(rest) = text.strip_prefix('\'') {
        if let Some(end) = find_single_close(rest) {
            return Ok(Value::String(unescape_single(&rest[..end])));
        }
        return Err(ParseError::Syntax {
            line: 0,
            col: 0,
            detail: "unterminated single-quoted string".to_string(),
        });
    }
    match text {
        "true" | "True" | "TRUE" => return Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(Value::Bool(false)),
        "null" | "Null" | "NULL" | "~" => return Ok(Value::Null),
        _ => {}
    }
    if let Ok(n) = text.parse::<i64>() {
        return Ok(Value::Number(serde_json::Number::from(n)));
    }
    if let Ok(n) = text.parse::<f64>() {
        return Ok(Value::Number(
            serde_json::Number::from_f64(n).unwrap_or(serde_json::Number::from(0)),
        ));
    }
    Ok(Value::String(text.to_string()))
}

/// Разделить `key: value` — первый ':' не в кавычках.
fn split_key(s: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    for (i, c) in s.char_indices() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ':' if !in_single && !in_double => {
                return Some((&s[..i], &s[i + 1..]));
            }
            _ => {}
        }
    }
    None
}

/// Убрать комментарий в конце строки (не внутри кавычек).
fn strip_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (i, c) in s.char_indices() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &s[..i],
            _ => {}
        }
    }
    s
}

/// Найти неэкранированную закрывающую кавычку.
fn find_unescaped_quote(s: &str, quote: char) -> Option<(usize, bool)> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if c == quote {
            return Some((i, true));
        }
    }
    None
}

/// Экранированные символы двойной кавычки (минимальный набор YAML).
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Найти закрывающую одинарную кавычку с учётом экранирования `''` → `'`.
fn find_single_close(s: &str) -> Option<usize> {
    let mut i = 0;
    let chars: Vec<char> = s.chars().collect();
    while i < chars.len() {
        if chars[i] == '\'' {
            if i + 1 < chars.len() && chars[i + 1] == '\'' {
                i += 2;
                continue;
            }
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Экранированные символы одинарной кавычки: `''` → `'`.
fn unescape_single(s: &str) -> String {
    s.replace("''", "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_ok(text: &str) -> Value {
        parse_document(text, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH).unwrap()
    }

    #[test]
    fn empty_document_is_null() {
        assert_eq!(
            parse_document("", DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH).unwrap(),
            Value::Null
        );
        assert_eq!(
            parse_document("   \n# comment\n", DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH).unwrap(),
            Value::Null
        );
    }

    #[test]
    fn json_document_parses() {
        let v = parse_document(
            r#"{"proxies":[{"name":"a","type":"ss","port":443}],"rules":["MATCH,DIRECT"]}"#,
            DEFAULT_MAX_BYTES,
            DEFAULT_MAX_DEPTH,
        )
        .unwrap();
        assert_eq!(v["proxies"][0]["name"], "a");
        assert_eq!(v["rules"][0], "MATCH,DIRECT");
    }

    #[test]
    fn yaml_map_and_list() {
        let yaml = "proxies:\n  - name: node-a\n    type: ss\n    server: 1.2.3.4\n    port: 443\n  - name: node-b\n    type: http\nrules:\n  - MATCH,DIRECT\n";
        let v = parse_ok(yaml);
        assert_eq!(v["proxies"][0]["name"], "node-a");
        assert_eq!(v["proxies"][0]["type"], "ss");
        assert_eq!(v["proxies"][0]["server"], "1.2.3.4");
        assert_eq!(v["proxies"][0]["port"], 443);
        assert_eq!(v["proxies"][1]["name"], "node-b");
        assert_eq!(v["rules"][0], "MATCH,DIRECT");
    }

    #[test]
    fn nested_depth_limit() {
        let deep = "a:\n  b:\n    c:\n      d:\n        e: 1\n";
        assert!(parse_ok(deep).is_object());
        let mut s = String::new();
        for i in 0..40 {
            for _ in 0..i {
                s.push(' ');
            }
            s.push_str("k:\n");
        }
        assert!(matches!(
            parse_document(&s, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH),
            Err(ParseError::TooDeep { .. })
        ));
    }

    #[test]
    fn size_limit() {
        let big = "x: ".to_string() + &"a".repeat(DEFAULT_MAX_BYTES);
        assert!(matches!(
            parse_document(&big, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH),
            Err(ParseError::TooLarge { .. })
        ));
    }

    #[test]
    fn alias_and_anchor_rejected() {
        for bad in ["a: &alias value\nb: *alias\n", "a: *anchor\n"] {
            assert!(
                matches!(
                    parse_document(bad, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH),
                    Err(ParseError::Unsupported { .. })
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn scalars() {
        let v = parse_ok("enabled: true\nport: 443\nname: node\nempty:\n");
        assert_eq!(v["enabled"], true);
        assert_eq!(v["port"], 443);
        assert_eq!(v["name"], "node");
        assert_eq!(v["empty"], Value::Null);
    }

    #[test]
    fn quoted_strings() {
        // double-quoted string
        let v = parse_ok(r#"name: "a: b""#);
        assert_eq!(v["name"], "a: b");
        // single-quoted with '' escape
        let v = parse_ok("other: 'it''s'");
        assert_eq!(v["other"], "it's");
    }

    #[test]
    fn comments_and_blank_lines_ignored() {
        let v = parse_ok("# top comment\n\nproxies:\n  # inline\n  - name: a\n  - name: b\n");
        assert_eq!(v["proxies"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn read_limited_enforces_cap() {
        use std::io::Cursor;
        let data = "hello world";
        let r = read_limited(Cursor::new(data), 100).unwrap();
        assert_eq!(r, "hello world");
        let r = read_limited(Cursor::new(data), 3);
        assert!(matches!(r, Err(ParseError::TooLarge { .. })));
    }

    #[test]
    fn full_mihomo_config_shape() {
        let yaml = "proxies:\n  - name: node-a\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    password: secret\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [node-a]\nrules:\n  - MATCH,DIRECT\ndns:\n  enable: true\ntun:\n  enable: false\n";
        let v = parse_ok(yaml);
        assert_eq!(v["proxies"][0]["password"], "secret");
        assert_eq!(v["proxy-groups"][0]["name"], "PROXY");
        assert_eq!(v["dns"]["enable"], true);
        assert_eq!(v["tun"]["enable"], false);
    }
}
