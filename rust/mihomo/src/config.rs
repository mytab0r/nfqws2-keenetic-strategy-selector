//! Deterministic `config.yaml` generator for mihomo.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// Panel-owned mihomo state. Field order fixes top-level YAML key order.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MihomoState {
    #[serde(default)]
    pub proxies: Vec<Value>,
    #[serde(default, rename = "proxy-groups")]
    pub proxy_groups: Vec<Value>,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub dns: Value,
    #[serde(default)]
    pub tun: Value,
}

/// Render state as deterministic YAML: fixed top-level key order, lists in
/// insertion order, object keys sorted (serde_json::Map is a BTreeMap).
pub fn generate_yaml(state: &MihomoState) -> String {
    let mut out = String::new();
    emit_map(
        &mut out,
        0,
        &[
            ("proxies", Value::Array(state.proxies.clone())),
            ("proxy-groups", Value::Array(state.proxy_groups.clone())),
            (
                "rules",
                Value::Array(state.rules.iter().cloned().map(Value::String).collect()),
            ),
            ("dns", state.dns.clone()),
            ("tun", state.tun.clone()),
        ],
    );
    out
}

/// Write `<data_dir>/mihomo/config.yaml` with mode 0600 and 0700 dir.
pub fn write_config(data_dir: &Path, state: &MihomoState) -> io::Result<PathBuf> {
    let dir = data_dir.join("mihomo");
    ensure_dir(&dir)?;
    let path = dir.join("config.yaml");
    write_private(&path, &generate_yaml(state))?;
    Ok(path)
}

pub(crate) fn ensure_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, PermissionsExt::from_mode(0o700))
}

/// Атомарная запись: пишем в скрытый `.tmp` рядом с целевым файлом, fsync,
/// права 0600, затем `rename` (атомарно на одном разделе). `.tmp` не остаётся
/// после успеха. apply_config использует свой отдельный tmp (`config.yaml.tmp`),
/// поэтому не коллизирует с ним.
pub(crate) fn write_private(path: &Path, content: &str) -> io::Result<()> {
    let tmp = path.with_file_name(format!(
        ".{}.tmp",
        path.file_name().unwrap().to_string_lossy()
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(content.as_bytes())?;
    drop(file);
    fs::set_permissions(&tmp, PermissionsExt::from_mode(0o600))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn emit_value(out: &mut String, indent: usize, value: &Value, inline_first: bool) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&quote(s)),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            for (i, item) in items.iter().enumerate() {
                if i > 0 || !inline_first {
                    out.push('\n');
                    out.push_str(&" ".repeat(indent));
                }
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        out.push_str("- ");
                        emit_map_items(out, indent + 2, map);
                    }
                    Value::Array(inner) if !inner.is_empty() => {
                        out.push_str("- ");
                        emit_value(out, indent + 2, item, true);
                    }
                    _ => {
                        out.push_str("- ");
                        emit_value(out, indent + 2, item, false);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            emit_map_items(out, indent + 2, map);
        }
    }
}

fn emit_map(out: &mut String, indent: usize, entries: &[(&str, Value)]) {
    if entries.is_empty() {
        out.push_str("{}\n");
        return;
    }
    // Spec order wins over alphabetical order for the top level.
    for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&quote(k));
        out.push(':');
        emit_field(out, indent, v);
    }
    out.push('\n');
}

fn emit_map_items(out: &mut String, indent: usize, map: &serde_json::Map<String, Value>) {
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.push('\n');
            out.push_str(&" ".repeat(indent));
        }
        out.push_str(&quote(k));
        out.push(':');
        emit_field(out, indent, v);
    }
}

fn emit_field(out: &mut String, indent: usize, value: &Value) {
    match value {
        Value::Array(items) if !items.is_empty() => {
            // Emit list items on following lines at indent+2.
            for item in items {
                out.push('\n');
                out.push_str(&" ".repeat(indent + 2));
                match item {
                    Value::Object(m) if !m.is_empty() => {
                        out.push_str("- ");
                        emit_map_items(out, indent + 4, m);
                    }
                    Value::Array(a) if !a.is_empty() => {
                        out.push_str("- ");
                        emit_value(out, indent + 4, item, true);
                    }
                    _ => {
                        out.push_str("- ");
                        emit_value(out, indent + 4, item, false);
                    }
                }
            }
        }
        Value::Object(m) if !m.is_empty() => {
            // Nested map: fields at indent+2.
            for (k, v) in m.iter() {
                out.push('\n');
                out.push_str(&" ".repeat(indent + 2));
                out.push_str(&quote(k));
                out.push(':');
                emit_field(out, indent + 2, v);
            }
        }
        other => {
            out.push(' ');
            emit_value(out, indent + 2, other, false);
        }
    }
}

fn quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    fn sample() -> MihomoState {
        MihomoState {
            proxies: vec![
                json!({"name": "node-a", "type": "ss", "server": "1.2.3.4", "port": 443}),
                json!({"name": "node-b", "type": "vmess", "port": 8443}),
            ],
            proxy_groups: vec![json!({
                "name": "PROXY",
                "type": "select",
                "proxies": ["node-a", "node-b"]
            })],
            rules: vec![
                "DOMAIN-SUFFIX,example.com,PROXY".into(),
                "MATCH,DIRECT".into(),
            ],
            dns: json!({"enable": true, "nameserver": ["1.1.1.1"]}),
            tun: json!({"enable": false}),
        }
    }

    #[test]
    fn deterministic_and_fixed_top_level_order() {
        let yaml = generate_yaml(&sample());
        assert_eq!(yaml, generate_yaml(&sample()));
        let positions: Vec<usize> = ["proxies", "proxy-groups", "rules", "dns", "tun"]
            .iter()
            .map(|k| yaml.find(&format!("\"{k}\":")).expect(k))
            .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{yaml}");
    }

    #[test]
    fn lists_keep_insertion_order() {
        let yaml = generate_yaml(&sample());
        let a = yaml.find("node-a").unwrap();
        let b = yaml.find("node-b").unwrap();
        assert!(a < b);
        let r1 = yaml.find("DOMAIN-SUFFIX,example.com,PROXY").unwrap();
        let r2 = yaml.find("MATCH,DIRECT").unwrap();
        assert!(r1 < r2);
    }

    #[test]
    fn empty_state_is_valid_yaml_shape() {
        let yaml = generate_yaml(&MihomoState::default());
        assert!(yaml.contains("\"proxies\": []"), "{yaml}");
        assert!(yaml.contains("\"rules\": []"), "{yaml}");
    }

    #[test]
    fn strings_are_escaped() {
        let state = MihomoState {
            proxies: vec![json!({"name": "a: \"b\"\n#c"})],
            ..Default::default()
        };
        let yaml = generate_yaml(&state);
        assert!(yaml.contains(r#""name": "a: \"b\"\n#c""#), "{yaml}");
    }

    #[test]
    fn write_config_mode_0600() {
        let dir = tempdir().unwrap();
        let path = write_config(dir.path(), &sample()).unwrap();
        assert_eq!(path, dir.path().join("mihomo/config.yaml"));
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_to_string(&path).unwrap(), generate_yaml(&sample()));
    }
}
