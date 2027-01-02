//! Configuration: `<data>/proxy.json`. Loaded/validated on `check`/`run`;
// rewritten atomically 0600 by the panel. Secrets live here but are masked
//! in logs/state/API responses.

use serde::{Deserialize, Serialize};
use std::{
    io,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

const CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    pub version: u32,
    pub inbound: Inbound,
    pub connections: Vec<Connection>,
    pub active: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Inbound {
    pub socks5: String,
    pub http: String,
    pub tproxy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Connection {
    pub id: String,
    pub name: Option<String>,
    pub uri: String,
    pub enabled: bool,
}

impl Config {
    pub fn load(path: &Path) -> io::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| io::Error::other(format!("read config {path:?}: {e}")))?;
        let config: Config = serde_json::from_str(&text).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("parse config: {e}"))
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.version != CONFIG_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported config version {}", self.version),
            ));
        }
        // Validate inbound addresses parse.
        for (name, addr) in [
            ("socks5", &self.inbound.socks5),
            ("http", &self.inbound.http),
            ("tproxy", &self.inbound.tproxy),
        ] {
            addr.parse::<std::net::SocketAddr>().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("inbound {name} {addr}: {e}"),
                )
            })?;
        }
        // Validate URIs and uniqueness of ids.
        let mut ids = std::collections::HashSet::new();
        for conn in &self.connections {
            if !ids.insert(conn.id.clone()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("duplicate connection id: {}", conn.id),
                ));
            }
            crate::uri::parse(&conn.uri).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("connection {} uri invalid: {e}", conn.id),
                )
            })?;
        }
        // Active must reference an existing enabled connection, if set.
        if let Some(active) = &self.active {
            if !self
                .connections
                .iter()
                .any(|c| c.id == *active && c.enabled)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("active connection {active} not found or disabled"),
                ));
            }
        }
        Ok(())
    }

    /// Masked copy: URI secrets hidden, safe for state/API/logs.
    pub fn mask(&self) -> Self {
        let mut out = self.clone();
        out.connections = self
            .connections
            .iter()
            .map(|c| Connection {
                id: c.id.clone(),
                name: c.name.clone(),
                uri: mask_uri(&c.uri),
                enabled: c.enabled,
            })
            .collect();
        out
    }
}

/// Mask secrets inside a URI by re-parsing and re-rendering with a masked
/// secret. On parse failure, return the URI unchanged (caller already
// validated, so this only happens on hand-edited corrupt config).
fn mask_uri(uri: &str) -> String {
    match crate::uri::parse(uri) {
        Ok(mut parts) => {
            parts.secret = Some(crate::uri::Secret::Masked);
            // Render scheme:// with masked secret; best-effort display.
            format!(
                "{}://***@{}:{}",
                crate::uri::scheme(parts.protocol),
                parts.server,
                parts.port
            )
        }
        Err(_) => uri.to_string(),
    }
}

/// Write config atomically: temp file in same dir, fsync, mode 0600, rename.
pub fn write_private(path: &Path, content: &str) -> io::Result<PathBuf> {
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().unwrap().to_string_lossy()
    ));
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    Ok(path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Config {
        Config {
            version: 1,
            inbound: Inbound {
                socks5: "127.0.0.1:7890".to_string(),
                http: "127.0.0.1:7891".to_string(),
                tproxy: "0.0.0.0:7893".to_string(),
            },
            connections: vec![Connection {
                id: "c1".to_string(),
                name: Some("v1".to_string()),
                uri: "trojan://pass@srv:443".to_string(),
                enabled: true,
            }],
            active: Some("c1".to_string()),
        }
    }

    #[test]
    fn config_validate_ok() {
        sample().validate().unwrap();
    }

    #[test]
    fn config_bad_version() {
        let mut c = sample();
        c.version = 2;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_bad_tproxy() {
        let mut c = sample();
        c.inbound.tproxy = "not-an-addr".to_string();
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_mask_hides_secret() {
        let c = sample();
        let m = c.mask();
        let uri = &m.connections[0].uri;
        assert!(!uri.contains("pass"));
        assert!(uri.contains("***"));
    }

    #[test]
    fn config_duplicate_id() {
        let mut c = sample();
        c.connections.push(Connection {
            id: "c1".to_string(),
            name: None,
            uri: "trojan://p2@s2:443".to_string(),
            enabled: true,
        });
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_write_private_atomic_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.json");
        let content = "{\"version\":1}";
        let written = crate::config::write_private(&path, content).unwrap();
        assert_eq!(written, path);
        // Temp file must not linger; state file must exist.
        assert!(!path.with_extension("json.tmp").exists());
        assert!(!dir.path().join(".proxy.json.tmp").exists());
        let got = std::fs::read_to_string(&path).unwrap();
        assert_eq!(got, content);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
