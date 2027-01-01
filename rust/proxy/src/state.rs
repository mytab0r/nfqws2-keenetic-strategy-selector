//! State file `<data>/proxy-state.json`: pid/updated_at/active_id/listen/
//! connections/last_error. Written atomically 0600, no secrets.

use serde::Serialize;
use std::collections::HashMap;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct State {
    pub pid: u32,
    pub updated_at: String,
    pub active_id: Option<String>,
    pub listen: Listen,
    pub connections: HashMap<String, ConnectionState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Listen {
    pub socks5: String,
    pub http: String,
    pub tproxy: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionState {
    pub id: String,
    pub enabled: bool,
    pub status: String, // "connected", "error", "idle"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl State {
    pub fn write(path: &Path, state: &State) -> io::Result<()> {
        let content = serde_json::to_string_pretty(state)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("serialize state: {e}")))?;
        crate::config::write_private(path, &content)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn state_serializes_without_secrets() {
        let mut connections = HashMap::new();
        connections.insert(
            "c1".to_string(),
            ConnectionState {
                id: "c1".to_string(),
                enabled: true,
                status: "error".to_string(),
                last_error: Some("connection refused".to_string()),
            },
        );
        let state = State {
            pid: 123,
            updated_at: "2027-01-01T00:00:00Z".to_string(),
            active_id: Some("c1".to_string()),
            listen: Listen {
                socks5: "127.0.0.1:7890".to_string(),
                http: "127.0.0.1:7891".to_string(),
                tproxy: "0.0.0.0:7893".to_string(),
            },
            connections,
            last_error: None,
        };
        let json = serde_json::to_string(&state).unwrap();
        assert!(!json.contains("pass"));
        assert!(!json.contains("uuid"));
        assert!(json.contains("123"));
        assert!(json.contains("c1"));
    }
}
