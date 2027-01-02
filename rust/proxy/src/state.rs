//! State file `<data>/proxy-state.json`:
//! `{pid: u32, updated_at: i64 (unix seconds), active_uri_id: Option<String>,
//! listen: {socks5,http,tproxy}, connections: {"<id>": {enabled: bool,
//! status: String, last_error?: String}}, last_error?: String}`.
//! Written atomically 0600 via temp+rename, no tmp leftovers, no secrets.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct State {
    pub pid: u32,
    pub updated_at: i64,
    pub active_uri_id: Option<String>,
    pub listen: Listen,
    #[serde(default)]
    pub connections: HashMap<String, ConnectionState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Listen {
    pub socks5: String,
    pub http: String,
    pub tproxy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ConnectionState {
    pub enabled: bool,
    pub status: String, // "connected", "error", "idle"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl State {
    pub fn write(path: &Path, state: &State) -> io::Result<()> {
        let content = serde_json::to_string_pretty(state)
            .map_err(|e| io::Error::other(format!("serialize state: {e}")))?;
        crate::config::write_private(path, &content)?;
        Ok(())
    }

    pub fn read(path: &Path) -> io::Result<State> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| io::Error::other(format!("read state {path:?}: {e}")))?;
        serde_json::from_str(&text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("parse state: {e}")))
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
                enabled: true,
                status: "error".to_string(),
                last_error: Some("connection refused".to_string()),
            },
        );
        let state = State {
            pid: 123,
            updated_at: 1799999999,
            active_uri_id: Some("c1".to_string()),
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
        assert!(json.contains("active_uri_id"));
        assert!(!json.contains("active_id"));
        assert!(!json.contains("connections_count"));
    }

    #[test]
    fn state_round_trip_read_write() {
        let mut connections = HashMap::new();
        connections.insert(
            "c1".to_string(),
            ConnectionState {
                enabled: true,
                status: "connected".to_string(),
                last_error: None,
            },
        );
        let state = State {
            pid: 42,
            updated_at: 1700000000,
            active_uri_id: Some("c1".to_string()),
            listen: Listen {
                socks5: "127.0.0.1:7890".to_string(),
                http: "127.0.0.1:7891".to_string(),
                tproxy: "0.0.0.0:7893".to_string(),
            },
            connections,
            last_error: None,
        };
        let json = serde_json::to_string(&state).unwrap();
        let parsed: State = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, state);
    }

    #[test]
    fn state_missing_fields_default() {
        let json = r#"{"pid":1,"updated_at":2,"listen":{"socks5":"a","http":"b","tproxy":"c"}}"#;
        let state: State = serde_json::from_str(json).unwrap();
        assert_eq!(state.pid, 1);
        assert_eq!(state.updated_at, 2);
        assert_eq!(state.active_uri_id, None);
        assert!(state.connections.is_empty());
        assert_eq!(state.last_error, None);
    }

    #[test]
    fn state_read_unknown_fields_ignored() {
        let json = r#"{"pid":1,"updated_at":2,"active_id":"x","connections_count":3,"listen":{"socks5":"a","http":"b","tproxy":"c"}}"#;
        let state: State = serde_json::from_str(json).unwrap();
        assert_eq!(state.pid, 1);
        assert_eq!(state.active_uri_id, None);
    }
}
