//! `n2s-proxy` CLI: `check --config <path>`, `run --config <path>`, `--version`.
//!
//! `dead_code` is allowed here because this bin only wires `config::Config`
//! deserialization; the rest of `nfqws2-proxy`'s pub API is stubbed for a
//! follow-up change and intentionally unused by the CLI.
#![allow(dead_code)]

use std::env;
use std::path::PathBuf;
use std::process::exit;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

mod config;
mod inbound;
mod protocols;
mod state;
mod tls;
mod uri;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    if let Err(code) = run_cli(&args).await {
        exit(code);
    }
}

async fn run_cli(args: &[String]) -> Result<i32, i32> {
    match args.get(1) {
        Some(v) if v == "--version" => {
            println!("n2s-proxy {VERSION}");
            Ok(0)
        }
        Some(cmd) if cmd == "check" => {
            let path = config_arg(args, 2)?;
            check(&path)
        }
        Some(cmd) if cmd == "run" => {
            let path = config_arg(args, 2)?;
            run(path).await
        }
        _ => {
            eprintln!("usage: n2s-proxy --version | check --config <path> | run --config <path>");
            Err(2)
        }
    }
}

fn config_arg(args: &[String], idx: usize) -> Result<PathBuf, i32> {
    args.get(idx)
        .and_then(|a| a.strip_prefix("--config="))
        .map(PathBuf::from)
        .or_else(|| {
            args.get(idx)
                .and_then(|_| args.get(idx + 1))
                .map(PathBuf::from)
        })
        .ok_or_else(|| {
            eprintln!("error: --config <path> required");
            2
        })
}

fn check(path: &PathBuf) -> Result<i32, i32> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        eprintln!("error: read config {path:?}: {e}");
        2
    })?;
    let config: config::Config = serde_json::from_str(&text).map_err(|e| {
        eprintln!("error: parse config: {e}");
        2
    })?;
    config.validate().map_err(|e| {
        eprintln!("error: validate config: {e}");
        2
    })?;
    // Mask URIs in output.
    let masked = config.mask();
    let json = serde_json::to_string(&masked).map_err(|e| {
        eprintln!("error: serialize: {e}");
        2
    })?;
    println!("{{\"ok\":true,\"config\":{json}}}");
    Ok(0)
}

async fn run(path: PathBuf) -> Result<i32, i32> {
    let data_dir = path.parent().map(PathBuf::from).unwrap_or_default();
    let state_path = data_dir.join("proxy-state.json");

    let text = std::fs::read_to_string(&path).map_err(|e| {
        eprintln!("error: read config {path:?}: {e}");
        2
    })?;
    let config: config::Config = serde_json::from_str(&text).map_err(|e| {
        eprintln!("error: parse config: {e}");
        2
    })?;
    config.validate().map_err(|e| {
        eprintln!("error: validate config: {e}");
        2
    })?;

    let config = Arc::new(RwLock::new(config));

    let state = Arc::new(Mutex::new(state::State {
        pid: std::process::id(),
        updated_at: now_unix(),
        active_uri_id: config.read().await.active.clone(),
        listen: state::Listen {
            socks5: config.read().await.inbound.socks5.clone(),
            http: config.read().await.inbound.http.clone(),
            tproxy: config.read().await.inbound.tproxy.clone(),
        },
        connections: build_connection_states(&config.read().await.connections),
        last_error: None,
    }));
    // Initial state write (error is surfaced, not swallowed).
    if let Err(e) = state::State::write(&state_path, &*state.lock().await) {
        eprintln!("error: write initial state {state_path:?}: {e}");
        return Err(1);
    }

    // SIGHUP reload handler: replace active config, update state for new
    // connections; errors are logged, not swallowed.
    let config_hup = config.clone();
    let state_hup = state.clone();
    let path_hup = path.clone();
    let state_path_hup = state_path.clone();
    tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let mut hup = signal(SignalKind::hangup()).expect("install SIGHUP handler");
        loop {
            hup.recv().await;
            let Ok(text) = std::fs::read_to_string(&path_hup) else {
                continue;
            };
            let Ok(new_config) = serde_json::from_str::<config::Config>(&text) else {
                continue;
            };
            if new_config.validate().is_err() {
                continue;
            }
            let mut cfg = config_hup.write().await;
            *cfg = new_config;
            let active = cfg.active.clone();
            let listen = state::Listen {
                socks5: cfg.inbound.socks5.clone(),
                http: cfg.inbound.http.clone(),
                tproxy: cfg.inbound.tproxy.clone(),
            };
            let connections = build_connection_states(&cfg.connections);
            drop(cfg);
            let mut s = state_hup.lock().await;
            s.active_uri_id = active;
            s.updated_at = now_unix();
            s.listen = listen;
            s.connections = connections;
            if let Err(e) = state::State::write(&state_path_hup, &s) {
                eprintln!("error: write state on SIGHUP {state_path_hup:?}: {e}");
            }
        }
    });

    let state_clone = state.clone();
    if let Err(e) = inbound::run(config, state_clone).await {
        let mut s = state.lock().await;
        s.last_error = Some(e.to_string());
        if let Err(e2) = state::State::write(&state_path, &s) {
            eprintln!("error: write final state {state_path:?}: {e2}");
        }
        eprintln!("error: inbound: {e}");
        return Err(1);
    }
    Ok(0)
}

fn build_connection_states(
    conns: &[config::Connection],
) -> std::collections::HashMap<String, state::ConnectionState> {
    conns
        .iter()
        .map(|c| {
            let status = if c.enabled { "idle" } else { "disabled" };
            (
                c.id.clone(),
                state::ConnectionState {
                    enabled: c.enabled,
                    status: status.to_string(),
                    last_error: None,
                },
            )
        })
        .collect()
}

fn now_unix() -> i64 {
    // Best-effort unix-seconds timestamp without adding a dependency.
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> config::Config {
        config::Config {
            version: 1,
            inbound: config::Inbound {
                socks5: "127.0.0.1:7890".to_string(),
                http: "127.0.0.1:7891".to_string(),
                tproxy: "0.0.0.0:7893".to_string(),
            },
            connections: vec![
                config::Connection {
                    id: "c1".to_string(),
                    name: Some("one".to_string()),
                    uri: "trojan://pass@srv1:443".to_string(),
                    enabled: true,
                },
                config::Connection {
                    id: "c2".to_string(),
                    name: Some("two".to_string()),
                    uri: "trojan://pass@srv2:443".to_string(),
                    enabled: true,
                },
            ],
            active: Some("c1".to_string()),
        }
    }

    #[test]
    fn build_connection_states_maps_enabled() {
        let cfg = sample_config();
        let states = build_connection_states(&cfg.connections);
        assert_eq!(states.len(), 2);
        assert!(states.get("c1").unwrap().enabled);
        assert_eq!(states.get("c1").unwrap().status, "idle");
        assert!(states.get("c2").unwrap().enabled);
        assert_eq!(states.get("c2").unwrap().status, "idle");
    }
}
