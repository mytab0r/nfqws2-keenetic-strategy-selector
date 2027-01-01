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
use tokio::sync::Mutex;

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

    let state = Arc::new(Mutex::new(state::State {
        pid: std::process::id(),
        updated_at: now_iso(),
        active_id: config.active.clone(),
        listen: state::Listen {
            socks5: config.inbound.socks5.clone(),
            http: config.inbound.http.clone(),
            tproxy: config.inbound.tproxy.clone(),
        },
        connections: Default::default(),
        last_error: None,
    }));
    // Initial state write.
    let _ = state::State::write(&state_path, &*state.lock().await);

    // SIGHUP reload handler.
    let state_hup = state.clone();
    let path_hup = path.clone();
    let state_path_hup = state_path.clone();
    tokio::spawn(async move {
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .expect("install SIGHUP handler");
        loop {
            hup.recv().await;
            if let Ok(text) = std::fs::read_to_string(&path_hup) {
                if let Ok(config) = serde_json::from_str::<config::Config>(&text) {
                    if let Ok(()) = config.validate() {
                        let mut s = state_hup.lock().await;
                        s.active_id = config.active.clone();
                        s.updated_at = now_iso();
                        let _ = state::State::write(&state_path_hup, &s);
                    }
                }
            }
        }
    });

    let state_clone = state.clone();
    if let Err(e) = inbound::run(config, state_clone).await {
        let mut s = state.lock().await;
        s.last_error = Some(e.to_string());
        let _ = state::State::write(&state_path, &s);
        eprintln!("error: inbound: {e}");
        return Err(1);
    }
    Ok(0)
}

fn now_iso() -> String {
    // Best-effort ISO timestamp without adding a dependency.
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| format!("{}", d.as_secs()))
        .unwrap_or_default()
}
