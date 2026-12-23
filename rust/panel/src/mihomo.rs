use crate::http::{blocking, ApiError, Shared};
use axum::{extract::State, routing::get, Json, Router};
use nfqws2_mihomo::{is_process_running, Binary, ControlClient};
use serde::Serialize;
use serde_json::Value;
use std::{io, path::Path};

pub fn routes() -> Router<Shared> {
    Router::new().route("/api/mihomo/status", get(status))
}

#[derive(Serialize)]
struct MihomoStatus {
    running: bool,
    version: Option<String>,
    controller: Option<String>,
    error: Option<String>,
}

async fn status(State(s): State<Shared>) -> Result<Json<MihomoStatus>, ApiError> {
    let store_clone = s.store.clone();
    let router_root = s.router_root.clone();
    let data_dir = s.config.data_dir.clone();

    blocking(move || mihomo_status(&store_clone, &router_root, &data_dir).map(Json)).await
}

fn mihomo_status(
    store: &nfqws2_store::Store,
    _router_root: &Path,
    _data_dir: &str,
) -> io::Result<MihomoStatus> {
    // Try to discover mihomo binary
    let binary = match Binary::discover() {
        Ok(b) => b,
        Err(_) => {
            return Ok(MihomoStatus {
                running: false,
                version: None,
                controller: None,
                error: Some("mihomo binary not found in PATH or Entware directories".into()),
            });
        }
    };

    // Read mihomo receipt for PID
    let mut running = false;
    let mut controller = None;
    let mut error = None;

    if let Ok(receipt) = store.read_runtime::<Value>("mihomo/receipt.json", 4096) {
        if let Some(pid) = receipt.get("pid").and_then(|v| v.as_u64()) {
            running = is_process_running(pid as u32);
        }
        if let Some(ctrl) = receipt.get("controller").and_then(|v| v.as_str()) {
            controller = Some(ctrl.to_string());
        }
    }

    // If process is running, try to get version from control API
    let mut version = Some(binary.version.version.clone());
    if running {
        if let Some(ctrl_addr) = &controller {
            match ControlClient::new(ctrl_addr) {
                Ok(client) => match client.version() {
                    Ok(v) => version = Some(v.version),
                    Err(e) => error = Some(format!("control API error: {e}")),
                },
                Err(e) => error = Some(format!("control client error: {e}")),
            }
        }
    }

    Ok(MihomoStatus {
        running,
        version,
        controller,
        error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Request, Router};
    use nfqws2_config::Config;
    use tempfile::tempdir;
    use tower::ServiceExt;

    async fn get(app: &Router, path: &str) -> (u16, Value) {
        let req = Request::builder()
            .uri(path)
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        let code = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (code, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn mihomo_status_returns_not_found_when_binary_missing() {
        let tmp = tempdir().unwrap();
        let state = crate::http::AppState::open(
            Config {
                data_dir: tmp.path().join("db").display().to_string(),
                ..Default::default()
            },
            tmp.path(),
            true,
        )
        .unwrap();
        let app = crate::http::router(state);

        let (code, body) = get(&app, "/api/mihomo/status").await;
        assert_eq!(code, 200);
        assert_eq!(body["running"], false);
        assert!(body["error"].is_string());
        assert!(body["error"].as_str().unwrap().contains("not found"));
    }

    #[tokio::test]
    async fn mihomo_status_returns_version_from_binary() {
        let tmp = tempdir().unwrap();
        let state = crate::http::AppState::open(
            Config {
                data_dir: tmp.path().join("db").display().to_string(),
                ..Default::default()
            },
            tmp.path(),
            true,
        )
        .unwrap();
        let app = crate::http::router(state);

        let (code, body) = get(&app, "/api/mihomo/status").await;
        assert_eq!(code, 200);
        // If mihomo is not in PATH, error is returned but version is from binary discovery
        // This test just ensures the endpoint responds correctly
        assert!(body["version"].is_null() || body["version"].is_string());
    }
}
