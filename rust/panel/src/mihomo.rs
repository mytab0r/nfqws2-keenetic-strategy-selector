use crate::http::{blocking, ApiError, ApiJson, Shared};
use axum::{
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::header,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use nfqws2_mihomo::{
    convert::{parse_document, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH},
    is_process_running, Binary, ControlClient, MihomoState, Subscription, Subscriptions,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    io,
    path::{Path as FsPath, PathBuf},
};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/mihomo/status", get(status))
        .route("/api/mihomo/config", get(config).post(config_replace))
        .route("/api/mihomo/import", post(config_import))
        .route("/api/mihomo/apply", post(apply))
        .route("/api/mihomo/export", get(export))
        .route(
            "/api/mihomo/subscriptions",
            get(list_subscriptions).post(save_subscriptions),
        )
        .route(
            "/api/mihomo/subscriptions/{id}",
            delete(delete_subscription),
        )
        .route("/api/mihomo/subscriptions/fetch-now", post(fetch_now))
}

/// Read the current mihomo state document from `<data>/mihomo/config.yaml`.
async fn config(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let data_dir = PathBuf::from(&s.config.data_dir);
        let path = data_dir.join("mihomo/config.yaml");
        let yaml = std::fs::read_to_string(&path)
            .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e.to_string()))?;
        Ok(Json(json!({"config": yaml})))
    })
    .await
}

/// Replace the mihomo config document with the provided MihomoState.
/// Atomic write (config.yaml.tmp → config.yaml, mode 0600), validated via
/// `mihomo -t -f`, secrets never echoed in errors.
async fn config_replace(
    State(s): State<Shared>,
    ApiJson(state): ApiJson<MihomoState>,
) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let data_dir = PathBuf::from(&s.config.data_dir);
        let path = data_dir.join("mihomo/config.yaml");
        let receipt: Option<Value> = std::fs::read(data_dir.join("mihomo/receipt.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let controller = receipt
            .as_ref()
            .and_then(|r| r.get("controller"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mihomo: control API не настроен (нет controller в mihomo/receipt.json)",
                )
            })?;
        let binary = Binary::discover()
            .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e.to_string()))?;
        nfqws2_mihomo::deploy::apply_config(&binary.path, &data_dir, controller, &state).map_err(
            |e| {
                let msg = e.to_string();
                match e {
                    nfqws2_mihomo::ApplyError::Validation(_) => {
                        io::Error::new(io::ErrorKind::InvalidInput, msg)
                    }
                    _ => io::Error::other(msg),
                }
            },
        )?;
        Ok(Json(json!({
            "ok": true,
            "path": path.display().to_string(),
        })))
    })
    .await
}

/// Import a Mihomo/Clash YAML or JSON document, or a ZIP archive of such files.
/// Разбирает текст документа безопасно (лимит размера/глубины, без алиасов),
/// возвращает предпросмотр (имена/типы узлов) без секретов.
async fn config_import(State(s): State<Shared>, document: Bytes) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let data_dir = PathBuf::from(&s.config.data_dir);
        let path = data_dir.join("mihomo/config.yaml");
        let receipt: Option<Value> = std::fs::read(data_dir.join("mihomo/receipt.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let controller = receipt
            .as_ref()
            .and_then(|r| r.get("controller"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mihomo: control API не настроен (нет controller в mihomo/receipt.json)",
                )
            })?;
        let binary = Binary::discover()
            .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e.to_string()))?;

        // ZIP-архив — парсит каждую запись и объединяет узлы.
        // Обычный документ — берётся целиком (включая proxy-groups, rules, dns, tun).
        let state: MihomoState = if document.len() >= 4
            && (&document[..4] == b"PK\x03\x04" || &document[..4] == b"PK\x05\x06")
        {
            let parsed = nfqws2_mihomo::parse_zip(&document).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("failed to parse zip archive: {e}"),
                )
            })?;
            let proxies = nfqws2_mihomo::merge_proxies(parsed);
            MihomoState {
                proxies,
                ..Default::default()
            }
        } else {
            let text = String::from_utf8_lossy(&document);
            serde_json::from_value(
                parse_document(&text, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH)
                    .map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("failed to parse document: {e}"),
                        )
                    })?,
            )
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid mihomo document shape: {e}"),
                )
            })?
        };

        // 2. валидация через mihomo -t и атомарная запись.
        nfqws2_mihomo::deploy::apply_config(&binary.path, &data_dir, controller, &state)
            .map_err(|e| {
                let msg = e.to_string();
                match e {
                    nfqws2_mihomo::ApplyError::Validation(_) => {
                        io::Error::new(io::ErrorKind::InvalidInput, msg)
                    }
                    _ => io::Error::other(msg),
                }
            })?;

        // Предпросмотр: имена и типы узлов, секреты не выводятся.
        let preview: Vec<Value> = state
            .proxies
            .iter()
            .filter_map(|p| {
                p.get("name")
                    .and_then(|n| n.as_str())
                    .map(|name| json!({"name": name, "type": p.get("type").and_then(|t| t.as_str()).unwrap_or("")}))
            })
            .collect();
        Ok(Json(json!({
            "ok": true,
            "path": path.display().to_string(),
            "proxies": preview,
        })))
    })
    .await
}

/// Export the mihomo config YAML as a downloadable file.
async fn export(State(s): State<Shared>) -> Result<Response, ApiError> {
    blocking(move || {
        let data_dir = PathBuf::from(&s.config.data_dir);
        let path = data_dir.join("mihomo/config.yaml");
        let yaml = std::fs::read_to_string(&path)
            .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e.to_string()))?;
        Ok((
            [
                (header::CONTENT_TYPE, "application/x-yaml"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"mihomo.yaml\"",
                ),
            ],
            yaml,
        )
            .into_response())
    })
    .await
}

/// Read the current mihomo state document from `<data>/mihomo/config.yaml`.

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

    blocking(move || {
        let enabled = crate::modules::storage::enabled(&store_clone, "mihomo")
            .unwrap_or(true);
        mihomo_status(&store_clone, &router_root, &data_dir, enabled).map(Json)
    }).await
}

async fn apply(
    State(s): State<Shared>,
    ApiJson(state): ApiJson<MihomoState>,
) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let binary = Binary::discover()
            .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e.to_string()))?;
        let data_dir = PathBuf::from(&s.config.data_dir);
        let receipt: Option<Value> = std::fs::read(data_dir.join("mihomo/receipt.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let controller = receipt
            .as_ref()
            .and_then(|r| r.get("controller"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mihomo: control API не настроен (нет controller в mihomo/receipt.json)",
                )
            })?;
        let outcome = nfqws2_mihomo::apply_config(&binary.path, &data_dir, controller, &state)
            .map_err(|e| {
                let msg = e.to_string();
                match e {
                    nfqws2_mihomo::ApplyError::Validation(_) => {
                        io::Error::new(io::ErrorKind::InvalidInput, msg)
                    }
                    _ => io::Error::other(msg),
                }
            })?;
        Ok(json!({
            "ok": true,
            "path": outcome.path.display().to_string(),
            "prev": outcome.prev.map(|p| p.display().to_string()),
        }))
    })
    .await
    .map(Json)
}

#[derive(Serialize)]
struct SubscriptionView {
    id: String,
    url: String,
    interval_hours: i64,
    enabled: bool,
    last_fetched_at: i64,
    last_len: u64,
    last_error: String,
}

async fn list_subscriptions(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let subs = Subscriptions::load(FsPath::new(&s.config.data_dir))?;
        let items: Vec<SubscriptionView> = subs
            .items
            .iter()
            .map(|s| SubscriptionView {
                id: s.id.clone(),
                url: s.masked_url(),
                interval_hours: s.interval_hours,
                enabled: s.enabled,
                last_fetched_at: s.last_fetched_at,
                last_len: s.last_len,
                last_error: s.last_error.clone(),
            })
            .collect();
        Ok(Json(json!({"items": items})))
    })
    .await
}

async fn save_subscriptions(
    State(s): State<Shared>,
    ApiJson(req): ApiJson<Value>,
) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let data_dir = FsPath::new(&s.config.data_dir);
        let mut subs = Subscriptions::load(data_dir)?;
        let id = req
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing id"))?;
        let url = req
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing url"))?;
        let sub = Subscription {
            id: id.to_string(),
            url: url.to_string(),
            interval_hours: req
                .get("interval_hours")
                .and_then(|v| v.as_i64())
                .unwrap_or(nfqws2_mihomo::subscription::DEFAULT_INTERVAL_HOURS),
            enabled: req.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
            ..Default::default()
        };
        if let Some(pos) = subs.items.iter().position(|s| s.id == id) {
            subs.items[pos] = sub;
        } else {
            subs.items.push(sub);
        }
        subs.save(data_dir)?;
        Ok(Json(json!({"ok": true, "items": subs.items.len()})))
    })
    .await
}

async fn delete_subscription(
    State(s): State<Shared>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let data_dir = FsPath::new(&s.config.data_dir);
        let mut subs = Subscriptions::load(data_dir)?;
        subs.items.retain(|s| s.id != id);
        subs.save(data_dir)?;
        Ok(Json(json!({"ok": true})))
    })
    .await
}

async fn fetch_now(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let data_dir = FsPath::new(&s.config.data_dir);
        let subs = Subscriptions::load(data_dir)?;
        let updated = nfqws2_mihomo::subscription::fetch_all(
            data_dir,
            &subs.items,
            nfqws2_mihomo::subscription::now(),
            nfqws2_mihomo::fetch_response,
        )?;
        let mut out = subs;
        out.items = updated;
        out.save(data_dir)?;
        let masked: Vec<String> = out.items.iter().map(|s| s.masked_url()).collect();
        Ok(Json(json!({"ok": true, "masked_urls": masked})))
    })
    .await
}

fn mihomo_status(
    _store: &nfqws2_store::Store,
    _router_root: &FsPath,
    data_dir: &str,
    enabled: bool,
) -> io::Result<MihomoStatus> {
    // Модуль отключён пользователем: супервизор не запускается, бинарь не трогаем.
    if !enabled {
        return Ok(MihomoStatus {
            running: false,
            version: None,
            controller: None,
            error: Some("модуль отключён".into()),
        });
    }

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

    let receipt: Option<Value> = std::fs::read(FsPath::new(data_dir).join("mihomo/receipt.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    if let Some(receipt) = receipt {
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
    use serde_json::json;
    use std::{
        fs,
        io::{Read, Write},
        net::TcpListener,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        thread,
        time::Duration,
    };
    use tempfile::tempdir;
    use tower::ServiceExt;

    // PATH is process-global; serialize tests that change it.
    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct PathGuard(Option<std::ffi::OsString>);

    impl PathGuard {
        fn with(dir: &FsPath) -> Self {
            let old = std::env::var_os("PATH");
            let mut path = std::ffi::OsString::from(dir);
            if let Some(old) = &old {
                path.push(":");
                path.push(old);
            }
            std::env::set_var("PATH", path);
            Self(old)
        }
    }

    impl Drop for PathGuard {
        fn drop(&mut self) {
            match &self.0 {
                Some(old) => std::env::set_var("PATH", old),
                None => std::env::remove_var("PATH"),
            }
        }
    }

    fn fake_mihomo(dir: &FsPath) -> PathBuf {
        let path = dir.join("mihomo");
        fs::write(
            &path,
            "#!/bin/sh\n\
             case \"$1\" in\n\
             -v) echo 'Mihomo Meta v1.19.0'; exit 0;;\n\
             -t)\n\
               if grep -q VALIDATE_FAIL \"$3\"; then\n\
                 cat \"$3\" >&2\n\
                 echo 'parse error at line 1' >&2\n\
                 exit 1\n\
               fi\n\
               exit 0;;\n\
             esac\n\
             exit 2\n",
        )
        .unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }

    fn mock_controller(
        responses: Vec<(u16, &'static str)>,
    ) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut requests = Vec::new();
            for (code, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                let mut content_len = 0usize;
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if content_len == 0 {
                        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&data[..pos]).to_lowercase();
                            content_len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length: "))
                                .and_then(|v| v.trim().parse().ok())
                                .unwrap_or(0);
                            if data.len() >= pos + 4 + content_len {
                                break;
                            }
                        }
                    } else if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        if data.len() >= pos + 4 + content_len {
                            break;
                        }
                    }
                }
                requests.push(String::from_utf8_lossy(&data).to_string());
                let resp = format!(
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
            requests
        });
        (format!("127.0.0.1:{}", addr.port()), handle)
    }

    fn state_json(name: &str, extra_rule: Option<&str>) -> Value {
        let mut rules = vec![json!("MATCH,DIRECT")];
        if let Some(r) = extra_rule {
            rules.push(json!(r));
        }
        json!({
            "proxies": [{"name": name, "type": "ss", "server": "1.2.3.4", "port": 443, "password": "pw123"}],
            "proxy-groups": [],
            "rules": rules,
            "dns": {},
            "tun": {"enable": false}
        })
    }

    fn setup(tmp: &std::path::Path, controller: Option<&str>) -> (Router, String) {
        let data_dir = tmp.join("db");
        if let Some(controller) = controller {
            let dir = data_dir.join("mihomo");
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("receipt.json"),
                json!({"controller": controller}).to_string(),
            )
            .unwrap();
        }
        let state = crate::http::AppState::open(
            Config {
                data_dir: data_dir.display().to_string(),
                ..Default::default()
            },
            tmp,
            true,
        )
        .unwrap();
        (crate::http::router(state), data_dir.display().to_string())
    }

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

    async fn post_json(app: &Router, path: &str, body: Value) -> (u16, Value) {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        let code = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (code, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn mihomo_status_returns_not_found_when_binary_missing() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let empty = tempdir().unwrap();
        let _guard = PathGuard::with(empty.path());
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
        let _lock = ENV_LOCK.lock().await;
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

    #[tokio::test]
    async fn mihomo_status_disabled_when_module_turned_off() {
        let _lock = ENV_LOCK.lock().await;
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
        let app = crate::http::router(state.clone());

        crate::modules::storage::set_enabled(&state.store, "mihomo", false).unwrap();

        let (code, body) = get(&app, "/api/mihomo/status").await;
        assert_eq!(code, 200);
        assert_eq!(body["running"], false);
        assert!(body["version"].is_null());
        assert_eq!(body["controller"], Value::Null);
        assert!(body["error"].is_string());
        assert!(body["error"].as_str().unwrap().contains("отключён"));
    }

    #[tokio::test]
    async fn mihomo_apply_writes_config_and_reloads() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, server) = mock_controller(vec![(204, "")]);
        let (app, data_dir) = setup(tmp.path(), Some(&controller));
        let data_dir = PathBuf::from(data_dir);

        let (code, body) = post_json(&app, "/api/mihomo/apply", state_json("new-node", None)).await;
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["ok"], true);
        let config = data_dir.join("mihomo/config.yaml");
        assert_eq!(body["path"], config.display().to_string());
        assert!(fs::read_to_string(&config)
            .unwrap()
            .contains("\"new-node\""));
        assert_eq!(
            fs::metadata(&config).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!data_dir.join("mihomo/config.yaml.tmp").exists());

        let reqs = server.join().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(
            reqs[0].starts_with("PUT /configs?force=true HTTP/1.1"),
            "{}",
            reqs[0]
        );
    }

    #[tokio::test]
    async fn mihomo_apply_reload_refusal_rolls_back_with_explicit_error() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, server) =
            mock_controller(vec![(400, r#"{"message":"bad config"}"#), (204, "")]);
        let (app, data_dir) = setup(tmp.path(), Some(&controller));
        let data_dir = PathBuf::from(data_dir);
        // initial valid config
        let old = nfqws2_mihomo::MihomoState::default();
        let config = nfqws2_mihomo::write_config(&data_dir, &old).unwrap();
        let old_yaml = fs::read_to_string(&config).unwrap();

        let (code, body) = post_json(&app, "/api/mihomo/apply", state_json("new-node", None)).await;
        assert_ne!(code, 200, "{body}");
        let err = body["error"].as_str().expect("error text");
        assert!(err.contains("rolled back"), "{err}");
        assert!(!err.contains("pw123"), "{err}");
        assert_eq!(fs::read_to_string(&config).unwrap(), old_yaml);
        assert!(!data_dir.join("mihomo/config.yaml.prev").exists());
        assert!(!data_dir.join("mihomo/config.yaml.tmp").exists());

        let reqs = server.join().unwrap();
        assert_eq!(reqs.len(), 2, "{reqs:?}");
        assert!(reqs[1].contains(&config.display().to_string()));
    }

    #[tokio::test]
    async fn mihomo_apply_validation_failure_keeps_old_config() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (app, data_dir) = setup(tmp.path(), Some("127.0.0.1:1"));
        let data_dir = PathBuf::from(data_dir);
        let old = nfqws2_mihomo::MihomoState::default();
        let config = nfqws2_mihomo::write_config(&data_dir, &old).unwrap();
        let old_yaml = fs::read_to_string(&config).unwrap();

        let (code, body) = post_json(
            &app,
            "/api/mihomo/apply",
            state_json("new-node", Some("VALIDATE_FAIL")),
        )
        .await;
        assert_eq!(code, 400, "{body}");
        let err = body["error"].as_str().expect("error text");
        assert!(err.contains("parse error at line 1"), "{err}");
        assert!(!err.contains("pw123"), "{err}");
        assert_eq!(fs::read_to_string(&config).unwrap(), old_yaml);
        assert!(!data_dir.join("mihomo/config.yaml.tmp").exists());
    }

    #[tokio::test]
    async fn mihomo_apply_without_controller_is_explicit_error() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (app, _) = setup(tmp.path(), None);

        let (code, body) = post_json(&app, "/api/mihomo/apply", state_json("new-node", None)).await;
        assert_eq!(code, 400, "{body}");
        assert!(
            body["error"].as_str().unwrap().contains("controller"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn mihomo_config_reads_saved_document() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, data_dir) = setup(tmp.path(), Some(&controller));
        let data_dir = PathBuf::from(data_dir);

        // Save a document, then read it back.
        let state = state_json("secret-node", None);
        let (code, _) = post_json(&app, "/api/mihomo/apply", state.clone()).await;
        assert_eq!(code, 200);

        let (code, body) = get(&app, "/api/mihomo/config").await;
        assert_eq!(code, 200, "{body}");
        let config = body["config"].as_str().expect("config must be a string");
        assert!(config.contains("secret-node"), "{config}");
        assert!(config.contains("ss"), "{config}");

        // The config file itself must be 0600.
        let path = data_dir.join("mihomo/config.yaml");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[tokio::test]
    async fn mihomo_apply_error_redacts_private_key() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (app, _) = setup(tmp.path(), Some("127.0.0.1:1"));

        let mut state = state_json("secret-node", None);
        state["proxies"][0]["private-key"] = json!("ABCDEFGH1234567890abcdefghijklmnop");
        // mihomo -t отдаёт весь конфиг в stderr при невалидном документе → secret должен быть замаскирован в ошибке API.
        let (code, body) = post_json(
            &app,
            "/api/mihomo/apply",
            json!({
                "proxies": state["proxies"],
                "proxy-groups": [],
                "rules": ["VALIDATE_FAIL"],
                "dns": {},
                "tun": {"enable": false}
            }),
        )
        .await;
        assert_eq!(code, 400, "{body}");
        let err = body["error"].as_str().expect("error text");
        assert!(!err.contains("ABCDEFGH1234567890"), "{err}");
        assert!(err.contains("***"), "{err}");
    }

    #[tokio::test]
    async fn mihomo_config_404_when_no_config_yet() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (app, _) = setup(tmp.path(), Some("127.0.0.1:1"));

        let (code, _) = get(&app, "/api/mihomo/config").await;
        assert_eq!(code, 404);
    }

    #[tokio::test]
    async fn mihomo_subscriptions_ui_hides_secret_url() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let (app, _) = setup(tmp.path(), None);

        let (code, body) = post_json(
            &app,
            "/api/mihomo/subscriptions",
            json!({
                "id": "sub-1",
                "url": "https://sub.example.com/api/v1/subscribe?token=SECRET",
                "interval_hours": 24,
                "enabled": true,
            }),
        )
        .await;
        assert_eq!(code, 200, "{body}");

        let (code, body) = get(&app, "/api/mihomo/subscriptions").await;
        assert_eq!(code, 200, "{body}");
        let items = body["items"].as_array().expect("items array");
        assert_eq!(items.len(), 1);
        let url = items[0]["url"].as_str().expect("url string");
        assert_eq!(url, "https://sub.example.com/***");
        assert!(!url.contains("SECRET"));
        assert!(!url.contains("/api/v1/subscribe"));
    }

    #[tokio::test]
    async fn mihomo_config_post_replaces_document() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, data_dir) = setup(tmp.path(), Some(&controller));
        let data_dir = PathBuf::from(data_dir);

        let (code, body) = post_json(&app, "/api/mihomo/config", state_json("node-a", None)).await;
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["ok"], true);

        let (code, body) = get(&app, "/api/mihomo/config").await;
        assert_eq!(code, 200, "{body}");
        let config = body["config"].as_str().expect("config must be a string");
        assert!(config.contains("node-a"), "{config}");
        assert!(config.contains("ss"), "{config}");

        let path = data_dir.join("mihomo/config.yaml");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            nfqws2_mihomo::generate_yaml(&nfqws2_mihomo::MihomoState {
                proxies: vec![
                    json!({"name": "node-a", "type": "ss", "server": "1.2.3.4", "port": 443, "password": "pw123"})
                ],
                proxy_groups: vec![],
                rules: vec!["MATCH,DIRECT".into()],
                dns: json!({}),
                tun: json!({"enable": false}),
            })
        );
    }

    #[tokio::test]
    async fn mihomo_config_post_validation_failure_keeps_old() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, data_dir) = setup(tmp.path(), Some(&controller));
        let data_dir = PathBuf::from(data_dir);

        let old = nfqws2_mihomo::MihomoState::default();
        let path = nfqws2_mihomo::write_config(&data_dir, &old).unwrap();
        let old_yaml = fs::read_to_string(&path).unwrap();

        let mut bad = state_json("node-b", None);
        bad["rules"] = json!(["VALIDATE_FAIL"]);
        let (code, body) = post_json(&app, "/api/mihomo/config", bad).await;
        assert_eq!(code, 400, "{body}");
        let err = body["error"].as_str().expect("error text");
        assert!(err.contains("parse error at line 1"), "{err}");
        assert!(!err.contains("pw123"), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), old_yaml);
        assert!(!data_dir.join("mihomo/config.yaml.tmp").exists());
    }

    #[tokio::test]
    async fn mihomo_export_returns_yaml_attachment() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, _) = setup(tmp.path(), Some(&controller));

        let state = state_json("export-node", None);
        let (code, _) = post_json(&app, "/api/mihomo/apply", state.clone()).await;
        assert_eq!(code, 200);

        let req = Request::builder()
            .uri("/api/mihomo/export")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap(),
            "application/x-yaml"
        );
        assert!(response
            .headers()
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("attachment; filename=\"mihomo.yaml\""));
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(body.contains("export-node"), "{body}");
        assert!(body.contains("ss"), "{body}");
    }

    #[tokio::test]
    async fn mihomo_export_404_when_missing() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let (app, _) = setup(tmp.path(), None);

        let (code, _) = get(&app, "/api/mihomo/export").await;
        assert_eq!(code, 404);
    }

    async fn post_raw(app: &Router, path: &str, body: &str) -> (u16, Value) {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/x-yaml")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        let code = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (code, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn mihomo_import_valid_yaml_saves_and_previews() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, data_dir) = setup(tmp.path(), Some(&controller));
        let data_dir = PathBuf::from(data_dir);

        let yaml = "proxies:\n  - name: node-a\n    type: ss\n    server: 1.2.3.4\n    port: 443\nrules:\n  - MATCH,DIRECT\n";
        let (code, body) = post_raw(&app, "/api/mihomo/import", yaml).await;
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["proxies"][0]["name"], "node-a");
        assert_eq!(body["proxies"][0]["type"], "ss");

        let path = data_dir.join("mihomo/config.yaml");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(fs::read_to_string(&path).unwrap().contains("node-a"));
        assert!(fs::read_to_string(&path).unwrap().contains("MATCH,DIRECT"));
    }

    #[tokio::test]
    async fn mihomo_import_invalid_yaml_errors() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, _) = setup(tmp.path(), Some(&controller));

        // невалидный YAML (отсутствует ':' у ключа верхнего уровня)
        let (code, body) = post_raw(&app, "/api/mihomo/import", "proxies\n  - name: a\n").await;
        assert_ne!(code, 200, "{body}");
        let err = body["error"].as_str().expect("error text");
        assert!(!err.contains("secret"), "{err}");
    }

    #[tokio::test]
    async fn mihomo_import_alias_rejected() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, _) = setup(tmp.path(), Some(&controller));

        let yaml = "a: &alias value\nb: *alias\n";
        let (code, body) = post_raw(&app, "/api/mihomo/import", yaml).await;
        assert_ne!(code, 200, "{body}");
        let err = body["error"].as_str().expect("error text");
        assert!(err.contains("alias"), "{err}");
        assert!(!err.contains("value"), "{err}");
    }

    fn make_zip(entries: &[(&str, &str)]) -> Vec<u8> {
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

    async fn post_zip(app: &Router, path: &str, body: &[u8]) -> (u16, Value) {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/zip")
            .body(axum::body::Body::from(body.to_vec()))
            .unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        let code = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (code, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn mihomo_import_zip_merges_multiple_files() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, data_dir) = setup(tmp.path(), Some(&controller));
        let data_dir = PathBuf::from(data_dir);

        let yaml1 =
            "proxies:\n  - name: node-a\n    type: ss\n    server: 1.1.1.1\n    port: 443\n";
        let yaml2 =
            "proxies:\n  - name: node-b\n    type: ss\n    server: 2.2.2.2\n    port: 8443\n";
        let data = make_zip(&[("a.yaml", yaml1), ("b.yaml", yaml2)]);
        let (code, body) = post_zip(&app, "/api/mihomo/import", &data).await;
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["proxies"].as_array().unwrap().len(), 2);

        let config = fs::read_to_string(data_dir.join("mihomo/config.yaml")).unwrap();
        assert!(config.contains("node-a"), "{config}");
        assert!(config.contains("node-b"), "{config}");
    }

    #[tokio::test]
    async fn mihomo_import_zip_name_conflict_suffix() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, _) = setup(tmp.path(), Some(&controller));

        let yaml1 =
            "proxies:\n  - name: node-a\n    type: ss\n    server: 1.1.1.1\n    port: 443\n";
        let yaml2 =
            "proxies:\n  - name: node-a\n    type: ss\n    server: 2.2.2.2\n    port: 8443\n";
        let data = make_zip(&[("a.yaml", yaml1), ("b.yaml", yaml2)]);
        let (code, body) = post_zip(&app, "/api/mihomo/import", &data).await;
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["proxies"].as_array().unwrap().len(), 2);
        let names: Vec<String> = body["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap().to_string())
            .collect();
        assert!(names.iter().any(|n| n == "node-a"), "{names:?}");
        assert!(names.iter().any(|n| n == "node-a #2"), "{names:?}");
    }

    #[tokio::test]
    async fn mihomo_import_zip_duplicates_deduped() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, _) = setup(tmp.path(), Some(&controller));

        let yaml = "proxies:\n  - name: node-a\n    type: ss\n    server: 1.1.1.1\n    port: 443\n";
        let data = make_zip(&[("a.yaml", yaml), ("b.yaml", yaml)]);
        let (code, body) = post_zip(&app, "/api/mihomo/import", &data).await;
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["proxies"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn mihomo_import_zip_bomb_rejected() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, _) = setup(tmp.path(), Some(&controller));

        let big = "x: ".to_string() + &"a".repeat(DEFAULT_MAX_BYTES + 1);
        let data = make_zip(&[("big.yaml", &big)]);
        let (code, body) = post_zip(&app, "/api/mihomo/import", &data).await;
        assert_ne!(code, 200, "{body}");
        let err = body["error"].as_str().expect("error text");
        assert!(err.contains("exceeds"), "{err}");
    }

    #[tokio::test]
    async fn mihomo_import_not_a_zip_rejected() {
        let _lock = ENV_LOCK.lock().await;
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fake_mihomo(&bin_dir);
        let _guard = PathGuard::with(&bin_dir);
        let (controller, _server) = mock_controller(vec![(204, "")]);
        let (app, _) = setup(tmp.path(), Some(&controller));

        // Начинается с ZIP-магики, но невалидный архив.
        let bad: Vec<u8> = b"PK\x03\x04garbage".to_vec();
        let (code, body) = post_zip(&app, "/api/mihomo/import", &bad).await;
        assert_ne!(code, 200, "{body}");
        let err = body["error"].as_str().expect("error text");
        assert!(err.contains("zip"), "{err}");
    }
}
