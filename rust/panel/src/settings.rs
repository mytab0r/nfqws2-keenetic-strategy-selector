use crate::{
    constants::{DEFAULT_UPDATE_CHANNEL, SETTINGS_CHANNEL_KEY, UPDATE_CHANNELS},
    data::or_default,
    http::{blocking, ApiError, ApiJson, Shared},
};
use axum::{
    extract::{Query, Request, State},
    middleware::Next,
    response::Response,
    routing::{get, post},
    Json, Router,
};
use nfqws2_monitor::{LogBuffer, Logs};
use nfqws2_store::Store;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::Instant,
};

const FILE: &str = "settings.json";
pub struct Settings {
    http_logs: AtomicBool,
    trace: Mutex<String>,
}
impl Settings {
    pub(crate) fn trace_mode(&self) -> String {
        self.trace.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn reload(&self, store: &Store, logs: &LogBuffer) -> io::Result<()> {
        let current = Self::load(store, logs)?;
        self.http_logs
            .store(current.http_logs.load(Ordering::Acquire), Ordering::Release);
        *self.trace.lock().unwrap_or_else(|e| e.into_inner()) = current
            .trace
            .into_inner()
            .unwrap_or_else(|e| e.into_inner());
        Ok(())
    }
    pub fn load(store: &Store, logs: &LogBuffer) -> io::Result<Self> {
        let map: Map<String, Value> = or_default(store, FILE)?;
        logs.set_enabled(map.get("logging_disabled").and_then(Value::as_bool) != Some(true));
        let trace = map
            .get("trace_mode")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("auto");
        Ok(Self {
            trace: Mutex::new(trace.into()),
            http_logs: AtomicBool::new(
                map.get("http_logs_disabled").and_then(Value::as_bool) != Some(true),
            ),
        })
    }
}
pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/system/settings", get(get_settings).post(set_settings))
        .route("/api/logs", get(logs))
        .route("/api/logs/clear", post(clear))
        .route("/api/diagnostics/report", get(diagnostics_report))
}
pub async fn access_log(State(s): State<Shared>, req: Request, next: Next) -> Response {
    if !s.settings.http_logs.load(Ordering::Relaxed)
        || !s.logs.enabled()
        || !req.uri().path().starts_with("/api/")
    {
        return next.run(req).await;
    }
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    let start = Instant::now();
    let res = next.run(req).await;
    s.logs.append(
        "http",
        "info",
        &format!("{method} {path} {}ms", start.elapsed().as_millis()),
    );
    res
}
fn view(s: &Shared) -> Json<Value> {
    // Read update channel from settings
    let update_channel = s
        .store
        .read::<serde_json::Value>("settings.json")
        .ok()
        .and_then(|v| {
            v.get(SETTINGS_CHANNEL_KEY)
                .and_then(|c| c.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| DEFAULT_UPDATE_CHANNEL.to_string());

    Json(json!({
        "auth_enabled": s.auth.enabled(),
        "auth_forced_off": s.auth.forced_off(),
        "logging_enabled": s.logs.enabled(),
        "http_logs_enabled": s.settings.http_logs.load(Ordering::Acquire),
        "trace_mode": *s.settings.trace.lock().unwrap_or_else(|e| e.into_inner()),
        "update_channel": update_channel,
    }))
}
async fn get_settings(State(s): State<Shared>) -> Json<Value> {
    view(&s)
}
#[derive(Deserialize)]
struct Input {
    auth_enabled: Option<bool>,
    logging_enabled: Option<bool>,
    http_logs_enabled: Option<bool>,
    trace_mode: Option<String>,
    update_channel: Option<String>,
}
async fn set_settings(
    State(s): State<Shared>,
    ApiJson(v): ApiJson<Input>,
) -> Result<Json<Value>, ApiError> {
    let apply_trace = v.trace_mode.is_some();
    let current = s.clone();
    let result = blocking(move || {
        if let Some(enabled) = v.auth_enabled {
            s.auth.set_enabled(enabled)?;
        }
        if v.logging_enabled.is_some()
            || v.http_logs_enabled.is_some()
            || v.trace_mode.is_some()
            || v.update_channel.is_some()
        {
            s.store.transaction(|tx| {
                let mut map: Map<String, Value> = or_default(&s.store, FILE)?;
                if let Some(on) = v.logging_enabled {
                    map.insert("logging_disabled".into(), json!(!on));
                }
                if let Some(on) = v.http_logs_enabled {
                    map.insert("http_logs_disabled".into(), json!(!on));
                }
                let mode = v.trace_mode.as_deref().map(|m| match m {
                    "off" | "always" => m,
                    _ => "auto",
                });
                if let Some(m) = mode {
                    map.insert("trace_mode".into(), json!(m));
                }
                if let Some(channel) = v.update_channel {
                    let ch = channel.trim();
                    if UPDATE_CHANNELS.contains(&ch) {
                        map.insert(SETTINGS_CHANNEL_KEY.into(), json!(ch));
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "Invalid update channel: {}. Must be one of: {}",
                                ch,
                                UPDATE_CHANNELS.join(", ")
                            ),
                        ));
                    }
                }
                tx.save(FILE, &map)?;
                if let Some(on) = v.logging_enabled {
                    s.logs.set_enabled(on);
                }
                if let Some(on) = v.http_logs_enabled {
                    s.settings.http_logs.store(on, Ordering::Release);
                }
                if let Some(m) = mode {
                    *s.settings.trace.lock().unwrap_or_else(|e| e.into_inner()) = m.into();
                }
                Ok(())
            })?;
        }
        Ok(view(&s))
    })
    .await?;
    if apply_trace {
        crate::trace::awg::apply_policy(&current).await?;
    }
    Ok(result)
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct LogQuery {
    module: String,
    limit: String,
}
async fn logs(State(s): State<Shared>, Query(q): Query<LogQuery>) -> Json<Logs> {
    Json(
        s.logs
            .snapshot(&q.module, q.limit.parse().unwrap_or_default()),
    )
}
fn redact_sensitive(text: &str) -> String {
    const KEYS: &[&str] = &[
        "password",
        "passwd",
        "token",
        "secret",
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "private_key",
        "private-key",
        "psk",
        "pre-shared",
        "credential",
    ];
    let mut out = Vec::new();
    let mut in_private_key = false;
    for line in text.lines() {
        if line.contains("PRIVATE KEY-----") {
            in_private_key = !line.contains("END PRIVATE KEY-----");
            out.push("[redacted private key]".to_string());
            continue;
        }
        if in_private_key {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let sensitive = KEYS.iter().any(|key| {
            lower.contains(key)
                && (lower.contains(&format!("{key}="))
                    || lower.contains(&format!("{key}:"))
                    || lower.contains(&format!("{key} :"))
                    || lower.contains(&format!("{key} ="))
                    || lower.contains("bearer "))
        });
        out.push(if sensitive {
            "[redacted sensitive line]".to_string()
        } else {
            line.to_string()
        });
    }
    out.join("\n")
}
async fn diagnostics_report(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    let logs = s.logs.snapshot("", 500);
    let update_channel = s
        .store
        .read::<serde_json::Value>("settings.json")
        .ok()
        .and_then(|v| {
            v.get(SETTINGS_CHANNEL_KEY)
                .and_then(|c| c.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| DEFAULT_UPDATE_CHANNEL.to_string());
    let entries: Vec<Value> = logs
        .entries
        .into_iter()
        .map(|e| {
            json!({
                "t": e.t,
                "module": e.module,
                "level": e.level,
                "msg": redact_sensitive(&e.msg),
            })
        })
        .collect();
    let doctor = crate::doctor::diagnostics_entries(&s)?;
    Ok(Json(json!({
        "schema": 1,
        "generated_at": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or_default(),
        "version": crate::constants::VERSION,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "auth_enabled": s.auth.enabled(),
        "logging_enabled": s.logs.enabled(),
        "trace_mode": *s.settings.trace.lock().unwrap_or_else(|e| e.into_inner()),
        "update_channel": update_channel,
        "doctor": doctor,
        "logs": entries,
    })))
}
async fn clear(State(s): State<Shared>) -> Json<Value> {
    s.logs.clear();
    Json(json!({"status":"ok"}))
}

#[cfg(test)]
mod tests {
    use super::redact_sensitive;
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use tower::ServiceExt;

    #[test]
    fn diagnostics_redacts_secrets_but_keeps_normal_lines() {
        let text = "GET /api/status 200ms\nAuthorization: Bearer abc\npassword=secret\nprivate key\n-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\nerror: token expired";
        let out = redact_sensitive(text);
        assert!(out.contains("GET /api/status 200ms"));
        assert!(out.contains("error: token expired"));
        assert!(!out.contains("abc"));
        assert!(!out.contains("secret"));
        assert!(!out.contains("MIIB"));
        assert!(out.contains("[redacted sensitive line]"));
    }
    #[tokio::test]
    async fn diagnostics_report_includes_doctor_without_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let state = crate::http::AppState::open(
            nfqws2_config::Config {
                data_dir: tmp.path().join("db").display().to_string(),
                ..Default::default()
            },
            tmp.path(),
            true,
        )
        .unwrap();
        let doc = serde_json::json!({
            "active_id": "warp",
            "routing": {"mode": "zones", "domain_source": "resolve"},
            "rust_static_routing": {
                "revision": 1, "committed_revision": 1, "pending_commit": false,
                "targets": ["warp"], "committed_targets": ["warp"]
            },
            "servers": [{
                "id": "warp",
                "config": {
                    "endpoint": "192.0.2.99:51820",
                    "peers": [{"preshared_key": "PSK-SECRET", "public_key": "PUBLIC"}],
                    "private_key": "PRIVATE-KEY-SECRET",
                    "password":
        "PASSWORD-SECRET",
                    "enabled": true,
                    "routing": {"mode": "zones", "domain_source": "resolve", "active": true,
                        "zones": [{"enabled": true, "domains": ["example.test"]}]}
                }
            }]
        });
        std::fs::write(
            state.store.root().join("awg.json"),
            serde_json::to_vec(&doc).unwrap(),
        )
        .unwrap();
        let app = crate::http::router(state);
        let req = Request::builder()
            .uri("/api/diagnostics/report")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let bytes = to_bytes(response.into_body(), 4 << 20).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let report: serde_json::Value = serde_json::from_str(&text).unwrap();
        let doctor = report["doctor"].as_array().expect("doctor entries");
        assert!(doctor
            .iter()
            .any(|entry| entry["id"] == "awg.engine.native_available"));
        for entry in doctor {
            assert!(entry["id"].is_string());
            assert!(entry["severity"].is_string());
            assert!(entry["auto"].is_boolean());
            assert!(entry["ok"].is_boolean());
        }
        for forbidden in [
            "private_key",
            "PRIVATE-KEY-SECRET",
            "preshared",
            "PSK-SECRET",
            "password",
            "PASSWORD-SECRET",
            "endpoint",
            "192.0.2.99:51820",
        ] {
            assert!(!text.contains(forbidden), "{forbidden} leaked: {text}");
        }
    }
}
