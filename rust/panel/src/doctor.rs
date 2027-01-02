use crate::http::{blocking, ApiError, ApiJson, Shared};
use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use nfqws2_router_command::System;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{io, sync::Arc, time::Duration};

#[derive(Deserialize)]
#[serde(untagged)]
enum ChecksInput {
    Name(String),
    List(Vec<String>),
}

#[derive(Deserialize)]
struct ApplyRequest {
    checks: ChecksInput,
    confirm: bool,
}

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/system/doctor", get(report))
        .route("/api/system/doctor/{id}", get(one))
        .route("/api/system/doctor/apply", post(apply))
}

async fn report(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let report = nfqws2_awg_profile::doctor::detect(&s.router_root, &s.store, &System)?;
        serde_json::to_value(report)
            .map(Json)
            .map_err(io::Error::other)
    })
    .await
}

async fn one(State(s): State<Shared>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let report = nfqws2_awg_profile::doctor::detect(&s.router_root, &s.store, &System)?;
        let entry = report
            .checks
            .into_iter()
            .find(|check| check.id == id)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("неизвестная проверка: {id}"),
                )
            })?;
        serde_json::to_value(entry)
            .map(Json)
            .map_err(io::Error::other)
    })
    .await
}

async fn apply(
    State(s): State<Shared>,
    ApiJson(req): ApiJson<ApplyRequest>,
) -> Result<Json<nfqws2_awg_profile::doctor::HealReport>, ApiError> {
    if !req.confirm {
        return Err(ApiError(
            axum::http::StatusCode::BAD_REQUEST,
            "требуется подтверждение: confirm=true".into(),
        ));
    }
    let ids: Vec<String> = match req.checks {
        ChecksInput::Name(v) if v == "all" => nfqws2_awg_profile::doctor::checks()
            .iter()
            .map(|c| c.id.to_string())
            .collect(),
        ChecksInput::Name(_) => {
            return Err(ApiError(
                axum::http::StatusCode::BAD_REQUEST,
                "checks: ожидается \"all\" или список id".into(),
            ))
        }
        ChecksInput::List(list) => list,
    };
    let wants_proxy_process = ids.iter().any(|id| id == "proxy.process.running");
    let wants_proxy_port = ids.iter().any(|id| id == "proxy.port.listening");
    let wants_proxy_routing = ids.iter().any(|id| id == "proxy.routing.objects");
    let heal_state = s.clone();
    let report = blocking(move || {
        let s = &heal_state;
        // `.store/lock` is taken by the store's own writes inside heal; probe it first
        // so a second panel instance holding it gets an explicit 409 instead of waiting.
        let busy = s
            .store
            .try_transaction(|_| Ok(()))
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock);
        if busy {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "каталог данных занят другой панелью",
            ));
        }
        let report =
            nfqws2_awg_profile::doctor::heal_checks(&s.router_root, &s.store, &System, true, &ids)?;
        Ok(Json(report))
    })
    .await
    .map_err(|e| {
        if e.1.contains("занят другой панелью") {
            ApiError(axum::http::StatusCode::CONFLICT, e.1)
        } else {
            e
        }
    })?;
    if wants_proxy_process || wants_proxy_port {
        let state = s.clone();
        let _ = tokio::task::spawn_blocking(move || {
            crate::proxy::ensure_running(&state, wants_proxy_port);
        })
        .await;
    }
    if wants_proxy_routing {
        if let Some(error) = crate::awg_rules::kernel::apply_saved(&s).await {
            s.logs.append(
                "doctor",
                "warn",
                &format!("применение proxy-маршрутизации: {error}"),
            );
        }
    }
    Ok(report)
}

/// Startup pass: log all findings, then apply ALL auto heals (not only Blocking).
/// Called from `awg_profiles::restore` before tunnels are raised.
pub(crate) fn startup(s: &Shared) {
    use nfqws2_awg_profile::doctor::{detect, heal_checks};
    let mut seen = std::collections::HashSet::new();
    let mut proxy_restart = false;
    let mut proxy_routing = false;
    match detect(&s.router_root, &s.store, &System) {
        Ok(report) => {
            proxy_restart = report.checks.iter().any(|c| {
                c.finding.found
                    && (c.id == "proxy.port.listening" || c.id == "proxy.process.running")
            });
            proxy_routing = report
                .checks
                .iter()
                .any(|c| c.id == "proxy.routing.objects" && c.finding.found);
            log_findings(&s.logs, &report, &mut seen);
        }
        Err(e) => s.logs.append("doctor", "warn", &format!("detect: {e}")),
    }
    // Heal every auto check (not just Blocking) so the panel self-recovers without
    // waiting for the user to click apply/heal.
    let ids: Vec<String> = nfqws2_awg_profile::doctor::checks()
        .iter()
        .filter(|c| c.auto)
        .map(|c| c.id.to_string())
        .collect();
    match heal_checks(&s.router_root, &s.store, &System, true, &ids) {
        Ok(report) => {
            for check in report.checks.iter().filter(|c| c.changed) {
                s.logs.append(
                    "doctor",
                    "info",
                    &format!("{}: {}", check.id, check.summary),
                );
            }
        }
        Err(e) => s.logs.append("doctor", "warn", &format!("heal: {e}")),
    }
    // Автозапуск/перезапуск n2s-proxy, если он настроен и упал.
    crate::proxy::ensure_running(s, proxy_restart);
    // Если объекты proxy-маршрутизации отсутствовали — переприменить политику.
    if proxy_routing {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let st = s.clone();
            handle.spawn(async move {
                if let Some(error) = crate::awg_rules::kernel::apply_saved(&st).await {
                    st.logs.append(
                        "doctor",
                        "warn",
                        &format!("применение proxy-маршрутизации: {error}"),
                    );
                }
            });
        }
    }
    // 60 с цикл: detect + auto-heal всех auto-проверок, логи дедуплицируются.
    // GET-эндпоинты остаются read-only. POST /apply сохраняется для совместимости.
    *s.doctor_timer.lock().unwrap() = Some(start_timer(s, seen));
}

/// Остановить 60-с цикл детекта при выключении панели.
pub(crate) fn shutdown(state: &Shared) {
    if let Some(handle) = state.doctor_timer.lock().unwrap().take() {
        handle.abort();
    }
}

fn severity_level(severity: nfqws2_awg_profile::doctor::Severity) -> &'static str {
    use nfqws2_awg_profile::doctor::Severity;
    match severity {
        Severity::Blocking | Severity::Warn => "warn",
        Severity::Info => "info",
    }
}

fn log_findings(
    logs: &nfqws2_monitor::LogBuffer,
    report: &nfqws2_awg_profile::doctor::DetectReport,
    seen: &mut std::collections::HashSet<String>,
) {
    let current: std::collections::HashSet<String> = report
        .checks
        .iter()
        .filter(|c| c.finding.found)
        .map(|c| {
            format!(
                "{}:{}:{}",
                c.id,
                c.finding.summary,
                severity_level(c.severity)
            )
        })
        .collect();
    for check in report.checks.iter().filter(|c| c.finding.found) {
        let key = format!(
            "{}:{}:{}",
            check.id,
            check.finding.summary,
            severity_level(check.severity)
        );
        if seen.insert(key) {
            logs.append(
                "doctor",
                severity_level(check.severity),
                &format!("{}: {}", check.id, check.finding.summary),
            );
        }
    }
    seen.retain(|key| current.contains(key));
}

/// 60-с цикл: detect(all) и авто-лечение всех auto-проверок; слабая ссылка
/// на состояние, цикл завершается при выключении панели.
fn start_timer(
    state: &Shared,
    mut seen: std::collections::HashSet<String>,
) -> tokio::task::JoinHandle<()> {
    let weak = Arc::downgrade(state);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let Some(s) = weak.upgrade() else { break };
            let ids: Vec<String> = nfqws2_awg_profile::doctor::checks()
                .iter()
                .filter(|c| c.auto)
                .map(|c| c.id.to_string())
                .collect();
            let mut proxy_restart = false;
            let mut proxy_routing = false;
            match nfqws2_awg_profile::doctor::detect(&s.router_root, &s.store, &System) {
                Ok(report) => {
                    proxy_restart = report.checks.iter().any(|c| {
                        c.finding.found
                            && (c.id == "proxy.port.listening" || c.id == "proxy.process.running")
                    });
                    proxy_routing = report
                        .checks
                        .iter()
                        .any(|c| c.id == "proxy.routing.objects" && c.finding.found);
                    log_findings(&s.logs, &report, &mut seen);
                }
                Err(e) => s
                    .logs
                    .append("doctor", "warn", &format!("detect(timer): {e}")),
            }
            match nfqws2_awg_profile::doctor::heal_checks(
                &s.router_root,
                &s.store,
                &System,
                true,
                &ids,
            ) {
                Ok(report) => {
                    for check in report.checks.iter().filter(|c| c.changed) {
                        s.logs.append(
                            "doctor",
                            "info",
                            &format!("{}: {}", check.id, check.summary),
                        );
                    }
                }
                Err(e) => s
                    .logs
                    .append("doctor", "warn", &format!("heal(timer): {e}")),
            }
            let state = s.clone();
            let _ = tokio::task::spawn_blocking(move || {
                crate::proxy::ensure_running(&state, proxy_restart);
            })
            .await;
            let state = s.clone();
            let _ = tokio::spawn(async move {
                crate::proxy::refresh_due_subscriptions(&state).await;
            })
            .await;
            if proxy_routing {
                if let Some(error) = crate::awg_rules::kernel::apply_saved(&s).await {
                    s.logs.append(
                        "doctor",
                        "warn",
                        &format!("применение proxy-маршрутизации: {error}"),
                    );
                }
            }
        }
    })
}

/// Allowlisted view of doctor checks for `/api/diagnostics/report`.
pub(crate) fn diagnostics_entries(s: &Shared) -> io::Result<Vec<Value>> {
    let report = nfqws2_awg_profile::doctor::detect(&s.router_root, &s.store, &System)?;
    Ok(report
        .checks
        .into_iter()
        .map(|check| {
            json!({
                "id": check.id,
                "title": check.title,
                "severity": check.severity,
                "auto": check.auto,
                "ok": !check.finding.found,
                "summary": check.finding.summary,
                "details": check.finding.details,
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use tower::ServiceExt;

    async fn get(app: &Router, path: &str) -> (u16, Value) {
        let req = Request::builder().uri(path).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        let code = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (code, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn post_apply(app: &Router, body: &str) -> (u16, Value) {
        let req = Request::builder()
            .method("POST")
            .uri("/api/system/doctor/apply")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        let code = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (code, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn doctor_detect_does_not_mutate_filesystem() {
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
        let doc = json!({
            "active_id": "warp",
            "routing": {"mode": "zones", "domain_source": "resolve"},
            "rust_static_routing": {
                "revision": 1, "committed_revision": 1, "pending_commit": false,
                "targets": ["target"], "committed_targets": ["target"]
            },
            "servers": [{
                "id": "warp",
                "config": {
                    "endpoint": "162.159.195.5:2408",
                    "peers": [{"address": "10.13.13.1/24"}],
                    "enabled": true,
                    "client": {"enabled": true, "rust_managed": true, "standby": false},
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

        let before = snapshot(state.store.root());
        nfqws2_awg_profile::doctor::detect(&state.router_root, &state.store, &System).unwrap();
        let after = snapshot(state.store.root());
        assert_eq!(before, after, "detect(all) не должен мутировать ФС");
    }

    fn snapshot(root: &std::path::Path) -> Vec<(std::path::PathBuf, std::time::SystemTime)> {
        let mut out = Vec::new();
        fn walk(dir: &std::path::Path, out: &mut Vec<(std::path::PathBuf, std::time::SystemTime)>) {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if let Ok(meta) = entry.metadata() {
                        if meta.is_dir() {
                            walk(&path, out);
                        } else if let Ok(mtime) = meta.modified() {
                            out.push((path, mtime));
                        }
                    }
                }
            }
            out.sort();
        }
        walk(root, &mut out);
        out
    }

    #[tokio::test]
    async fn doctor_routes_return_report_single_check_and_404() {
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
        let app = crate::http::router(state);

        let (code, report) = get(&app, "/api/system/doctor").await;
        assert_eq!(code, 200);
        let checks = report["checks"].as_array().expect("checks array");
        assert!(!checks.is_empty());
        for check in checks {
            assert!(check["id"].is_string());
            assert!(check["title"].is_string());
            assert!(check["severity"].is_string());
            assert!(check["auto"].is_boolean());
            assert!(check["finding"].is_object());
        }
        assert!(checks
            .iter()
            .any(|check| check["id"] == "awg.engine.native_available"));
        assert!(checks
            .iter()
            .any(|check| check["id"] == "awg.engine.module_outdated"));

        let (code, single) = get(&app, "/api/system/doctor/awg.engine.native_available").await;
        assert_eq!(code, 200);
        assert_eq!(single["id"], "awg.engine.native_available");

        let (code, _) = get(&app, "/api/system/doctor/no.such.check").await;
        assert_eq!(code, 404);
    }

    #[tokio::test]
    async fn startup_logs_detect_and_heals_dirty_document() {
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
        let doc = json!({
            "active_id": "warp",
            "routing": {"mode": "off"},
            "rust_static_routing": {"targets": [], "committed_targets": []},
            "servers": [{
                "id": "warp",
                "config": {
                    "endpoint": "192.0.2.99:51820",
                    "peers": [{"public_key": "PUBLIC"}],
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
        startup(&state);
        let doc = nfqws2_awg_profile::read(&state.store).unwrap();
        assert_eq!(doc["servers"][0]["config"]["routing"]["active"], false);
        let text = serde_json::to_value(state.logs.snapshot("doctor", 200))
            .unwrap()
            .to_string();
        assert!(text.contains("awg.receipt.stray_active"), "{text}");
    }

    #[tokio::test]
    async fn doctor_apply_200_with_confirm_and_valid_check() {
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
        let app = crate::http::router(state.clone());

        // Write a dirty document with stray active flag
        let doc = json!({
            "active_id": "warp",
            "routing": {"mode": "zones", "domain_source": "resolve"},
            "rust_static_routing": {
                "revision": 1, "committed_revision": 1, "pending_commit": false,
                "targets": ["target"], "committed_targets": ["target"]
            },
            "servers": [{
                "id": "warp",
                "config": {
                    "endpoint": "162.159.195.5:2408",
                    "peers": [{"address": "10.13.13.1/24"}],
                    "enabled": true,
                    "client": {"enabled": true, "rust_managed": true, "standby": false},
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

        // Apply with confirm=true and specific check
        let (code, resp) = post_apply(
            &app,
            r#"{"checks":["awg.receipt.stray_active"],"confirm":true}"#,
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(resp["apply"], true);
        let checks = resp["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0]["id"], "awg.receipt.stray_active");
        assert_eq!(checks[0]["action"], "healed");
        assert!(checks[0]["changed"].as_bool().unwrap());

        // Verify document was healed
        let healed = nfqws2_awg_profile::read(&state.store).unwrap();
        assert_eq!(healed["servers"][0]["config"]["routing"]["active"], false);
    }

    #[tokio::test]
    async fn doctor_apply_400_without_confirm() {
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
        let app = crate::http::router(state);

        let (code, resp) = post_apply(
            &app,
            r#"{"checks":["awg.receipt.stray_active"],"confirm":false}"#,
        )
        .await;
        assert_eq!(code, 400);
        assert!(resp["error"].as_str().unwrap().contains("confirm"));
    }

    #[tokio::test]
    async fn doctor_apply_400_unknown_check_id() {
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
        let app = crate::http::router(state);

        let (code, resp) = post_apply(&app, r#"{"checks":["no.such.check"],"confirm":true}"#).await;
        assert_eq!(code, 400);
        assert!(resp["error"]
            .as_str()
            .unwrap()
            .contains("неизвестная проверка"));
    }

    #[tokio::test]
    async fn doctor_apply_409_on_held_lock() {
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
        let app = crate::http::router(state.clone());

        // Write a dirty document
        let doc = json!({
            "active_id": "warp",
            "routing": {"mode": "zones", "domain_source": "resolve"},
            "rust_static_routing": {
                "revision": 1, "committed_revision": 1, "pending_commit": false,
                "targets": ["target"], "committed_targets": ["target"]
            },
            "servers": [{
                "id": "warp",
                "config": {
                    "endpoint": "162.159.195.5:2408",
                    "peers": [{"address": "10.13.13.1/24"}],
                    "enabled": true,
                    "client": {"enabled": true, "rust_managed": true, "standby": false},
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

        // Hold the lock in a transaction (simulating another panel instance)
        let lock_held = std::sync::Arc::new(tokio::sync::Notify::new());
        let lock_held2 = lock_held.clone();
        let store = state.store.clone();
        let handle = tokio::task::spawn_blocking(move || {
            store.try_transaction(|_| {
                lock_held2.notify_one();
                // Hold the lock for a bit
                std::thread::sleep(std::time::Duration::from_millis(500));
                Ok(())
            })
        });

        // Wait for lock to be acquired
        lock_held.notified().await;

        // Now try to apply - should get 409
        let (code, resp) = post_apply(
            &app,
            r#"{"checks":["awg.receipt.stray_active"],"confirm":true}"#,
        )
        .await;
        assert_eq!(code, 409, "expected 409, got {}: {:?}", code, resp);
        assert!(
            resp["error"].as_str().unwrap().contains("занят")
                || resp["error"].as_str().unwrap().contains("lock")
                || resp["error"].as_str().unwrap().contains("WouldBlock")
        );

        // Wait for the blocking task to finish
        let _ = handle.await;
    }

    #[tokio::test]
    async fn doctor_apply_all_checks() {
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
        let app = crate::http::router(state.clone());

        // Write a dirty document with stray active flag
        let doc = json!({
            "active_id": "warp",
            "routing": {"mode": "zones", "domain_source": "resolve"},
            "rust_static_routing": {
                "revision": 1, "committed_revision": 1, "pending_commit": false,
                "targets": ["target"], "committed_targets": ["target"]
            },
            "servers": [{
                "id": "warp",
                "config": {
                    "endpoint": "162.159.195.5:2408",
                    "peers": [{"address": "10.13.13.1/24"}],
                    "enabled": true,
                    "client": {"enabled": true, "rust_managed": true, "standby": false},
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

        // Apply with checks: "all"
        let (code, resp) = post_apply(&app, r#"{"checks":"all","confirm":true}"#).await;
        assert_eq!(code, 200);
        assert_eq!(resp["apply"], true);
        let checks = resp["checks"].as_array().unwrap();
        // Should have multiple checks including the stray_active one
        assert!(!checks.is_empty());
        assert!(checks.iter().any(|c| c["id"] == "awg.receipt.stray_active"));
    }

    #[tokio::test]
    async fn doctor_start_stop_cycle() {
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

        // Запуск цикла со стартом панели: timer handle появляется в AppState.
        crate::doctor::startup(&state);
        assert!(
            state.doctor_timer.lock().unwrap().is_some(),
            "doctor timer должен быть запущен после startup"
        );

        // Остановка цикла: handle забирается и отменяется.
        crate::doctor::shutdown(&state);
        assert!(
            state.doctor_timer.lock().unwrap().is_none(),
            "doctor timer должен быть остановлен после shutdown"
        );
    }
    #[test]
    fn periodic_log_deduplicates_until_finding_changes_or_clears() {
        use nfqws2_awg_profile::doctor::{DetectEntry, Finding, Severity};
        let logs = nfqws2_monitor::LogBuffer::default();
        let mut seen = std::collections::HashSet::new();
        let report = |summary: Option<&str>| nfqws2_awg_profile::doctor::DetectReport {
            checks: vec![DetectEntry {
                id: "awg.engine.native_available",
                title: "",
                severity: Severity::Warn,
                auto: false,
                finding: Finding {
                    found: summary.is_some(),
                    summary: summary.unwrap_or("").into(),
                    details: None,
                },
            }],
        };
        log_findings(&logs, &report(Some("a")), &mut seen);
        log_findings(&logs, &report(Some("a")), &mut seen);
        assert_eq!(logs.snapshot("doctor", 10).entries.len(), 1);
        log_findings(&logs, &report(Some("b")), &mut seen);
        assert_eq!(logs.snapshot("doctor", 10).entries.len(), 2);
        log_findings(&logs, &report(None), &mut seen);
        log_findings(&logs, &report(Some("b")), &mut seen);
        assert_eq!(logs.snapshot("doctor", 10).entries.len(), 3);
    }
}
