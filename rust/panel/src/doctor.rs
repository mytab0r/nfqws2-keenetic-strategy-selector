use crate::http::{blocking, ApiError, Shared};
use axum::{
    extract::{Path, State},
    routing::get,
    Json, Router,
};
use nfqws2_router_command::System;
use serde_json::{json, Value};
use std::io;

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/system/doctor", get(report))
        .route("/api/system/doctor/{id}", get(one))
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

/// Startup pass: log all findings, then apply `auto && Blocking` heals.
/// Called from `awg_profiles::restore` before tunnels are raised.
pub(crate) fn startup(s: &Shared) {
    use nfqws2_awg_profile::doctor::{detect, heal_auto_blocking, Severity};
    match detect(&s.router_root, &s.store, &System) {
        Ok(report) => {
            for check in report.checks.iter().filter(|c| c.finding.found) {
                let level = match check.severity {
                    Severity::Blocking => "warn",
                    Severity::Warn => "warn",
                    Severity::Info => "info",
                };
                s.logs.append(
                    "doctor",
                    level,
                    &format!("{}: {}", check.id, check.finding.summary),
                );
            }
        }
        Err(e) => s.logs.append("doctor", "warn", &format!("detect: {e}")),
    }
    match heal_auto_blocking(&s.router_root, &s.store, &System) {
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
}
