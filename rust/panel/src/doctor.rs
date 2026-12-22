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
}
