//! HTTP API модулей: `POST /api/modules/{id}/install`.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::post,
    Json, Router,
};
use nfqws2_config::{Key, Resolver};
use serde_json::{json, Value};

use crate::http::{ApiError, Shared};
use crate::modules::install::lock_for;
use crate::modules::registry::Module;
use crate::modules::{state, storage, REGISTRY};
use crate::packages;

pub fn routes() -> Router<Shared> {
    Router::new().route("/api/modules/{id}/install", post(install))
}

async fn detect(module: &'static Module, enabled: bool) -> Result<Value, ApiError> {
    tokio::task::spawn_blocking(move || state::detect(module, enabled, None).to_json())
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn install(State(s): State<Shared>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let module: &'static Module = REGISTRY
        .iter()
        .find(|m| m.id == id)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("неизвестный модуль `{id}`")))?;
    let lock = lock_for(module.id);
    let Ok(_guard) = lock.try_lock() else {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "установка уже запущена".into(),
        ));
    };
    let enabled = storage::enabled(&s.store, module.id).map_err(ApiError::from)?;
    let (manager, apk) = match packages::find_manager(true) {
        Ok(v) => v,
        Err(error) => {
            return Ok(Json(json!({
                "ok": false,
                "module": detect(module, enabled).await?,
                "error": error.to_string(),
            })));
        }
    };
    let channel = crate::update::read_channel(&s.config);
    let etc = Resolver::current().path(Key::EtcDir).to_path_buf();
    s.logs
        .append("system", "info", &format!("install module {}", module.id));
    let result = crate::modules::install::install_feed(module, &manager, apk, &etc, &channel).await;
    let status = detect(module, enabled).await?;
    match result {
        Ok(()) => Ok(Json(json!({"ok": true, "module": status, "error": ""}))),
        Err(error) => Ok(Json(json!({"ok": false, "module": status, "error": error}))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use nfqws2_config::{Config, Resolver};
    use tower::ServiceExt;

    fn test_app(root: &std::path::Path) -> Router {
        let cfg = Config {
            data_dir: root.display().to_string(),
            ..Config::from_resolver(&Resolver::new_at(root))
        };
        crate::http::router(crate::http::AppState::open(cfg, root, true).unwrap())
    }

    fn install_request(id: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(format!("/api/modules/{id}/install"))
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn unknown_module_is_404() {
        let root = tempfile::tempdir().unwrap();
        let res = test_app(root.path())
            .oneshot(install_request("nonexistent"))
            .await
            .unwrap();
        assert_eq!(res.status(), 404);
    }

    #[tokio::test]
    async fn parallel_install_returns_409() {
        let root = tempfile::tempdir().unwrap();
        let lock = lock_for("mihomo");
        let _guard = lock.lock().await;
        let res = test_app(root.path())
            .oneshot(install_request("mihomo"))
            .await
            .unwrap();
        assert_eq!(res.status(), 409);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert!(value["error"]
            .as_str()
            .unwrap()
            .contains("установка уже запущена"));
    }
}
