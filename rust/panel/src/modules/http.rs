//! HTTP API модулей: `POST /api/modules/{id}/{install,update,enabled}`.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    routing::post,
    Json, Router,
};
use nfqws2_config::{Key, Resolver};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::http::{ApiError, ApiJson, Shared};
use crate::modules::install::{self, lock_for};
use crate::modules::registry::Module;
use crate::modules::state::{ModuleState, ModuleStatus};
use crate::modules::{state, storage, REGISTRY};
use crate::packages;

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/modules/{id}/install", post(install))
        .route("/api/modules/{id}/update", post(update))
        .route("/api/modules/{id}/enabled", post(enabled))
}

fn find_module(id: &str) -> Result<&'static Module, ApiError> {
    REGISTRY
        .iter()
        .find(|m| m.id == id)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("неизвестный модуль `{id}`")))
}

async fn detect_status(
    s: &Shared,
    module: &'static Module,
    enabled: bool,
) -> Result<ModuleStatus, ApiError> {
    let available = match module.feed_package {
        Some(pkg) => install::module_available_versions(&s.config, &[pkg]).await,
        None => std::collections::HashMap::new(),
    };
    let available_version = module
        .feed_package
        .and_then(|pkg| available.get(pkg))
        .cloned();
    tokio::task::spawn_blocking(move || {
        state::detect(module, enabled, available_version.as_deref())
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Deserialize, Default)]
struct InstallRequest {
    source: Option<String>,
}

fn parse_request(body: &Bytes) -> Result<InstallRequest, ApiError> {
    if body.is_empty() {
        Ok(InstallRequest::default())
    } else {
        serde_json::from_slice(body).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))
    }
}

async fn install(
    State(s): State<Shared>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let module = find_module(&id)?;
    let request = parse_request(&body)?;
    let module_dir = crate::assets::module_dir();
    let source = install::select_source(module, &module_dir, request.source.as_deref())
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    let lock = lock_for(module.id);
    let Ok(_guard) = lock.try_lock() else {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "установка уже запущена".into(),
        ));
    };
    let enabled = storage::enabled(&s.store, module.id).map_err(ApiError::from)?;
    perform(&s, module, source, enabled).await
}

/// Обновление доступно только при `state=update_available`, то есть когда
/// `available_version` новее установленной версии.
async fn update(
    State(s): State<Shared>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let module = find_module(&id)?;
    let request = parse_request(&body)?;
    let module_dir = crate::assets::module_dir();
    let source = install::select_source(module, &module_dir, request.source.as_deref())
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    let lock = lock_for(module.id);
    let Ok(_guard) = lock.try_lock() else {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "установка уже запущена".into(),
        ));
    };
    let enabled = storage::enabled(&s.store, module.id).map_err(ApiError::from)?;
    let status = detect_status(&s, module, enabled).await?;
    if status.state != ModuleState::UpdateAvailable {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!(
                "обновление недоступно для `{}`: состояние {:?}",
                module.id, status.state
            ),
        ));
    }
    perform(&s, module, source, enabled).await
}

/// Пакетным модулям (`kind=Package`) путь бинаря не нужен: установка из фида.
fn install_target(module: &Module, source: &str) -> Result<Option<std::path::PathBuf>, String> {
    if source == "feed" {
        Ok(None)
    } else {
        install::target_path(module).map(Some)
    }
}

async fn perform(
    s: &Shared,
    module: &'static Module,
    source: &'static str,
    enabled: bool,
) -> Result<Json<Value>, ApiError> {
    let module_dir = crate::assets::module_dir();
    s.logs.append(
        "system",
        "info",
        &format!("install module {} from {source}", module.id),
    );
    let dst = install_target(module, source).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    let result: Result<(), String> = match source {
        "feed" => match packages::find_manager(true) {
            Ok((manager, apk)) => {
                let channel = crate::update::read_channel(&s.config);
                let etc = Resolver::current().path(Key::EtcDir).to_path_buf();
                install::install_feed(module, &manager, apk, &etc, &channel).await
            }
            Err(error) => Err(error.to_string()),
        },
        "build" => {
            let dst = dst.expect("target_path вычислен для build/release");
            install::install_binary(
                module,
                dst.clone(),
                move |dst| install::install_build(module, &module_dir, dst).map(|_| ()),
                enabled,
                None,
            )
            .await
        }
        _ => {
            let repo = s.config.repo.clone();
            let dst = dst.expect("target_path вычислен для build/release");
            install::install_binary(
                module,
                dst,
                move |dst| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    rt.block_on(install::install_release(module, &repo, dst))
                        .map(|_| ())
                },
                enabled,
                None,
            )
            .await
        }
    };
    let status = detect_status(s, module, enabled).await?.to_json();
    match result {
        Ok(()) => Ok(Json(json!({"ok": true, "module": status, "error": ""}))),
        Err(error) => Ok(Json(json!({"ok": false, "module": status, "error": error}))),
    }
}

#[derive(Deserialize)]
struct EnabledToggle {
    enabled: bool,
}

async fn enabled(
    State(s): State<Shared>,
    Path(id): Path<String>,
    ApiJson(toggle): ApiJson<EnabledToggle>,
) -> Result<Json<Value>, ApiError> {
    let module = find_module(&id)?;
    storage::set_enabled(&s.store, module.id, toggle.enabled).map_err(ApiError::from)?;
    let enabled_now = storage::enabled(&s.store, module.id).map_err(ApiError::from)?;
    if storage::ENGINE_MODULES.contains(&module.id) {
        let engine_enabled = storage::engine_enabled(&s.store).map_err(ApiError::from)?;
        s.awg_runtime.set_engine_enabled(engine_enabled);
    }
    let status = detect_status(&s, module, enabled_now).await?.to_json();
    Ok(Json(json!({"ok": true, "module": status})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use nfqws2_config::{Config, Resolver};
    use tower::ServiceExt;

    // Тесты делят глобальный мьютекс модуля `awgtun-cli` — сериализуем их.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
        let _serial = SERIAL.lock().await;
        let root = tempfile::tempdir().unwrap();
        let lock = lock_for("awgtun-cli");
        let _guard = lock.lock().await;
        let res = test_app(root.path())
            .oneshot(install_request("awgtun-cli"))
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

    fn enabled_request(id: &str, enabled: bool) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(format!("/api/modules/{id}/enabled"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_string(&json!({"enabled": enabled})).unwrap(),
            ))
            .unwrap()
    }

    async fn module_status(app: &Router, id: &str) -> Value {
        let req = Request::builder()
            .uri("/api/modules")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        value["modules"]
            .as_array()
            .expect("modules array")
            .iter()
            .find(|m| m["id"] == id)
            .cloned()
            .unwrap_or(Value::Null)
    }

    fn install_source_request(id: &str, source: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(format!("/api/modules/{id}/install"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_string(&json!({"source": source})).unwrap(),
            ))
            .unwrap()
    }

    #[tokio::test]
    async fn install_rejects_unknown_or_unavailable_source() {
        let _serial = SERIAL.lock().await;
        let root = tempfile::tempdir().unwrap();
        let res = test_app(root.path())
            .oneshot(install_source_request("awgtun-cli", "other"))
            .await
            .unwrap();
        assert_eq!(res.status(), 400);
        let root = tempfile::tempdir().unwrap();
        let res = test_app(root.path())
            .oneshot(install_source_request("awgtun-cli", "build"))
            .await
            .unwrap();
        assert_eq!(res.status(), 400);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert!(value["error"].as_str().unwrap().contains("недоступен"));
    }

    fn update_request(id: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(format!("/api/modules/{id}/update"))
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn update_unknown_module_is_404() {
        let root = tempfile::tempdir().unwrap();
        let res = test_app(root.path())
            .oneshot(update_request("nonexistent"))
            .await
            .unwrap();
        assert_eq!(res.status(), 404);
    }

    #[tokio::test]
    async fn update_rejects_when_not_update_available() {
        let _serial = SERIAL.lock().await;
        let root = tempfile::tempdir().unwrap();
        let app = test_app(root.path());
        // Без бинаря состояние absent — обновлять нечего.
        let res = app.oneshot(update_request("awgtun-cli")).await.unwrap();
        assert_eq!(res.status(), 409);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert!(value["error"]
            .as_str()
            .unwrap()
            .contains("обновление недоступно"));
    }

    #[tokio::test]
    async fn parallel_update_returns_409() {
        let _serial = SERIAL.lock().await;
        let root = tempfile::tempdir().unwrap();
        let lock = lock_for("awgtun-cli");
        let _guard = lock.lock().await;
        let res = test_app(root.path())
            .oneshot(update_request("awgtun-cli"))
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

    #[tokio::test]
    async fn enabled_unknown_module_is_404() {
        let root = tempfile::tempdir().unwrap();
        let res = test_app(root.path())
            .oneshot(enabled_request("nonexistent", false))
            .await
            .unwrap();
        assert_eq!(res.status(), 404);
    }

    #[tokio::test]
    async fn enabled_flag_persists_and_absent_without_binary() {
        let root = tempfile::tempdir().unwrap();
        let app = test_app(root.path());
        // Нет бинаря → absent, флаг по умолчанию включён.
        let before = module_status(&app, "awgtun-cli").await;
        assert_eq!(before["enabled"], true);
        assert_eq!(before["state"], "absent");

        // Выключаем модуль — без бинаря остаётся absent (бинар не найден).
        let res = app
            .clone()
            .oneshot(enabled_request("awgtun-cli", false))
            .await
            .unwrap();
        assert_eq!(res.status(), 200, "{res:?}");
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["module"]["enabled"], false);
        assert_eq!(value["module"]["state"], "absent");

        // Флаг сохранился.
        let after = module_status(&app, "awgtun-cli").await;
        assert_eq!(after["enabled"], false);
        assert_eq!(after["state"], "absent");

        // Включаем без бинаря → absent.
        let res = app
            .clone()
            .oneshot(enabled_request("awgtun-cli", true))
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["module"]["enabled"], true);
        assert_eq!(value["module"]["state"], "absent");
    }

    #[tokio::test]
    async fn enabled_toggle_disables_engine_module_in_runtime() {
        let root = tempfile::tempdir().unwrap();
        let cfg = Config {
            data_dir: root.path().display().to_string(),
            ..Config::from_resolver(&Resolver::new_at(root.path()))
        };
        let state = crate::http::AppState::open(cfg, root.path(), true).unwrap();
        assert!(state.awg_runtime.engine_enabled());
        let res = crate::http::router(state.clone())
            .oneshot(enabled_request("awgtun-cli", false))
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        assert!(!state.awg_runtime.engine_enabled());
        let res = crate::http::router(state.clone())
            .oneshot(enabled_request("awgtun-cli", true))
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        assert!(state.awg_runtime.engine_enabled());
    }

    #[test]
    fn package_module_install_target_skips_binary_path_for_feed() {
        let module = REGISTRY.iter().find(|m| m.id == "trace").expect("trace");
        assert!(install_target(module, "feed").unwrap().is_none());
        // У Package нет бинаря, файловая установка неприменима.
        assert!(install_target(module, "build").is_err());
    }

    #[tokio::test]
    async fn package_module_listed_with_package_kind_and_toggle_persists() {
        let root = tempfile::tempdir().unwrap();
        let app = test_app(root.path());
        let status = module_status(&app, "trace").await;
        assert_eq!(status["kind"], "package");
        assert_eq!(status["enabled"], true);

        let res = app
            .clone()
            .oneshot(enabled_request("trace", false))
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["module"]["enabled"], false);
        assert_eq!(module_status(&app, "trace").await["enabled"], false);
    }
}
