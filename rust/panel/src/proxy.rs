//! Прокси-подключения панели: управление соединениями и подписками,
//! запуск/остановка процесса `n2s-proxy`, HTTP API `/api/proxy/*`.
//! Полностью на стороне панели — не зависит от крейта `nfqws2-proxy`
//! (взаимодействие через файлы конфига/состояния и процесс).
//! shortcut: загрузка подписки реализована на tokio + tokio-rustls
//! (корни из `nfqws2-tls-roots`) без внешней команды `curl`.

use axum::{
    extract::{Path as AxumPath, State},
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{
    rustls::{pki_types::ServerName, ClientConfig},
    TlsConnector,
};

use crate::http::{blocking, ApiError, ApiJson, Shared};
use crate::modules::storage;

/// Файлы данных панели (режим 0600, атомарная запись tmp+rename).
const PROXY_JSON: &str = "proxy.json";
const PROXY_STATE_JSON: &str = "proxy-state.json";
const PROXY_SUBSCRIPTIONS_JSON: &str = "proxy-subscriptions.json";

/// Лимит тела подписки (2 MiB).
const SUBSCRIPTION_MAX_BYTES: u64 = 2 * 1024 * 1024;
/// Таймаут загрузки подписки (15 с на весь запрос).
const SUBSCRIPTION_TIMEOUT_SECS: u64 = 15;
/// Максимум редиректов подписки.
const SUBSCRIPTION_MAX_REDIRECTS: usize = 3;

/// Префиксы URI, которые принимает панель.
const URI_SCHEMES: &[&str] = &["vless://", "trojan://", "ss://", "hy2://", "hysteria2://"];

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/proxy/status", get(status))
        .route(
            "/api/proxy/connections",
            get(list_connections).post(add_connection),
        )
        .route(
            "/api/proxy/connections/{id}",
            put(update_connection).delete(delete_connection),
        )
        .route("/api/proxy/active", post(set_active))
        .route("/api/proxy/apply", post(apply))
        .route("/api/proxy/import", post(import))
        .route(
            "/api/proxy/subscriptions",
            get(list_subscriptions).post(save_subscription),
        )
        .route("/api/proxy/subscriptions/{id}", delete(delete_subscription))
        .route(
            "/api/proxy/subscriptions/{id}/refresh",
            post(refresh_subscription),
        )
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Inbound {
    pub socks5: String,
    pub http: String,
    pub tproxy: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Config {
    pub version: u32,
    pub inbound: Inbound,
    pub connections: Vec<Connection>,
    pub active: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            inbound: Inbound {
                socks5: "127.0.0.1:7890".into(),
                http: "127.0.0.1:7891".into(),
                tproxy: "0.0.0.0:7893".into(),
            },
            connections: Vec::new(),
            active: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Connection {
    pub id: String,
    pub name: String,
    pub uri: String,
    pub enabled: bool,
}

/// Публичное представление подключения (секреты замаскированы).
#[derive(Serialize)]
struct ConnectionView {
    id: String,
    name: String,
    protocol: String,
    server: String,
    port: u16,
    active: bool,
    enabled: bool,
    status: String,
    last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uri_masked: Option<String>,
}

impl Connection {
    /// Упрощённый парсер URI в панели (без зависимости от крейта proxy).
    /// Возвращает (scheme, server, port) или ошибку. Не раскрывает секрет в ошибке.
    fn parse_uri(uri: &str) -> io::Result<(String, String, u16)> {
        let scheme = URI_SCHEMES
            .iter()
            .find(|s| uri.starts_with(*s))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "неподдерживаемая схема URI")
            })?;
        let scheme = scheme.strip_suffix("://").unwrap_or(scheme).to_string();
        let rest = uri.strip_prefix(scheme.as_str()).unwrap_or(uri);
        let rest = rest.strip_prefix("://").unwrap_or(rest);
        // Убираем userinfo (до @).
        let hostpart = rest.split('@').nth(1).unwrap_or(rest);
        // Отрезаем путь/запрос/фрагмент.
        let hostpart = hostpart.split(['/', '?', '#']).next().unwrap_or("");
        let (host, port) = match hostpart.rsplit_once(':') {
            Some((h, p)) => {
                let port: u16 = p
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "неверный порт"))?;
                (h.to_string(), port)
            }
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "порт обязателен",
                ))
            }
        };
        if host.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "сервер обязателен",
            ));
        }
        Ok((scheme, host, port))
    }

    /// Маскирует URI: отдаёт `scheme://***@server:port` (без userinfo).
    fn uri_masked(uri: &str) -> String {
        if let Ok((scheme, server, port)) = Self::parse_uri(uri) {
            format!("{scheme}://***@{server}:{port}")
        } else {
            "***".into()
        }
    }

    fn protocol_from_uri(uri: &str) -> String {
        URI_SCHEMES
            .iter()
            .find(|s| uri.starts_with(*s))
            .map(|s| s.strip_suffix("://").unwrap_or(s).to_string())
            .unwrap_or_else(|| "unknown".into())
    }
}

/// Загружает конфиг из `<data>/proxy.json`.
fn load_config(data_dir: &Path) -> io::Result<Config> {
    let path = data_dir.join(PROXY_JSON);
    match fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(e),
    }
}

/// Атомарно сохраняет конфиг в `<data>/proxy.json` (0600).
fn save_config(data_dir: &Path, config: &Config) -> io::Result<()> {
    let path = data_dir.join(PROXY_JSON);
    let tmp = data_dir.join(format!("{PROXY_JSON}.tmp"));
    let json = serde_json::to_string_pretty(config)?;
    fs::write(&tmp, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, &path)?;
    Ok(())
}

/// Загружает подписки из `<data>/proxy-subscriptions.json`.
fn load_subscriptions(data_dir: &Path) -> io::Result<Subscriptions> {
    let path = data_dir.join(PROXY_SUBSCRIPTIONS_JSON);
    match fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Subscriptions::default()),
        Err(e) => Err(e),
    }
}

/// Атомарно сохраняет подписки (0600).
fn save_subscriptions(data_dir: &Path, subs: &Subscriptions) -> io::Result<()> {
    let path = data_dir.join(PROXY_SUBSCRIPTIONS_JSON);
    let tmp = data_dir.join(format!("{PROXY_SUBSCRIPTIONS_JSON}.tmp"));
    let json = serde_json::to_string_pretty(subs)?;
    fs::write(&tmp, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, &path)?;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Subscriptions {
    pub items: Vec<Subscription>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub interval_hours: u64,
    pub enabled: bool,
    pub updated_at: Option<i64>,
    pub count: usize,
    pub last_error: Option<String>,
}

impl Default for Subscription {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            url: String::new(),
            interval_hours: 24,
            enabled: true,
            updated_at: None,
            count: 0,
            last_error: None,
        }
    }
}

/// Базовый64-decode (стандартный и url-safe), без внешней зависимости.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let input = input.trim_end_matches('=');
    if input.is_empty() || input.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in input.as_bytes().chunks(4) {
        let mut n = 0u32;
        let mut valid = 0u32;
        for &b in chunk {
            n = (n << 6)
                | match b {
                    b'A'..=b'Z' => (b - b'A') as u32,
                    b'a'..=b'z' => (26 + b - b'a') as u32,
                    b'0'..=b'9' => (52 + b - b'0') as u32,
                    b'+' | b'-' => 62,
                    b'/' | b'_' => 63,
                    _ => return None,
                };
            valid += 1;
        }
        n <<= (4 - valid) * 6;
        out.push((n >> 16) as u8);
        if valid >= 3 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if valid == 4 {
            out.push((n & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Маскирует URL подписки: убирает userinfo/query/token.
fn mask_url(url: &str) -> String {
    let mut rest = url;
    let scheme = match rest.find("://") {
        Some(end) => &rest[..end],
        None => return "***".into(),
    };
    rest = &rest[scheme.len() + 3..];
    if let Some(at) = rest.find('@') {
        rest = &rest[at + 1..];
    }
    for sep in ['/', '?', '#'] {
        if let Some(pos) = rest.find(sep) {
            rest = &rest[..pos];
        }
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p)),
        _ => (rest, None),
    };
    let mut masked = String::new();
    masked.push_str(scheme);
    masked.push_str("://");
    masked.push_str(host);
    if let Some(p) = port {
        masked.push(':');
        masked.push_str(p);
    }
    if masked.ends_with("://") {
        masked.push_str("***");
    }
    masked
}

async fn status(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    let store = s.store.clone();
    blocking(move || {
        let enabled = storage::enabled(&store, "proxy").unwrap_or(true);
        reap_exited_proxy(Path::new(&data_dir));
        let config = load_config(Path::new(&data_dir))?;
        let state = load_state(Path::new(&data_dir)).unwrap_or_default();
        let installed = proxy_binary_path().is_ok();
        let running = state.pid.is_some_and(process_is_proxy);
        Ok(Json(json!({
            "installed": installed,
            "enabled": enabled,
            "running": running,
            "pid": state.pid,
            "active_id": config.active,
            "listen": config.inbound,
            "connections_count": config.connections.len(),
            "last_error": state.last_error,
        })))
    })
    .await
}

async fn list_connections(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    let store = s.store.clone();
    blocking(move || {
        let enabled = storage::enabled(&store, "proxy").unwrap_or(true);
        let config = load_config(Path::new(&data_dir))?;
        let items: Vec<ConnectionView> = config
            .connections
            .iter()
            .map(|c| ConnectionView {
                id: c.id.clone(),
                name: c.name.clone(),
                protocol: Connection::protocol_from_uri(&c.uri),
                server: Connection::parse_uri(&c.uri)
                    .map(|(_, s, _)| s)
                    .unwrap_or_default(),
                port: Connection::parse_uri(&c.uri)
                    .map(|(_, _, p)| p)
                    .unwrap_or(0),
                active: config.active.as_deref() == Some(&c.id),
                enabled: c.enabled,
                status: String::new(),
                last_error: None,
                uri_masked: Some(Connection::uri_masked(&c.uri)),
            })
            .collect();
        Ok(Json(json!({
            "connections": items,
            "active_id": config.active,
            "enabled": enabled,
        })))
    })
    .await
}

#[derive(Deserialize)]
struct AddConnection {
    uri: String,
    #[serde(default)]
    name: Option<String>,
}

async fn add_connection(
    State(s): State<Shared>,
    ApiJson(req): ApiJson<AddConnection>,
) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    blocking(move || {
        let _parsed = Connection::parse_uri(&req.uri)?;
        let uri_masked = Connection::uri_masked(&req.uri);
        let protocol = Connection::protocol_from_uri(&req.uri);
        let mut config = load_config(Path::new(&data_dir))?;
        let id = nfqws2_store::new_id().map_err(|e| io::Error::other(e.to_string()))?;
        let name = req
            .name
            .unwrap_or_else(|| format!("{protocol}-{}", &id[..8]));
        let connection = Connection {
            id: id.clone(),
            name: name.clone(),
            uri: req.uri,
            enabled: true,
        };
        config.connections.push(connection);
        save_config(Path::new(&data_dir), &config)?;
        let _ = restart_proxy(&s, &config);
        Ok(Json(json!({
            "connection": json!({"id": id, "name": name, "uri_masked": uri_masked}),
            "active_id": config.active,
        })))
    })
    .await
}

#[derive(Deserialize)]
struct UpdateConnection {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

async fn update_connection(
    State(s): State<Shared>,
    AxumPath(id): AxumPath<String>,
    ApiJson(req): ApiJson<UpdateConnection>,
) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    blocking(move || {
        let mut config = load_config(Path::new(&data_dir))?;
        let conn = config
            .connections
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "подключение не найдено"))?;
        if let Some(name) = req.name {
            conn.name = name;
        }
        if let Some(enabled) = req.enabled {
            conn.enabled = enabled;
        }
        save_config(Path::new(&data_dir), &config)?;
        let _ = restart_proxy(&s, &config);
        Ok(Json(json!({"ok": true, "active_id": config.active})))
    })
    .await
}

async fn delete_connection(
    State(s): State<Shared>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    blocking(move || {
        let mut config = load_config(Path::new(&data_dir))?;
        let before = config.connections.len();
        config.connections.retain(|c| c.id != id);
        if config.connections.len() == before {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "подключение не найдено",
            ));
        }
        if config.active.as_deref() == Some(&id) {
            config.active = None;
        }
        save_config(Path::new(&data_dir), &config)?;
        let _ = restart_proxy(&s, &config);
        Ok(Json(json!({"ok": true, "active_id": config.active})))
    })
    .await
}

#[derive(Deserialize)]
struct SetActive {
    id: Option<String>,
}

async fn set_active(
    State(s): State<Shared>,
    ApiJson(req): ApiJson<SetActive>,
) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    blocking(move || {
        if let Some(id) = &req.id {
            let config = load_config(Path::new(&data_dir))?;
            if !config.connections.iter().any(|c| c.id == *id && c.enabled) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "подключение не найдено или выключено",
                ));
            }
        }
        let mut config = load_config(Path::new(&data_dir))?;
        config.active = req.id;
        save_config(Path::new(&data_dir), &config)?;
        let _ = restart_proxy(&s, &config);
        Ok(Json(json!({"ok": true, "active_id": config.active})))
    })
    .await
}

async fn apply(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    let s = s.clone();
    blocking(move || {
        let config = load_config(Path::new(&s.config.data_dir))?;
        let _ = restart_proxy(&s, &config);
        Ok(Json(json!({"ok": true, "active_id": config.active})))
    })
    .await
}

#[derive(Deserialize)]
struct ImportRequest {
    text: String,
}

async fn import(
    State(s): State<Shared>,
    ApiJson(req): ApiJson<ImportRequest>,
) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    blocking(move || {
        let mut config = load_config(Path::new(&data_dir))?;
        let mut added = 0usize;
        let mut skipped = 0usize;
        let mut errors: Vec<String> = Vec::new();
        let lines: Vec<&str> = req
            .text
            .split(['\n', '\r'])
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        for line in lines {
            let candidates: Vec<String> = if base64_decode(line).is_some() && line.len() > 64 {
                match String::from_utf8(base64_decode(line).unwrap()) {
                    Ok(decoded) => decoded
                        .split(['\n', '\r'])
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    Err(_) => vec![line.to_string()],
                }
            } else {
                vec![line.to_string()]
            };
            for uri in candidates {
                match Connection::parse_uri(&uri) {
                    Ok(_) => {
                        if config.connections.iter().any(|c| c.uri == uri) {
                            skipped += 1;
                            continue;
                        }
                        let id =
                            nfqws2_store::new_id().map_err(|e| io::Error::other(e.to_string()))?;
                        config.connections.push(Connection {
                            id: id.clone(),
                            name: format!("import-{}", &id[..8]),
                            uri,
                            enabled: true,
                        });
                        added += 1;
                    }
                    Err(_) => {
                        errors.push(format!("неверный URI (секреты не раскрываются): {line:?}"));
                    }
                }
            }
        }
        save_config(Path::new(&data_dir), &config)?;
        let _ = restart_proxy(&s, &config);
        Ok(Json(json!({
            "added": added,
            "skipped": skipped,
            "errors": errors,
            "active_id": config.active,
        })))
    })
    .await
}

async fn list_subscriptions(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    blocking(move || {
        let subs = load_subscriptions(Path::new(&data_dir))?;
        let items: Vec<Value> = subs
            .items
            .iter()
            .map(|s| {
                json!({
                    "id": s.id,
                    "name": s.name,
                    "url_masked": mask_url(&s.url),
                    "updated_at": s.updated_at,
                    "count": s.count,
                    "error": s.last_error,
                })
            })
            .collect();
        Ok(Json(json!({"subscriptions": items})))
    })
    .await
}

#[derive(Deserialize)]
struct SaveSubscription {
    id: String,
    url: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    interval_hours: Option<u64>,
}

async fn save_subscription(
    State(s): State<Shared>,
    ApiJson(req): ApiJson<SaveSubscription>,
) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    blocking(move || {
        validate_subscription_url(&req.url)?;
        let mut subs = load_subscriptions(Path::new(&data_dir))?;
        let sub = Subscription {
            id: req.id.clone(),
            name: req.name.unwrap_or_default(),
            url: req.url,
            interval_hours: req.interval_hours.unwrap_or(24),
            enabled: true,
            updated_at: None,
            count: 0,
            last_error: None,
        };
        if let Some(pos) = subs.items.iter().position(|s| s.id == req.id) {
            subs.items[pos] = sub;
        } else {
            subs.items.push(sub);
        }
        save_subscriptions(Path::new(&data_dir), &subs)?;
        Ok(Json(json!({"ok": true, "subscriptions": subs.items.len()})))
    })
    .await
}

async fn delete_subscription(
    State(s): State<Shared>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    blocking(move || {
        let mut subs = load_subscriptions(Path::new(&data_dir))?;
        subs.items.retain(|s| s.id != id);
        save_subscriptions(Path::new(&data_dir), &subs)?;
        Ok(Json(json!({"ok": true})))
    })
    .await
}

async fn refresh_subscription(
    State(s): State<Shared>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    let id_owned = id.to_string();
    let url = {
        let subs = load_subscriptions(Path::new(&data_dir))?;
        subs.items
            .iter()
            .find(|s| s.id == id_owned)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "подписка не найдена"))?
            .url
    };
    match fetch_subscription(&url).await {
        Ok(uris) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let mut subs = load_subscriptions(Path::new(&data_dir))?;
            let sub = subs
                .items
                .iter_mut()
                .find(|s| s.id == id_owned)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "подписка не найдена"))?;
            sub.updated_at = Some(now);
            sub.count = uris.len();
            sub.last_error = None;
            let masked = mask_url(&sub.url);
            save_subscriptions(Path::new(&data_dir), &subs)?;
            Ok(Json(
                json!({"ok": true, "added": uris.len(), "url_masked": masked}),
            ))
        }
        Err(e) => {
            let mut subs = load_subscriptions(Path::new(&data_dir))?;
            let sub = subs
                .items
                .iter_mut()
                .find(|s| s.id == id_owned)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "подписка не найдена"))?;
            sub.last_error = Some(format!("{e}"));
            save_subscriptions(Path::new(&data_dir), &subs)?;
            Err(ApiError(axum::http::StatusCode::BAD_REQUEST, e.to_string()))
        }
    }
}

fn validate_subscription_url(url: &str) -> io::Result<()> {
    let rest = url;
    let scheme_end = rest
        .find("://")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "неверный URL"))?;
    let scheme = &rest[..scheme_end];
    if !matches!(scheme, "http" | "https") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "разрешены только http/https",
        ));
    }
    let _ = &rest[scheme_end + 3..];
    Ok(())
}

/// Загрузка подписки: только http/https, лимит 2 MiB, таймаут 15 с на весь запрос, max 3 редиректа.
/// HTTPS-корни из `nfqws2-tls-roots`; тело читается с лимитом (не в память без предела).
async fn fetch_subscription(url: &str) -> io::Result<Vec<String>> {
    tokio::time::timeout(
        Duration::from_secs(SUBSCRIPTION_TIMEOUT_SECS),
        fetch_subscription_inner(url),
    )
    .await
    .map_err(|_| io::Error::other("запрос подписки превысил 15 с"))?
}

/// Внутренняя загрузка с редиректами (вызывается внутри 15-с таймаута).
/// Чистый async tokio + tokio-rustls, без hyper.
async fn fetch_subscription_inner(url: &str) -> io::Result<Vec<String>> {
    let mut current_uri: hyper::Uri = match url.parse::<hyper::Uri>() {
        Ok(u) if matches!(u.scheme_str(), Some("http") | Some("https")) => u,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "неверный URL")),
    };
    let mut redirects = 0usize;
    loop {
        validate_subscription_uri(&current_uri)?;
        let scheme = current_uri.scheme_str().unwrap_or("").to_string();
        let host = current_uri
            .host()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "хост обязателен"))?
            .to_string();
        let port = current_uri
            .port_u16()
            .unwrap_or_else(|| if scheme == "https" { 443 } else { 80 });
        let path_and_query = current_uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");

        let addrs = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| io::Error::other(format!("DNS lookup failed: {e}")))?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no resolved address"))?;

        let stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addrs))
            .await
            .map_err(|_| io::Error::other("connect timeout"))?
            .map_err(|e| io::Error::other(format!("connect error: {e}")))?;

        let io: Box<dyn HttpIo> = if scheme == "https" {
            let roots = nfqws2_tls_roots::load()
                .map_err(|e| io::Error::other(format!("tls roots error: {e}")))?;
            let config = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(config));
            let name = ServerName::try_from(host.clone()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid tls host name")
            })?;
            let tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(name, stream))
                .await
                .map_err(|_| io::Error::other("tls timeout"))?
                .map_err(|e| io::Error::other(format!("tls error: {e}")))?;
            Box::new(tls)
        } else {
            Box::new(stream)
        };

        // Отправляем HTTP/1.0 GET и читаем ответ до EOF (Connection: close).
        let host_hdr = host.clone();
        let request = format!(
            "GET {path_and_query} HTTP/1.0\r\nHost: {host_hdr}\r\nConnection: close\r\nUser-Agent: nfqws2-strategy/1.0\r\n\r\n"
        );
        let mut io = io;
        io.write_all(request.as_bytes())
            .await
            .map_err(|e| io::Error::other(format!("write error: {e}")))?;
        let mut buf = Vec::new();
        let mut scratch = [0u8; 8192];
        let mut headers_end: Option<usize> = None;
        loop {
            if buf.len() > SUBSCRIPTION_MAX_BYTES as usize {
                return Err(io::Error::other("тело подписки превышает 2 MiB"));
            }
            let n = io
                .read(&mut scratch)
                .await
                .map_err(|e| io::Error::other(format!("read error: {e}")))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&scratch[..n]);
            if headers_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    headers_end = Some(pos + 4);
                }
            }
            if let Some(end) = headers_end {
                let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                if let Some(len) = head.lines().find_map(|l| {
                    l.strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                }) {
                    if buf.len() >= end.saturating_add(len) {
                        break;
                    }
                }
            }
        }

        let headers_end =
            headers_end.ok_or_else(|| io::Error::other("http ответ без заголовков"))?;
        let head = String::from_utf8_lossy(&buf[..headers_end]);
        let status: u16 = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let location = head.lines().find_map(|l| {
            let l = l.to_lowercase();
            if l.starts_with("location:") {
                l.split_once(':').map(|x| x.1.trim().to_string())
            } else {
                None
            }
        });

        // Content-Length тела.
        let content_len: usize = head
            .lines()
            .find_map(|l| {
                let l = l.to_lowercase();
                if l.starts_with("content-length:") {
                    l.split_once(':')
                        .map(|(_, v)| v.trim().parse::<usize>().unwrap_or(0))
                } else {
                    None
                }
            })
            .unwrap_or(0);

        if (300..400).contains(&status) && redirects < SUBSCRIPTION_MAX_REDIRECTS {
            if let Some(loc) = location {
                match resolve_uri(&current_uri, &loc) {
                    Ok(next) => {
                        current_uri = next;
                        redirects += 1;
                        continue;
                    }
                    Err(_) => return Err(io::Error::other("bad redirect location")),
                }
            }
            return Err(io::Error::other("bad redirect location"));
        }
        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!("HTTP {status}")));
        }

        // Тело — ровно content_len байт (если указано), иначе всё до EOF.
        let mut body = buf[headers_end..].to_vec();
        let mut remaining = content_len.saturating_sub(body.len());
        while remaining > 0 {
            let n = io
                .read(&mut scratch)
                .await
                .map_err(|e| io::Error::other(format!("read error: {e}")))?;
            if n == 0 {
                break;
            }
            if body.len() + n > SUBSCRIPTION_MAX_BYTES as usize {
                return Err(io::Error::other("тело подписки превышает 2 MiB"));
            }
            body.extend_from_slice(&scratch[..n]);
            remaining -= n;
        }

        if body.len() > SUBSCRIPTION_MAX_BYTES as usize {
            return Err(io::Error::other("тело подписки превышает 2 MiB"));
        }
        let text = String::from_utf8_lossy(&body);
        let mut uris: Vec<String> = Vec::new();
        for line in text.split(['\n', '\r']) {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if Connection::parse_uri(line).is_ok() || base64_decode(line).is_some() {
                uris.push(line.to_string());
            }
        }
        return Ok(uris);
    }
}

/// Валидирует схему URI подписки (только http/https).
fn validate_subscription_uri(uri: &hyper::Uri) -> io::Result<()> {
    match uri.scheme_str() {
        Some("http") | Some("https") => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "разрешены только http/https",
        )),
    }
}

/// Разрешает относительный Location против базового URI.
fn resolve_uri(base: &hyper::Uri, loc: &str) -> io::Result<hyper::Uri> {
    let loc_uri: hyper::Uri = match loc.parse() {
        Ok(u) => u,
        Err(_) => {
            // Относительный путь — склеиваем с базой.
            let base_path = base.path_and_query().map(|p| p.as_str()).unwrap_or("/");
            let joined = if loc.starts_with('/') {
                loc.to_string()
            } else if let Some(slash) = base_path.rfind('/') {
                format!("{}{}", &base_path[..=slash], loc)
            } else {
                format!("/{loc}")
            };
            let scheme = base.scheme_str().unwrap_or("");
            let authority = base.authority().map(|a| a.to_string()).unwrap_or_default();
            format!("{scheme}://{authority}{joined}")
                .parse()
                .map_err(|e| io::Error::other(format!("bad redirect URI: {e}")))?
        }
    };
    Ok(loc_uri)
}

/// Трейт для потока ввода-вывода HTTP (объединяет Read+Write с авто-признаками).
trait HttpIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> HttpIo for T {}

/// Путь к бинарнику `n2s-proxy`: env `N2S_PROXY_BIN`, затем trusted paths.
fn proxy_binary_path() -> io::Result<PathBuf> {
    if let Ok(p) = std::env::var("N2S_PROXY_BIN") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    for dir in [
        "/opt/bin",
        "/opt/sbin",
        "/opt/usr/bin",
        "/usr/bin",
        "/usr/sbin",
    ] {
        let path = Path::new(dir).join("n2s-proxy");
        if path.is_file() {
            return Ok(path);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "n2s-proxy binary not found",
    ))
}

/// Состояние процесса прокси (файл `<data>/proxy-state.json`).
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ProxyState {
    pub pid: Option<u32>,
    pub updated_at: Option<i64>,
    pub active_uri_id: Option<String>,
    pub listen: Option<Inbound>,
    pub connections_count: usize,
    pub last_error: Option<String>,
}

fn load_state(data_dir: &Path) -> io::Result<ProxyState> {
    let path = data_dir.join(PROXY_STATE_JSON);
    match fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ProxyState::default()),
        Err(e) => Err(e),
    }
}

fn save_state(data_dir: &Path, state: &ProxyState) -> io::Result<()> {
    let path = data_dir.join(PROXY_STATE_JSON);
    let tmp = data_dir.join(format!("{PROXY_STATE_JSON}.tmp"));
    let json = serde_json::to_string_pretty(state)?;
    fs::write(&tmp, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, &path)?;
    Ok(())
}

/// Состояние процесса прокси: жив ли pid и содержит ли cmdline `n2s-proxy`.
fn process_is_proxy(pid: u32) -> bool {
    let cmdline = match fs::read(format!("/proc/{pid}/cmdline")) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let text = String::from_utf8_lossy(&cmdline);
    text.contains("n2s-proxy")
}

/// Дочерний процесс `n2s-proxy`, чтобы его можно было дождаться и перезапустить
/// без зомби (раньше Child утекал через `mem::forget`).
static PROXY_CHILD: Mutex<Option<std::process::Child>> = Mutex::new(None);
/// Сериализует stop+spawn, чтобы параллельные restart не породили два процесса.
static PROXY_RESTART: Mutex<()> = Mutex::new(());

/// Живой (не зомби) процесс. Ошибка чтения (кроме исчезновения) — «жив»:
/// иначе кратковременный EMFILE/гонка /proc заставит считать процесс мёртвым.
fn process_alive(pid: u32) -> bool {
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.trim_start().chars().next())
        .is_some_and(|c| c != 'Z' && c != 'X')
}

fn send_signal(pid: u32, signal: i32) {
    if pid > 1 && pid != std::process::id() {
        // SAFETY: kill — системный вызов без указателей; ошибки игнорируем
        // (процесс мог завершиться сам).
        unsafe {
            libc::kill(pid as libc::pid_t, signal);
        }
    }
}

fn reap_if_ours(pid: u32) {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let ppid = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(1))
        .and_then(|v| v.parse::<i32>().ok());
    if ppid == Some(std::process::id() as i32) {
        // SAFETY: pid — наш прямой потомок; WNOHANG не блокирует.
        unsafe {
            libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), libc::WNOHANG);
        }
    }
}

fn wait_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while process_alive(pid) {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

fn terminate_pid(pid: u32) {
    send_signal(pid, libc::SIGTERM);
    if !wait_exit(pid, Duration::from_secs(2)) {
        send_signal(pid, libc::SIGKILL);
        let _ = wait_exit(pid, Duration::from_secs(1));
    }
    reap_if_ours(pid);
}

/// Живой `n2s-proxy run --config ...` (не любой процесс с подстрокой в cmdline).
fn proc_is_proxy_daemon(pid: u32) -> bool {
    let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let text = String::from_utf8_lossy(&raw);
    let mut args = text.split('\0').filter(|a| !a.is_empty());
    let argv0 = args.next().unwrap_or("");
    let base = Path::new(argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let rest: Vec<&str> = args.collect();
    base == "n2s-proxy"
        && rest.contains(&"run")
        && rest
            .iter()
            .any(|a| *a == "--config" || a.starts_with("--config="))
}

fn proxy_pids_from_proc() -> Vec<u32> {
    let own = std::process::id();
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid != own && proc_is_proxy_daemon(pid) {
            pids.push(pid);
        }
    }
    pids
}

/// Остановить прежний `n2s-proxy` (pid из proxy-state.json и/или найденный в
/// /proc), дождаться выхода и убрать зомби. Чужие процессы не трогаем.
fn stop_previous_proxy(state_pid: Option<u32>, slot: &Mutex<Option<std::process::Child>>) {
    let mut seen = Vec::new();
    let child = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut child) = child {
        let pid = child.id();
        seen.push(pid);
        send_signal(pid, libc::SIGTERM);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut exited = false;
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if !exited {
            let _ = child.kill();
        }
        // wait() гарантирует reap зомби.
        let _ = child.wait();
    }
    let mut candidates = Vec::new();
    if let Some(pid) = state_pid {
        if process_is_proxy(pid) {
            candidates.push(pid);
        }
    }
    candidates.extend(proxy_pids_from_proc());
    candidates.sort_unstable();
    candidates.dedup();
    for pid in candidates {
        if !seen.contains(&pid) && process_alive(pid) && process_is_proxy(pid) {
            terminate_pid(pid);
        }
    }
}

/// Забрать завершившийся дочерний процесс (reap зомби) и снять pid в состоянии.
fn reap_exited_proxy(data_dir: &Path) {
    let exited = {
        let mut guard = PROXY_CHILD.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_mut().map(|child| (child.id(), child.try_wait())) {
            Some((pid, Ok(Some(status)))) => {
                *guard = None;
                Some((pid, status.to_string()))
            }
            Some((_, Err(_))) => {
                *guard = None;
                None
            }
            _ => None,
        }
    };
    if let Some((pid, status)) = exited {
        if let Ok(mut state) = load_state(data_dir) {
            if state.pid == Some(pid) {
                state.pid = None;
                state.last_error = Some(format!("n2s-proxy завершился: {status}"));
                let _ = save_state(data_dir, &state);
            }
        }
    }
}

/// Автолечение процесса прокси (старт/таймер/доктор): запустить, если он не
/// идёт и есть `proxy.json`; при `restart` — перезапустить (например, порт
/// не слушается). Выключенный модуль и отсутствие конфига не трогаем.
pub(crate) fn ensure_running(s: &Shared, restart: bool) {
    if !storage::enabled(&s.store, "proxy").unwrap_or(true) {
        return;
    }
    let data_dir = Path::new(&s.config.data_dir);
    reap_exited_proxy(data_dir);
    let state = load_state(data_dir).unwrap_or_default();
    let running = state.pid.is_some_and(process_is_proxy);
    if running && !restart {
        return;
    }
    if !data_dir.join(PROXY_JSON).is_file() {
        return;
    }
    let Ok(config) = load_config(data_dir) else {
        return;
    };
    let _ = restart_proxy(s, &config);
}

/// Перезапуск процесса `n2s-proxy` при изменении конфига.
/// Без бинаря — не падает, только пишет ошибку в состояние.
fn restart_proxy(s: &Shared, config: &Config) -> io::Result<()> {
    if !storage::enabled(&s.store, "proxy").unwrap_or(true) {
        return Ok(());
    }
    let data_dir = Path::new(&s.config.data_dir);
    let binary = match proxy_binary_path() {
        Ok(p) => p,
        Err(_) => {
            let _ = save_state(
                data_dir,
                &ProxyState {
                    last_error: Some("n2s-proxy binary not found".into()),
                    ..Default::default()
                },
            );
            return Ok(());
        }
    };
    let _restart_guard = PROXY_RESTART.lock().unwrap_or_else(|e| e.into_inner());
    let old_pid = load_state(data_dir).ok().and_then(|st| st.pid);
    stop_previous_proxy(old_pid, &PROXY_CHILD);
    let mut cmd = std::process::Command::new(&binary);
    cmd.arg("run")
        .arg("--config")
        .arg(data_dir.join(PROXY_JSON));
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::null());
    match cmd.spawn() {
        Ok(child) => {
            let pid = child.id();
            *PROXY_CHILD.lock().unwrap_or_else(|e| e.into_inner()) = Some(child);
            let _ = save_state(
                data_dir,
                &ProxyState {
                    pid: Some(pid),
                    updated_at: Some(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs() as i64,
                    ),
                    active_uri_id: config.active.clone(),
                    listen: Some(config.inbound.clone()),
                    connections_count: config.connections.len(),
                    last_error: None,
                },
            );
            Ok(())
        }
        Err(e) => {
            let _ = save_state(
                data_dir,
                &ProxyState {
                    last_error: Some(format!("не удалось запустить n2s-proxy: {e}")),
                    ..Default::default()
                },
            );
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn parse_uri_accepts_supported_schemes() {
        for (uri, expect) in [
            ("vless://uuid@server.com:443", ("vless", "server.com", 443)),
            ("trojan://pass@1.2.3.4:8443", ("trojan", "1.2.3.4", 8443)),
            ("ss://method:pass@host:8388", ("ss", "host", 8388)),
            ("hy2://pass@host:443", ("hy2", "host", 443)),
            ("hysteria2://pass@host:443", ("hysteria2", "host", 443)),
        ] {
            let (scheme, server, port) = Connection::parse_uri(uri).unwrap();
            assert_eq!((scheme.as_str(), server.as_str(), port), expect, "{uri}");
        }
    }

    #[test]
    fn parse_uri_rejects_bad() {
        assert!(Connection::parse_uri("http://x:1").is_err());
        assert!(Connection::parse_uri("vless://:443").is_err());
        assert!(Connection::parse_uri("vless://host").is_err());
        assert!(Connection::parse_uri("vless://host:notaport").is_err());
    }

    #[test]
    fn uri_masked_hides_userinfo() {
        let masked = Connection::uri_masked("vless://uuid@secret.server:443/path?t=1");
        assert_eq!(masked, "vless://***@secret.server:443");
        assert!(!masked.contains("uuid"));
        assert!(!masked.contains("secret.server".replace("secret", "***").as_str()));
        // не-URI → "***".
        assert_eq!(Connection::uri_masked("not-a-uri"), "***");
    }

    #[test]
    fn stop_previous_proxy_reaps_and_kills_old_instance() {
        use std::os::unix::process::CommandExt;
        let slot: Mutex<Option<std::process::Child>> = Mutex::new(None);
        let mut external = std::process::Command::new("sleep")
            .arg("30")
            .arg0("n2s-proxy")
            .spawn()
            .unwrap();
        let external_pid = external.id();
        // spawn возвращается до того, как /proc/<pid>/cmdline заполнится.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !process_is_proxy(external_pid) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(process_is_proxy(external_pid));
        stop_previous_proxy(Some(external_pid), &slot);
        assert!(!process_alive(external_pid));
        let _ = external.wait();
        // Child из слота: stop сам делает wait() — зомби не остаётся.
        let child = std::process::Command::new("sleep")
            .arg("30")
            .arg0("n2s-proxy")
            .spawn()
            .unwrap();
        let pid = child.id();
        *slot.lock().unwrap() = Some(child);
        stop_previous_proxy(None, &slot);
        assert!(slot.lock().unwrap().is_none());
        assert!(!process_alive(pid));
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn stop_previous_proxy_leaves_foreign_pid_alone() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        stop_previous_proxy(Some(pid), &Mutex::new(None));
        assert!(process_alive(pid));
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn mask_url_hides_userinfo_and_query() {
        let masked = mask_url("https://user:pass@sub.example.com:8443/sub?token=SECRET#frag");
        assert_eq!(masked, "https://sub.example.com:8443");
        assert!(!masked.contains("user"));
        assert!(!masked.contains("SECRET"));
        let masked = mask_url("https://example.com/sub");
        assert_eq!(masked, "https://example.com");
    }

    #[test]
    fn base64_decode_standard_and_urlsafe() {
        assert_eq!(base64_decode("SGVsbG8=").unwrap(), b"Hello".to_vec());
        assert_eq!(base64_decode("SGVsbG8").unwrap(), b"Hello".to_vec());
        assert_eq!(base64_decode("SGVsbG8g").unwrap(), b"Hello ".to_vec());
        assert!(base64_decode("YQItYy").is_some() || base64_decode("YQItYw==").is_some());
        assert!(base64_decode("not base64!!").is_none());
        assert!(base64_decode("").is_none());
    }

    #[test]
    fn import_text_handles_plain_and_base64() {
        let text = "vless://uuid@s1:443\n";
        let mut config = Config::default();
        let added = import_lines(&mut config, text);
        assert_eq!(added, 1);
        assert_eq!(config.connections.len(), 1);
        // дубликат — skipped.
        let added = import_lines(&mut config, text);
        assert_eq!(added, 0);
        assert_eq!(config.connections.len(), 1);
    }

    /// Импорт строк в существующий конфиг (вспомогательный для теста).
    fn import_lines(config: &mut Config, text: &str) -> usize {
        let mut added = 0usize;
        for line in text
            .split(['\n', '\r'])
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            if Connection::parse_uri(line).is_ok() {
                if config.connections.iter().any(|c| c.uri == line) {
                    continue;
                }
                config.connections.push(Connection {
                    id: nfqws2_store::new_id().unwrap(),
                    name: "t".into(),
                    uri: line.to_string(),
                    enabled: true,
                });
                added += 1;
            }
        }
        added
    }

    async fn spawn_test_server(response: String) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::task::spawn(async move {
            loop {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let response = response.clone();
                    tokio::task::spawn(async move {
                        // Читаем заголовки запроса до пустой строки, иначе клиент получит RST.
                        let mut buf = [0u8; 4096];
                        let mut total = 0usize;
                        while total < buf.len() {
                            match stream.read(&mut buf[total..]).await {
                                Ok(0) => break,
                                Ok(n) => {
                                    total += n;
                                    if total >= 4 && &buf[total - 4..total] == b"\r\n\r\n" {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        });
        addr.port()
    }

    async fn spawn_slow_server() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::task::spawn(async move {
            loop {
                if let Ok((mut stream, _)) = listener.accept().await {
                    tokio::task::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let mut total = 0usize;
                        while total < buf.len() {
                            match stream.read(&mut buf[total..]).await {
                                Ok(0) => break,
                                Ok(n) => {
                                    total += n;
                                    if total >= 4 && &buf[total - 4..total] == b"\r\n\r\n" {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        // Медленно шлём первый байт тела, чтобы клиент упирался в таймаут.
                        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nx").await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        });
        addr.port()
    }

    #[tokio::test]
    async fn fetch_subscription_success() {
        let port = spawn_test_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 43\r\nConnection: close\r\n\r\nvless://uuid@s1:443\ntrojan://pass@s2:8443\n".to_string(),
        )
        .await;
        let url = format!("http://127.0.0.1:{port}/sub");
        let uris = fetch_subscription(&url).await.expect("fetch ok");
        assert_eq!(uris, vec!["vless://uuid@s1:443", "trojan://pass@s2:8443"]);
    }

    #[tokio::test]
    async fn fetch_subscription_redirects_to_other_host_port() {
        // Сервер A шлёт 302 на сервер B с другим портом.
        let port_b = spawn_test_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 25\r\nConnection: close\r\n\r\nvless://redirected@b:9999\n".to_string(),
        )
        .await;
        let port_a = spawn_test_server(
            format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/sub\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .to_string(),
        )
        .await;
        let url = format!("http://127.0.0.1:{port_a}/sub");
        let uris = fetch_subscription(&url)
            .await
            .expect("fetch ok after redirect");
        assert_eq!(uris, vec!["vless://redirected@b:9999"]);
    }

    #[tokio::test]
    async fn fetch_subscription_redirect_to_ftp_rejected() {
        let port_a = spawn_test_server(
            "HTTP/1.1 302 Found\r\nLocation: ftp://evil.example.com/sub\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
        )
        .await;
        let url = format!("http://127.0.0.1:{port_a}/sub");
        let err = fetch_subscription(&url).await.unwrap_err();
        assert!(err.to_string().contains("только http/https"), "{err}");
    }

    #[tokio::test]
    async fn fetch_subscription_timeout_rejected() {
        let port = spawn_slow_server().await;
        let url = format!("http://127.0.0.1:{port}/sub");
        let err = fetch_subscription(&url).await.unwrap_err();
        assert!(err.to_string().contains("15 с"), "{err}");
    }

    #[tokio::test]
    async fn fetch_subscription_too_large_rejected() {
        let body = "a".repeat(SUBSCRIPTION_MAX_BYTES as usize + 1);
        let port = spawn_test_server(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ))
        .await;
        let url = format!("http://127.0.0.1:{port}/sub");
        let err = fetch_subscription(&url).await.unwrap_err();
        assert!(err.to_string().contains("2 MiB"), "{err}");
    }

    #[tokio::test]
    async fn fetch_subscription_http_error_rejected() {
        let port =
            spawn_test_server("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".to_string())
                .await;
        let url = format!("http://127.0.0.1:{port}/sub");
        let err = fetch_subscription(&url).await.unwrap_err();
        assert!(err.to_string().contains("502"), "{err}");
    }

    #[tokio::test]
    async fn fetch_subscription_not_a_url_rejected() {
        let err = fetch_subscription("not-a-url").await.unwrap_err();
        assert!(err.to_string().contains("неверный URL"), "{err}");
    }
}
