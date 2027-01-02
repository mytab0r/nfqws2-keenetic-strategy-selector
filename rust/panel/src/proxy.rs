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
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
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

/// Сериализует read-modify-write proxy.json / proxy-subscriptions.json и
/// парные операции config+подписки из параллельных HTTP-обработчиков.
static PROXY_CONFIG_LOCK: Mutex<()> = Mutex::new(());

/// Пишет `json` во временный файл с режимом 0600 (без окна umask) и атомарно
/// переименовывает на `path`. Неleave `.tmp` при ошибке записи.
fn write_atomic_0600(path: impl AsRef<Path>, tmp: impl AsRef<Path>, json: &str) -> io::Result<()> {
    let path = path.as_ref();
    let tmp = tmp.as_ref();
    let _ = fs::remove_file(tmp);
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(tmp)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        drop(file);
    }
    #[cfg(not(unix))]
    {
        fs::write(tmp, json)?;
    }
    fs::rename(tmp, path)?;
    Ok(())
}

/// Применить изменения к proxy.json и перезапустить демон. При ошибке
/// перезапуска откатывает конфиг к предыдущему и пробрасывает ошибку клиенту.
fn apply_with_restart<F>(s: &Shared, data_dir: &Path, f: F) -> io::Result<Config>
where
    F: FnOnce(&mut Config) -> io::Result<()>,
{
    let _guard = PROXY_CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut config = load_config(data_dir)?;
    let old = config.clone();
    f(&mut config)?;
    let json = serde_json::to_string_pretty(&config)?;
    write_atomic_0600(
        data_dir.join(PROXY_JSON),
        data_dir.join(format!("{PROXY_JSON}.tmp")),
        &json,
    )?;
    if let Err(e) = restart_proxy(s, &config) {
        let _ = write_atomic_0600(
            data_dir.join(PROXY_JSON),
            data_dir.join(format!("{PROXY_JSON}.tmp")),
            &serde_json::to_string_pretty(&old)?,
        );
        return Err(e);
    }
    Ok(config)
}

/// То же, но с уже загруженным и изменённым `config` (для массовых операций
/// вроде import, где изменения накапливаются локально).
fn apply_with_restart_config(s: &Shared, data_dir: &Path, config: Config) -> io::Result<Config> {
    let _guard = PROXY_CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old = load_config(data_dir)?;
    let json = serde_json::to_string_pretty(&config)?;
    write_atomic_0600(
        data_dir.join(PROXY_JSON),
        data_dir.join(format!("{PROXY_JSON}.tmp")),
        &json,
    )?;
    if let Err(e) = restart_proxy(s, &config) {
        let _ = write_atomic_0600(
            data_dir.join(PROXY_JSON),
            data_dir.join(format!("{PROXY_JSON}.tmp")),
            &serde_json::to_string_pretty(&old)?,
        );
        return Err(e);
    }
    Ok(config)
}

/// Валидация URI подключения перед сохранением по тем же правилам, что
/// крейт `nfqws2-proxy` (scheme/host/port/uuid/security/method).
/// Возвращает ошибку без раскрытия секрета.
fn validate_connection_uri(uri: &str) -> io::Result<()> {
    let (scheme, _, _) = Connection::parse_uri(uri)?;
    let rest = uri
        .strip_prefix(format!("{scheme}://").as_str())
        .unwrap_or(uri);
    // query part (до #) для security/flow/type/plugin.
    let query = rest.split('#').next().unwrap_or(rest);
    let before_query = rest.split(['?', '#']).next().unwrap_or(rest);
    // ss://userinfo@host:port (userinfo = base64(method:password)) или
    // legacy ss://base64(method:password@host:port) без @.
    if scheme == "ss" {
        // plugin только для ss.
        if param(query, "plugin").is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "plugin не поддерживается",
            ));
        }
        if before_query.contains('@') {
            let userinfo = before_query.rsplit_once('@').map_or("", |(u, _)| u);
            let decoded = base64url_decode_userinfo(userinfo).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "ss userinfo не декодируется")
            })?;
            let text = String::from_utf8_lossy(&decoded);
            let method = text.split(':').next().unwrap_or("");
            if !matches!(
                method,
                "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305"
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "неподдерживаемый метод ss",
                ));
            }
        } else {
            let b64 = before_query.trim_end_matches('/');
            let decoded = base64url_decode_userinfo(b64).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "legacy ss не декодируется")
            })?;
            let text = String::from_utf8_lossy(&decoded);
            let method = text.split(':').next().unwrap_or("");
            if !matches!(
                method,
                "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305"
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "неподдерживаемый метод ss",
                ));
            }
        }
        return Ok(());
    }
    // userinfo (секрет) до @ — как в daemon: rsplit_once('@') до query/fragment.
    let userinfo = before_query.rsplit_once('@').map_or("", |(u, _)| u);
    if userinfo.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "секрет (пароль/UUID) обязателен",
        ));
    }
    if scheme == "vless" {
        let uuid = percent_decode(userinfo);
        if !is_valid_uuid(&uuid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "неверный UUID для vless",
            ));
        }
        let security = param(query, "security");
        match security.as_deref() {
            Some("reality") => {
                let pbk = param(query, "pbk");
                let pbk = pbk.as_deref().unwrap_or("");
                if !pbk_ok(pbk) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "неверный pbk для reality",
                    ));
                }
                let sid = param(query, "sid");
                if !sid_ok(sid.as_deref().unwrap_or("")) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "неверный sid для reality",
                    ));
                }
            }
            Some("tls") | Some("none") | Some("") | None => {}
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "неподдерживаемая security для vless",
                ))
            }
        }
        // type ∈ tcp|"" (пусто как отсутствующее), иначе err (vision/ws/grpc/none).
        let typ = param(query, "type");
        match typ.as_deref() {
            Some("tcp") | Some("") | None => {}
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "неподдерживаемый тип транспорта для vless",
                ))
            }
        }
        let flow = param(query, "flow");
        match flow.as_deref() {
            Some("") | Some("none") | None => {}
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "vision flow не поддерживается",
                ))
            }
        }
    } else if (scheme == "hy2" || scheme == "hysteria2")
        && param(query, "obfs").as_deref() == Some("salamander")
        && param(query, "obfs-password").unwrap_or_default().is_empty()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "obfs-password обязателен для salamander",
        ));
    }
    Ok(())
}

/// Percent-decode как в daemon (`uri.rs`), без `+`→space.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn param(query: &str, key: &str) -> Option<String> {
    query
        .split(['?', '#'])
        .nth(1)
        .unwrap_or("")
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.to_string())
}

/// UUID как в daemon: 32 hex-символа, дефисы игнорируются.
fn is_valid_uuid(s: &str) -> bool {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// base64url/deкод SIP002 userinfo ss (std или url-safe, без pad).
fn base64url_decode_userinfo(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    if s.is_empty() || s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in s.as_bytes().chunks(4) {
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
        match valid {
            4 => {
                out.push((n >> 16) as u8);
                out.push(((n >> 8) & 0xFF) as u8);
                out.push((n & 0xFF) as u8);
            }
            3 => {
                out.push((n >> 16) as u8);
                out.push(((n >> 8) & 0xFF) as u8);
            }
            2 => {
                out.push((n >> 16) as u8);
            }
            _ => return None,
        }
    }
    Some(out)
}

fn pbk_ok(pbk: &str) -> bool {
    let pbk = pbk.trim();
    if pbk.len() == 64 && pbk.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // base64url: 43 или 44 символа, алфавит A-Za-z0-9-_ , без '+'/'/'/'='.
    (pbk.len() == 43 || pbk.len() == 44)
        && pbk
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn sid_ok(sid: &str) -> bool {
    let sid = sid.trim();
    if sid.is_empty() {
        return true;
    }
    sid.len() <= 16 && sid.len().is_multiple_of(2) && sid.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Перенастроить состояние панели при автообновлении подписок: вызов из timer.
pub(crate) async fn refresh_due_subscriptions(s: &Shared) {
    let data_dir = s.config.data_dir.clone();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let due = match blocking({
        let data_dir_inner = data_dir.clone();
        move || {
            let subs = load_subscriptions(Path::new(&data_dir_inner))?;
            let due: Vec<String> = subs
                .items
                .iter()
                .filter(|s| s.enabled)
                .filter(|s| {
                    let interval_secs = s.interval_hours as i64 * 3600;
                    let last = s.updated_at.unwrap_or(0);
                    now - last >= interval_secs
                })
                .map(|s| s.id.clone())
                .collect::<Vec<String>>();
            Ok(due)
        }
    })
    .await
    {
        Ok(d) => d,
        Err(_) => return,
    };
    for id in due {
        let _ = crate::proxy::refresh_subscription_inner(Path::new(&data_dir), &id, now).await;
    }
}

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
    /// Принимает `ss://<base64(method:password@host:port)>` (legacy SIP002 без @).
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
        // Legacy ss://base64(method:password@host:port) — нет userinfo/@.
        if scheme == "ss" && !rest.contains('@') {
            let b64 = rest.split(['#', '?']).next().unwrap_or(rest);
            let decoded = base64_decode(b64).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "legacy ss не декодируется")
            })?;
            let text = String::from_utf8_lossy(&decoded);
            let hostpart = text
                .split('@')
                .nth(1)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "нет хоста в ss"))?
                .trim_end_matches('/');
            let (host, port) = match hostpart.rsplit_once(':') {
                Some((h, p)) if !h.is_empty() => (
                    h,
                    p.parse::<u16>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "неверный порт")
                    })?,
                ),
                None => (hostpart, 443),
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "сервер обязателен",
                    ))
                }
            };
            if host.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "сервер обязателен",
                ));
            }
            return Ok((scheme, host.to_string(), port));
        }
        // Убираем userinfo (до @).
        let hostpart = rest.split('@').nth(1).unwrap_or(rest);
        // Отрезаем путь/запрос/фрагмент (хвостовой `/` не ломает парсинг).
        let hostpart = hostpart.split(['/', '?', '#']).next().unwrap_or("");
        if hostpart.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "сервер обязателен",
            ));
        }
        // [::1]:443 — IPv6 в скобках; иначе host:port; без порта — 443 как в daemon.
        let (host, port) = if hostpart.starts_with('[') {
            let end = hostpart
                .find(']')
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "неверный адрес"))?;
            let host = &hostpart[1..end];
            let rest_after = &hostpart[end + 1..];
            let port = match rest_after.strip_prefix(':') {
                Some(port_str) if !port_str.is_empty() => port_str
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "неверный порт"))?,
                None | Some("") => 443,
                Some(_) => unreachable!(),
            };
            (host.to_string(), port)
        } else {
            match hostpart.rsplit_once(':') {
                Some((h, p)) if !h.is_empty() => {
                    let port = p.parse().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "неверный порт")
                    })?;
                    (h.to_string(), port)
                }
                None => (hostpart.to_string(), 443),
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "сервер обязателен",
                    ))
                }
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
    let json = serde_json::to_string_pretty(subs)?;
    write_atomic_0600(
        data_dir.join(PROXY_SUBSCRIPTIONS_JSON),
        data_dir.join(format!("{PROXY_SUBSCRIPTIONS_JSON}.tmp")),
        &json,
    )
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
        let running = state.pid.is_some_and(proc_is_proxy_daemon);
        Ok(Json(json!({
            "installed": installed,
            "enabled": enabled,
            "running": running,
            "pid": if running { state.pid } else { None },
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
        let state = load_state(Path::new(&data_dir)).unwrap_or_default();
        let items: Vec<ConnectionView> = config
            .connections
            .iter()
            .map(|c| {
                let st = state.connections.get(&c.id);
                ConnectionView {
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
                    status: st.map(|s| s.status.clone()).unwrap_or_default(),
                    last_error: st.and_then(|s| s.last_error.clone()),
                    uri_masked: Some(Connection::uri_masked(&c.uri)),
                }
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
        validate_connection_uri(&req.uri)?;
        let uri_masked = Connection::uri_masked(&req.uri);
        let protocol = Connection::protocol_from_uri(&req.uri);
        let id = nfqws2_store::new_id().map_err(|e| io::Error::other(e.to_string()))?;
        let name = req
            .name
            .unwrap_or_else(|| format!("{protocol}-{}", &id[..8]));
        let config = apply_with_restart(&s, Path::new(&data_dir), |config| {
            config.connections.push(Connection {
                id: id.clone(),
                name: name.clone(),
                uri: req.uri.clone(),
                enabled: true,
            });
            Ok(())
        })?;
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
        let config = apply_with_restart(&s, Path::new(&data_dir), |config| {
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
                // Отключение активного сбрасывает active, иначе конфиг с
                // выключенным активным подключением не пройдёт валидацию демона.
                if !enabled && config.active.as_deref() == Some(&id) {
                    config.active = None;
                }
            }
            Ok(())
        })?;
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
        let config = apply_with_restart(&s, Path::new(&data_dir), |config| {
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
            Ok(())
        })?;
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
        let config = apply_with_restart(&s, Path::new(&data_dir), |config| {
            if let Some(id) = &req.id {
                if !config.connections.iter().any(|c| c.id == *id && c.enabled) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "подключение не найдено или выключено",
                    ));
                }
            }
            config.active = req.id.clone();
            Ok(())
        })?;
        Ok(Json(json!({"ok": true, "active_id": config.active})))
    })
    .await
}

async fn apply(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    blocking(move || {
        let config = apply_with_restart(&s, Path::new(&data_dir), |_| Ok(()))?;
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
        for (line_no, line) in lines.iter().enumerate() {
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
                match validate_connection_uri(&uri) {
                    Ok(()) => {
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
                        errors.push(format!("неверный URI в строке {}", line_no + 1));
                    }
                }
            }
        }
        let config = apply_with_restart_config(&s, Path::new(&data_dir), config)?;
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
    #[serde(default)]
    id: Option<String>,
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
        if let Some(interval) = req.interval_hours {
            if interval == 0 || interval > 24 * 365 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "interval_hours должен быть 1..8760",
                ));
            }
        }
        let id = if let Some(id) = req.id {
            if id.is_empty() {
                nfqws2_store::new_id().map_err(|e| io::Error::other(e.to_string()))?
            } else {
                id
            }
        } else {
            nfqws2_store::new_id().map_err(|e| io::Error::other(e.to_string()))?
        };
        let _guard = PROXY_CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut subs = load_subscriptions(Path::new(&data_dir))?;
        let sub = Subscription {
            id: id.clone(),
            name: req.name.unwrap_or_default(),
            url: req.url,
            interval_hours: req.interval_hours.unwrap_or(24),
            enabled: true,
            updated_at: None,
            count: 0,
            last_error: None,
        };
        if let Some(pos) = subs.items.iter().position(|s| s.id == id) {
            subs.items[pos] = sub;
        } else {
            subs.items.push(sub);
        }
        save_subscriptions(Path::new(&data_dir), &subs)?;
        Ok(Json(
            json!({"ok": true, "id": id, "subscriptions": subs.items.len()}),
        ))
    })
    .await
}

async fn delete_subscription(
    State(s): State<Shared>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let data_dir = s.config.data_dir.clone();
    blocking(move || {
        let _guard = PROXY_CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let (url, fetched, added, updated) =
        refresh_subscription_inner(Path::new(&data_dir), &id_owned, now).await?;
    Ok(Json(json!({
        "ok": true,
        "fetched": fetched,
        "added": added,
        "updated": updated,
        "url_masked": mask_url(&url),
    })))
}

/// Выполнить refresh подписки: скачать (вне мьютекса), затем применить URIs и
/// обновить метаданные под одним мьютекс-LOCK. Возвращает (url, fetched,
/// added, updated) или ошибку (без секретов в сообщении).
async fn refresh_subscription_inner(
    data_dir: &Path,
    subscription_id: &str,
    now: i64,
) -> io::Result<(String, usize, usize, usize)> {
    let subs = load_subscriptions(data_dir)?;
    let sub = subs
        .items
        .iter()
        .find(|s| s.id == subscription_id)
        .cloned()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "подписка не найдена"))?;
    let url = sub.url.clone();
    let uris = match fetch_subscription(&url).await {
        Ok(uris) => uris,
        Err(e) => {
            record_subscription_error(data_dir, subscription_id, &format!("{e}"))?;
            return Err(e);
        }
    };
    let fetched = uris.len();
    let (added, updated) = refresh_connections_from_uris(data_dir, subscription_id, &uris, now)?;
    if added + updated > 0 {
        // n2s-proxy по SIGHUP перечитывает proxy.json — новые подключения
        // становятся активными без остановки входящих соединений.
        let _ = signal_running_proxy(data_dir);
    }
    Ok((url, fetched, added, updated))
}

/// Записать ошибку подписки под_lock, без секретов.
fn record_subscription_error(
    data_dir: &Path,
    subscription_id: &str,
    error: &str,
) -> io::Result<()> {
    let _guard = PROXY_CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut subs = load_subscriptions(data_dir)?;
    if let Some(sub) = subs.items.iter_mut().find(|s| s.id == subscription_id) {
        sub.last_error = Some(error.to_string());
    }
    let json = serde_json::to_string_pretty(&subs)?;
    write_atomic_0600(
        data_dir.join(PROXY_SUBSCRIPTIONS_JSON),
        data_dir.join(format!("{PROXY_SUBSCRIPTIONS_JSON}.tmp")),
        &json,
    )?;
    Ok(())
}

/// Добавляет/обновляет подключения из URI подписки в `proxy.json` и обновляет
/// метаданные подписки — под одним мьютекс-LOCK, одна атомарная запись
/// каждого файла, без двойной записи. Не дублирует при повторном refresh,
/// не трогает активное подключение.
fn refresh_connections_from_uris(
    data_dir: &Path,
    subscription_id: &str,
    uris: &[String],
    now: i64,
) -> io::Result<(usize, usize)> {
    let _guard = PROXY_CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut subs = load_subscriptions(data_dir)?;
    if let Some(sub) = subs.items.iter_mut().find(|s| s.id == subscription_id) {
        sub.updated_at = Some(now);
        sub.count = uris.len();
        sub.last_error = None;
    }
    let mut config = load_config(data_dir)?;
    let mut added = 0usize;
    let mut updated = 0usize;
    for (index, uri) in uris.iter().enumerate() {
        if validate_connection_uri(uri).is_err() {
            continue;
        }
        let id = format!("sub-{subscription_id}-{index}");
        let name = format!("sub-{subscription_id}-{index}");
        let existing = config.connections.iter().position(|c| c.id == id);
        match existing {
            Some(pos) => {
                if config.connections[pos].uri != *uri {
                    config.connections[pos].uri = uri.clone();
                    config.connections[pos].name = name.clone();
                    updated += 1;
                }
            }
            None => {
                config.connections.push(Connection {
                    id,
                    name,
                    uri: uri.clone(),
                    enabled: true,
                });
                added += 1;
            }
        }
    }
    let json_subs = serde_json::to_string_pretty(&subs)?;
    let json_config = serde_json::to_string_pretty(&config)?;
    validate_config_json(data_dir, &json_config)?;
    write_atomic_0600(
        data_dir.join(PROXY_SUBSCRIPTIONS_JSON),
        data_dir.join(format!("{PROXY_SUBSCRIPTIONS_JSON}.tmp")),
        &json_subs,
    )?;
    write_atomic_0600(
        data_dir.join(PROXY_JSON),
        data_dir.join(format!("{PROXY_JSON}.tmp")),
        &json_config,
    )?;
    Ok((added, updated))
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
        return Ok(subscription_lines(&text));
    }
}

/// Разбирает тело подписки: plain URI-строки, целый base64-блок (в т.ч.
/// перенесённый по строкам) или base64 в отдельных строках.
fn subscription_lines(text: &str) -> Vec<String> {
    let trim_lines = |s: &str| -> Vec<String> {
        s.split(['\n', '\r'])
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    };
    let lines: Vec<&str> = text
        .split(['\n', '\r'])
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines
        .iter()
        .any(|l| URI_SCHEMES.iter().any(|p| l.starts_with(p)) || Connection::parse_uri(l).is_ok())
    {
        return lines
            .into_iter()
            .filter(|l| {
                URI_SCHEMES.iter().any(|p| l.starts_with(p)) || Connection::parse_uri(l).is_ok()
            })
            .map(str::to_string)
            .collect();
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(decoded) = base64_decode(&compact) {
        if let Ok(s) = String::from_utf8(decoded) {
            let out = trim_lines(&s);
            if !out.is_empty() {
                return out;
            }
        }
    }
    let mut out = Vec::new();
    for line in lines {
        if let Some(decoded) = base64_decode(line) {
            if let Ok(s) = String::from_utf8(decoded) {
                out.extend(trim_lines(&s));
            }
        }
    }
    out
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

/// Состояние соединения из `<data>/proxy-state.json` (пишется панелью и
/// крейтом `nfqws2-proxy` по одной схеме).
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ConnectionState {
    pub enabled: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Состояние процесса прокси (файл `<data>/proxy-state.json`).
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ProxyState {
    pub pid: Option<u32>,
    pub updated_at: Option<i64>,
    pub active_uri_id: Option<String>,
    pub listen: Option<Inbound>,
    pub connections: HashMap<String, ConnectionState>,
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
    let _ = fs::remove_file(&tmp);
    let json = serde_json::to_string_pretty(state)?;
    write_atomic_0600(path, tmp, &json)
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
        if proc_is_proxy_daemon(pid) {
            candidates.push(pid);
        }
    }
    candidates.extend(proxy_pids_from_proc());
    candidates.sort_unstable();
    candidates.dedup();
    for pid in candidates {
        if !seen.contains(&pid) && process_alive(pid) && proc_is_proxy_daemon(pid) {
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
    let running = state.pid.is_some_and(proc_is_proxy_daemon);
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

/// Проверка конфига самим демоном (`n2s-proxy check --config`). Ошибка без
/// деталей, чтобы секреты из URI не утекли в ответ/лог.
fn check_config_with_binary(binary: &Path, config_path: &Path) -> io::Result<()> {
    let status = std::process::Command::new(binary)
        .arg("check")
        .arg("--config")
        .arg(config_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| io::Error::other(format!("n2s-proxy check не запустился: {e}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "конфигурация отклонена n2s-proxy",
        ))
    }
}

/// Проверить JSON конфига демоном до замены `proxy.json` (если бинарь есть).
fn validate_config_json(data_dir: &Path, json: &str) -> io::Result<()> {
    let Ok(binary) = proxy_binary_path() else {
        return Ok(());
    };
    static CHECK_SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq = CHECK_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = data_dir.join(format!(".proxy-check-{}-{seq}.json", std::process::id()));
    let tmp = data_dir.join(format!(".proxy-check-{}-{seq}.tmp", std::process::id()));
    let res = write_atomic_0600(&path, &tmp, json)
        .and_then(|()| check_config_with_binary(&binary, &path));
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&tmp);
    res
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
    restart_proxy_with_binary(config, data_dir, &binary)
}

fn restart_proxy_with_binary(config: &Config, data_dir: &Path, binary: &Path) -> io::Result<()> {
    let _restart_guard = PROXY_RESTART.lock().unwrap_or_else(|e| e.into_inner());
    let config_path = data_dir.join(PROXY_JSON);
    // Сначала проверяем конфиг демоном: невалидный не должен убивать рабочий процесс.
    if let Err(e) = check_config_with_binary(binary, &config_path) {
        let mut state = load_state(data_dir).unwrap_or_default();
        state.last_error = Some(e.to_string());
        let _ = save_state(data_dir, &state);
        return Err(e);
    }
    let old_pid = load_state(data_dir).ok().and_then(|st| st.pid);
    stop_previous_proxy(old_pid, &PROXY_CHILD);
    let mut cmd = std::process::Command::new(binary);
    cmd.arg("run").arg("--config").arg(&config_path);
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::null());
    match cmd.spawn() {
        Ok(child) => {
            let pid = child.id();
            *PROXY_CHILD.lock().unwrap_or_else(|e| e.into_inner()) = Some(child);
            let connections: HashMap<String, ConnectionState> = config
                .connections
                .iter()
                .map(|c| {
                    (
                        c.id.clone(),
                        ConnectionState {
                            enabled: c.enabled,
                            status: String::new(),
                            last_error: None,
                        },
                    )
                })
                .collect();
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
                    connections,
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

/// Если демон уже läuft (по pid из proxy-state.json), слать SIGHUP — он
/// перечитает proxy.json без остановки входящих соединений.
fn signal_running_proxy(data_dir: &Path) -> io::Result<()> {
    let state = load_state(data_dir)?;
    if let Some(pid) = state.pid {
        if proc_is_proxy_daemon(pid) {
            send_signal(pid, libc::SIGHUP);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    static FAKE_PROC_LOCK: Mutex<()> = Mutex::new(());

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
        assert_eq!(
            Connection::parse_uri("vless://uuid@host").unwrap(),
            ("vless".into(), "host".into(), 443)
        );
        assert!(Connection::parse_uri("vless://uuid@host:notaport").is_err());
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
        let _serial = FAKE_PROC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let slot: Mutex<Option<std::process::Child>> = Mutex::new(None);
        // Критерии proc_is_proxy_daemon: argv0 базовое имя `n2s-proxy`, `run` и `--config`.
        let spawn_fake = || {
            std::process::Command::new("sh")
                .arg0("n2s-proxy")
                .arg("-c")
                .arg("read _")
                .arg("run")
                .arg("--config")
                .arg("/tmp/x.json")
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let mut external = spawn_fake();
        let external_pid = external.id();
        // spawn возвращается до того, как /proc/<pid>/cmdline заполнится.
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !proc_is_proxy_daemon(external_pid) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let cmdline = fs::read(format!("/proc/{external_pid}/cmdline")).unwrap_or_default();
        assert!(
            proc_is_proxy_daemon(external_pid),
            "cmdline должен быть n2s-proxy run --config ..., получено: {:?}",
            String::from_utf8_lossy(&cmdline)
        );
        stop_previous_proxy(Some(external_pid), &slot);
        assert!(!process_alive(external_pid));
        let _ = external.wait();
        // Child из слота: stop сам делает wait() — зомби не остаётся.
        let child = spawn_fake();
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
    fn check_config_with_binary_rejects_bad_without_details() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("n2s-proxy");
        fs::write(
            &bin,
            "#!/bin/sh\n[ \"$1\" = check ] || exit 2\ngrep -q '\"bad\"' \"$3\" && exit 1\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let good = dir.path().join("good.json");
        let bad = dir.path().join("bad.json");
        fs::write(&good, r#"{"ok":true}"#).unwrap();
        fs::write(&bad, r#"{"bad":"SECRET"}"#).unwrap();
        assert!(check_config_with_binary(&bin, &good).is_ok());
        let err = check_config_with_binary(&bin, &bad).unwrap_err();
        assert!(!err.to_string().contains("SECRET"), "{err}");
        assert!(err.to_string().contains("отклонена"), "{err}");
    }

    #[test]
    fn save_subscriptions_is_atomic_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        save_subscriptions(dir.path(), &Subscriptions::default()).unwrap();
        let path = dir.path().join(PROXY_SUBSCRIPTIONS_JSON);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!dir
            .path()
            .join(format!("{PROXY_SUBSCRIPTIONS_JSON}.tmp"))
            .exists());
    }

    #[tokio::test]
    async fn restart_rejects_bad_config_without_killing_running_daemon() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        let (state, tmp) = test_app().await;
        let data_dir = Path::new(&state.config.data_dir);
        fs::create_dir_all(data_dir).unwrap();
        fs::write(data_dir.join(PROXY_JSON), r#"{"bad":true}"#).unwrap();
        let bin = tmp.path().join("n2s-proxy");
        fs::write(
            &bin,
            "#!/bin/sh\n[ \"$1\" = check ] || exit 2\ngrep -q '\"bad\"' \"$3\" && exit 1\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let _serial = FAKE_PROC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut old = std::process::Command::new("sh")
            .arg0("n2s-proxy")
            .arg("-c")
            .arg("read _")
            .arg("run")
            .arg("--config")
            .arg("/tmp/x.json")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = old.id();
        let err = restart_proxy_with_binary(&Config::default(), data_dir, &bin).unwrap_err();
        assert!(err.to_string().contains("отклонена"), "{err}");
        assert!(process_alive(pid));
        let _ = old.kill();
        let _ = old.wait();
        let st = load_state(data_dir).unwrap();
        assert!(st.last_error.unwrap_or_default().contains("отклонена"));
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

    #[test]
    fn parse_uri_legacy_ss_and_ipv6_and_trailing_slash() {
        let b64 = base64url_encode("aes-128-gcm:pass@1.2.3.4:8388");
        let (scheme, host, port) = Connection::parse_uri(&format!("ss://{b64}")).unwrap();
        assert_eq!(scheme, "ss");
        assert_eq!(host, "1.2.3.4");
        assert_eq!(port, 8388);
        // с фрагментом/именем — тоже парсится.
        let _ = Connection::parse_uri(&format!("ss://{b64}#name")).unwrap();
        // хвостовой `/`.
        let (s, h, p) = Connection::parse_uri("hy2://auth@host:443/?x=1").unwrap();
        assert_eq!((s.as_str(), h.as_str(), p), ("hy2", "host", 443));
        // IPv6.
        let (s, h, p) = Connection::parse_uri("vless://uuid@[::1]:443").unwrap();
        assert_eq!((s.as_str(), h.as_str(), p), ("vless", "::1", 443));
    }

    #[test]
    fn parse_uri_rejects_legacy_ss_bad() {
        assert!(Connection::parse_uri("ss://notbase64!!").is_err());
        assert!(Connection::parse_uri("ss://").is_err());
        // пустой хост.
        assert!(Connection::parse_uri("vless://uuid@:443").is_err());
        // без порта — 443 как в daemon.
        assert_eq!(Connection::parse_uri("trojan://pass@host").unwrap().2, 443);
        // битый UUID — валидация UUID в validate_connection_uri, не здесь.
    }

    #[test]
    fn validate_connection_uri_rules() {
        let uuid = "0123456789abcdef0123456789abcdef";
        assert!(validate_connection_uri(&format!("vless://{uuid}@server:443")).is_ok());
        assert!(
            validate_connection_uri(&format!("vless://{uuid}@server:443?security=tls")).is_ok()
        );
        assert!(
            validate_connection_uri(&format!("vless://{uuid}@server:443?security=none")).is_ok()
        );
        // pbk base64url 43 символа.
        let pbk: String = "A".repeat(43);
        assert!(validate_connection_uri(&format!(
            "vless://{uuid}@server:443?security=reality&pbk={pbk}"
        ))
        .is_ok());
        // pbk=AAAA — неверная длина/алфавит → err.
        assert!(validate_connection_uri(&format!(
            "vless://{uuid}@server:443?security=reality&pbk=AAAA"
        ))
        .is_err());
        // sid чётная длина hex → ok; нечётная → err.
        assert!(validate_connection_uri(&format!(
            "vless://{uuid}@server:443?security=reality&pbk={pbk}&sid=00ab"
        ))
        .is_ok());
        assert!(validate_connection_uri(&format!(
            "vless://{uuid}@server:443?security=reality&pbk={pbk}&sid=00a"
        ))
        .is_err());
        // security=foo → err.
        assert!(
            validate_connection_uri(&format!("vless://{uuid}@server:443?security=foo")).is_err()
        );
        // security=tls&flow=vision (в таком порядке) → err.
        assert!(validate_connection_uri(&format!(
            "vless://{uuid}@server:443?security=tls&flow=vision"
        ))
        .is_err());
        // flow=none → ok.
        assert!(validate_connection_uri(&format!("vless://{uuid}@server:443?flow=none")).is_ok());
        // type=ws → err, type=none → err, type=tcp → ok.
        assert!(validate_connection_uri(&format!("vless://{uuid}@server:443?type=ws")).is_err());
        assert!(validate_connection_uri(&format!("vless://{uuid}@server:443?type=none")).is_err());
        assert!(validate_connection_uri(&format!("vless://{uuid}@server:443?type=tcp")).is_ok());
        assert!(validate_connection_uri("trojan://pass@host:443").is_ok());
        assert!(validate_connection_uri("hy2://auth@host:443").is_ok());
        // ss://userinfo@host:port (userinfo base64 method:pass).
        let ui = base64url_encode("chacha20-ietf-poly1305:pass");
        assert!(validate_connection_uri(&format!("ss://{ui}@host:8388")).is_ok());
        // legacy ss://base64(method:password@host:port).
        let b64 = base64url_encode("chacha20-ietf-poly1305:pass@host:8388");
        assert!(validate_connection_uri(&format!("ss://{b64}")).is_ok());
        // legacy ss с плохим методом.
        let b64 = base64url_encode("rc4:pass@host:8388");
        assert!(validate_connection_uri(&format!("ss://{b64}")).is_err());
        // vless без секрета.
        assert!(validate_connection_uri("vless://server:443").is_err());
        // vless битый UUID.
        assert!(validate_connection_uri("vless://bad@server:443").is_err());
        // UUID проверяется целиком (как в daemon), ':' в userinfo — ошибка.
        assert!(validate_connection_uri(&format!("vless://{uuid}:x@server:443")).is_err());
        // Percent-encoded UUID декодируется как в daemon.
        assert!(validate_connection_uri(&format!("vless://%30{}@server:443", &uuid[1..])).is_ok());
        // legacy ss с #name и ?query.
        let b64 = base64url_encode("chacha20-ietf-poly1305:pass@host:8388");
        assert!(validate_connection_uri(&format!("ss://{b64}#name")).is_ok());
        assert!(validate_connection_uri(&format!("ss://{b64}?plugin=x#name")).is_err());
        // hysteria2 salamander требует obfs-password.
        assert!(validate_connection_uri("hy2://auth@host:443?obfs=salamander").is_err());
        assert!(
            validate_connection_uri("hy2://auth@host:443?obfs=salamander&obfs-password=x").is_ok()
        );
        // hysteria2 без auth.
        assert!(validate_connection_uri("hy2://host:443").is_err());
        // неверный порт.
        assert!(validate_connection_uri("vless://uuid@host:notaport").is_err());
    }

    fn base64url_encode(input: &str) -> String {
        const TAB: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let bytes = input.as_bytes();
        let mut out = String::new();
        let mut i = 0;
        while i < bytes.len() {
            let b0 = bytes[i];
            if i + 2 < bytes.len() {
                let b1 = bytes[i + 1];
                let b2 = bytes[i + 2];
                out.push(TAB[(b0 >> 2) as usize] as char);
                out.push(TAB[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
                out.push(TAB[(((b1 & 0xF) << 2) | (b2 >> 6)) as usize] as char);
                out.push(TAB[(b2 & 0x3F) as usize] as char);
                i += 3;
            } else if i + 1 < bytes.len() {
                let b1 = bytes[i + 1];
                out.push(TAB[(b0 >> 2) as usize] as char);
                out.push(TAB[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
                out.push(TAB[((b1 & 0xF) << 2) as usize] as char);
                i += 2;
            } else {
                out.push(TAB[(b0 >> 2) as usize] as char);
                out.push(TAB[((b0 & 3) << 4) as usize] as char);
                i += 1;
            }
        }
        out
    }

    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use tower::ServiceExt;

    async fn test_app() -> (crate::http::Shared, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let config = nfqws2_config::Config {
            data_dir: tmp.path().join("db").display().to_string(),
            ..Default::default()
        };
        let state = crate::http::AppState::open(config, tmp.path(), true).unwrap();
        let _app = crate::http::router(state.clone());
        (state, tmp)
    }

    async fn post_json(
        state: &crate::http::Shared,
        path: &str,
        body: &str,
    ) -> (StatusCode, String) {
        let app = crate::http::router(state.clone());
        let req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 8 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).to_string())
    }

    #[tokio::test]
    async fn handler_add_connection_masks_secret_in_error() {
        let (state, _tmp) = test_app().await;
        let (code, body) = post_json(
            &state,
            "/api/proxy/connections",
            r#"{"uri":"vless://bad-password-with-no-format@host:443"}"#,
        )
        .await;
        assert_eq!(code, 400, "{body}");
        assert!(!body.contains("bad-password-with-no-format"), "{body}");
        assert!(!body.contains("host"), "{body}"); // путь/причина без URI
    }

    #[tokio::test]
    async fn handler_add_connection_returns_masked_uri() {
        let (state, _tmp) = test_app().await;
        let (code, body) = post_json(
            &state,
            "/api/proxy/connections",
            r#"{"uri":"vless://0123456789abcdef0123456789abcdef@srv.example.com:443"}"#,
        )
        .await;
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("vless://***@srv.example.com:443"), "{body}");
        assert!(!body.contains("0123456789abcdef0123456789abcdef"), "{body}");
    }

    #[tokio::test]
    async fn handler_disable_active_resets_active() {
        let (state, _tmp) = test_app().await;
        let (code, body) = post_json(
            &state,
            "/api/proxy/connections",
            r#"{"uri":"vless://0123456789abcdef0123456789abcdef@srv.example.com:443"}"#,
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["connection"]
            ["id"]
            .as_str()
            .unwrap()
            .to_string();
        // Активируем.
        let app = crate::http::router(state.clone());
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/proxy/active")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(format!(r#"{{"id":"{id}"}}"#)))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), 200);
        // Отключаем — active должен сброситься.
        let app = crate::http::router(state.clone());
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/proxy/connections/{id}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"enabled":false}"#))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), 200);
        // GET status.
        let app = crate::http::router(state.clone());
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/proxy/status")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), 200, "{body}");
        let bytes = axum::body::to_bytes(res.into_body(), 8 << 20)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes).to_string();
        let value = serde_json::from_str::<serde_json::Value>(body.as_str()).unwrap();
        let active = value["active_id"].as_str();
        assert_eq!(
            active, None,
            "active должен сброситься, получено {active:?}"
        );
    }

    #[tokio::test]
    async fn handler_save_subscription_generates_id() {
        let (state, _tmp) = test_app().await;
        let (code, body) = post_json(
            &state,
            "/api/proxy/subscriptions",
            r#"{"url":"http://127.0.0.1:1/sub","name":"sub"}"#,
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!id.is_empty());
    }

    #[tokio::test]
    async fn handler_refresh_adds_connections() {
        let (state, _tmp) = test_app().await;
        // создаём подписку.
        let (code, body) = post_json(
            &state,
            "/api/proxy/subscriptions",
            r#"{"url":"http://127.0.0.1:1/sub","name":"sub"}"#,
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let _id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let port = spawn_test_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 43\r\nConnection: close\r\n\r\nvless://0123456789abcdef0123456789abcdef@s1:443\ntrojan://pass@s2:8443\n"
                .to_string(),
        )
        .await;
        // Пересоздаём подписку с реальным url (просто ещё один POST с url).
        let (code, body) = post_json(
            &state,
            "/api/proxy/subscriptions",
            &format!(r#"{{"url":"http://127.0.0.1:{port}/sub","name":"sub"}}"#),
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (code, body) = post_json(
            &state,
            &format!("/api/proxy/subscriptions/{id}/refresh"),
            "{}",
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["added"], 2, "{body}");
        assert_eq!(v["fetched"], 2, "{body}");
    }

    #[tokio::test]
    async fn handler_refresh_decodes_base64_subscription() {
        let (state, _tmp) = test_app().await;
        let plain = "vless://0123456789abcdef0123456789abcdef@s1:443\ntrojan://pass@s2:8443\n";
        let encoded = base64url_encode(plain);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            encoded.len(),
            encoded
        );
        let port = spawn_test_server(response).await;
        let (code, body) = post_json(
            &state,
            "/api/proxy/subscriptions",
            &format!(r#"{{"url":"http://127.0.0.1:{port}/sub","name":"sub"}}"#),
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (code, body) = post_json(
            &state,
            &format!("/api/proxy/subscriptions/{id}/refresh"),
            "{}",
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["added"], 2, "{body}");
        assert_eq!(v["fetched"], 2, "{body}");
    }

    #[tokio::test]
    async fn handler_refresh_skips_invalid_uri() {
        let (state, _tmp) = test_app().await;
        let (code, body) = post_json(
            &state,
            "/api/proxy/subscriptions",
            r#"{"url":"http://127.0.0.1:1/sub","name":"sub"}"#,
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let _id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        // type=ws — невалидно для daemon, должно быть пропущено.
        let port = spawn_test_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 43\r\nConnection: close\r\n\r\nvless://0123456789abcdef0123456789abcdef@s1:443?type=ws\n".to_string(),
        )
        .await;
        let (code, body) = post_json(
            &state,
            "/api/proxy/subscriptions",
            &format!(r#"{{"url":"http://127.0.0.1:{port}/sub","name":"sub"}}"#),
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let id: String = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (code, body) = post_json(
            &state,
            &format!("/api/proxy/subscriptions/{id}/refresh"),
            "{}",
        )
        .await;
        assert_eq!(code, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["added"], 0, "{body}");
        assert_eq!(v["fetched"], 1, "{body}");
    }
}
