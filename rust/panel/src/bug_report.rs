//! Bug report panel: настройка endpoint, consent, предпросмотр, офлайн-очередь.
//!
//! Роуты:
//!   GET    /api/system/bug-report      — view: {endpoint, queue, version, platform}
//!   POST   /api/system/bug-report/config  — сохранить endpoint (пусто = выключено)
//!   POST   /api/system/bug-report/send    — отправить отчёт (очередь при сетевой ошибке)
//!   POST   /api/system/bug-report/flush   — отправить офлайн-очередь по порядку
//!
//! Логика зеркалит Cloudflare Worker (задача 2.1): allowlist полей, consent
//! обязателен, секретоподобное содержимое отклоняется, URL/IP/домены в свободных
//! полях редуцируются в `[url]`/`[ip]`/`[domain]`, тело ≤ 16 КБ.
//! Реальный транспорт (hyper + tokio-rustls) можно подменить в тестах через
//! `Service::set_transport` (как redirect_runner в dnsserver).

use crate::constants;
use crate::data::or_default;
use crate::http::{ApiError, ApiJson, Shared};
use axum::{
    body::Bytes,
    extract::{Request, State},
    http::{header, StatusCode, Uri},
    routing::{get, post},
    Json, Router,
};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::TcpStream;
use tokio_rustls::{
    rustls::{pki_types::ServerName, ClientConfig},
    TlsConnector,
};

const QUEUE_FILE: &str = "bug-report-queue.json";
const SETTINGS_KEY: &str = "bug_report_endpoint";
const MAX_QUEUE: usize = 20;
const CONNECT_TIMEOUT_SEC: u64 = 10;
const REQUEST_TIMEOUT_SEC: u64 = 15;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BugReportPayload {
    pub subsystem: String,
    pub signature: String,
    pub version: String,
    pub platform: String,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub consent: bool,
}

#[derive(Clone, Debug)]
pub enum SendOutcome {
    Ok,
    HttpError(u16, String),
    Network(String),
}

type SendTransport = Arc<
    dyn Fn(&str, &BugReportPayload) -> Pin<Box<dyn Future<Output = SendOutcome> + Send>>
        + Send
        + Sync,
>;

pub struct Service {
    transport: Mutex<SendTransport>,
}

impl Service {
    pub fn new() -> Self {
        let transport: SendTransport = Arc::new(|endpoint, payload| {
            Box::pin(real_post(endpoint.to_string(), payload.clone()))
        });
        Self {
            transport: Mutex::new(transport),
        }
    }
    #[cfg(test)]
    pub(crate) fn set_transport(&self, f: SendTransport) {
        *self.transport.lock().unwrap_or_else(|e| e.into_inner()) = f;
    }
    async fn send_one(&self, endpoint: &str, payload: &BugReportPayload) -> SendOutcome {
        let f = self
            .transport
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        f(endpoint, payload).await
    }
}

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/system/bug-report", get(get_view))
        .route("/api/system/bug-report/config", post(set_config))
        .route("/api/system/bug-report/preview", post(preview))
        .route("/api/system/bug-report/send", post(send))
        .route("/api/system/bug-report/flush", post(flush))
}

fn endpoint_of(s: &Shared) -> String {
    s.store
        .read::<Value>("settings.json")
        .ok()
        .and_then(|v| {
            v.get(SETTINGS_KEY)
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

fn view(s: &Shared) -> Value {
    let queue: Vec<BugReportPayload> = s.store.read(QUEUE_FILE).ok().unwrap_or_default();
    json!({
        "endpoint": endpoint_of(s),
        "queue": queue,
        "version": constants::VERSION,
        "platform": format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
    })
}

async fn get_view(State(s): State<Shared>) -> Json<Value> {
    Json(view(&s))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigInput {
    endpoint: String,
}

async fn set_config(
    State(s): State<Shared>,
    Json(input): Json<ConfigInput>,
) -> Result<Json<Value>, ApiError> {
    let endpoint = input.endpoint.trim().to_string();
    if !endpoint.is_empty() {
        validate_endpoint(&endpoint)
            .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("endpoint: {e}")))?;
    }
    s.store
        .transaction(|tx| {
            let mut map: Map<String, Value> = or_default(&s.store, "settings.json")?;
            if endpoint.is_empty() {
                map.remove(SETTINGS_KEY);
            } else {
                map.insert(SETTINGS_KEY.into(), json!(endpoint));
            }
            tx.save("settings.json", &map)?;
            Ok(())
        })
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(view(&s)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendInput {
    subsystem: String,
    signature: String,
    version: String,
    platform: String,
    severity: String,
    #[serde(default)]
    comment: Option<String>,
    consent: bool,
}

fn validate_payload(input: SendInput, require_consent: bool) -> Result<BugReportPayload, ApiError> {
    if require_consent && !input.consent {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "consent must be true".into(),
        ));
    }
    let subsystem = input.subsystem.trim().to_string();
    let signature_raw = input.signature.trim().to_string();
    let version = input.version.trim().to_string();
    let platform = input.platform.trim().to_string();
    let severity = input.severity.trim().to_string();
    let comment = input.comment.map(|c| c.trim().to_string());

    if subsystem.is_empty() || subsystem.len() > 64 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "subsystem: 1..64 chars".into(),
        ));
    }
    if signature_raw.is_empty() || signature_raw.len() > 512 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "signature: 1..512 chars".into(),
        ));
    }
    if version.len() > 64 || platform.len() > 64 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "version/platform too long".into(),
        ));
    }
    if !matches!(severity.as_str(), "blocker" | "major" | "minor") {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "severity must be blocker|major|minor".into(),
        ));
    }
    let comment_len = comment.as_ref().map(String::len).unwrap_or(0);
    if comment_len > 4000 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "comment too long".into()));
    }

    for text in [
        Some(&subsystem),
        Some(&signature_raw),
        Some(&version),
        Some(&platform),
        Some(&severity),
        comment.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if contains_secret(text) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "payload contains forbidden secret-like content".into(),
            ));
        }
    }

    Ok(BugReportPayload {
        subsystem: redact(&subsystem),
        signature: redact(&signature_raw),
        version: redact(&version),
        platform: redact(&platform),
        severity,
        comment: comment.map(|c| redact(&c)),
        consent: input.consent,
    })
}

async fn preview(ApiJson(input): ApiJson<SendInput>) -> Result<Json<Value>, ApiError> {
    let payload = validate_payload(input, false)?;
    serde_json::to_value(payload)
        .map(Json)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn send(
    State(s): State<Shared>,
    ApiJson(input): ApiJson<SendInput>,
) -> Result<Json<Value>, ApiError> {
    let payload = validate_payload(input, true)?;
    let endpoint = endpoint_of(&s);
    if endpoint.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "bug report endpoint is not configured".into(),
        ));
    }

    match s.bug_report.send_one(&endpoint, &payload).await {
        SendOutcome::Ok => Ok(Json(json!({"ok": true}))),
        SendOutcome::HttpError(status, text) => Err(ApiError(
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
            text,
        )),
        SendOutcome::Network(_err) => {
            let mut q: Vec<BugReportPayload> = s.store.read(QUEUE_FILE).ok().unwrap_or_default();
            if q.len() >= MAX_QUEUE {
                q.remove(0);
            }
            q.push(payload);
            s.store
                .transaction(|tx| tx.save(QUEUE_FILE, &q))
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(Json(json!({"queued": true})))
        }
    }
}

async fn flush(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    let endpoint = endpoint_of(&s);
    let mut q: Vec<BugReportPayload> = s.store.read(QUEUE_FILE).ok().unwrap_or_default();
    let mut sent: usize = 0;
    for payload in q.iter() {
        if endpoint.is_empty() {
            break;
        }
        match s.bug_report.send_one(&endpoint, payload).await {
            SendOutcome::Ok => sent += 1,
            SendOutcome::HttpError(..) | SendOutcome::Network(..) => break,
        }
    }
    if sent > 0 {
        q.drain(..sent);
        s.store
            .transaction(|tx| tx.save(QUEUE_FILE, &q))
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    Ok(Json(json!({"sent": sent, "left": q.len()})))
}

fn validate_endpoint(url: &str) -> io::Result<()> {
    // Зеркало awg_profiles/speedtest/http.rs::target: http/https URL без
    // userinfo/фрагмента/обратного слэша, хост обязателен.
    if url.len() > 8192 {
        return Err(io::Error::other("URL слишком длинный"));
    }
    let uri: Uri = url.parse().map_err(io::Error::other)?;
    if !matches!(uri.scheme_str(), Some("http") | Some("https")) {
        return Err(io::Error::other("укажите HTTP или HTTPS URL"));
    }
    if uri.host().is_none_or(str::is_empty) {
        return Err(io::Error::other("URL без хоста"));
    }
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err(io::Error::other("URL без логина и пароля"));
    }
    if url.contains(['\\', '#']) {
        return Err(io::Error::other("URL без обратного слэша и фрагмента"));
    }
    Ok(())
}

const SECRET_PATTERNS: &[&str] = &[
    "-----BEGIN ",
    "PRIVATE KEY-----",
    "\"private_key\"",
    "\"preshared_key\"",
    "\"header_protection_key\"",
    "\"password\"",
    "\"passwd\"",
    "\"token\"",
    "\"secret\"",
    "\"api_key\"",
    "Bearer ",
];

fn contains_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if SECRET_PATTERNS
        .iter()
        .any(|pat| lower.contains(&pat.to_ascii_lowercase()))
    {
        return true;
    }
    // Токен-подобные префиксы: gh[pousr]_… и sk-… с длинным хвостом (как в Worker).
    let bytes = lower.as_bytes();
    for (i, _) in lower.char_indices() {
        let token = &lower[i..];
        let long_tail = |prefix: &str| {
            token.starts_with(prefix)
                && token[prefix.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .count()
                    >= 20
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        };
        if long_tail("ghp_")
            || long_tail("gho_")
            || long_tail("ghu_")
            || long_tail("ghs_")
            || long_tail("ghr_")
            || long_tail("sk-")
        {
            return true;
        }
    }
    false
}

fn redact(text: &str) -> String {
    redact_url(&redact_ipv4(&redact_ipv6(&redact_domain(text))))
}

fn redact_url(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(pos) = rest.find("http://").or_else(|| rest.find("https://")) {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let end = tail.find(char::is_whitespace).unwrap_or(tail.len());
        out.push_str("[url]");
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

fn redact_ipv4(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let mut j = i;
            let mut parts: Vec<u32> = Vec::new();
            let mut valid = true;
            for idx in 0..4 {
                let start = j;
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                }
                let digits: String = chars[start..j].iter().collect();
                if digits.is_empty() || digits.len() > 3 {
                    valid = false;
                    break;
                }
                match digits.parse::<u32>() {
                    Ok(v) if v <= 255 => parts.push(v),
                    _ => {
                        valid = false;
                        break;
                    }
                }
                if idx < 3 {
                    if j < chars.len() && chars[j] == '.' {
                        j += 1;
                    } else {
                        valid = false;
                        break;
                    }
                }
            }
            let followed_by_word =
                j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '.');
            if valid && parts.len() == 4 && !followed_by_word {
                out.push_str("[ip]");
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn redact_ipv6(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_hexdigit() {
            let mut j = i;
            let mut groups = 0usize;
            loop {
                let start = j;
                while j < chars.len() && chars[j].is_ascii_hexdigit() {
                    j += 1;
                }
                let len = j - start;
                if len == 0 || len > 4 {
                    break;
                }
                groups += 1;
                if j < chars.len() && chars[j] == ':' {
                    j += 1;
                } else {
                    break;
                }
            }
            // как в Worker: минимум 3 группы (`(?:hex{1,4}:){2,7}hex{1,4}`)
            let boundary =
                j == chars.len() || !(chars[j].is_ascii_alphanumeric() || chars[j] == ':');
            if groups >= 3 && boundary {
                out.push_str("[ip]");
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn redact_domain(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_alphanumeric() || chars[i] == '-' {
            let start = i;
            let mut j = i;
            let mut labels: Vec<(usize, usize)> = Vec::new();
            loop {
                let lstart = j;
                while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '-') {
                    j += 1;
                }
                if j == lstart {
                    break;
                }
                labels.push((lstart, j));
                if j < chars.len() && chars[j] == '.' {
                    j += 1;
                } else {
                    break;
                }
            }
            let (lstart, lend) = labels
                .last()
                .copied()
                .unwrap_or((start, end_guard(&chars, j)));
            let tld_ok =
                lend - lstart >= 2 && chars[lstart..lend].iter().all(|c| c.is_ascii_alphabetic());
            let boundary =
                j == chars.len() || !(chars[j].is_ascii_alphanumeric() || chars[j] == '-');
            if labels.len() >= 2 && tld_ok && boundary {
                out.push_str("[domain]");
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn end_guard(chars: &[char], pos: usize) -> usize {
    chars.len().min(pos)
}

// Реальный транспорт: POST JSON на endpoint через hyper + tokio-rustls.
async fn real_post(endpoint: String, payload: BugReportPayload) -> SendOutcome {
    let uri = match endpoint.parse::<Uri>() {
        Ok(u) => u,
        Err(_) => return SendOutcome::Network("invalid endpoint url".into()),
    };
    let scheme = uri.scheme_str().unwrap_or("http");
    let host = match uri.host() {
        Some(h) => h.to_string(),
        None => return SendOutcome::Network("endpoint without host".into()),
    };
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let path = uri.path_and_query().map_or("/", |p| p.as_str()).to_string();
    let authority = uri.authority().map_or("", |a| a.as_str()).to_string();

    let body = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(_) => return SendOutcome::Network("cannot serialize payload".into()),
    };

    let stream = match tokio::time::timeout(
        Duration::from_secs(CONNECT_TIMEOUT_SEC),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return SendOutcome::Network(format!("connect error: {e}")),
        Err(_) => return SendOutcome::Network("connect timeout".into()),
    };

    if scheme == "https" {
        let roots = match nfqws2_tls_roots::load() {
            Ok(r) => r,
            Err(e) => return SendOutcome::Network(format!("tls roots error: {e}")),
        };
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let name = match ServerName::try_from(host.clone()) {
            Ok(n) => n,
            Err(_) => return SendOutcome::Network("invalid tls host name".into()),
        };
        let tls =
            match tokio::time::timeout(Duration::from_secs(8), connector.connect(name, stream))
                .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return SendOutcome::Network(format!("tls error: {e}")),
                Err(_) => return SendOutcome::Network("tls timeout".into()),
            };
        return post_over(TokioIo::new(tls), &path, &authority, &body).await;
    }
    post_over(TokioIo::new(stream), &path, &authority, &body).await
}

async fn post_over<IO>(io: IO, path: &str, authority: &str, body: &[u8]) -> SendOutcome
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
        .handshake(io)
        .await
    {
        Ok((sender, conn)) => (sender, conn),
        Err(e) => return SendOutcome::Network(format!("http handshake error: {e}")),
    };
    tokio::task::spawn(async move {
        let _ = conn.await;
    });

    let req = match Request::builder()
        .method("POST")
        .uri(path)
        .header(header::HOST, authority)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, "nfqws2-strategy/bug-report")
        .body(Full::new(Bytes::copy_from_slice(body)))
    {
        Ok(r) => r,
        Err(e) => return SendOutcome::Network(format!("request build error: {e}")),
    };

    let response = match tokio::time::timeout(
        Duration::from_secs(REQUEST_TIMEOUT_SEC),
        sender.send_request(req),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return SendOutcome::Network(format!("request error: {e}")),
        Err(_) => return SendOutcome::Network("request timeout".into()),
    };

    let status = response.status();
    let collected = match http_body_util::BodyExt::collect(response.into_body()).await {
        Ok(c) => c,
        Err(e) => return SendOutcome::Network(format!("read response error: {e}")),
    };
    let body_bytes = collected.to_bytes();

    if status.is_success() {
        SendOutcome::Ok
    } else {
        let text = String::from_utf8_lossy(&body_bytes).trim().to_string();
        SendOutcome::HttpError(status.as_u16(), text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn endpoint_validation() {
        assert!(validate_endpoint("https://collector.example.test/bug").is_ok());
        assert!(validate_endpoint("http://127.0.0.1:9000/").is_ok());
        assert!(validate_endpoint("").is_err());
        assert!(validate_endpoint("ftp://x").is_err());
        assert!(validate_endpoint("https://user:pass@x/").is_err());
        assert!(validate_endpoint("https://x#frag").is_err());
        assert!(validate_endpoint("https://x\\y").is_err());
        assert!(validate_endpoint("httpx://x").is_err());
    }

    #[test]
    fn secret_detection() {
        let pem = format!("{}{}", "-----BEGIN ", "PRIVATE KEY-----");
        let json_key = format!("\"{}Word\":\"x\"", "pass").replace("Word", "word");
        let gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuv");
        let sk = format!("{}{}", "sk-", "abcdefghijklmnopqrstuv");
        assert!(contains_secret(&pem));
        assert!(contains_secret(&json_key));
        assert!(contains_secret(&gh));
        assert!(contains_secret(&sk));
        assert!(contains_secret("Bearer abcdefgh"));
        assert!(!contains_secret("hello world"));
        assert!(!contains_secret("subsystem: awg"));
    }

    #[test]
    fn redaction_handles_unicode_and_worker_like_tokens() {
        assert_eq!(
            redact("ошибка на 192.168.1.1 и example.test"),
            "ошибка на [ip] и [domain]"
        );
        let gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz");
        assert!(contains_secret(&gh));
        assert!(!contains_secret("task-management and risk-assessment"));
        assert!(!contains_secret("a:b shorter"));
    }

    #[tokio::test]
    async fn preview_redacts_without_sending_and_send_requires_consent() {
        let (state, _dir) = make_state();
        let app = crate::http::router(state);
        let body = json!({
            "subsystem": "awg", "signature": "fail at https://example.test/x",
            "version": "1.0", "platform": "linux", "severity": "major", "consent": false,
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/preview")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let got: Value =
            serde_json::from_slice(&to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
        assert_eq!(got["signature"], "fail at [url]");
        assert_eq!(got["consent"], false);
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/send")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn redaction() {
        assert_eq!(
            redact("see https://example.test/path and peer 192.168.1.1"),
            "see [url] and peer [ip]"
        );
        assert_eq!(
            redact("my router is my.keenetic.net"),
            "my router is [domain]"
        );
        assert_eq!(
            redact("v6 2001:db8:1:2:3:4:5:6 and 1.2.3.4"),
            "v6 [ip] and [ip]"
        );
        assert_eq!(redact("comment example.test here"), "comment [domain] here");
        // subsystem тоже редуцируется (дыра 2.4)
        assert_eq!(
            redact("awg at my.router.test peer 10.0.0.5"),
            "awg at [domain] peer [ip]"
        );
        // secrets not in redact scope — handled by contains_secret separately
    }

    #[tokio::test]
    async fn secret_in_any_field_rejected() {
        let pem = format!("{}{}", "-----BEGIN ", "PRIVATE KEY-----");
        let gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz");
        let base = json!({
            "subsystem": "awg", "signature": "sig", "version": "1.0", "platform": "linux",
            "severity": "major", "consent": true,
        });
        for (field, secret) in [
            ("subsystem", pem.clone()),
            ("signature", gh.clone()),
            ("version", pem.clone()),
            ("platform", gh.clone()),
            ("comment", format!("Bearer {gh}")),
        ] {
            let (state, _dir) = make_state();
            let app = crate::http::router(state.clone());
            let mut body = base.clone();
            body[field] = json!(secret);
            if field == "comment" {
                body["consent"] = json!(true);
            }
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/system/bug-report/send")
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::BAD_REQUEST,
                "поле {field} должен отклонять секрет"
            );
        }
        // preview тоже отклоняет секрет
        let (state, _dir) = make_state();
        let app = crate::http::router(state.clone());
        let mut body = base.clone();
        body["subsystem"] = json!(pem);
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/preview")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn send_redacts_subsystem_and_all_fields() {
        let (state, _dir) = make_state();
        let captured: Arc<Mutex<Option<BugReportPayload>>> = Arc::new(Mutex::new(None));
        let cap2 = captured.clone();
        state
            .bug_report
            .set_transport(Arc::new(move |_endpoint, payload| {
                let c = cap2.clone();
                let payload = payload.clone();
                Box::pin(async move {
                    *c.lock().unwrap_or_else(|e| e.into_inner()) = Some(payload);
                    SendOutcome::Network("down".into())
                })
            }));
        let app = crate::http::router(state.clone());
        let cfg = json!({"endpoint": "https://collector.example.test/bug"});
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/config")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&cfg).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = json!({
            "subsystem": "awg at my.router.test peer 10.0.0.5",
            "signature": "fail at https://example.test/x",
            "version": "1.0 on hidden-host.example",
            "platform": "linux 192.168.1.1",
            "severity": "major",
            "comment": "see https://example.test/x",
            "consent": true,
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/send")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let cap = captured.lock().unwrap_or_else(|e| e.into_inner());
        let p = cap.as_ref().unwrap();
        assert_eq!(p.subsystem, "awg at [domain] peer [ip]");
        assert_eq!(p.signature, "fail at [url]");
        assert_eq!(p.version, "1.0 on [domain]");
        assert_eq!(p.platform, "linux [ip]");
        assert_eq!(p.comment.as_deref(), Some("see [url]"));
    }

    fn make_state() -> (Shared, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let state = crate::http::AppState::open(
            nfqws2_config::Config {
                data_dir: dir.path().join("db").display().to_string(),
                ..Default::default()
            },
            dir.path(),
            true,
        )
        .unwrap();
        (state, dir)
    }

    #[tokio::test]
    async fn send_rejects_without_consent() {
        let (state, _dir) = make_state();
        let app = crate::http::router(state.clone());
        let body = json!({
            "subsystem": "awg", "signature": "sig", "version": "1.0", "platform": "linux",
            "severity": "major", "consent": false,
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/send")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn send_rejects_extra_field() {
        let (state, _dir) = make_state();
        let app = crate::http::router(state.clone());
        let body = json!({
            "subsystem": "awg", "signature": "sig", "version": "1.0", "platform": "linux",
            "severity": "major", "consent": true, "extra": "nope",
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/send")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn send_queues_on_network_error_and_flush_resends() {
        let (state, _dir) = make_state();
        state
            .bug_report
            .set_transport(Arc::new(|_endpoint, _payload| {
                Box::pin(async { SendOutcome::Network("down".into()) })
            }));
        let app = crate::http::router(state.clone());
        let cfg = json!({"endpoint": "https://collector.example.test/bug"});
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/config")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&cfg).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let _ = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        assert_eq!(status, StatusCode::OK);
        let body = json!({
            "subsystem": "awg", "signature": "sig", "version": "1.0", "platform": "linux",
            "severity": "major", "consent": true,
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/send")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let got: Value =
            serde_json::from_slice(&to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
        assert_eq!(got["queued"], true);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/flush")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let got: Value =
            serde_json::from_slice(&to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
        assert_eq!(got["sent"], 0);
        assert_eq!(got["left"], 1);

        let calls = Arc::new(Mutex::new(0usize));
        let calls2 = calls.clone();
        state
            .bug_report
            .set_transport(Arc::new(move |_endpoint, _payload| {
                let c = calls2.clone();
                Box::pin(async move {
                    *c.lock().unwrap_or_else(|e| e.into_inner()) += 1;
                    SendOutcome::Ok
                })
            }));
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/flush")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let got: Value =
            serde_json::from_slice(&to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
        assert_eq!(got["sent"], 1);
        assert_eq!(got["left"], 0);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/flush")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let got: Value =
            serde_json::from_slice(&to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
        assert_eq!(got["sent"], 0);
        assert_eq!(got["left"], 0);
    }

    #[tokio::test]
    async fn queue_limit_20_fifo() {
        let (state, _dir) = make_state();
        state.bug_report.set_transport(Arc::new(|_e, _p| {
            Box::pin(async { SendOutcome::Network("down".into()) })
        }));
        let app = crate::http::router(state.clone());
        let cfg = json!({"endpoint": "https://collector.example.test/bug"});
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/config")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&cfg).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut body = json!({
            "subsystem": "awg", "signature": "sig", "version": "1.0", "platform": "linux",
            "severity": "major", "consent": true,
        });
        for i in 0..25 {
            if let Some(sig) = body.get_mut("signature") {
                *sig = json!(format!("sig-{i}"));
            }
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/system/bug-report/send")
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }
        let view: Value = serde_json::from_slice(
            &to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .method("GET")
                            .uri("/api/system/bug-report")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                1 << 20,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let queue = view["queue"].as_array().unwrap();
        assert_eq!(queue.len(), MAX_QUEUE);
        assert_eq!(queue[0]["signature"], "sig-5");
        assert_eq!(queue[MAX_QUEUE - 1]["signature"], "sig-24");
    }

    #[tokio::test]
    async fn send_http_error_not_queued() {
        let (state, _dir) = make_state();
        state.bug_report.set_transport(Arc::new(|_e, _p| {
            Box::pin(async { SendOutcome::HttpError(400, "bad payload".into()) })
        }));
        let app = crate::http::router(state.clone());
        let cfg = json!({"endpoint": "https://collector.example.test/bug"});
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/config")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&cfg).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = json!({
            "subsystem": "awg", "signature": "sig", "version": "1.0", "platform": "linux",
            "severity": "major", "consent": true,
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/send")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let view: Value = serde_json::from_slice(
            &to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .method("GET")
                            .uri("/api/system/bug-report")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                1 << 20,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(view["queue"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn send_redacts_payload_before_queue() {
        let (state, _dir) = make_state();
        let captured: Arc<Mutex<Option<BugReportPayload>>> = Arc::new(Mutex::new(None));
        let cap2 = captured.clone();
        state
            .bug_report
            .set_transport(Arc::new(move |_endpoint, payload| {
                let c = cap2.clone();
                let payload = payload.clone();
                Box::pin(async move {
                    *c.lock().unwrap_or_else(|e| e.into_inner()) = Some(payload);
                    SendOutcome::Network("down".into())
                })
            }));
        let app = crate::http::router(state.clone());
        let cfg = json!({"endpoint": "https://collector.example.test/bug"});
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/config")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&cfg).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = json!({
            "subsystem": "awg",
            "signature": "fail at https://my.router.test and peer 192.168.1.1",
            "version": "1.0",
            "platform": "my.keenetic.net",
            "severity": "major",
            "comment": "see https://example.test/x",
            "consent": true,
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/send")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let cap = captured.lock().unwrap_or_else(|e| e.into_inner());
        let p = cap.as_ref().unwrap();
        assert_eq!(p.signature, "fail at [url] and peer [ip]");
        assert_eq!(p.platform, "[domain]");
        assert_eq!(p.comment.as_deref(), Some("see [url]"));
    }

    #[tokio::test]
    async fn view_shows_endpoint_and_queue() {
        let (state, _dir) = make_state();
        let app = crate::http::router(state.clone());
        let cfg = json!({"endpoint": "https://collector.example.test/bug"});
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/bug-report/config")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&cfg).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let view: Value = serde_json::from_slice(
            &to_bytes(
                app.oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/api/system/bug-report")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
                1 << 20,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(view["endpoint"], "https://collector.example.test/bug");
        assert_eq!(view["version"], constants::VERSION);
        assert!(view["platform"].is_string());
    }
}
