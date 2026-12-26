//! mihomo subscription: provider URL + update schedule, response saved to a
//! private directory `<data>/mihomo/subscriptions/` (mode 0700, files 0600).
//! Secret-bearing URLs are masked before they reach logs, traces, or the UI.

use crate::secrets::mask_url;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read, Seek, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

pub const SUBSCRIPTIONS_DIR: &str = "subscriptions";
pub const SUBSCRIPTIONS_FILE: &str = "subscriptions.json";

/// Default update interval: 24 hours.
pub const DEFAULT_INTERVAL_HOURS: i64 = 24;

/// One subscription: provider URL + update schedule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Subscription {
    pub id: String,
    pub url: String,
    pub interval_hours: i64,
    pub enabled: bool,
    pub last_fetched_at: i64,
    pub last_error: String,
    pub last_len: u64,
}

impl Subscription {
    /// URL safe to display in logs, traces, or the UI (scheme + host only).
    pub fn masked_url(&self) -> String {
        mask_url(&self.url)
    }

    /// Due for an update at `now` (unix seconds).
    pub fn due(&self, now: i64) -> bool {
        if !self.enabled {
            return false;
        }
        if self.last_fetched_at == 0 {
            return true;
        }
        let elapsed = now.saturating_sub(self.last_fetched_at);
        elapsed >= self.interval_hours.saturating_mul(3600)
    }
}

/// All subscriptions for one panel data dir.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Subscriptions {
    pub items: Vec<Subscription>,
}

impl Subscriptions {
    pub fn dir(data_dir: &Path) -> PathBuf {
        data_dir.join("mihomo").join(SUBSCRIPTIONS_DIR)
    }
    pub fn config_path(data_dir: &Path) -> PathBuf {
        data_dir.join("mihomo").join(SUBSCRIPTIONS_FILE)
    }

    /// Load subscriptions from `mihomo/subscriptions.json`.
    pub fn load(data_dir: &Path) -> io::Result<Subscriptions> {
        let path = Subscriptions::config_path(data_dir);
        match fs::read_to_string(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Subscriptions::default()),
            Err(e) => Err(e),
            Ok(raw) => serde_json::from_str(&raw).map_err(io::Error::other),
        }
    }

    /// Persist the list of subscriptions (URLs + schedule) to `mihomo/subscriptions.json` (0600).
    pub fn save(&self, data_dir: &Path) -> io::Result<PathBuf> {
        let dir = Subscriptions::dir(data_dir);
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, PermissionsExt::from_mode(0o700))?;
        let path = Subscriptions::config_path(data_dir);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        serde_json::to_writer_pretty(&mut file, self)?;
        file.flush()?;
        fs::set_permissions(&path, PermissionsExt::from_mode(0o600))?;
        Ok(path)
    }
}

/// Save the fetched response to `<data>/mihomo/subscriptions/<id>.response` (0600).
pub fn save_response(data_dir: &Path, id: &str, content: &[u8]) -> io::Result<PathBuf> {
    let dir = Subscriptions::dir(data_dir);
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, PermissionsExt::from_mode(0o700))?;
    let path = dir.join(format!("{id}.response"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(content)?;
    file.flush()?;
    fs::set_permissions(&path, PermissionsExt::from_mode(0o600))?;
    Ok(path)
}

/// A network fetch injected by the caller; tests provide a mock.
pub type FetchFn = Box<dyn FnMut(&str) -> io::Result<Vec<u8>>>;

/// Fetch due subscriptions, saving each response privately and updating
/// `last_fetched_at` / `last_len` / `last_error`. Secrets in URLs are masked
/// before being stored in `last_error`.
pub fn fetch_all(
    data_dir: &Path,
    items: &[Subscription],
    now: i64,
    mut fetch: impl FnMut(&str) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<Subscription>> {
    let mut updated = Vec::with_capacity(items.len());
    for sub in items {
        let mut sub = sub.clone();
        if !sub.due(now) {
            updated.push(sub);
            continue;
        }
        match fetch(&sub.url) {
            Ok(content) => {
                let len = content.len() as u64;
                let _ = save_response(data_dir, &sub.id, &content)?;
                sub.last_len = len;
                sub.last_fetched_at = now;
                sub.last_error = String::new();
            }
            Err(e) => {
                sub.last_error = mask_url(&e.to_string());
            }
        }
        updated.push(sub);
    }
    Ok(updated)
}

/// Current unix seconds.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Max size of a fetched subscription response.
const MAX_FILE: u64 = 64 * 1024 * 1024;

/// Fetch a subscription response via curl, mirroring geo auto-update.
pub fn fetch_response(url: &str) -> io::Result<Vec<u8>> {
    let mut file = tempfile::NamedTempFile::new()?;
    let mut child = Command::new("curl")
        .args([
            "--disable",
            "--silent",
            "--fail",
            "--globoff",
            "--location",
            "--max-redirs",
            "8",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
            "--max-time",
            "300",
            "--user-agent",
            "nfqws2-strategy/mihomo-subscription",
            "--",
            url.trim(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("curl для загрузки подписки недоступен: {e}"),
            )
        })?;
    let src = child.stdout.take().expect("piped stdout");
    let copied = io::copy(&mut src.take(MAX_FILE + 1), file.as_file_mut());
    if !matches!(&copied, Ok(len) if *len <= MAX_FILE) {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let size = copied?;
    if size > MAX_FILE {
        return Err(io::Error::other("subscription file exceeds 64 MiB"));
    }
    if !status.success() {
        return Err(io::Error::other(format!(
            "curl завершился с кодом {}",
            status
        )));
    }
    file.as_file_mut().seek(io::SeekFrom::Start(0))?;
    let mut content = Vec::new();
    file.read_to_end(&mut content)?;
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample(id: &str, url: &str) -> Subscription {
        Subscription {
            id: id.to_string(),
            url: url.to_string(),
            interval_hours: 24,
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn masked_url_hides_token() {
        let sub = sample(
            "s1",
            "https://sub.example.com/api/v1/subscribe?token=SECRET",
        );
        assert_eq!(sub.masked_url(), "https://sub.example.com/***");
        assert!(!sub.masked_url().contains("SECRET"));
        assert!(!sub.masked_url().contains("/api/v1/subscribe"));
    }

    #[test]
    fn masked_url_hides_userinfo() {
        let sub = sample("s2", "http://user:pw@proxy.example.com:8080/sub/TOKEN");
        assert_eq!(sub.masked_url(), "http://proxy.example.com:8080/***");
        assert!(!sub.masked_url().contains("user:pw"));
        assert!(!sub.masked_url().contains("TOKEN"));
    }

    #[test]
    fn due_never_for_disabled() {
        let mut sub = sample("s", "https://example.com/sub");
        sub.enabled = false;
        assert!(!sub.due(now()));
    }

    #[test]
    fn due_first_fetch_and_after_interval() {
        let mut sub = sample("s", "https://example.com/sub");
        sub.last_fetched_at = 0;
        assert!(sub.due(1_000_000));
        sub.last_fetched_at = 999_000;
        assert!(!sub.due(1_000_000)); // less than 24h
        sub.last_fetched_at = 0;
        assert!(sub.due(1_000_000 + 24 * 3600 + 1));
    }

    #[test]
    fn save_response_is_private_and_in_subscriptions_dir() {
        let dir = tempdir().unwrap();
        let data = dir.path();
        let path = save_response(data, "sub-1", b"proxy-list-content").unwrap();
        assert_eq!(
            path,
            data.join("mihomo")
                .join("subscriptions")
                .join("sub-1.response")
        );
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{path:?}");
        let dir_mode = fs::metadata(data.join("mihomo").join("subscriptions"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(fs::read_to_string(&path).unwrap(), "proxy-list-content");
    }

    #[test]
    fn fetch_all_saves_response_and_records_len() {
        let dir = tempdir().unwrap();
        let data = dir.path();
        let sub = sample("sub-1", "https://sub.example.com/list?token=SECRET");
        let fetched = fetch_all(data, &[sub], 1_000_000, |url| {
            assert_eq!(url, "https://sub.example.com/list?token=SECRET");
            Ok(b"nodes:\n- 1.2.3.4:443\n".to_vec())
        })
        .unwrap();
        let updated = &fetched[0];
        assert_eq!(updated.last_fetched_at, 1_000_000);
        assert_eq!(updated.last_len, 21);
        assert!(updated.last_error.is_empty());
        let saved = fs::read_to_string(
            data.join("mihomo")
                .join("subscriptions")
                .join("sub-1.response"),
        )
        .unwrap();
        assert_eq!(saved, "nodes:\n- 1.2.3.4:443\n");
    }

    #[test]
    fn fetch_all_masks_secret_in_error_and_does_not_save_response() {
        let dir = tempdir().unwrap();
        let data = dir.path();
        let sub = sample("sub-1", "https://sub.example.com/list?token=SECRET");
        let fetched = fetch_all(data, &[sub], 1_000_000, |_url| {
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "https://sub.example.com/list?token=SECRET connection refused",
            ))
        })
        .unwrap();
        let updated = &fetched[0];
        assert!(!updated.last_error.contains("SECRET"));
        assert!(!updated.last_error.contains("sub.example.com/list"));
        assert!(updated.last_error.contains("***"));
        assert_eq!(updated.last_fetched_at, 0);
        assert!(!data
            .join("mihomo")
            .join("subscriptions")
            .join("sub-1.response")
            .exists());
    }

    #[test]
    fn fetch_all_respects_interval_and_skips_recent() {
        let dir = tempdir().unwrap();
        let data = dir.path();
        let mut sub = sample("sub-1", "https://sub.example.com/list");
        sub.last_fetched_at = 999_000;
        let mut calls = 0;
        let fetched = fetch_all(data, &[sub], 1_000_000, |_url| {
            calls += 1;
            Ok(b"x".to_vec())
        })
        .unwrap();
        assert_eq!(calls, 0);
        assert_eq!(fetched[0].last_fetched_at, 999_000);
    }

    #[test]
    fn save_config_roundtrip_is_private() {
        let dir = tempdir().unwrap();
        let data = dir.path();
        let subs = Subscriptions {
            items: vec![sample("s1", "https://sub.example.com/list?token=SECRET")],
        };
        let path = subs.save(data).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let loaded = Subscriptions::load(data).unwrap();
        assert_eq!(loaded, subs);
        // config file itself does not get re-masked on read (it's owner-only), but masked_url hides secrets.
        assert_eq!(loaded.items[0].masked_url(), "https://sub.example.com/***");
    }
}
