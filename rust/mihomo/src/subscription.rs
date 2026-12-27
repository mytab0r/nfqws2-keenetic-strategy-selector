//! mihomo subscriptions: download a provider URL into
//! `<data>/mihomo/subscriptions/` (mode `0600`), schedule updates, and mask
//! secrets in URLs and logs. The network fetch is injected so tests can mock
//! it; only the provider URL, schedule and chosen node are stored — never
//! secrets, never in git or `awg.json`.

use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// A subscription: only the provider URL, schedule and chosen node are stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscription {
    pub name: String,
    pub url: String,
    /// Update interval in seconds (`0` = manual only).
    pub interval_secs: u64,
    pub selected_node: Option<String>,
    pub updated_at: Option<u64>,
}

/// Subscription responses live here: `<data>/mihomo/subscriptions/<name>`.
const SUBSCRIPTIONS_DIR: &str = "subscriptions";

/// Result of a successful update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateOutcome {
    pub path: PathBuf,
    pub bytes: usize,
}

/// Failure of `update_subscription`. Messages are already redacted — no URL
/// tokens or secrets leak into the error text.
#[derive(Debug)]
pub enum UpdateError {
    Io(io::Error),
    Download(String),
}

impl std::fmt::Display for UpdateError {
    fn fmt(self: &UpdateError, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Download(msg) => write!(f, "subscription download failed: {msg}"),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<io::Error> for UpdateError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Download `url` via `fetch` and write the body to
/// `<data>/mihomo/subscriptions/<name>` with mode `0600`.
///
/// `fetch` receives the URL (which may contain a token) and must return the
/// response body. In tests it is mocked; in production the panel supplies a
/// real HTTP fetch.
pub fn update_subscription<F>(
    data_dir: &Path,
    sub: &Subscription,
    fetch: F,
) -> Result<UpdateOutcome, UpdateError>
where
    F: Fn(&str) -> io::Result<String>,
{
    let dir = data_dir.join("mihomo").join(SUBSCRIPTIONS_DIR);
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, PermissionsExt::from_mode(0o700))?;

    let body = fetch(&sub.url).map_err(|e| UpdateError::Download(e.to_string()))?;

    let path = dir.join(&sub.name);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(body.as_bytes())?;
    fs::set_permissions(&path, PermissionsExt::from_mode(0o600))?;

    Ok(UpdateOutcome {
        path,
        bytes: body.len(),
    })
}

/// Whether `sub` is due for an update at `now` (unix seconds).
/// Never-updated subscriptions are due; `interval_secs == 0` means manual only.
pub fn should_update(sub: &Subscription, now: u64) -> bool {
    let Some(updated) = sub.updated_at else {
        return true;
    };
    sub.interval_secs > 0 && now.saturating_sub(updated) >= sub.interval_secs
}

/// Mask a URL for logging: keep scheme + host, replace path/query with `***`.
/// Userinfo is dropped so credentials never appear in logs.
pub fn mask_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "***".to_string();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host = authority.rsplit('@').next().unwrap_or(authority);
    format!("{scheme}://{host}/***")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_sub(name: &str, url: &str, interval_secs: u64) -> Subscription {
        Subscription {
            name: name.to_string(),
            url: url.to_string(),
            interval_secs,
            selected_node: None,
            updated_at: None,
        }
    }

    #[test]
    fn valid_response_writes_private_file_and_records_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let sub = tmp_sub("nodes", "https://sub.example.com/api?token=SECRET", 3600);

        let outcome = update_subscription(data_dir, &sub, |url| {
            assert_eq!(url, "https://sub.example.com/api?token=SECRET");
            Ok("proxy-nodes:\n  - name: a\n".to_string())
        })
        .expect("valid response should be written");

        let path = data_dir.join("mihomo/subscriptions/nodes");
        assert_eq!(outcome.path, path);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "proxy-nodes:\n  - name: a\n"
        );
        assert_eq!(outcome.bytes, 25);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(data_dir.join("mihomo/subscriptions"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn fetch_error_is_redacted_and_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let sub = tmp_sub(
            "nodes",
            "https://user:pass@secret.example.com/sub?token=TOKEN",
            0,
        );

        let err = update_subscription(data_dir, &sub, |_url| {
            Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
        })
        .expect_err("fetch error must surface");

        assert!(matches!(err, UpdateError::Download(_)));
        let msg = err.to_string();
        assert!(!msg.contains("pass"), "{msg}");
        assert!(!msg.contains("TOKEN"), "{msg}");
        assert!(!msg.contains("secret.example.com"), "{msg}");
        assert!(!data_dir.join("mihomo/subscriptions/nodes").exists());
    }

    #[test]
    fn should_update_never_updated_is_due_manual_is_not() {
        let never = tmp_sub("n", "https://example.com/sub", 3600);
        assert!(should_update(&never, 1_700_000_000));

        let manual = Subscription {
            name: "n".into(),
            url: "https://example.com/sub".into(),
            interval_secs: 0,
            selected_node: None,
            updated_at: Some(1_700_000_000),
        };
        assert!(!should_update(&manual, 1_700_010_000));

        let due = Subscription {
            name: "n".into(),
            url: "https://example.com/sub".into(),
            interval_secs: 3600,
            selected_node: None,
            updated_at: Some(1_700_000_000),
        };
        assert!(!should_update(&due, 1_700_001_000));
        assert!(should_update(&due, 1_700_003_600));
    }

    #[test]
    fn mask_url_hides_token_path_and_userinfo() {
        assert_eq!(
            mask_url("https://user:pass@sub.example.com/api/v1/sub?token=SECRET"),
            "https://sub.example.com/***"
        );
        assert_eq!(
            mask_url("https://sub.example.com/sub"),
            "https://sub.example.com/***"
        );
        assert_eq!(mask_url("not-a-url"), "***");
        assert_eq!(
            mask_url("http://127.0.0.1:9090/configs"),
            "http://127.0.0.1:9090/***"
        );
    }
}
