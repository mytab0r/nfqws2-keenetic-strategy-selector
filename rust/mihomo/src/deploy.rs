//! Validation, atomic replacement and control-API reload of mihomo config.

use crate::{config, ControlClient, MihomoState};
use std::{
    fs, io,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

/// Result of a successful apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOutcome {
    pub path: PathBuf,
    pub prev: Option<PathBuf>,
}

/// Failure of `apply_config`. Validation/reload messages are already redacted.
#[derive(Debug)]
pub enum ApplyError {
    Io(io::Error),
    Validation(String),
    Reload(String),
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Validation(msg) => write!(f, "mihomo config validation failed: {msg}"),
            Self::Reload(msg) => write!(f, "mihomo reload failed, rolled back: {msg}"),
        }
    }
}

impl std::error::Error for ApplyError {}

impl From<io::Error> for ApplyError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub fn apply_config(
    binary: &Path,
    data_dir: &Path,
    controller: &str,
    state: &MihomoState,
) -> Result<ApplyOutcome, ApplyError> {
    let dir = data_dir.join("mihomo");
    config::ensure_dir(&dir)?;
    let path = dir.join("config.yaml");
    let prev = dir.join("config.yaml.prev");
    let tmp = dir.join("config.yaml.tmp");
    // Пишем tmp напрямую (без config::write_private, иначе получится .tmp.tmp),
    // права 0600 — как у целевого файла.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(crate::generate_yaml(state).as_bytes())?;
    drop(file);
    fs::set_permissions(&tmp, PermissionsExt::from_mode(0o600))?;

    let output = match Command::new(binary).arg("-t").arg("-f").arg(&tmp).output() {
        Ok(output) => output,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
    };
    if !output.status.success() {
        let _ = fs::remove_file(&tmp);
        let raw = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        return Err(ApplyError::Validation(tail(&redact_secrets(&raw))));
    }

    let client = match ControlClient::new(controller) {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(ApplyError::Io(e));
        }
    };

    let had_old = path.exists();
    if had_old {
        fs::rename(&path, &prev)?;
    }
    if let Err(e) = fs::rename(&tmp, &path) {
        if had_old {
            let _ = fs::rename(&prev, &path);
        }
        let _ = fs::remove_file(&tmp);
        return Err(ApplyError::Io(e));
    }

    if let Err(e) = client.reload(&path) {
        let _ = fs::remove_file(&path);
        if had_old {
            let _ = fs::rename(&prev, &path);
            // best-effort: bring the running mihomo back to the previous config
            let _ = client.reload(&path);
        }
        return Err(ApplyError::Reload(tail(&redact_secrets(&e.to_string()))));
    }

    Ok(ApplyOutcome {
        path,
        prev: had_old.then_some(prev),
    })
}

/// Write `<data>/mihomo/config.yaml` atomically: validate via `mihomo -t -f`
/// on a `.tmp` file (mode 0600), then `rename` over the target. Secrets in
/// mihomo's stderr are redacted before reaching the error. No control API,
/// no reload — pure document replacement.
pub fn write_config_atomic(
    binary: &Path,
    data_dir: &Path,
    state: &MihomoState,
) -> Result<PathBuf, ApplyError> {
    let dir = data_dir.join("mihomo");
    config::ensure_dir(&dir)?;
    let path = dir.join("config.yaml");
    let tmp = dir.join("config.yaml.tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(crate::generate_yaml(state).as_bytes())?;
    drop(file);
    fs::set_permissions(&tmp, PermissionsExt::from_mode(0o600))?;

    let output = match Command::new(binary).arg("-t").arg("-f").arg(&tmp).output() {
        Ok(output) => output,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
    };
    if !output.status.success() {
        let _ = fs::remove_file(&tmp);
        let raw = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        return Err(ApplyError::Validation(tail(&redact_secrets(&raw))));
    }

    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(ApplyError::Io(e));
    }

    Ok(path)
}

/// Mask values of secret-ish keys line by line (mihomo may echo config in stderr).
pub(crate) fn redact_secrets(text: &str) -> String {
    const KEYS: [&str; 6] = [
        "password",
        "secret",
        "uuid",
        "token",
        "private-key",
        "authorization",
    ];
    text.lines()
        .map(|line| {
            let lower = line.to_ascii_lowercase();
            if !KEYS.iter().any(|k| lower.contains(k)) {
                return line.to_string();
            }
            match line.split_once(':') {
                Some((key, _)) => format!("{key}: ***"),
                None => "***".to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Keep the tail of an error message (log-style, bounded).
fn tail(text: &str) -> String {
    let trimmed = text.trim();
    let start = trimmed.len().saturating_sub(1000);
    let start = (0..=start)
        .rev()
        .find(|i| trimmed.is_char_boundary(*i))
        .unwrap_or(0);
    trimmed[start..].trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        os::unix::fs::PermissionsExt,
        thread,
        time::Duration,
    };
    use tempfile::tempdir;

    fn sample(name: &str) -> MihomoState {
        MihomoState {
            proxies: vec![json!({
                "name": name, "type": "ss", "server": "1.2.3.4", "port": 443,
                "password": "pw123"
            })],
            proxy_groups: vec![],
            rules: vec!["MATCH,DIRECT".into()],
            dns: json!({}),
            tun: json!({"enable": false}),
        }
    }

    fn fake_mihomo(dir: &Path) -> PathBuf {
        let path = dir.join("mihomo");
        fs::write(
            &path,
            "#!/bin/sh\n\
             case \"$1\" in\n\
             -v) echo 'Mihomo Meta v1.19.0'; exit 0;;\n\
             -t)\n\
               if grep -q VALIDATE_FAIL \"$3\"; then\n\
                 cat \"$3\" >&2\n\
                 echo 'parse error at line 1' >&2\n\
                 exit 1\n\
               fi\n\
               exit 0;;\n\
             esac\n\
             exit 2\n",
        )
        .unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }

    fn mock_controller(
        responses: Vec<(u16, &'static str)>,
    ) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut requests = Vec::new();
            for (code, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                let mut content_len = 0usize;
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if content_len == 0 {
                        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&data[..pos]).to_lowercase();
                            content_len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length: "))
                                .and_then(|v| v.trim().parse().ok())
                                .unwrap_or(0);
                            if data.len() >= pos + 4 + content_len {
                                break;
                            }
                        }
                    } else if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        if data.len() >= pos + 4 + content_len {
                            break;
                        }
                    }
                }
                requests.push(String::from_utf8_lossy(&data).to_string());
                let resp = format!(
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
            requests
        });
        (format!("127.0.0.1:{}", addr.port()), handle)
    }

    #[test]
    fn apply_validates_replaces_and_keeps_prev() {
        let tmp = tempdir().unwrap();
        let bin = fake_mihomo(tmp.path());
        let data = tmp.path().join("data");
        let (controller, server) = mock_controller(vec![(204, "")]);

        // initial config exists
        let old = sample("old-node");
        let old_path = config::write_config(&data, &old).unwrap();

        let outcome = apply_config(&bin, &data, &controller, &sample("new-node")).expect("apply");
        let path = data.join("mihomo/config.yaml");
        let prev = data.join("mihomo/config.yaml.prev");
        let tmp_path = data.join("mihomo/config.yaml.tmp");
        assert_eq!(outcome.path, path);
        assert_eq!(outcome.prev.as_deref(), Some(prev.as_path()));
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            crate::generate_yaml(&sample("new-node"))
        );
        assert_eq!(
            fs::read_to_string(&prev).unwrap(),
            crate::generate_yaml(&old)
        );
        assert_eq!(
            fs::read_to_string(&old_path).unwrap(),
            crate::generate_yaml(&sample("new-node"))
        );
        assert!(!tmp_path.exists());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let reqs = server.join().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(
            reqs[0].starts_with("PUT /configs?force=true HTTP/1.1"),
            "{}",
            reqs[0]
        );
        assert!(reqs[0].contains(&path.display().to_string()), "{}", reqs[0]);
    }

    #[test]
    fn validation_failure_keeps_old_config_and_removes_tmp() {
        let tmp = tempdir().unwrap();
        let bin = fake_mihomo(tmp.path());
        let data = tmp.path().join("data");
        let old = sample("old-node");
        let path = config::write_config(&data, &old).unwrap();

        let mut bad = sample("new-node");
        bad.rules.push("VALIDATE_FAIL".into());
        let err = apply_config(&bin, &data, "127.0.0.1:1", &bad).expect_err("validation must fail");
        let msg = err.to_string();
        assert!(matches!(err, ApplyError::Validation(_)), "{msg}");
        assert!(msg.contains("parse error at line 1"), "{msg}");
        assert!(!msg.contains("pw123"), "{msg}");
        assert!(msg.contains("***"), "{msg}");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            crate::generate_yaml(&old)
        );
        assert!(!data.join("mihomo/config.yaml.tmp").exists());
        assert!(!data.join("mihomo/config.yaml.prev").exists());
    }

    #[test]
    fn reload_refusal_rolls_back_and_reloads_old_config() {
        let tmp = tempdir().unwrap();
        let bin = fake_mihomo(tmp.path());
        let data = tmp.path().join("data");
        let old = sample("old-node");
        let path = config::write_config(&data, &old).unwrap();
        let (controller, server) =
            mock_controller(vec![(400, r#"{"message":"bad config"}"#), (204, "")]);

        let err = apply_config(&bin, &data, &controller, &sample("new-node"))
            .expect_err("reload refusal must fail");
        let msg = err.to_string();
        assert!(matches!(err, ApplyError::Reload(_)), "{msg}");
        assert!(msg.contains("rolled back"), "{msg}");
        assert!(msg.contains("400"), "{msg}");
        assert!(!msg.contains("pw123"), "{msg}");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            crate::generate_yaml(&old)
        );
        assert!(!data.join("mihomo/config.yaml.prev").exists());
        assert!(!data.join("mihomo/config.yaml.tmp").exists());

        let reqs = server.join().unwrap();
        assert_eq!(reqs.len(), 2, "{reqs:?}");
        assert!(reqs[0].starts_with("PUT /configs?force=true HTTP/1.1"));
        assert!(reqs[1].starts_with("PUT /configs?force=true HTTP/1.1"));
        assert!(reqs[1].contains(&path.display().to_string()));
    }

    #[test]
    fn redacts_secrets_from_error_text() {
        let text = "password: pw123\nuuid: 1234-5678\nnormal error line";
        let redacted = super::redact_secrets(text);
        assert!(!redacted.contains("pw123"), "{redacted}");
        assert!(!redacted.contains("1234-5678"), "{redacted}");
        assert!(redacted.contains("normal error line"), "{redacted}");
    }
}
