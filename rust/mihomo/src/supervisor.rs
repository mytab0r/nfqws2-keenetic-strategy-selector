//! Foreground mihomo supervisor: restart with backoff, file log, receipt.

use crate::{config, deploy, is_process_running};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const INITIAL_BACKOFF_MS: u64 = 1_000;
pub const MAX_BACKOFF_MS: u64 = 60_000;
pub const STABLE_RUN_MS: u64 = 60_000;
pub const DEFAULT_MAX_LOG_BYTES: u64 = 1 << 20;

pub const CONFIG_NAME: &str = "config.yaml";
pub const RECEIPT_NAME: &str = "receipt.json";
pub const LOG_NAME: &str = "mihomo.log";

/// Persistent supervisor state, restored after a reboot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub started_at: u64,
    #[serde(default)]
    pub config_mtime: u64,
    #[serde(default)]
    pub backoff_ms: u64,
    #[serde(default)]
    pub restarts: u32,
}

#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub binary: PathBuf,
    pub config: PathBuf,
    pub receipt_path: PathBuf,
    pub log_path: PathBuf,
    pub max_log_bytes: u64,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub stable_run_ms: u64,
    /// Test/one-shot bound; `None` means supervise forever.
    pub max_restarts: Option<u32>,
}

impl SupervisorConfig {
    pub fn for_data_dir(binary: PathBuf, data_dir: &Path) -> Self {
        let dir = data_dir.join("mihomo");
        Self {
            binary,
            config: dir.join(CONFIG_NAME),
            receipt_path: dir.join(RECEIPT_NAME),
            log_path: dir.join(LOG_NAME),
            max_log_bytes: DEFAULT_MAX_LOG_BYTES,
            initial_backoff_ms: INITIAL_BACKOFF_MS,
            max_backoff_ms: MAX_BACKOFF_MS,
            stable_run_ms: STABLE_RUN_MS,
            max_restarts: None,
        }
    }
}

/// Next restart delay: 1s → 2s → … ≤ 60s; reset after a stable run.
pub fn backoff_after(
    previous_ms: u64,
    ran_ms: u64,
    initial_ms: u64,
    max_ms: u64,
    stable_ms: u64,
) -> u64 {
    if ran_ms >= stable_ms || previous_ms == 0 {
        return initial_ms.min(max_ms);
    }
    previous_ms.max(initial_ms).saturating_mul(2).min(max_ms)
}

pub fn read_receipt(path: &Path) -> Receipt {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn write_receipt(path: &Path, receipt: &Receipt) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        config::ensure_dir(parent)?;
    }
    let tmp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("receipt.json")
    ));
    let body = serde_json::to_vec(receipt).map_err(io::Error::other)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&body)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Mask subscription URLs and secret-looking key/value lines before logging.
pub(crate) fn mask_line(line: &str) -> String {
    deploy::redact_secrets(&mask_urls(line))
}

fn mask_urls(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = find_url_start(rest) {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let end = tail
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | ',' | ';' | '}')
            })
            .unwrap_or(tail.len());
        out.push_str(&mask_url(&tail[..end]));
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

fn find_url_start(s: &str) -> Option<usize> {
    let a = s.find("https://");
    let b = s.find("http://");
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

pub(crate) fn mask_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if auth_end < rest.len() {
        format!("{scheme}://{host}/***")
    } else if authority.contains('@') {
        format!("{scheme}://{host}")
    } else {
        url.to_string()
    }
}

#[derive(Clone)]
pub struct RotatingLog {
    path: PathBuf,
    max_bytes: u64,
    lock: Arc<Mutex<()>>,
}

impl RotatingLog {
    pub fn new(path: PathBuf, max_bytes: u64) -> Self {
        Self {
            path,
            max_bytes,
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn append_line(&self, line: &str) -> io::Result<()> {
        let masked = mask_line(line);
        let data = format!("{masked}\n");
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.path.parent() {
            config::ensure_dir(parent)?;
        }
        if self.max_bytes > 0 {
            if let Ok(meta) = fs::metadata(&self.path) {
                if meta.len() > 0 && meta.len() + data.len() as u64 > self.max_bytes {
                    let rotated = self.path.with_file_name(format!(
                        "{}.1",
                        self.path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("mihomo.log")
                    ));
                    fs::rename(&self.path, rotated)?;
                }
            }
        }
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        file.write_all(data.as_bytes())?;
        Ok(())
    }
}

fn spawn_logger<R: Read + Send + 'static>(reader: R, log: RotatingLog) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        for line in BufReader::new(reader).lines() {
            match line {
                Ok(line) => {
                    let _ = log.append_line(&line);
                }
                Err(_) => break,
            }
        }
    })
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn config_mtime(path: &Path) -> u64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Run mihomo in the foreground, restarting it with backoff until stopped.
pub fn run(cfg: &SupervisorConfig) -> io::Result<()> {
    if !cfg.binary.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("mihomo binary not found: {}", cfg.binary.display()),
        ));
    }
    if !cfg.config.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("mihomo config not found: {}", cfg.config.display()),
        ));
    }

    let mut receipt = read_receipt(&cfg.receipt_path);
    // State left by a previous run (after reboot or a supervisor crash):
    // honour the stored backoff before the first launch.
    if receipt.backoff_ms > 0 {
        if let Some(pid) = receipt.pid {
            if !is_process_running(pid) {
                receipt.pid = None;
                write_receipt(&cfg.receipt_path, &receipt)?;
                thread::sleep(Duration::from_millis(
                    receipt.backoff_ms.min(cfg.max_backoff_ms),
                ));
            }
        }
    }

    let log = RotatingLog::new(cfg.log_path.clone(), cfg.max_log_bytes);
    loop {
        let started_at = unix_now();
        let mut child = Command::new(&cfg.binary)
            .arg("-f")
            .arg(&cfg.config)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let pid = child.id();
        receipt.pid = Some(pid);
        receipt.started_at = started_at;
        receipt.config_mtime = config_mtime(&cfg.config);
        write_receipt(&cfg.receipt_path, &receipt)?;

        let started = Instant::now();
        let out = child.stdout.take().map(|r| spawn_logger(r, log.clone()));
        let err = child.stderr.take().map(|r| spawn_logger(r, log.clone()));
        let status = child.wait()?;
        if let Some(handle) = out {
            let _ = handle.join();
        }
        if let Some(handle) = err {
            let _ = handle.join();
        }

        let ran_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let backoff = backoff_after(
            receipt.backoff_ms,
            ran_ms,
            cfg.initial_backoff_ms,
            cfg.max_backoff_ms,
            cfg.stable_run_ms,
        );
        receipt.pid = None;
        receipt.backoff_ms = backoff;
        receipt.restarts = receipt.restarts.saturating_add(1);
        write_receipt(&cfg.receipt_path, &receipt)?;
        let _ = log.append_line(&format!(
            "supervisor: mihomo exited ({status}), ran {ran_ms} ms, backoff {backoff} ms, restarts {}",
            receipt.restarts
        ));

        if cfg.max_restarts.is_some_and(|m| receipt.restarts >= m) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(backoff));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    #[test]
    fn backoff_grows_caps_and_resets_after_stable_run() {
        let mut ms = 0;
        let mut seen = Vec::new();
        for _ in 0..8 {
            ms = backoff_after(ms, 10, 1_000, 60_000, 60_000);
            seen.push(ms);
        }
        assert_eq!(
            seen,
            vec![1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000]
        );
        assert_eq!(backoff_after(60_000, 60_000, 1_000, 60_000, 60_000), 1_000);
        assert_eq!(backoff_after(32_000, 59_999, 1_000, 60_000, 60_000), 60_000);
    }

    #[test]
    fn receipt_roundtrip_is_atomic_and_private() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("mihomo").join(RECEIPT_NAME);
        let receipt = Receipt {
            pid: Some(4242),
            started_at: 1_700_000_000,
            config_mtime: 1_700_000_010,
            backoff_ms: 8_000,
            restarts: 3,
        };
        write_receipt(&path, &receipt).unwrap();
        assert_eq!(read_receipt(&path), receipt);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(!path.with_file_name("receipt.json.tmp").exists());

        fs::write(&path, b"not json").unwrap();
        assert_eq!(read_receipt(&path), Receipt::default());
        fs::remove_file(&path).unwrap();
        assert_eq!(read_receipt(&path), Receipt::default());
    }

    #[test]
    fn mask_line_hides_subscription_urls_and_secret_keys() {
        let url = "2026/12/24 start https://sub.example.com/api/v1/subscribe?token=SECRET";
        let masked = mask_line(url);
        assert_eq!(masked, "2026/12/24 start https://sub.example.com/***");
        assert!(!masked.contains("SECRET"));

        let userinfo = mask_line("fetch http://user:pw@proxy.example.com:8080/sub/TOKEN");
        assert_eq!(userinfo, "fetch http://proxy.example.com:8080/***");

        assert_eq!(mask_line("password: hunter2"), "password: ***");
        assert_eq!(mask_line("Authorization: Bearer abc"), "Authorization: ***");
        assert_eq!(mask_line("plain mihomo log line"), "plain mihomo log line");
    }

    #[test]
    fn log_rotates_by_size_and_masks() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("mihomo").join(LOG_NAME);
        let log = RotatingLog::new(path.clone(), 45);
        log.append_line("first https://sub.example.com/sub/TOKEN?token=SECRET")
            .unwrap();
        log.append_line("password: hunter2").unwrap();
        log.append_line("third plain line").unwrap();

        let rotated = path.with_file_name("mihomo.log.1");
        assert!(rotated.is_file(), "old log should be rotated to .1");
        assert!(path.is_file());
        let all = format!(
            "{}{}",
            fs::read_to_string(&rotated).unwrap(),
            fs::read_to_string(&path).unwrap()
        );
        assert!(all.contains("https://sub.example.com/***"));
        assert!(all.contains("password: ***"));
        assert!(!all.contains("SECRET"));
        assert!(!all.contains("TOKEN"));
        assert!(!all.contains("hunter2"));
    }

    #[test]
    fn live_supervisor_restarts_with_backoff_and_receipt() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path();
        let dir = data_dir.join("mihomo");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(CONFIG_NAME), "rules: []\n").unwrap();

        let binary = tmp.path().join("fake-mihomo");
        fs::write(
            &binary,
            "#!/bin/sh\n\
             echo 'start https://sub.example.com/sub/TOKEN?token=SECRET'\n\
             echo 'password: hunter2'\n\
             exit 3\n",
        )
        .unwrap();
        let mut perms = fs::metadata(&binary).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&binary, perms).unwrap();

        let mut cfg = SupervisorConfig::for_data_dir(binary, data_dir);
        cfg.initial_backoff_ms = 5;
        cfg.max_backoff_ms = 20;
        cfg.stable_run_ms = 10_000;
        cfg.max_restarts = Some(2);
        run(&cfg).unwrap();

        let receipt = read_receipt(&cfg.receipt_path);
        assert_eq!(receipt.pid, None);
        assert_eq!(receipt.restarts, 2);
        assert_eq!(receipt.backoff_ms, 10);
        assert!(receipt.started_at > 0);
        assert!(receipt.config_mtime > 0);

        let log = fs::read_to_string(&cfg.log_path).unwrap();
        assert!(log.contains("start https://sub.example.com/***"));
        assert!(log.contains("password: ***"));
        assert!(log.contains("backoff 10 ms"));
        assert!(!log.contains("SECRET"));
        assert!(!log.contains("TOKEN"));
        assert!(!log.contains("hunter2"));
    }

    #[test]
    fn supervisor_restores_receipt_state_after_reboot() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path();
        let dir = data_dir.join("mihomo");
        let binary = tmp.path().join("fake-mihomo");
        fs::write(&binary, "#!/bin/sh\nexit 0\n").unwrap();
        let mut perms = fs::metadata(&binary).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&binary, perms).unwrap();
        let mut cfg = SupervisorConfig::for_data_dir(binary, data_dir);
        cfg.initial_backoff_ms = 1;
        cfg.max_backoff_ms = 20;
        cfg.stable_run_ms = 10_000;
        cfg.max_restarts = Some(5);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(CONFIG_NAME), "rules: []\n").unwrap();
        write_receipt(
            &cfg.receipt_path,
            &Receipt {
                pid: Some(999_999),
                started_at: 1,
                config_mtime: 1,
                backoff_ms: 1,
                restarts: 4,
            },
        )
        .unwrap();

        run(&cfg).unwrap();
        let receipt = read_receipt(&cfg.receipt_path);
        assert_eq!(receipt.restarts, 5);
        assert_eq!(receipt.pid, None);
        assert_eq!(receipt.backoff_ms, 2);
    }

    #[test]
    fn missing_binary_or_config_is_a_clear_error() {
        let tmp = tempdir().unwrap();
        let binary = tmp.path().join("missing");
        let cfg = SupervisorConfig::for_data_dir(binary, tmp.path());
        let err = run(&cfg).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("mihomo binary not found"));
    }
}
