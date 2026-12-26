use super::{now, update_help, Job, Shared};
use crate::constants::{
    FEED_BASE_URL, FEED_DEV_PATH, FEED_STABLE_PATH, KEENETIC_ARCH, SETTINGS_CHANNEL_KEY,
    UPDATE_CHANNELS,
};
use crate::packages;
use nfqws2_config::{Config, Key, Resolver};
use nfqws2_store::Store;
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{process::Command, time::timeout};

use super::compact_version::{candidate, Target, BASE};
const RECEIPT: &str = "compact-update.json";

// A diagnostic sidecar can run the same build with its own data directory.
// Only the executable behind the active compact service may run its installer.
fn installer(config: &Config) -> io::Result<PathBuf> {
    let paths = Resolver::current();
    let root = paths.path(Key::ModuleDir).parent().unwrap();
    let panel = root.join("n2s-compact");
    let script = root.join("install.sh");
    let installed = fs::metadata(&panel);
    let running = fs::metadata("/proc/self/exe")?;
    let data = fs::canonicalize(&config.data_dir);
    if !installed.is_ok_and(|m| (m.dev(), m.ino()) == (running.dev(), running.ino()))
        || fs::read_link(paths.path(Key::StrategyBin)).ok().as_ref() != Some(&panel)
        || !data.is_ok_and(|p| {
            fs::canonicalize(paths.path(Key::DataDir)).is_ok_and(|expected| expected == p)
        })
        || Path::new(&config.init_script) != paths.path(Key::StrategyInit)
        || !script.is_file()
    {
        return Err(io::Error::new(io::ErrorKind::Unsupported, update_help()));
    }
    Ok(script)
}

fn feed_base_url(channel: &str) -> String {
    let path = if channel == "dev" {
        FEED_DEV_PATH
    } else {
        FEED_STABLE_PATH
    };
    format!("{}/{}", FEED_BASE_URL, path)
}

fn read_channel(config: &Config) -> String {
    let store = Store::open(&config.data_dir).ok();
    store
        .and_then(|s| s.read::<Value>("settings.json").ok())
        .and_then(|v| {
            v.get(SETTINGS_CHANNEL_KEY)
                .and_then(|v| v.as_str().map(str::to_owned))
        })
        .filter(|c| UPDATE_CHANNELS.contains(&c.as_str()))
        .unwrap_or_else(|| crate::constants::DEFAULT_UPDATE_CHANNEL.to_string())
        .to_string()
}

async fn run_opkg_update() -> io::Result<()> {
    let (manager, _) = packages::find_manager(false)?;
    let _package_lock = packages::INSTALL.lock().await;
    let (success, output) = packages::command(&manager, &["update"]).await?;
    if !success {
        return Err(io::Error::other(format!("opkg update failed: {}", output)));
    }
    Ok(())
}

async fn query_available_version(config: &Config) -> io::Result<Option<Target>> {
    let channel = read_channel(config);
    let feed_url = feed_base_url(&channel);

    // Write temporary opkg config pointing to our feed
    let paths = Resolver::current();
    let opkg_conf = paths.path(Key::EtcDir).join("opkg.conf");
    let feed_line = format!("src/gz n2s-panel {} {}", feed_url, KEENETIC_ARCH);

    // Backup original and write new
    let original = fs::read_to_string(&opkg_conf).unwrap_or_default();
    let mut new_conf = original.clone();
    // Remove existing n2s-panel lines
    new_conf = new_conf
        .lines()
        .filter(|l| !l.contains("n2s-panel"))
        .collect::<Vec<_>>()
        .join("\n");
    if !new_conf.ends_with('\n') && !new_conf.is_empty() {
        new_conf.push('\n');
    }
    new_conf.push_str(&feed_line);
    new_conf.push('\n');
    fs::write(&opkg_conf, &new_conf)?;

    // Refresh package list
    run_opkg_update().await?;

    // Query upgradable
    let args: &[&str] = if packages::find_manager(false)?.1 {
        &["list", "--upgradable", BASE]
    } else {
        &["list-upgradable", BASE]
    };
    let (manager, apk) = packages::find_manager(false)?;
    let _package_lock = packages::INSTALL.lock().await;
    let result = timeout(Duration::from_secs(65), packages::command(&manager, args)).await??;

    // Restore original config
    fs::write(&opkg_conf, original)?;

    if !result.0 {
        return Err(io::Error::other(
            "Package manager could not check configured sources",
        ));
    }

    let paths = Resolver::current();
    let target = candidate(&result.1, apk, false, paths.platform())?;

    // Check for repair marker
    if target.is_some()
        || !paths
            .path(Key::ModuleDir)
            .parent()
            .unwrap()
            .join(".compact-repair")
            .is_file()
    {
        return Ok(target);
    }

    // Check installed
    let args: &[&str] = if apk {
        &["list", "--installed", BASE]
    } else {
        &["list-installed", BASE]
    };
    let result = timeout(Duration::from_secs(65), packages::command(&manager, args)).await??;
    if !result.0 {
        return Err(io::Error::other(
            "Package manager could not check configured sources",
        ));
    }
    candidate(&result.1, apk, true, paths.platform())
}

fn is_newer_version(current: &str, candidate: &str) -> bool {
    use semver::Version;
    let parse = |v: &str| v.trim_start_matches('v').parse::<Version>().ok();
    match (parse(current), parse(candidate)) {
        (Some(curr), Some(cand)) => cand > curr,
        _ => false,
    }
}

pub(super) async fn check(config: &Config) -> io::Result<Value> {
    installer(config)?;
    let next = query_available_version(config).await?;
    let available = next
        .as_ref()
        .is_some_and(|t| is_newer_version(&config.version, &t.build));
    Ok(
        json!({"current":config.version, "latest":next.as_ref().map_or(config.version.as_str(), |t| &t.build), "available":available}),
    )
}

fn lock_file(dir: &str) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(Path::new(dir).join(".store/compact-update.lock"))
}

fn interrupted(mut job: Job) -> Job {
    job.running = false;
    job.stage = "error".into();
    job.error = "Процесс пакетного обновления завершился до подтверждения".into();
    job
}

pub(super) fn status(s: &Shared, local: Job) -> Job {
    let Ok(saved) = s.store.read_runtime::<Job>(RECEIPT, 8192) else {
        return local;
    };
    if local.started_at > saved.started_at
        || (local.stage == "error" && local.started_at == saved.started_at)
    {
        return local;
    }
    if saved.running && lock_file(&s.config.data_dir).is_ok_and(|f| f.try_lock().is_ok()) {
        return interrupted(saved);
    }
    saved
}

pub(super) async fn install_cli(config: &Config) -> io::Result<String> {
    let path = installer(config)?;
    let store = Store::open(&config.data_dir)?;
    let lock = lock_file(&config.data_dir)?;
    lock.try_lock()
        .map_err(|_| io::Error::other("Пакетное обновление уже выполняется"))?;
    let mut job = Job {
        running: true,
        current: config.version.clone(),
        stage: "checking".into(),
        started_at: now(),
        ..Job::default()
    };
    let save = |job: &Job| store.transaction(|tx| tx.save_runtime(RECEIPT, job));
    save(&job)?;
    let result = async {
        let target = query_available_version(config)
            .await?
            .ok_or_else(|| io::Error::other("Уже установлена текущая версия пакетной панели"))?;

        // Never downgrade
        if !is_newer_version(&config.version, &target.build) {
            return Err(io::Error::other(
                "Available version is not newer than current",
            ));
        }

        job.latest = target.build.clone();
        job.stage = "installing".into();
        save(&job)?;

        // opkg may replace the maintenance script itself. Keep the exact
        // installer in a private file until its rollback/trap has completed.
        let mut script = tempfile::NamedTempFile::new()?;
        io::copy(&mut File::open(path)?, script.as_file_mut())?;
        let status = Command::new("/bin/sh")
            .arg(script.path())
            .env("N2S_PROFILE", "compact")
            .env("N2S_SKIP_DEPS", "1")
            .env("N2S_REQUIRE_NATIVE", "1")
            .env("N2S_EXPECT_PACKAGE_VERSION", target.package)
            .env("N2S_EXPECT_VERSION", &target.build)
            .env_remove("N2S_BIN_SRC")
            .stdin(Stdio::null())
            .status()
            .await?;
        if !status.success() {
            return Err(io::Error::other(
                "Штатный установщик не подтвердил пакетное обновление",
            ));
        }
        Ok(target.build)
    }
    .await;
    job.running = false;
    job.finished_at = now();
    match &result {
        Ok(build) => {
            job.stage = "done".into();
            job.latest.clone_from(build);
        }
        Err(error) => {
            job.stage = "error".into();
            job.error = error.to_string();
        }
    }
    save(&job)?;
    result
}

/// Spawn the CLI `update` path in its own session. The running panel must not
/// stop itself in-process: `install.sh` stops the service, installs packages
/// and starts it again, so it has to outlive the old panel process.
fn spawn_update(config: &Config, exe: &Path) -> io::Result<tokio::process::Child> {
    let mut cmd = Command::new(exe);
    cmd.arg("update")
        .env("N2S_DATA", &config.data_dir)
        .env("N2S_INIT", &config.init_script)
        .env_remove("N2S_DAEMONIZED")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // setsid is async-signal-safe: no allocation or locks in the child.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    cmd.spawn()
}

pub(super) async fn update(s: Shared) {
    let config = s.config.clone();
    let result = match installer(&config)
        .and_then(|_| std::env::current_exe())
        .and_then(|exe| spawn_update(&config, &exe))
    {
        Ok(mut child) => {
            s.logs.append(
                "update",
                "info",
                &format!("Update helper started for {}", config.version),
            );
            // The helper stops this process; if it fails before that, report it.
            child.wait_with_output().await.map(|out| {
                (
                    out.status.success(),
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                )
            })
        }
        Err(err) => Err(err),
    };

    let mut local = s.update.state.lock().unwrap();
    local.running = false;
    local.finished_at = now();
    match result {
        Ok((true, _)) => {
            local.stage = "done".into();
            s.logs
                .append("update", "info", "Update helper finished successfully");
        }
        Ok((false, stderr)) => {
            local.stage = "error".into();
            local.error = if !stderr.is_empty() {
                stderr
            } else {
                "Update helper exited with an error".into()
            };
            s.logs.append("update", "error", &local.error);
        }
        Err(err) => {
            local.stage = "error".into();
            local.error = err.to_string();
            s.logs.append("update", "error", &err.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_feed_base_url_stable() {
        let url = feed_base_url("stable");
        assert_eq!(url, format!("{}/{}", FEED_BASE_URL, FEED_STABLE_PATH));
    }

    #[test]
    fn test_feed_base_url_dev() {
        let url = feed_base_url("dev");
        assert_eq!(url, format!("{}/{}", FEED_BASE_URL, FEED_DEV_PATH));
    }

    #[test]
    fn test_is_newer_version_semver() {
        assert!(is_newer_version("1.0.0", "1.0.1"));
        assert!(is_newer_version("1.0.0", "1.1.0"));
        assert!(is_newer_version("1.0.0", "2.0.0"));
        assert!(is_newer_version("1.0.0-ea-1", "1.0.0-ea-2"));
        assert!(is_newer_version("1.0.0-ea-1", "1.0.0"));
        assert!(!is_newer_version("1.0.1", "1.0.0"));
        assert!(!is_newer_version("1.0.0", "1.0.0"));
        assert!(!is_newer_version("2.0.0", "1.9.9"));
    }

    #[test]
    fn test_is_newer_version_invalid() {
        // Invalid versions should return false (no downgrade)
        assert!(!is_newer_version("invalid", "1.0.0"));
        assert!(!is_newer_version("1.0.0", "invalid"));
        assert!(!is_newer_version("dev", "1.0.0"));
    }

    #[test]
    fn test_update_channels() {
        assert!(UPDATE_CHANNELS.contains(&"stable"));
        assert!(UPDATE_CHANNELS.contains(&"dev"));
        assert!(!UPDATE_CHANNELS.contains(&"beta"));
        assert!(!UPDATE_CHANNELS.contains(&""));
    }

    #[test]
    fn test_default_channel() {
        assert_eq!(DEFAULT_UPDATE_CHANNEL, "stable");
        assert!(UPDATE_CHANNELS.contains(&DEFAULT_UPDATE_CHANNEL));
    }
    fn test_config(dir: &std::path::Path, version: &str) -> Config {
        Config {
            data_dir: dir.join("data").display().to_string(),
            version: version.into(),
            ..Config::default()
        }
    }

    #[tokio::test]
    async fn update_helper_spawns_detached_with_update_command() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path(), "2.0.0-ea-1+rust49");
        let out = dir.path().join("out");
        let script = dir.path().join("helper.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s|%s' \"$1\" \"$N2S_DATA\" > '{}'\n",
                out.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut child = spawn_update(&config, &script).unwrap();
        assert!(child.wait().await.unwrap().success());
        assert_eq!(
            fs::read_to_string(out).unwrap(),
            format!("update|{}", config.data_dir)
        );
    }

    #[tokio::test]
    async fn update_helper_does_not_inherit_daemonized_env() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path(), "2.0.0-ea-1+rust49");
        let env_out = dir.path().join("env");
        let script = dir.path().join("helper.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ -n \"$N2S_DAEMONIZED\" ]; then printf 'leak' > '{}'; else printf 'clean' > '{}'; fi\n",
                env_out.display(),
                env_out.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        // Панель считается démонизированной: маркер установлен в текущем процессе.
        std::env::set_var("N2S_DAEMONIZED", "1");
        let mut child = spawn_update(&config, &script).unwrap();
        assert!(child.wait().await.unwrap().success());
        std::env::remove_var("N2S_DAEMONIZED");
        assert_eq!(fs::read_to_string(env_out).unwrap(), "clean");
    }

    #[tokio::test]
    async fn update_helper_nonzero_exit_records_stderr_in_error() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path(), "2.0.0-ea-1+rust49");
        let script = dir.path().join("helper.sh");
        fs::write(
            &script,
            "#!/bin/sh\necho 'невозможно получить блокировку обновления' >&2\nexit 3\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut child = spawn_update(&config, &script).unwrap();
        let out = child.wait_with_output().await.unwrap();
        assert!(!out.status.success());
        assert!(out.status.code().unwrap_or(-1) != 0);
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        assert_eq!(stderr, "невозможно получить блокировку обновления");
    }
}
