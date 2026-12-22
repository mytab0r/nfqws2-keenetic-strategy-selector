use super::{now, update_help, Job, Shared};
use crate::constants::{
    COMPACT_BASE_PKG, FEED_BASE_URL, FEED_DEV_PATH, FEED_STABLE_PATH, KEENETIC_ARCH,
    MODULE_PACKAGES, SETTINGS_CHANNEL_KEY, UPDATE_CHANNELS, UPDATE_MARKER_FILE,
};
use crate::packages;
use nfqws2_config::{Config, Key, Resolver};
use nfqws2_monitor::LogBuffer;
use nfqws2_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{process::Command, sync::Mutex, time::timeout};

use super::compact_version::{candidate, Target, BASE};
const RECEIPT: &str = "compact-update.json";
static REFRESHED: Mutex<Option<Instant>> = Mutex::const_new(None);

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

/// Marker for resumable update state
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
struct UpdateMarker {
    stage: String, // "stopped", "compact_installed", "modules_installed", "done"
    current_version: String,
    target_version: String,
    installed_modules: Vec<String>,
    failed_module: Option<String>,
    error: Option<String>,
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

fn load_marker(store: &Store) -> io::Result<UpdateMarker> {
    store.read(UPDATE_MARKER_FILE)
}

fn save_marker(store: &Store, marker: &UpdateMarker) -> io::Result<()> {
    store.transaction(|tx| tx.save(UPDATE_MARKER_FILE, marker))
}

fn clear_marker(store: &Store, config: &Config) {
    let _ = fs::remove_file(Path::new(&config.data_dir).join(UPDATE_MARKER_FILE));
}

async fn run_opkg(args: &[&str]) -> io::Result<(bool, String)> {
    let (manager, apk) = packages::find_manager(false)?;
    let _package_lock = packages::INSTALL.lock().await;
    let cmd_args = if apk {
        let mut v = vec!["add"];
        v.extend_from_slice(args);
        v
    } else {
        let mut v = vec!["install"];
        v.extend_from_slice(args);
        v
    };
    packages::command(&manager, &cmd_args).await
}

async fn run_opkg_update() -> io::Result<()> {
    let (manager, apk) = packages::find_manager(false)?;
    let _package_lock = packages::INSTALL.lock().await;
    let args = if apk { &["update"] } else { &["update"] };
    let (success, output) = packages::command(&manager, args).await?;
    if !success {
        return Err(io::Error::other(format!("opkg update failed: {}", output)));
    }
    Ok(())
}

/// Stop the panel service
async fn stop_service(config: &Config) -> io::Result<()> {
    let init_path = Path::new(&config.init_script);
    if init_path.exists() {
        let status = Command::new("/bin/sh")
            .arg(init_path)
            .arg("stop")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await?;
        if !status.success() {
            return Err(io::Error::other("failed to stop panel service"));
        }
    }
    Ok(())
}

/// Start the panel service
async fn start_service(config: &Config) -> io::Result<()> {
    let init_path = Path::new(&config.init_script);
    if init_path.exists() {
        let status = Command::new("/bin/sh")
            .arg(init_path)
            .arg("start")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await?;
        if !status.success() {
            return Err(io::Error::other("failed to start panel service"));
        }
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
        .map_or(false, |t| is_newer_version(&config.version, &t.build));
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

/// Translate a marker left at "stopping" by a killed process into a failed update.
pub(super) fn recover_interrupted_marker(config: &Config, logs: &LogBuffer) {
    let Ok(store) = Store::open(&config.data_dir) else {
        return;
    };
    let Ok(mut marker) = load_marker(&store) else {
        return;
    };
    if marker.stage != "stopping" {
        return;
    }
    let message = "Обновление прервано на стадии остановки сервиса";
    logs.append("update", "error", message);
    marker.stage = "error".into();
    marker.error = Some(message.into());
    if let Err(e) = save_marker(&store, &marker) {
        logs.append(
            "update",
            "error",
            &format!("Не удалось сохранить маркер обновления: {}", e),
        );
    }
}

trait UpdateOps {
    async fn fetch_target(&mut self) -> io::Result<Option<Target>>;
    async fn stop(&mut self) -> io::Result<()>;
    async fn start(&mut self) -> io::Result<()>;
    async fn install(&mut self, url: &str) -> io::Result<(bool, String)>;
    fn log(&mut self, level: &str, msg: &str);
}

struct LiveOps<'a> {
    config: &'a Config,
    logs: &'a LogBuffer,
}

impl UpdateOps for LiveOps<'_> {
    async fn fetch_target(&mut self) -> io::Result<Option<Target>> {
        query_available_version(self.config).await
    }
    async fn stop(&mut self) -> io::Result<()> {
        stop_service(self.config).await
    }
    async fn start(&mut self) -> io::Result<()> {
        start_service(self.config).await
    }
    async fn install(&mut self, url: &str) -> io::Result<(bool, String)> {
        let (manager, apk) = packages::find_manager(false)?;
        let _package_lock = packages::INSTALL.lock().await;
        let args = if apk {
            vec!["add", url]
        } else {
            vec!["install", url]
        };
        packages::command(&manager, &args).await
    }
    fn log(&mut self, level: &str, msg: &str) {
        self.logs.append("update", level, msg);
    }
}

fn resumable(stage: &str) -> bool {
    matches!(
        stage,
        "stopped" | "installing_compact" | "compact_installed" | "modules_installed" | "starting"
    ) || stage.starts_with("installing_module_")
}

async fn orchestrate<O: UpdateOps>(
    config: &Config,
    store: &Store,
    marker: &mut UpdateMarker,
    ops: &mut O,
) -> io::Result<()> {
    if marker.stage == "done" && marker.target_version == config.version {
        clear_marker(store, config);
        *marker = UpdateMarker::default();
    }
    if !marker.stage.is_empty() && !resumable(&marker.stage) {
        ops.log(
            "warn",
            &format!("Discarding non-resumable update marker: {}", marker.stage),
        );
        clear_marker(store, config);
        *marker = UpdateMarker::default();
    } else if !marker.target_version.is_empty()
        && !is_newer_version(&config.version, &marker.target_version)
    {
        ops.log(
            "warn",
            &format!(
                "Discarding stale update marker target: {}",
                marker.target_version
            ),
        );
        clear_marker(store, config);
        *marker = UpdateMarker::default();
    }

    let mut stop_attempted = false;
    let outcome: io::Result<()> = async {
        let target = ops
            .fetch_target()
            .await?
            .ok_or_else(|| io::Error::other("No update available"))?;
        if !is_newer_version(&config.version, &target.build) {
            return Err(io::Error::other(
                "Available version is not newer than current",
            ));
        }
        let target_version = if !marker.target_version.is_empty() {
            marker.target_version.clone()
        } else {
            target.build.clone()
        };

        if marker.stage.is_empty() {
            marker.stage = "stopping".into();
            marker.current_version = config.version.clone();
            marker.target_version = target_version.clone();
            save_marker(store, marker)?;
            ops.log(
                "info",
                &format!("Stopping service for update to {}", target_version),
            );
            stop_attempted = true;
            ops.stop().await?;
            marker.stage = "stopped".into();
            save_marker(store, marker)?;
        }

        if marker.stage == "stopped" || marker.stage == "installing_compact" {
            marker.stage = "installing_compact".into();
            save_marker(store, marker)?;
            ops.log(
                "info",
                &format!("Installing compact package {}", target_version),
            );
            let feed_url = feed_base_url(&read_channel(config));
            let pkg_url = format!("{}/{}-{}", feed_url, COMPACT_BASE_PKG, target.package);
            let (success, output) = ops.install(&pkg_url).await?;
            if !success {
                return Err(io::Error::other(format!(
                    "Compact package install failed: {}",
                    output
                )));
            }
            marker.stage = "compact_installed".into();
            save_marker(store, marker)?;
        }

        if marker.stage == "compact_installed" || marker.stage.starts_with("installing_module_") {
            let modules: Vec<String> = MODULE_PACKAGES
                .iter()
                .filter(|m| !marker.installed_modules.contains(&m.to_string()))
                .map(|m| m.to_string())
                .collect();
            for module in modules {
                marker.stage = format!("installing_module_{}", module);
                marker.failed_module = Some(module.clone());
                save_marker(store, marker)?;
                ops.log("info", &format!("Installing module {}", module));
                let feed_url = feed_base_url(&read_channel(config));
                let pkg_url = format!("{}/{}-{}", feed_url, module, target.package);
                let (success, output) = ops.install(&pkg_url).await?;
                if !success {
                    return Err(io::Error::other(format!(
                        "Module {} install failed: {}",
                        module, output
                    )));
                }
                marker.installed_modules.push(module);
                marker.failed_module = None;
                save_marker(store, marker)?;
            }
            marker.stage = "modules_installed".into();
            save_marker(store, marker)?;
        }

        if marker.stage == "modules_installed" || marker.stage == "starting" {
            marker.stage = "starting".into();
            save_marker(store, marker)?;
            ops.log(
                "info",
                &format!("Starting service after update to {}", target_version),
            );
            ops.start().await?;
            marker.stage = "done".into();
            save_marker(store, marker)?;
        }
        Ok(())
    }
    .await;

    match outcome {
        Ok(()) => {
            clear_marker(store, config);
            Ok(())
        }
        Err(err) => {
            let mut message = err.to_string();
            if stop_attempted {
                if let Err(e) = ops.start().await {
                    message = format!("{}; service restart failed: {}", message, e);
                }
            }
            let err = io::Error::new(err.kind(), message);
            marker.error = Some(err.to_string());
            marker.stage = "error".into();
            if let Err(e) = save_marker(store, marker) {
                ops.log("error", &format!("Failed to save update marker: {}", e));
            }
            Err(err)
        }
    }
}

pub(super) async fn update(s: Shared) {
    let config = s.config.clone();
    let store = Store::open(&config.data_dir).expect("store");

    // Load or create marker
    let mut marker = load_marker(&store).unwrap_or_default();
    let mut ops = LiveOps {
        config: &config,
        logs: &s.logs,
    };
    let run = orchestrate(&config, &store, &mut marker, &mut ops).await;

    let mut local = s.update.state.lock().unwrap();
    local.running = false;
    local.finished_at = now();
    if let Err(err) = run {
        local.stage = "error".into();
        local.error = err.to_string();
        s.logs.append("update", "error", &err.to_string());
    } else {
        local.stage = "done".into();
        local.latest = marker.target_version.clone();
        s.logs.append(
            "update",
            "info",
            &format!("Update to {} completed successfully", marker.target_version),
        );
        // Clear marker on success
        clear_marker(&store, &config);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::*;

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
    struct FakeOps {
        target_package: String,
        target_build: String,
        fail_install_calls: Vec<usize>,
        fail_start_calls: Vec<usize>,
        fail_stop: bool,
        install_calls: usize,
        installs: Vec<String>,
        stop_calls: usize,
        start_calls: usize,
        logs: Vec<(String, String)>,
    }

    impl FakeOps {
        fn new(package: &str, build: &str) -> Self {
            Self {
                target_package: package.into(),
                target_build: build.into(),
                fail_install_calls: Vec::new(),
                fail_start_calls: Vec::new(),
                fail_stop: false,
                install_calls: 0,
                installs: Vec::new(),
                stop_calls: 0,
                start_calls: 0,
                logs: Vec::new(),
            }
        }
    }

    impl UpdateOps for FakeOps {
        async fn fetch_target(&mut self) -> io::Result<Option<Target>> {
            Ok(Some(Target {
                package: self.target_package.clone(),
                build: self.target_build.clone(),
            }))
        }
        async fn stop(&mut self) -> io::Result<()> {
            self.stop_calls += 1;
            if self.fail_stop {
                Err(io::Error::other("stop failed"))
            } else {
                Ok(())
            }
        }
        async fn start(&mut self) -> io::Result<()> {
            self.start_calls += 1;
            if self.fail_start_calls.contains(&self.start_calls) {
                Err(io::Error::other("start failed"))
            } else {
                Ok(())
            }
        }
        async fn install(&mut self, url: &str) -> io::Result<(bool, String)> {
            self.install_calls += 1;
            self.installs.push(url.to_string());
            if self.fail_install_calls.contains(&self.install_calls) {
                Ok((false, "opkg failure".into()))
            } else {
                Ok((true, String::new()))
            }
        }
        fn log(&mut self, level: &str, msg: &str) {
            self.logs.push((level.into(), msg.into()));
        }
    }

    fn test_config(dir: &std::path::Path, version: &str) -> Config {
        Config {
            data_dir: dir.join("data").display().to_string(),
            version: version.into(),
            ..Config::default()
        }
    }

    #[tokio::test]
    async fn resume_stopping_marker_restarts_service_and_uses_actual_target() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path(), "2.0.0-ea-1+rust49");
        let store = Store::open(&config.data_dir).unwrap();
        save_marker(
            &store,
            &UpdateMarker {
                stage: "stopping".into(),
                current_version: "2.0.0-ea-1+rust49".into(),
                target_version: "2.0.0-ea-1+rust33".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let mut marker = load_marker(&store).unwrap();
        let mut ops = FakeOps::new("2.0.0-ea-1+rust50+shared", "2.0.0-ea-1+rust50");

        orchestrate(&config, &store, &mut marker, &mut ops)
            .await
            .unwrap();

        assert_eq!(ops.stop_calls, 1);
        assert_eq!(ops.start_calls, 1);
        assert_eq!(ops.installs.len(), 1 + MODULE_PACKAGES.len());
        assert!(ops
            .installs
            .iter()
            .all(|u| u.contains("rust50") && !u.contains("rust33")));
        assert_eq!(marker.target_version, "2.0.0-ea-1+rust50");
        assert!(ops
            .logs
            .iter()
            .any(|(level, msg)| level == "warn" && msg.contains("stopping")));
        assert!(!Path::new(&config.data_dir)
            .join(UPDATE_MARKER_FILE)
            .exists());
    }

    #[tokio::test]
    async fn failure_after_stop_restarts_service_and_saves_error_marker() {
        // compact install (call 1), module install (call 2), first start failure
        for case in ["compact", "module", "start", "stop"] {
            let dir = tempfile::tempdir().unwrap();
            let config = test_config(dir.path(), "2.0.0-ea-1+rust49");
            let store = Store::open(&config.data_dir).unwrap();
            let mut marker = UpdateMarker::default();
            let mut ops = FakeOps::new("2.0.0-ea-1+rust50+shared", "2.0.0-ea-1+rust50");
            match case {
                "compact" => ops.fail_install_calls.push(1),
                "module" => ops.fail_install_calls.push(2),
                "start" => ops.fail_start_calls.push(1),
                _ => ops.fail_stop = true,
            }

            let result = orchestrate(&config, &store, &mut marker, &mut ops).await;

            assert!(result.is_err(), "case {}", case);
            if case == "stop" {
                assert_eq!(ops.stop_calls, 1, "case {}", case);
                assert_eq!(ops.start_calls, 1, "case {}", case);
            } else {
                assert_eq!(ops.stop_calls, 1, "case {}", case);
                assert!(
                    ops.start_calls >= 1,
                    "service must be started after failure: {}",
                    case
                );
            }
            if case == "start" {
                assert_eq!(ops.start_calls, 2, "retry start after start failure");
            }
            let saved = load_marker(&store).unwrap();
            assert_eq!(saved.stage, "error", "case {}", case);
            assert!(
                saved.error.as_deref().is_some_and(|e| !e.is_empty()),
                "case {}",
                case
            );
        }
    }

    #[test]
    fn startup_recovery_turns_stopping_marker_into_error() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path(), "2.0.0-ea-1+rust49");
        let store = Store::open(&config.data_dir).unwrap();
        save_marker(
            &store,
            &UpdateMarker {
                stage: "stopping".into(),
                target_version: "2.0.0-ea-1+rust33".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let logs = LogBuffer::default();

        recover_interrupted_marker(&config, &logs);

        let saved = load_marker(&store).unwrap();
        assert_eq!(saved.stage, "error");
        assert!(saved.error.as_deref().is_some_and(|e| !e.is_empty()));
    }
}
