use super::{now, update_help, Job, Shared};
use crate::constants::{
    COMPACT_BASE_PKG, FEED_BASE_URL, FEED_DEV_PATH, FEED_STABLE_PATH, KEENETIC_ARCH,
    MODULE_PACKAGES, SETTINGS_CHANNEL_KEY, UPDATE_CHANNELS, UPDATE_MARKER_FILE,
};
use crate::packages;
use nfqws2_config::{Config, Key, Resolver};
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

pub(super) async fn update(s: Shared) {
    let config = s.config.clone();
    let store = Store::open(&config.data_dir).expect("store");

    // Load or create marker
    let mut marker = load_marker(&store).unwrap_or_default();

    // If we have a completed marker for this version, clear it
    if marker.stage == "done" && marker.target_version == config.version {
        clear_marker(&store, &config);
        marker = UpdateMarker::default();
    }

    let run = async {
        // Get target version
        let target = query_available_version(&config).await?;
        let target = target.ok_or_else(|| io::Error::other("No update available"))?;

        // Never downgrade
        if !is_newer_version(&config.version, &target.build) {
            return Err(io::Error::other(
                "Available version is not newer than current",
            ));
        }

        // If we're resuming, use the stored target version
        let target_version = if !marker.target_version.is_empty() {
            marker.target_version.clone()
        } else {
            target.build.clone()
        };

        // Stage: stop service
        if marker.stage.is_empty() || marker.stage == "stopping" {
            marker.stage = "stopping".into();
            marker.current_version = config.version.clone();
            marker.target_version = target_version.clone();
            save_marker(&store, &marker)?;

            s.logs.append(
                "update",
                "info",
                &format!("Stopping service for update to {}", target_version),
            );
            stop_service(&config).await?;

            marker.stage = "stopped".into();
            save_marker(&store, &marker)?;
        }

        // Stage: install compact package
        if marker.stage == "stopped" || marker.stage == "installing_compact" {
            marker.stage = "installing_compact".into();
            save_marker(&store, &marker)?;

            s.logs.append(
                "update",
                "info",
                &format!("Installing compact package {}", target_version),
            );

            let channel = read_channel(&config);
            let feed_url = feed_base_url(&channel);
            let pkg_name = format!("{}-{}", COMPACT_BASE_PKG, target.package);
            let pkg_url = format!("{}/{}", feed_url, pkg_name);

            // Install using opkg directly with the package URL
            let (manager, apk) = packages::find_manager(false)?;
            let _package_lock = packages::INSTALL.lock().await;
            let args = if apk {
                vec!["add", &pkg_url]
            } else {
                vec!["install", &pkg_url]
            };
            let (success, output) = packages::command(&manager, &args).await?;
            if !success {
                marker.error = Some(format!("Compact package install failed: {}", output));
                marker.stage = "error".into();
                save_marker(&store, &marker)?;
                return Err(io::Error::other(marker.error.clone().unwrap()));
            }

            marker.stage = "compact_installed".into();
            save_marker(&store, &marker)?;
        }

        // Stage: install modules one by one
        if marker.stage == "compact_installed" || marker.stage.starts_with("installing_module_") {
            let modules_to_install: Vec<String> = MODULE_PACKAGES
                .iter()
                .filter(|m| !marker.installed_modules.contains(&m.to_string()))
                .map(|m| m.to_string())
                .collect();

            for module in modules_to_install {
                marker.stage = format!("installing_module_{}", module);
                marker.failed_module = Some(module.clone());
                save_marker(&store, &marker)?;

                s.logs
                    .append("update", "info", &format!("Installing module {}", module));

                let channel = read_channel(&config);
                let feed_url = feed_base_url(&channel);
                let pkg_name = format!("{}-{}", module, target.package);
                let pkg_url = format!("{}/{}", feed_url, pkg_name);

                let (manager, apk) = packages::find_manager(false)?;
                let _package_lock = packages::INSTALL.lock().await;
                let args = if apk {
                    vec!["add", &pkg_url]
                } else {
                    vec!["install", &pkg_url]
                };
                let (success, output) = packages::command(&manager, &args).await?;
                if !success {
                    marker.error = Some(format!("Module {} install failed: {}", module, output));
                    marker.stage = "error".into();
                    save_marker(&store, &marker)?;
                    return Err(io::Error::other(marker.error.clone().unwrap()));
                }

                marker.installed_modules.push(module);
                marker.failed_module = None;
                save_marker(&store, &marker)?;
            }

            marker.stage = "modules_installed".into();
            save_marker(&store, &marker)?;
        }

        // Stage: start service
        if marker.stage == "modules_installed" || marker.stage == "starting" {
            marker.stage = "starting".into();
            save_marker(&store, &marker)?;

            s.logs.append(
                "update",
                "info",
                &format!("Starting service after update to {}", target_version),
            );
            start_service(&config).await?;

            marker.stage = "done".into();
            save_marker(&store, &marker)?;
        }

        Ok(())
    }
    .await;

    let mut local = s.update.state.lock().unwrap();
    local.running = false;
    local.finished_at = now();
    if let Err(err) = run {
        local.stage = "error".into();
        local.error = err.to_string();
        marker.error = Some(err.to_string());
        marker.stage = "error".into();
        save_marker(&store, &marker).ok();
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
}
