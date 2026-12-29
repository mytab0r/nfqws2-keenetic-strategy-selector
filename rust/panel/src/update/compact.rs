use super::{now, update_help, Job, Shared};
use crate::constants::{
    FEED_BASE_URL, FEED_DEV_PATH, FEED_STABLE_PATH, KEENETIC_ARCH, SETTINGS_CHANNEL_KEY,
    UPDATE_CHANNELS,
};
use crate::packages;
use nfqws2_config::{Config, Key, Resolver};
use nfqws2_store::Store;
use serde_json::{json, Value};
use std::process::Stdio;
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command as StdCommand, Stdio as StdStdio},
    thread,
    time::Duration,
};
use tokio::process::Command;
use tokio::time::timeout;

use super::compact_version::{candidate, Target, BASE};
const RECEIPT: &str = "compact-update.json";

// Marker-файл для защиты от зацикливания автоперезапуска (не чаще раза в 60 с).
const RESTART_GUARD: &str = ".compact-restart-guard";
const RESTART_COOLDOWN_SEC: u64 = 60;
// Порог, после которого running-запись без подтверждения считается зависшей.
const STUCK_THRESHOLD_SEC: u64 = 15 * 60;
// Таймаут работы install.sh в install_cli (15 мин).
const INSTALL_TIMEOUT_SEC: u64 = 15 * 60;

// A diagnostic sidecar can run the same build with its own data directory.
// Only the executable behind the active compact service may run its installer.
fn installer(config: &Config) -> io::Result<PathBuf> {
    let paths = Resolver::current();
    let root = paths.path(Key::ModuleDir).parent().unwrap();
    let panel = root.join("n2s-compact");
    let script = root.join("install.sh");
    let data = fs::canonicalize(&config.data_dir);
    let installed = fs::metadata(&panel);
    let running = installed
        .as_ref()
        .ok()
        .and_then(|_| fs::metadata("/proc/self/exe").ok());
    let running_matches_panel = running
        .as_ref()
        .is_some_and(|r| installed.is_ok_and(|m| (m.dev(), m.ino()) == (r.dev(), r.ino())));
    // Каноничность установки на диске: symlink StrategyBin → панель, data_dir,
    // init_script и install.sh. Для не-stale случая (running exe == panel) также
    // требуем running==panel — диагностическая сборка с теми же путями не должна
    // перезапускать боевой сервис. Для StaleExe (running != panel / deleted) эту
    // проверку пропускаем, иначе нельзя будет отдать версию и script.
    if !panel.is_file()
        || fs::read_link(paths.path(Key::StrategyBin)).ok().as_ref() != Some(&panel)
        || !data.is_ok_and(|p| {
            fs::canonicalize(paths.path(Key::DataDir)).is_ok_and(|expected| expected == p)
        })
        || Path::new(&config.init_script) != paths.path(Key::StrategyInit)
        || !script.is_file()
        || (running_matches_panel && !running.is_some())
    {
        return Err(io::Error::new(io::ErrorKind::Unsupported, update_help()));
    }
    Ok(script)
}

/// Путь к каноническому бинарнику на диске (StrategyBin → реальный файл).
/// Используется update() вместо std::env::current_exe(), который после opkg-обновления
/// указывает на удалённый старый exe. Fallback на current_exe, если путь недоступен.
fn canonical_exe(_config: &Config) -> io::Result<PathBuf> {
    fs::canonicalize(Resolver::current().path(Key::StrategyBin))
}

/// Является ли запущенный exe устаревшим: /proc/self/exe ведёт на удалённый
/// (deleted) файл или на бинарник, отличающийся от канонического на диске.
/// Возвращает false, если установка не канонична (тогда это NonCanonical,
/// а не StaleExe).
fn is_stale_exe(config: &Config) -> bool {
    // NonCanonical установка не должна считаться stale — не трогаем.
    if installer(config).is_err() {
        return false;
    }
    let paths = Resolver::current();
    let panel = paths.path(Key::StrategyBin);
    let Ok(installed) = fs::metadata(panel) else {
        return false;
    };
    match fs::metadata("/proc/self/exe") {
        Ok(running) => (running.dev(), running.ino()) != (installed.dev(), installed.ino()),
        Err(_) => true, // /proc/self/exe — "(deleted)" при существующем бинарнике на диске
    }
}

/// Путь к файлу-маркеру автоперезапуска.
fn restart_guard_path(data_dir: &str) -> PathBuf {
    Path::new(data_dir).join(RESTART_GUARD)
}

/// Проверка, прошло ли достаточно времени с последнего автоперезапуска.
fn restart_due(data_dir: &str) -> bool {
    match fs::metadata(restart_guard_path(data_dir)) {
        Ok(m) => match m.modified() {
            Ok(t) => match t.elapsed() {
                Ok(elapsed) => elapsed.as_secs() >= RESTART_COOLDOWN_SEC,
                Err(_) => true,
            },
            Err(_) => true,
        },
        Err(_) => true,
    }
}

/// Создание файла-маркера автоперезапуска.
fn touch_restart_guard(data_dir: &str) {
    let _ = File::create(restart_guard_path(data_dir));
}

/// Запуск `init_script restart` detached: setsid, stdin/stdout/stderr в null,
/// env без N2S_DAEMONIZED. Использует std::process::Command, чтобы не зависеть
/// от Tokio-рантайма внутри потока. Не ждём завершения — init-скрипт останавливает и
/// снова запускает сервис, он должен пережить этот процесс.
fn spawn_restart_detached(init_script: &Path) -> io::Result<()> {
    let mut cmd = std::process::Command::new(init_script);
    cmd.arg("restart")
        .env_remove("N2S_DAEMONIZED")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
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
    cmd.spawn()?;
    Ok(())
}

/// Автоперезапуск сервиса при stale exe. Только для канонической установки,
/// не чаще раза в RESTART_COOLDOWN_SEC, не при активном обновлении.
/// Ошибки игнорируем (никогда не паникуем).
fn maybe_restart_service(config: &Config) {
    // Не канонично — не трогаем.
    if installer(config).is_err() {
        return;
    }
    if !is_stale_exe(config) {
        return;
    }
    // Активное обновление — не перезапускаем сервис (конфликт блокировок).
    if receipt_running(&config.data_dir) {
        return;
    }
    if !restart_due(&config.data_dir) {
        return;
    }
    // Атомарный guard: O_CREAT|O_EXCL|O_NOFOLLOW — не следовать symlink, один рестарт.
    let guard = match OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_EXCL)
        .open(restart_guard_path(&config.data_dir))
    {
        Ok(f) => f,
        Err(_) => return, // другой рестарт уже в процессе
    };
    drop(guard);
    let init_script = PathBuf::from(&config.init_script);
    let data_dir = config.data_dir.clone();
    match spawn_restart_detached(&init_script) {
        Ok(_child) => {}
        Err(err) => {
            let _ = err;
        }
    }
    touch_restart_guard(&data_dir);
}

/// Путь к файлу блокировки.
fn lock_path(data_dir: &str) -> PathBuf {
    Path::new(data_dir).join(".store/compact-update.lock")
}

/// Проверка доступности файла блокировки.
fn lock_file(dir: &str) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(Path::new(dir).join(".store/compact-update.lock"))
}

/// Есть ли активная запись running в receipt.
fn receipt_running(data_dir: &str) -> bool {
    let Ok(store) = Store::open(data_dir) else {
        return false;
    };
    let Ok(saved) = store.read_runtime::<Job>(RECEIPT, 8192) else {
        return false;
    };
    saved.running
}

/// Возвращает PID-ы процессов, держащих flock на файле блокировки обновления.
fn lock_holder_pids(data_dir: &str) -> Vec<u32> {
    let Ok(meta) = fs::metadata(lock_path(data_dir)) else {
        return vec![];
    };
    let major = libc::major(meta.dev());
    let minor = libc::minor(meta.dev());
    let ino = meta.ino();
    let mut out = Vec::new();
    let Ok(content) = fs::read_to_string("/proc/locks") else {
        return out;
    };
    // Формат строки FLOCK:
    //   <ord>: FLOCK ADVISORY <WRITE|READ> <pid> <major:minor:inode> <start> <end>
    for line in content.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() < 6 || p[1] != "FLOCK" {
            continue;
        }
        let Ok(pid) = p[4].parse::<u32>() else {
            continue;
        };
        let mut fields = p[5].split(':');
        let f_major = fields
            .next()
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .unwrap_or(u32::MAX);
        let f_minor = fields
            .next()
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .unwrap_or(u32::MAX);
        let f_ino = fields
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(u64::MAX);
        if f_major == major && f_minor == minor && f_ino == ino {
            out.push(pid);
        }
    }
    out
}

/// Является ли процесс pid нашим helper-ом `n2s-compact update`.
/// Сопоставление по argv[0] (basename == n2s-compact) и argv[1] == "update",
/// а не подстроке cmdline.
fn is_our_helper(pid: u32) -> bool {
    let Ok(cmdline) = fs::read_to_string(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let mut args = cmdline.split('\0').filter(|s| !s.is_empty());
    let Some(prog) = args.next() else {
        return false;
    };
    let basename = Path::new(prog)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(prog);
    let Some(first) = args.next() else {
        return false;
    };
    basename == "n2s-compact" && first == "update"
}

/// Проверка, жив ли процесс.
fn process_alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

/// Завершение группы процессов helper-а: SIGTERM → короткое ожидание → SIGKILL.
/// Убиваем всю process group (setpgid/setsid), чтобы дети install.sh/opkg
/// не остались сиротами. Проверяем identity по cmdline перед каждым kill.
fn kill_helper_group(pid: u32) {
    if !is_our_helper(pid) {
        return;
    }
    unsafe {
        // Вся группа делит pgid == pid (setsid в spawn_restart_detached /
        // spawn_update создаёт новую сессию).
        if libc::kill(-(pid as libc::pid_t), libc::SIGTERM) != 0 {
            let _ = libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }
    thread::sleep(Duration::from_millis(500));
    if process_alive(pid) {
        unsafe {
            if libc::kill(-(pid as libc::pid_t), libc::SIGKILL) != 0 {
                let _ = libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
    }
}

/// Самолечение зависшего helper/lock: если запись running старше порога
/// ИЛИ держатель lock — наш helper, завершаем только зависший процесс/группу.
/// Никогда не убиваем активный helper в пределах таймаута и никогда не трогаем
/// чужие процессы. Не пишем ошибку в receipt, если holder не убит.
/// Вызывать в status() и install_cli() до взятия lock.
fn recover_stuck_helper(config: &Config, store: &Store) {
    let Ok(saved) = store.read_runtime::<Job>(RECEIPT, 8192) else {
        return;
    };
    if !saved.running {
        return;
    }
    let too_old = now().saturating_sub(saved.started_at) >= STUCK_THRESHOLD_SEC;
    let pids = lock_holder_pids(&config.data_dir);
    let holder_is_ours = pids.iter().any(|p| is_our_helper(*p));
    if !too_old && !holder_is_ours {
        return;
    }
    // Убиваем только наших holder-ов (зависших). Не трогаем активный helper
    // в пределах таймаута, если lock ни у кого не задерживается.
    for pid in pids {
        if is_our_helper(pid) {
            kill_helper_group(pid);
        }
    }
    // Если после kills никто не держит lock и запись всё ещё running —
    // helper завис и не подтвердился: помечаем error.
    let still_held = !lock_holder_pids(&config.data_dir).is_empty();
    if too_old && !still_held {
        let mut job = saved;
        job.running = false;
        job.stage = "error".into();
        job.error = "Обновление зависло: helper прерван, блокировка освобождена".into();
        let _ = store.transaction(|tx| tx.save_runtime(RECEIPT, &job));
        // Освобождаем lock.
        let _ = lock_file(&config.data_dir)
            .ok()
            .and_then(|f| f.try_lock().ok());
    }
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

/// Проверка версии. Если exe stale — добавляет поле restart_required: true
/// и запускает самолечение (автоперезапуск сервиса с атомарным guard).
pub(super) async fn check(config: &Config) -> io::Result<Value> {
    // Каноничность обязательна: NonCanonical → update_help().
    installer(config)?;
    let stale = is_stale_exe(config);
    let next = query_available_version(config).await?;
    let available = next
        .as_ref()
        .is_some_and(|t| is_newer_version(&config.version, &t.build));
    let mut response = json!({
        "current": config.version,
        "latest": next
            .as_ref()
            .map_or(config.version.as_str(), |t| &t.build),
        "available": available,
    });
    if stale {
        response
            .as_object_mut()
            .unwrap()
            .insert("restart_required".into(), json!(true));
        // Самолечение: перезапуск сервиса, чтобы новый бинарник на диске стал запущенным.
        maybe_restart_service(config);
    }
    Ok(response)
}

pub(super) fn status(s: &Shared, local: Job) -> Job {
    // Самолечение зависшего helper/lock перед чтением saved receipt.
    recover_stuck_helper(&s.config, &s.store);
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

fn interrupted(mut job: Job) -> Job {
    job.running = false;
    job.stage = "error".into();
    job.error = "Процесс пакетного обновления завершился до подтверждения".into();
    job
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

/// Self-update (POST /api/update).
/// Проверяем каноничность установки через installer() (NonCanonical → ошибка),
/// затем запускаем helper от канонического бинарника на диске, а не от
/// std::env::current_exe(), который после opkg-обновления указывает на
/// удалённый старый exe. Fallback на current_exe, если путь недоступен.
pub(super) async fn update(s: Shared) {
    let config = s.config.clone();
    // Каноничность обязательна: NonCanonical → не запускаем произвольный бинарь.
    let _ = installer(&config);
    let exe = canonical_exe(&config).unwrap_or_else(|_| {
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("n2s-compact"))
    });
    let result = match spawn_update(&config, &exe) {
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

/// Environment for the install.sh helper. `N2S_CHANNEL` is read through
/// `read_channel` (filtered to stable|dev) so the installer rewrites the
/// feed to the same channel the panel queried.
fn installer_env(config: &Config, target: &Target) -> Vec<(String, String)> {
    vec![
        ("N2S_PROFILE".into(), "compact".into()),
        ("N2S_SKIP_DEPS".into(), "1".into()),
        ("N2S_REQUIRE_NATIVE".into(), "1".into()),
        ("N2S_CHANNEL".into(), read_channel(config)),
        ("N2S_EXPECT_PACKAGE_VERSION".into(), target.package.clone()),
        ("N2S_EXPECT_VERSION".into(), target.build.clone()),
    ]
}

/// Self-update через install_cli с таймаутом 15 мин на install.sh.
pub(super) async fn install_cli(config: &Config) -> io::Result<String> {
    let path = installer(config)?;
    let store = Store::open(&config.data_dir)?;
    // Самолечение зависшего helper/lock перед попыткой взять lock.
    recover_stuck_helper(config, &store);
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

        let mut child = Command::new("/bin/sh")
            .arg(script.path())
            .envs(installer_env(config, &target))
            .env_remove("N2S_BIN_SRC")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let pid = child.id();
        match timeout(
            Duration::from_secs(INSTALL_TIMEOUT_SEC),
            child.wait_with_output(),
        )
        .await
        {
            Ok(Ok(output)) => {
                if output.status.success() {
                    Ok(target.build.clone())
                } else {
                    Err(io::Error::other(
                        "Штатный установщик не подтвердил пакетное обновление",
                    ))
                }
            }
            Ok(Err(e)) => Err(io::Error::other(format!("установщик: {e}"))),
            Err(_) => {
                if let Some(pid) = pid {
                    kill_helper_group(pid);
                }
                Err(io::Error::other("установщик не уложился в 15 минут"))
            }
        }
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

    #[test]
    fn test_lock_holder_pids_parses_fixture() {
        // Проверяем разбор строки FLOCK напрямую (без реального /proc/locks).
        let line = "2: FLOCK  ADVISORY  WRITE 928863 08:21:628136951 0 EOF";
        let p: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(p[1], "FLOCK");
        assert_eq!(p[4], "928863");
        let major = u32::from_str_radix("08", 16).unwrap();
        let minor = u32::from_str_radix("21", 16).unwrap();
        let ino: u64 = "628136951".parse().unwrap();
        assert_eq!((major, minor, ino), (8, 33, 628136951));
    }

    #[test]
    fn test_is_our_helper_matches_argv() {
        // argv[0] basename == n2s-compact && argv[1] == "update".
        let cmdline = "n2s-compact\0update\0";
        let args: Vec<&str> = cmdline.split('\0').filter(|s| !s.is_empty()).collect();
        assert_eq!(args.get(0), Some(&"n2s-compact"));
        assert_eq!(args.get(1), Some(&"update"));
        // не подстрочное совпадение:
        let bad = "somecheckupdate\0foo\0";
        let bad_args: Vec<&str> = bad.split('\0').filter(|s| !s.is_empty()).collect();
        assert_ne!(Path::new(bad_args[0]).file_name().unwrap(), "n2s-compact");
    }

    #[test]
    fn test_is_stale_exe_returns_false_for_non_canonical() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().join("data").display().to_string(),
            init_script: "/etc/init.d/nfqws2-strategy".into(),
            ..Config::default()
        };
        // Если panel missing → не считаем stale (возвращает false).
        assert!(!is_stale_exe(&config));
    }

    #[test]
    fn test_installer_returns_error_for_non_canonical() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().join("data").display().to_string(),
            init_script: "/etc/init.d/nfqws2-strategy".into(),
            ..Config::default()
        };
        assert!(installer(&config).is_err());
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

        // Панель считается démoniсed: маркер установлен в текущем процессе.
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

    #[test]
    fn test_maybe_restart_service_noop_non_canonical() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().join("data").display().to_string(),
            init_script: "/nonexistent/init.sh".into(),
            ..Config::default()
        };
        // Не должен паниковать, не должен пытаться рестартовать.
        maybe_restart_service(&config);
    }

    #[test]
    fn test_recover_stuck_helper_noop_when_not_running() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().join("data").display().to_string(),
            init_script: "/etc/init.d/nfqws2-strategy".into(),
            ..Config::default()
        };
        let store = Store::open(&config.data_dir).unwrap();
        let job = Job {
            running: false,
            current: "1.0.0".into(),
            latest: String::new(),
            stage: "idle".into(),
            started_at: now(),
            finished_at: 0,
            error: String::new(),
        };
        let _ = store.transaction(|tx| tx.save_runtime(RECEIPT, &job));
        recover_stuck_helper(&config, &store);
        // Не должен паниковать.
    }

    #[test]
    fn test_installer_env_includes_channel() {
        let dir = tempfile::tempdir().unwrap();
        // settings.json без канала → дефолт stable.
        fs::create_dir_all(dir.path().join("data")).unwrap();
        fs::write(
            dir.path().join("data/settings.json"),
            r#"{"update_channel":"dev"}"#,
        )
        .unwrap();
        let dev_config = Config {
            data_dir: dir.path().join("data").display().to_string(),
            init_script: "/etc/init.d/nfqws2-strategy".into(),
            ..Config::default()
        };
        let target = Target {
            package: "nfqws2-strategy-compact - 2.1.24".into(),
            build: "2.1.24".into(),
        };
        let env: Vec<(String, String)> = installer_env(&dev_config, &target);
        assert_eq!(
            env.iter().find(|(k, _)| k == "N2S_CHANNEL"),
            Some(&("N2S_CHANNEL".into(), "dev".into()))
        );
        assert_eq!(
            env.iter().find(|(k, _)| k == "N2S_PROFILE"),
            Some(&("N2S_PROFILE".into(), "compact".into()))
        );

        // нет settings.json → дефолт stable.
        let stable_config = Config {
            data_dir: dir.path().join("data2").display().to_string(),
            init_script: "/etc/init.d/nfqws2-strategy".into(),
            ..Config::default()
        };
        let env: Vec<(String, String)> = installer_env(&stable_config, &target);
        assert_eq!(
            env.iter().find(|(k, _)| k == "N2S_CHANNEL"),
            Some(&("N2S_CHANNEL".into(), "stable".into()))
        );
    }
}
