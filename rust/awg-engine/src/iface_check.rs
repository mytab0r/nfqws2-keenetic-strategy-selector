//! Проверка свободы имени интерфейса перед созданием `awgN`.
//!
//! Проверяются три условия: `/sys/class/net/<iface>` не существует, сокет не
//! занят (через `Runner`), маркер владельца свободен. `nwg*` никогда не
//! трогается — интерфейсы прошивки создаются и удаляются только самой прошивкой.

use nfqws2_router_command::Runner;
use std::{
    io,
    os::fd::AsRawFd,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Путь к маркеру владельца интерфейса (рядом с UAPI-сокетом).
fn owner_marker_path(root: &Path, iface: &str) -> PathBuf {
    root.join("var/run/amneziawg")
        .join(format!("{iface}.n2s-owner"))
}

/// Проверить, что имя `iface` свободно перед созданием `awgN`.
///
/// Проверки (по порядку):
/// 1. `nwg*` — движок прошивки, никогда не трогаем, возврат `Ok`.
/// 2. `/sys/class/net/<iface>` уже существует — интерфейс занят → ошибка.
/// 3. занятость сокета — `ip link show <iface>` через `Runner` удалась → занят → ошибка.
/// 4. маркер владельца `<root>/var/run/amneziawg/<iface>.n2s-owner` — flock не удался → занят → ошибка.
///
/// Чужой/занятый интерфейс → явная ошибка, без удаления и без перепривязки.
#[cfg(unix)]
pub fn check_interface(root: &Path, iface: &str, runner: &dyn Runner) -> io::Result<()> {
    if iface.starts_with("nwg") {
        return Ok(());
    }
    let net = root.join("sys/class/net").join(iface);
    if net.try_exists()? {
        return Err(io::Error::other(format!(
            "интерфейс {iface} уже существует"
        )));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    match runner.run("ip", &["link", "show", iface], deadline) {
        Ok(_) => {
            return Err(io::Error::other(format!(
                "интерфейс {iface} занят другим процессом"
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let marker = owner_marker_path(root, iface);
    if marker.try_exists()? {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&marker)?;
        let meta = file.metadata()?;
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::other(format!(
                "интерфейс {iface} принадлежит другому владельцу"
            )));
        }
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::other(format!(
                "интерфейс {iface} занят другим менеджером"
            )));
        }
    }
    Ok(())
}

/// На не-Unix платформах проверка не применима — имя считается свободным.
#[cfg(not(unix))]
pub fn check_interface(_root: &Path, _iface: &str, _runner: &dyn Runner) -> io::Result<()> {
    Ok(())
}
