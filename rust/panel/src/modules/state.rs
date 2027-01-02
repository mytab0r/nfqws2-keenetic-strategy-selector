//! Детект статуса модуля: поиск бинаря в `paths`, `check_elf`, проба версии,
//! версия пакета через opkg/apk.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::modules::registry::{Module, ModuleKind};
use crate::packages;
use crate::update;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[allow(dead_code)] // потребители: http handler (1.3) и клиентский детект
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleState {
    Absent,
    Ready,
    Disabled,
    UpdateAvailable,
    Unknown,
    Error,
}

/// Контракт состояния модуля (design §2).
///
/// `source` — `feed` | `release` | `build` | `manual` | `""`.
/// `error` — пустая строка вместо `null`. Версии — пустая строка, если нет.
#[allow(dead_code)] // потребители: http handler (1.3) и клиентский детект
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleStatus {
    pub id: &'static str,
    pub title: &'static str,
    pub kind: ModuleKind,
    pub installed: bool,
    pub state: ModuleState,
    pub version: String,
    pub available_version: String,
    /// SHA256 файла бинаря, когда версия не определена (`state=unknown`).
    pub sha256: String,
    pub source: &'static str,
    pub enabled: bool,
    pub error: String,
}

impl ModuleStatus {
    /// JSON-контракт design §2 (одна форма для `GET /api/modules` и установки).
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::json;
        json!({
            "id": self.id,
            "title": self.title,
            "kind": match self.kind {
                ModuleKind::Binary => "binary",
                ModuleKind::Package => "package",
            },
            "installed": self.installed,
            "version": self.version,
            "available_version": self.available_version,
            "sha256": self.sha256,
            "source": self.source,
            "enabled": self.enabled,
            "state": match self.state {
                ModuleState::Absent => "absent",
                ModuleState::Ready => "ready",
                ModuleState::Disabled => "disabled",
                ModuleState::UpdateAvailable => "update_available",
                ModuleState::Unknown => "unknown",
                ModuleState::Error => "error",
            },
            "error": self.error,
        })
    }
}

/// Ищет бинарь модуля только в `module.paths` (whitelist `TRUSTED_PATHS` из
/// реестра), не сканируя глобальный PATH.
#[allow(dead_code)] // потребитель: HTTP handler (задача 1.3)
fn find_binary(module: &Module) -> Option<std::path::PathBuf> {
    let name = module.binary?;
    for dir in module.paths {
        let path = Path::new(dir).join(name);
        if is_executable(&path) {
            return Some(path);
        }
    }
    None
}

#[allow(dead_code)]
fn is_executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    meta.is_file()
}

/// Источник модуля по дескриптору: откуда он мог быть установлен.
#[allow(dead_code)]
fn module_source(module: &Module) -> &'static str {
    if module.feed_package.is_some() {
        "feed"
    } else if module.release_asset.is_some() {
        "release"
    } else if module.build_resource.is_some() {
        "build"
    } else {
        "manual"
    }
}

/// Читает первые 20 байт файла (ELF ident).
#[allow(dead_code)]
fn read_elf_ident(path: &Path) -> Option<[u8; 20]> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut ident = [0u8; 20];
    file.read_exact(&mut ident).ok()?;
    Some(ident)
}

/// Запускает команду с жёстким таймаутом. `None` при таймауте/ошибке запуска.
#[allow(dead_code)]
fn run_with_timeout(cmd: &mut Command, timeout: Duration) -> Option<std::process::Output> {
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.stdin(Stdio::null());
    let child = cmd.spawn().ok()?;
    let pid = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let out = child.wait_with_output().ok();
        let _ = tx.send(out);
    });
    match rx.recv_timeout(timeout) {
        Ok(Some(out)) if out.status.success() => Some(out),
        Ok(_) => None,
        Err(_) => {
            let _ = std::process::Command::new("kill")
                .arg("-9")
                .arg(pid.to_string())
                .spawn();
            None
        }
    }
}

/// Пробует версию бинаря: запускает `version_args` с таймаутом 2 с, парсит
/// `version_parser`.
pub(crate) fn probe_version(module: &Module, path: &Path) -> Option<String> {
    let args = module.version_args?;
    let mut cmd = Command::new(path);
    cmd.args(args);
    let output = run_with_timeout(&mut cmd, PROBE_TIMEOUT)?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    (module.version_parser?)(&text)
}

/// Версия установленного пакета из фида через опkg/apk с таймаутом 2 с.
/// `manager` — путь к менеджеру (шов для юнит-теста), `apk` — признак apk.
/// Возвращает `None`, если пакет не установлен или менеджер не отчитался об успехе.
#[allow(dead_code)] // шов для юнит-теста package_version
fn package_version_cmd(manager: &Path, apk: bool, pkg: &str) -> Option<String> {
    package_version_cmd_with_timeout(manager, apk, pkg, PROBE_TIMEOUT)
}

fn package_version_cmd_with_timeout(
    manager: &Path,
    apk: bool,
    pkg: &str,
    timeout: Duration,
) -> Option<String> {
    let args = if apk {
        // `apk info -v <pkg>` → "nfqws2-strategy-awgtun-1.19.36-r0"
        &["info", "-v", pkg][..]
    } else {
        &["status", pkg][..]
    };
    let mut cmd = Command::new(manager);
    cmd.args(args);
    let output = run_with_timeout(&mut cmd, timeout)?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let version = if apk {
        text.lines()
            .next()
            .and_then(|line| line.strip_prefix(&format!("{pkg}-")).map(|v| v.trim()))
    } else {
        // `opkg status <pkg>` → "Package: ...\nVersion: 1.19.36-1\n..."
        text.lines()
            .find(|l| l.starts_with("Version: "))?
            .strip_prefix("Version: ")
            .map(|v| v.trim())
    };
    let version = version?;
    (!version.is_empty()).then_some(version.to_string())
}

/// Версия установленного фид-пакета модуля (None, если пакета/менеджера нет).
#[allow(dead_code)] // потребитель: HTTP handler (задача 1.3)
fn package_version(module: &Module) -> Option<String> {
    let pkg = module.feed_package?;
    let (manager, apk) = packages::find_manager(true).ok()?;
    package_version_cmd(&manager, apk, pkg)
}

/// Убирает ревизию пакета (`-r<N>` / `-<N>` в конце) и ведущий `v`, чтобы
/// сравнивать только upstream-версию. `1.19.36-r0` → `1.19.36`.
/// Режем только если часть до дефиса — чистая версия (цифры и точки), иначе
/// `-1` в `2.0.0-ea-1` не принимается за ревизию.
#[allow(dead_code)]
fn normalize_version(v: &str) -> String {
    let v = v.trim_start_matches('v');
    if let Some((base, rev)) = v.rsplit_once('-') {
        let rev = rev.strip_prefix('r').unwrap_or(rev);
        if !rev.is_empty()
            && rev.bytes().all(|b| b.is_ascii_digit())
            && base.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return base.to_string();
        }
    }
    v.to_string()
}

/// Доступно ли обновление: `available` новее установленной `installed`
/// (ревизия пакета и ведущий `v` не учитываются; невалидные версии — `false`).
#[allow(dead_code)] // потребитель: детект и POST /api/modules/{id}/update
pub(crate) fn is_update_available(installed: &str, available: &str) -> bool {
    !available.trim().is_empty()
        && update::is_newer_version(&normalize_version(installed), &normalize_version(available))
}

/// SHA256 файла (hex). `None` при ошибке чтения.
fn sha256_file(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Исполнитель пакетного модуля: `<root>/<id>/nfqws2-<id>`.
pub(crate) fn package_worker(root: &Path, id: &str) -> std::path::PathBuf {
    root.join(id).join(format!("nfqws2-{id}"))
}

/// Проверка установленного пакетного модуля (как `verify_module` в
/// `packages.rs`): исполнитель существует, исполняем и не пуст.
pub(crate) fn verify_package_worker(root: &Path, id: &str) -> std::io::Result<()> {
    let worker = package_worker(root, id);
    if !is_executable(&worker) || worker.metadata().map(|m| m.len()).unwrap_or(0) == 0 {
        return Err(std::io::Error::other(format!(
            "Отсутствует исполнитель модуля {id}"
        )));
    }
    Ok(())
}

/// Детект статуса модуля.
/// Порядок вычисления: absent → disabled → error → unknown → ready/update_available.
#[allow(dead_code)] // потребитель: HTTP handler (задача 1.3)
pub fn detect(module: &Module, enabled: bool, available_version: Option<&str>) -> ModuleStatus {
    detect_with(module, enabled, available_version, probe_version)
}

/// Детект со швом на пробу версии (для юнит-тестов — не запускать реальный
/// бинарь). `probe` принимает `(&module, &bin_path)` и возвращает версию.
#[allow(dead_code)] // потребитель: HTTP handler (задача 1.3)
pub fn detect_with(
    module: &Module,
    enabled: bool,
    available_version: Option<&str>,
    probe: impl Fn(&Module, &Path) -> Option<String>,
) -> ModuleStatus {
    detect_full(module, enabled, available_version, probe, package_version)
}

/// Детект с швами на пробу версии и на версию пакета (юнит-тесты).
pub(crate) fn detect_full(
    module: &Module,
    enabled: bool,
    available_version: Option<&str>,
    probe: impl Fn(&Module, &Path) -> Option<String>,
    package: impl Fn(&Module) -> Option<String>,
) -> ModuleStatus {
    if module.kind == ModuleKind::Package {
        return detect_package_in(
            &crate::assets::module_dir(),
            module,
            enabled,
            available_version,
            package,
        );
    }
    let available = available_version.unwrap_or("").to_string();
    let source = module_source(module);

    // 1. Ищем бинарь
    let bin_path = match find_binary(module) {
        Some(p) => p,
        None => {
            return ModuleStatus {
                id: module.id,
                title: module.title,
                kind: module.kind,
                installed: false,
                state: ModuleState::Absent,
                version: String::new(),
                available_version: available,
                sha256: String::new(),
                source: "",
                enabled,
                error: format!(
                    "бинарь `{}` не найден",
                    module.binary.unwrap_or("<неизвестно>")
                ),
            };
        }
    };

    // 2. Отключён пользователем
    if !enabled {
        return ModuleStatus {
            id: module.id,
            title: module.title,
            kind: module.kind,
            installed: true,
            state: ModuleState::Disabled,
            version: String::new(),
            available_version: available,
            sha256: String::new(),
            source,
            enabled,
            error: String::new(),
        };
    }

    // 3. Проверяем ELF
    let ident = match read_elf_ident(&bin_path) {
        Some(i) => i,
        None => {
            return ModuleStatus {
                id: module.id,
                title: module.title,
                kind: module.kind,
                installed: true,
                state: ModuleState::Error,
                version: String::new(),
                available_version: available,
                sha256: String::new(),
                source,
                enabled,
                error: "не удалось прочитать бинарь".into(),
            };
        }
    };
    if crate::release_assets::check_elf(&ident).is_err() {
        return ModuleStatus {
            id: module.id,
            title: module.title,
            kind: module.kind,
            installed: true,
            state: ModuleState::Error,
            version: String::new(),
            available_version: available,
            sha256: String::new(),
            source,
            enabled,
            error: "не ELF для этой архитектуры".into(),
        };
    }

    // 4. Проба версии бинаря (через шов), затем версия фид-пакета.
    let version = probe(module, &bin_path).or_else(|| package(module));
    let version = match version {
        Some(v) => v,
        None => {
            return ModuleStatus {
                id: module.id,
                title: module.title,
                kind: module.kind,
                installed: true,
                state: ModuleState::Unknown,
                version: String::new(),
                available_version: available,
                sha256: sha256_file(&bin_path).unwrap_or_default(),
                source,
                enabled,
                error: "версия не определена".into(),
            };
        }
    };

    // 5. Сравнение с версией из фида (нормализуем ревизию пакета).
    let is_update = is_update_available(&version, &available);
    let state = if is_update {
        ModuleState::UpdateAvailable
    } else {
        ModuleState::Ready
    };

    ModuleStatus {
        id: module.id,
        title: module.title,
        kind: module.kind,
        installed: true,
        state,
        version,
        available_version: available,
        sha256: String::new(),
        source,
        enabled,
        error: String::new(),
    }
}

/// Детект пакетного модуля по каталогу модулей `root`.
pub(crate) fn detect_package_in(
    root: &Path,
    module: &Module,
    enabled: bool,
    available_version: Option<&str>,
    package: impl Fn(&Module) -> Option<String>,
) -> ModuleStatus {
    let available = available_version.unwrap_or("").to_string();
    let source = module_source(module);
    let base = |installed, state, error| ModuleStatus {
        id: module.id,
        title: module.title,
        kind: module.kind,
        installed,
        state,
        version: String::new(),
        available_version: available.clone(),
        sha256: String::new(),
        source: if installed { source } else { "" },
        enabled,
        error,
    };
    if verify_package_worker(root, module.id).is_err() {
        return base(
            false,
            ModuleState::Absent,
            format!("исполнитель модуля `{}` не найден", module.id),
        );
    }
    if !enabled {
        return base(true, ModuleState::Disabled, String::new());
    }
    let worker = package_worker(root, module.id);
    let ident = match read_elf_ident(&worker) {
        Some(i) => i,
        None => {
            return base(
                true,
                ModuleState::Error,
                "не удалось прочитать файл модуля".into(),
            )
        }
    };
    if crate::release_assets::check_elf(&ident).is_err() {
        return base(
            true,
            ModuleState::Error,
            "не ELF для этой архитектуры".into(),
        );
    }
    let Some(version) = package(module) else {
        let mut status = base(true, ModuleState::Unknown, "версия не определена".into());
        status.sha256 = sha256_file(&worker).unwrap_or_default();
        return status;
    };
    let state = if is_update_available(&version, &available) {
        ModuleState::UpdateAvailable
    } else {
        ModuleState::Ready
    };
    let mut status = base(true, state, String::new());
    status.version = version;
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::registry::REGISTRY;
    use std::{fs, os::unix::fs::PermissionsExt, path::Path};
    use tempfile::tempdir;

    fn test_module(id: &'static str) -> Module {
        Module {
            id,
            title: "Test",
            kind: ModuleKind::Binary,
            binary: Some(id),
            paths: &["/opt/bin", "/opt/sbin"],
            version_args: Some(&["-v"]),
            version_parser: Some(|output| {
                output
                    .trim()
                    .strip_prefix("n2s-proxy ")
                    .map(|v| v.to_string())
            }),
            feed_package: Some("nfqws2-strategy-awgtun"),
            release_asset: None,
            build_resource: None,
            daemon: Some(id),
        }
    }

    fn set_exec(path: &Path) {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    fn status_absent() -> ModuleStatus {
        ModuleStatus {
            id: "nonexistent-binary-xyz",
            title: "Test",
            kind: ModuleKind::Binary,
            installed: false,
            state: ModuleState::Absent,
            version: String::new(),
            available_version: String::new(),
            sha256: String::new(),
            source: "",
            enabled: true,
            error: "бинарь `nonexistent-binary-xyz` не найден".into(),
        }
    }

    #[test]
    fn is_update_available_compares_versions() {
        assert!(is_update_available("1.19.36", "1.20.0"));
        assert!(is_update_available("1.19.36-r0", "1.20.0-r1"));
        assert!(is_update_available("v1.19.36", "v1.20.0"));
        assert!(!is_update_available("1.19.36", "1.19.36"));
        assert!(!is_update_available("1.19.36-r0", "1.19.36"));
        assert!(!is_update_available("1.20.0", "1.19.36"));
        assert!(!is_update_available("1.19.36", ""));
        assert!(!is_update_available("1.19.36", "invalid"));
        assert!(!is_update_available("invalid", "1.20.0"));
    }

    #[test]
    fn detect_absent_when_no_binary() {
        let module = test_module("nonexistent-binary-xyz");
        let status = detect(&module, true, None);
        assert_eq!(status, status_absent());
        assert!(!status.installed);
        assert!(status.source.is_empty());
    }

    #[test]
    fn detect_disabled_when_enabled_false() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("awgtun-cli");
        fs::write(&bin, "#!/bin/sh\necho n2s-proxy v0.1.0\n").unwrap();
        set_exec(&bin);
        let mut module = test_module("awgtun-cli");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect(&module, false, None);
        assert_eq!(status.state, ModuleState::Disabled);
        assert!(status.installed);
        assert_eq!(status.source, "feed");
        assert_eq!(status.version, "");
        assert_eq!(status.error, "");
    }

    #[test]
    fn detect_error_when_not_elf() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("awgtun-cli");
        fs::write(&bin, "#!/bin/sh\necho n2s-proxy v0.1.0\n").unwrap();
        set_exec(&bin);
        let mut module = test_module("awgtun-cli");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect(&module, true, None);
        assert_eq!(status.state, ModuleState::Error);
        assert!(status.installed);
        assert!(!status.error.is_empty());
    }

    #[test]
    fn detect_unknown_when_elf_but_version_none() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("awgtun-cli");
        write_elf_ident_for_host(&bin);
        set_exec(&bin);
        let mut module = test_module("awgtun-cli");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        // Проба возвращает None — версия не определена.
        let status = detect_with(&module, true, None, |_, _| None);
        assert_eq!(status.state, ModuleState::Unknown);
        assert!(status.installed);
        assert_eq!(status.version, "");
        assert!(!status.error.is_empty());
    }

    #[test]
    fn detect_ready_when_version_matches_available() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("awgtun-cli");
        write_elf_ident_for_host(&bin);
        set_exec(&bin);
        let mut module = test_module("awgtun-cli");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        // Фейковая проба возвращает версию без запуска бинарника.
        let status = detect_with(&module, true, Some("1.19.36"), |_, _| {
            Some("1.19.36".to_string())
        });
        assert_eq!(status.state, ModuleState::Ready);
        assert_eq!(status.version, "1.19.36");
        assert_eq!(status.available_version, "1.19.36");
        assert_eq!(status.error, "");
    }

    #[test]
    fn detect_update_available_when_feed_newer() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("awgtun-cli");
        write_elf_ident_for_host(&bin);
        set_exec(&bin);
        let mut module = test_module("awgtun-cli");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect_with(&module, true, Some("1.20.0"), |_, _| {
            Some("1.19.0".to_string())
        });
        assert_eq!(status.state, ModuleState::UpdateAvailable);
        assert_eq!(status.version, "1.19.0");
        assert_eq!(status.available_version, "1.20.0");
    }

    #[test]
    fn detect_no_update_when_revision_only_differs() {
        // Установленная 1.19.36-r0 и доступная 1.19.36 — одинаковая upstream,
        // ревизия пакета не должна давать ложный update_available.
        let dir = tempdir().unwrap();
        let bin = dir.path().join("awgtun-cli");
        write_elf_ident_for_host(&bin);
        set_exec(&bin);
        let mut module = test_module("awgtun-cli");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect_with(&module, true, Some("1.19.36"), |_, _| {
            Some("1.19.36-r0".to_string())
        });
        assert_eq!(status.state, ModuleState::Ready);
        assert_eq!(status.version, "1.19.36-r0");
    }

    #[test]
    fn detect_update_available_when_revision_newer() {
        // Более новая upstream-версия даёт update_available даже если обе
        // версии имеют ревизию пакета.
        let dir = tempdir().unwrap();
        let bin = dir.path().join("awgtun-cli");
        write_elf_ident_for_host(&bin);
        set_exec(&bin);
        let mut module = test_module("awgtun-cli");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect_with(&module, true, Some("1.20.0-r1"), |_, _| {
            Some("1.19.36-r0".to_string())
        });
        assert_eq!(status.state, ModuleState::UpdateAvailable);
        assert_eq!(status.version, "1.19.36-r0");
        assert_eq!(status.available_version, "1.20.0-r1");
    }

    /// Пишет валидный 20-байтовый ELF-ident для текущей архитектуры хоста,
    /// достаточный для прохождения `check_elf`. Файл не запускается — проба
    /// версии подменяется швом в `detect_with`.
    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "mips"
    ))]
    fn write_elf_ident_for_host(path: &Path) {
        use std::io::Write;
        let arch = match std::env::consts::ARCH {
            "x86_64" => 62u16,
            "aarch64" => 183,
            "arm" => 40,
            "mips" => 8,
            _ => 0,
        };
        let (class, data) = if cfg!(target_pointer_width = "64") {
            (
                2u8,
                if cfg!(target_endian = "little") {
                    1u8
                } else {
                    2u8
                },
            )
        } else {
            (
                1u8,
                if cfg!(target_endian = "little") {
                    1u8
                } else {
                    2u8
                },
            )
        };
        let mut ident = [0u8; 20];
        ident[..4].copy_from_slice(b"\x7fELF");
        ident[4] = class;
        ident[5] = data;
        ident[6] = 1; // EV_CURRENT
        let machine = if cfg!(target_endian = "little") {
            arch.to_le_bytes()
        } else {
            arch.to_be_bytes()
        };
        ident[18..20].copy_from_slice(&machine);
        let mut file = std::fs::File::create(path).unwrap();
        file.write_all(&ident).unwrap();
    }

    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "mips"
    )))]
    fn write_elf_ident_for_host(path: &Path) {
        // Неподдерживаемая архитектура хоста: пишем не-ELF, чтобы check_elf
        // отверг файл (тест ready/update_available не относится к этой платформе).
        std::fs::write(path, b"not-elf").unwrap();
    }

    #[test]
    fn package_version_cmd_apk_parses_installed_version_with_revision() {
        let dir = tempdir().unwrap();
        let pm = dir.path().join("apk");
        fs::write(&pm, "#!/bin/sh\necho 'nfqws2-strategy-awgtun-1.19.36-r0'\n").unwrap();
        set_exec(&pm);
        assert_eq!(
            package_version_cmd_with_timeout(
                &pm,
                true,
                "nfqws2-strategy-awgtun",
                Duration::from_secs(10)
            )
            .as_deref(),
            Some("1.19.36-r0")
        );
    }

    #[test]
    fn package_version_cmd_apk_parses_installed_version_no_revision() {
        let dir = tempdir().unwrap();
        let pm = dir.path().join("apk");
        fs::write(&pm, "#!/bin/sh\necho 'nfqws2-strategy-awgtun-1.19.36'\n").unwrap();
        set_exec(&pm);
        assert_eq!(
            package_version_cmd_with_timeout(
                &pm,
                true,
                "nfqws2-strategy-awgtun",
                Duration::from_secs(10)
            )
            .as_deref(),
            Some("1.19.36")
        );
    }

    #[test]
    fn package_version_cmd_opkg_parses_installed_version() {
        let dir = tempdir().unwrap();
        let pm = dir.path().join("opkg");
        fs::write(
            &pm,
            "#!/bin/sh\necho 'Package: nfqws2-strategy-awgtun\nVersion: 1.19.36-1\n'\n",
        )
        .unwrap();
        set_exec(&pm);
        assert_eq!(
            package_version_cmd_with_timeout(
                &pm,
                false,
                "nfqws2-strategy-awgtun",
                Duration::from_secs(10)
            )
            .as_deref(),
            Some("1.19.36-1")
        );
    }

    #[test]
    fn package_version_cmd_none_when_not_installed() {
        let dir = tempdir().unwrap();
        let pm = dir.path().join("opkg");
        fs::write(&pm, "#!/bin/sh\nexit 1\n").unwrap();
        set_exec(&pm);
        assert!(
            package_version_cmd_with_timeout(&pm, false, "missing", Duration::from_secs(10))
                .is_none()
        );
    }

    #[test]
    fn probe_version_respects_timeout() {
        // Скрипт спит дольше таймаута — проба должна вернуть None.
        let dir = tempdir().unwrap();
        let script = dir.path().join("sleeper");
        fs::write(&script, "#!/bin/sh\nsleep 5\necho n2s-proxy v0.1.0\n").unwrap();
        set_exec(&script);
        let module = test_module("awgtun-cli");
        assert!(probe_version(&module, &script).is_none());
    }

    #[test]
    fn normalize_version_strips_package_revision() {
        assert_eq!(normalize_version("1.19.36-r0"), "1.19.36");
        assert_eq!(normalize_version("1.19.36-1"), "1.19.36");
        assert_eq!(normalize_version("v1.19.36"), "1.19.36");
        assert_eq!(normalize_version("1.19.36"), "1.19.36");
        assert_eq!(normalize_version("2.0.0-ea-1"), "2.0.0-ea-1");
        assert_eq!(normalize_version("1.0.0-ea-1"), "1.0.0-ea-1");
    }

    #[test]
    fn find_binary_found_in_paths() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("awgtun-cli");
        fs::write(&bin, "#!/bin/sh\n").unwrap();
        set_exec(&bin);
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        let module = Module {
            id: "awgtun-cli",
            title: "Test",
            kind: ModuleKind::Binary,
            binary: Some("awgtun-cli"),
            paths,
            version_args: Some(&["-v"]),
            version_parser: Some(|output| {
                output
                    .trim()
                    .strip_prefix("n2s-proxy ")
                    .map(|v| v.to_string())
            }),
            feed_package: Some("nfqws2-strategy-awgtun"),
            release_asset: None,
            build_resource: None,
            daemon: Some("awgtun-cli"),
        };
        let found = find_binary(&module);
        assert!(found.is_some());
        assert_eq!(found.unwrap(), bin);
    }

    #[test]
    fn find_binary_none_when_missing() {
        let module = Module {
            id: "awgtun-cli",
            title: "Test",
            kind: ModuleKind::Binary,
            binary: None,
            paths: &["/opt/nonexistent-bin", "/opt/nonexistent-sbin"],
            version_args: Some(&["-v"]),
            version_parser: Some(|output| {
                output
                    .trim()
                    .strip_prefix("n2s-proxy ")
                    .map(|v| v.to_string())
            }),
            feed_package: Some("nfqws2-strategy-awgtun"),
            release_asset: None,
            build_resource: None,
            daemon: Some("awgtun-cli"),
        };
        assert!(find_binary(&module).is_none());
    }

    #[test]
    fn find_binary_ignores_global_path() {
        // Бинарь есть только в PATH (через текущий каталог), но не в module.paths — не найден.
        let module = test_module("awgtun-cli");
        assert!(find_binary(&module).is_none());
    }

    fn engine_in(dir: &Path) -> Module {
        let bin = dir.join("awgtun-cli");
        write_elf_ident_for_host(&bin);
        set_exec(&bin);
        let path: &'static str = Box::leak(dir.to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        let mut module = REGISTRY
            .iter()
            .find(|m| m.id == "awgtun-cli")
            .expect("awgtun-cli")
            .clone();
        module.paths = paths;
        module
    }

    #[test]
    fn engine_detect_falls_back_to_package_version_without_version_flag() {
        // У awgtun-cli нет `--version`: проба возвращает None, версия
        // берётся из установленного пакета фида.
        let dir = tempdir().unwrap();
        let module = engine_in(dir.path());
        assert!(module.version_args.is_none());
        let status = detect_full(
            &module,
            true,
            Some("2.1.0-r1"),
            |_, _| None,
            |_| Some("2.1.0-r0".to_string()),
        );
        assert_eq!(status.state, ModuleState::Ready);
        assert_eq!(status.version, "2.1.0-r0");
        assert_eq!(status.sha256, "");
    }

    #[test]
    fn engine_detect_unknown_reports_file_sha256() {
        let dir = tempdir().unwrap();
        let module = engine_in(dir.path());
        let status = detect_full(&module, true, None, |_, _| None, |_| None);
        assert_eq!(status.state, ModuleState::Unknown);
        assert_eq!(status.version, "");
        assert_eq!(status.sha256.len(), 64);
        let bytes = fs::read(dir.path().join("awgtun-cli")).unwrap();
        use sha2::Digest;
        let expected: String = sha2::Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(status.sha256, expected);
    }

    #[test]
    fn engine_detect_absent_without_binary() {
        let module = Module {
            paths: &["/opt/nonexistent-awg-bin"],
            ..REGISTRY
                .iter()
                .find(|m| m.id == "awgtun-cli")
                .expect("awgtun-cli")
                .clone()
        };
        let status = detect_full(&module, true, None, |_, _| None, |_| None);
        assert_eq!(status.state, ModuleState::Absent);
        assert!(!status.installed);
        assert_eq!(status.sha256, "");
    }

    fn package_module(id: &'static str) -> Module {
        REGISTRY
            .iter()
            .find(|m| m.id == id)
            .expect("package module")
            .clone()
    }

    fn package_module_worker(dir: &Path, id: &str) -> std::path::PathBuf {
        let worker = package_worker(dir, id);
        fs::create_dir_all(worker.parent().unwrap()).unwrap();
        write_elf_ident_for_host(&worker);
        set_exec(&worker);
        worker
    }

    #[test]
    fn package_module_absent_without_worker() {
        let dir = tempdir().unwrap();
        let module = package_module("trace");
        let status = detect_package_in(dir.path(), &module, true, None, |_| None);
        assert_eq!(status.kind, ModuleKind::Package);
        assert!(!status.installed);
        assert_eq!(status.state, ModuleState::Absent);
        assert!(status.error.contains("trace"));
    }

    #[test]
    fn package_module_ready_uses_package_version() {
        let dir = tempdir().unwrap();
        package_module_worker(dir.path(), "tgws");
        let module = package_module("tgws");
        let status = detect_package_in(dir.path(), &module, true, Some("1.2.0-r1"), |_| {
            Some("1.2.0-r0".to_string())
        });
        assert!(status.installed);
        assert_eq!(status.state, ModuleState::Ready);
        assert_eq!(status.version, "1.2.0-r0");
        assert_eq!(status.source, "feed");
    }

    #[test]
    fn package_module_disabled_and_update_available() {
        let dir = tempdir().unwrap();
        package_module_worker(dir.path(), "geo");
        let module = package_module("geo");
        let disabled = detect_package_in(dir.path(), &module, false, None, |_| {
            Some("1.0.0".to_string())
        });
        assert_eq!(disabled.state, ModuleState::Disabled);
        assert!(disabled.installed);
        let update = detect_package_in(dir.path(), &module, true, Some("2.0.0"), |_| {
            Some("1.0.0".to_string())
        });
        assert_eq!(update.state, ModuleState::UpdateAvailable);
        assert_eq!(update.available_version, "2.0.0");
    }

    #[test]
    fn package_module_unknown_with_sha256_and_error_when_not_elf() {
        let dir = tempdir().unwrap();
        let worker = package_module_worker(dir.path(), "trace");
        let module = package_module("trace");
        let unknown = detect_package_in(dir.path(), &module, true, None, |_| None);
        assert_eq!(unknown.state, ModuleState::Unknown);
        assert_eq!(unknown.sha256.len(), 64);

        fs::write(&worker, b"not-an-elf-file-in-twenty-bytes").unwrap();
        set_exec(&worker);
        let error = detect_package_in(dir.path(), &module, true, None, |_| {
            Some("1.0.0".to_string())
        });
        assert_eq!(error.state, ModuleState::Error);
        assert!(error.error.contains("ELF"));
    }

    #[test]
    fn package_module_verify_worker_requires_executable() {
        let dir = tempdir().unwrap();
        let worker = package_worker(dir.path(), "trace");
        fs::create_dir_all(worker.parent().unwrap()).unwrap();
        assert!(verify_package_worker(dir.path(), "trace").is_err());
        fs::write(&worker, b"data").unwrap();
        assert!(verify_package_worker(dir.path(), "trace").is_err());
        set_exec(&worker);
        assert!(verify_package_worker(dir.path(), "trace").is_ok());
    }
}
