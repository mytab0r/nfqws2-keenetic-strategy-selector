//! Детект статуса модуля: поиск бинаря в `paths`, `check_elf`, проба версии,
//! версия пакета через opkg/apk.

use std::path::Path;
use std::process::Command;

use crate::modules::registry::{Module, ModuleKind};
use crate::packages;
use crate::update;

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

#[allow(dead_code)] // потребители: http handler (1.3) и клиентский детект
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleStatus {
    pub id: &'static str,
    pub title: &'static str,
    pub kind: ModuleKind,
    pub state: ModuleState,
    pub version: Option<String>,
    pub available_version: Option<String>,
    pub source: Option<&'static str>,
    pub enabled: bool,
    pub error: Option<String>,
}

/// Ищет бинарь модуля только в `module.paths` (whitelist `TRUSTED_PATHS` из
/// реестра), не сканируя глобальный PATH.
#[allow(dead_code)] // потребитель: HTTP handler (задача 1.3)
fn find_binary(module: &Module) -> Option<(std::path::PathBuf, &'static str)> {
    let name = module.binary?;
    for dir in module.paths {
        let path = Path::new(dir).join(name);
        if is_executable(&path) {
            return Some((path, *dir));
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

/// Читает первые 20 байт файла (ELF ident).
#[allow(dead_code)]
fn read_elf_ident(path: &Path) -> Option<[u8; 20]> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut ident = [0u8; 20];
    file.read_exact(&mut ident).ok()?;
    Some(ident)
}

/// Пробует версию бинаря: запускает `version_args`, парсит `version_parser`.
#[allow(dead_code)]
fn probe_version(module: &Module, path: &Path) -> Option<String> {
    let args = module.version_args?;
    let output = Command::new(path).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    (module.version_parser?)(&text)
}

/// Версия установленного пакета из фида через опkg/apk.
/// `manager` — путь к менеджеру (шов для юнит-теста), `apk` — признак apk.
/// Возвращает `None`, если пакет не установлен или менеджер не отчитался об успехе.
#[allow(dead_code)] // шов для юнит-теста package_version
fn package_version_cmd(manager: &Path, apk: bool, pkg: &str) -> Option<String> {
    let args = if apk {
        &["info", pkg][..]
    } else {
        &["status", pkg][..]
    };
    let output = Command::new(manager).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let version = if apk {
        // `apk info <pkg>` → "nfqws2-strategy-mihomo-1.19.36"
        text.lines().next()?.rsplit_once('-')?.1
    } else {
        // `opkg status <pkg>` → "Package: ...\nVersion: 1.19.36-1\n..."
        text.lines()
            .find(|l| l.starts_with("Version: "))?
            .strip_prefix("Version: ")?
    };
    let version = version.trim();
    (!version.is_empty()).then_some(version.to_string())
}

/// Версия установленного фид-пакета модуля (None, если пакета/менеджера нет).
#[allow(dead_code)] // потребитель: HTTP handler (задача 1.3)
fn package_version(module: &Module) -> Option<String> {
    let pkg = module.feed_package?;
    let (manager, apk) = packages::find_manager(true).ok()?;
    package_version_cmd(&manager, apk, pkg)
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
    // 1. Ищем бинарь
    let (bin_path, bin_source) = match find_binary(module) {
        Some(found) => found,
        None => {
            return ModuleStatus {
                id: module.id,
                title: module.title,
                kind: module.kind,
                state: ModuleState::Absent,
                version: None,
                available_version: available_version.map(|s| s.to_string()),
                source: None,
                enabled,
                error: Some(format!(
                    "бинарь `{}` не найден",
                    module.binary.unwrap_or("<неизвестно>")
                )),
            };
        }
    };

    // 2. Отключён пользователем
    if !enabled {
        return ModuleStatus {
            id: module.id,
            title: module.title,
            kind: module.kind,
            state: ModuleState::Disabled,
            version: None,
            available_version: available_version.map(|s| s.to_string()),
            source: Some(bin_source),
            enabled,
            error: None,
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
                state: ModuleState::Error,
                version: None,
                available_version: available_version.map(|s| s.to_string()),
                source: Some(bin_source),
                enabled,
                error: Some("не удалось прочитать бинарь".into()),
            };
        }
    };
    if crate::release_assets::check_elf(&ident).is_err() {
        return ModuleStatus {
            id: module.id,
            title: module.title,
            kind: module.kind,
            state: ModuleState::Error,
            version: None,
            available_version: available_version.map(|s| s.to_string()),
            source: Some(bin_source),
            enabled,
            error: Some("не ELF для этой архитектуры".into()),
        };
    }

    // 4. Проба версии бинаря (через шов), затем версия фид-пакета.
    let version = probe(module, &bin_path).or_else(|| package_version(module));
    let version = match version {
        Some(v) => v,
        None => {
            return ModuleStatus {
                id: module.id,
                title: module.title,
                kind: module.kind,
                state: ModuleState::Unknown,
                version: None,
                available_version: available_version.map(|s| s.to_string()),
                source: Some(bin_source),
                enabled,
                error: Some("версия не определена".into()),
            };
        }
    };

    // 5. Сравнение с версией из фида.
    let is_update = available_version.is_some_and(|av| update::is_newer_version(&version, av));
    let state = if is_update {
        ModuleState::UpdateAvailable
    } else {
        ModuleState::Ready
    };

    ModuleStatus {
        id: module.id,
        title: module.title,
        kind: module.kind,
        state,
        version: Some(version),
        available_version: available_version.map(|s| s.to_string()),
        source: Some(bin_source),
        enabled,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::registry::{parse_mihomo_version, REGISTRY};
    use std::{fs, os::unix::fs::PermissionsExt, path::Path};
    use tempfile::tempdir;

    fn test_module(id: &'static str) -> Module {
        let parser = REGISTRY
            .iter()
            .find(|m| m.id == "mihomo")
            .and_then(|m| m.version_parser)
            .expect("mihomo parser");
        Module {
            id,
            title: "Test",
            kind: ModuleKind::Binary,
            binary: Some(id),
            paths: &["/opt/bin", "/opt/sbin"],
            version_args: Some(&["-v"]),
            version_parser: Some(parser),
            feed_package: Some("nfqws2-strategy-mihomo"),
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

    #[test]
    fn detect_absent_when_no_binary() {
        let module = test_module("nonexistent-binary-xyz");
        let status = detect(&module, true, None);
        assert_eq!(status.state, ModuleState::Absent);
        assert!(status.error.is_some());
        assert!(status.source.is_none());
    }

    #[test]
    fn detect_disabled_when_enabled_false() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        fs::write(&bin, "#!/bin/sh\necho Mihomo Meta v1.19.0\n").unwrap();
        set_exec(&bin);
        let mut module = test_module("mihomo");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect(&module, false, None);
        assert_eq!(status.state, ModuleState::Disabled);
        assert!(status.error.is_none());
    }

    #[test]
    fn detect_error_when_not_elf() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        fs::write(&bin, "#!/bin/sh\necho Mihomo Meta v1.19.0\n").unwrap();
        set_exec(&bin);
        let mut module = test_module("mihomo");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect(&module, true, None);
        assert_eq!(status.state, ModuleState::Error);
    }

    #[test]
    fn detect_unknown_when_elf_but_version_none() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        write_elf_ident_for_host(&bin);
        set_exec(&bin);
        let mut module = test_module("mihomo");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        // Проба возвращает None — версия не определена.
        let status = detect_with(&module, true, None, |_, _| None);
        assert_eq!(status.state, ModuleState::Unknown);
    }

    #[test]
    fn detect_ready_when_version_matches_available() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        write_elf_ident_for_host(&bin);
        set_exec(&bin);
        let mut module = test_module("mihomo");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        // Фейковая проба возвращает версию без запуска бинарника.
        let status = detect_with(&module, true, Some("1.19.36"), |_, _| {
            Some("1.19.36".to_string())
        });
        assert_eq!(status.state, ModuleState::Ready);
        assert_eq!(status.version.as_deref(), Some("1.19.36"));
    }

    #[test]
    fn detect_update_available_when_feed_newer() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        write_elf_ident_for_host(&bin);
        set_exec(&bin);
        let mut module = test_module("mihomo");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect_with(&module, true, Some("1.20.0"), |_, _| {
            Some("1.19.0".to_string())
        });
        assert_eq!(status.state, ModuleState::UpdateAvailable);
        assert_eq!(status.version.as_deref(), Some("1.19.0"));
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
    fn package_version_cmd_apk_parses_installed_version() {
        let dir = tempdir().unwrap();
        let pm = dir.path().join("apk");
        fs::write(&pm, "#!/bin/sh\necho 'nfqws2-strategy-mihomo-1.19.36'\n").unwrap();
        set_exec(&pm);
        assert_eq!(
            package_version_cmd(&pm, true, "nfqws2-strategy-mihomo").as_deref(),
            Some("1.19.36")
        );
    }

    #[test]
    fn package_version_cmd_opkg_parses_installed_version() {
        let dir = tempdir().unwrap();
        let pm = dir.path().join("opkg");
        fs::write(
            &pm,
            "#!/bin/sh\necho 'Package: nfqws2-strategy-mihomo\nVersion: 1.19.36-1\n'\n",
        )
        .unwrap();
        set_exec(&pm);
        assert_eq!(
            package_version_cmd(&pm, false, "nfqws2-strategy-mihomo").as_deref(),
            Some("1.19.36-1")
        );
    }

    #[test]
    fn package_version_cmd_none_when_not_installed() {
        let dir = tempdir().unwrap();
        let pm = dir.path().join("opkg");
        fs::write(&pm, "#!/bin/sh\nexit 1\n").unwrap();
        set_exec(&pm);
        assert!(package_version_cmd(&pm, false, "missing").is_none());
    }

    #[test]
    fn find_binary_found_in_paths() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        fs::write(&bin, "#!/bin/sh\n").unwrap();
        set_exec(&bin);
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        let module = Module {
            id: "mihomo",
            title: "Test",
            kind: ModuleKind::Binary,
            binary: Some("mihomo"),
            paths,
            version_args: Some(&["-v"]),
            version_parser: Some(parse_mihomo_version),
            feed_package: Some("nfqws2-strategy-mihomo"),
            release_asset: None,
            build_resource: None,
            daemon: Some("mihomo"),
        };
        let found = find_binary(&module);
        assert!(found.is_some());
        assert_eq!(found.unwrap().0, bin);
    }

    #[test]
    fn find_binary_none_when_missing() {
        let module = Module {
            id: "mihomo",
            title: "Test",
            kind: ModuleKind::Binary,
            binary: None,
            paths: &["/opt/nonexistent-bin", "/opt/nonexistent-sbin"],
            version_args: Some(&["-v"]),
            version_parser: Some(parse_mihomo_version),
            feed_package: Some("nfqws2-strategy-mihomo"),
            release_asset: None,
            build_resource: None,
            daemon: Some("mihomo"),
        };
        assert!(find_binary(&module).is_none());
    }

    #[test]
    fn find_binary_ignores_global_path() {
        // Бинарь есть только в PATH (через текущий каталог), но не в module.paths — не найден.
        let module = test_module("mihomo");
        assert!(find_binary(&module).is_none());
    }
}
