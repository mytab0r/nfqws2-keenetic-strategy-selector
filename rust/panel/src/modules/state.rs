//! Детект статуса модуля: поиск бинаря в `paths`, `check_elf`, проба версии.

#[allow(dead_code)] // потребители: http handler (1.3) и клиентский детект
#[allow(unused_imports)]
use crate::modules::registry::{Module, ModuleKind, REGISTRY, parse_mihomo_version};
use std::path::{Path, PathBuf};
use std::process::Command;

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

/// Ищет бинарь модуля в PATH и в `module.paths`.
/// Возвращает (путь, источник).
#[allow(dead_code)] // потребители: http handler (1.3) и клиентский детект
#[allow(dead_code)] // потребитель: HTTP handler (задача 1.3)
fn find_binary(module: &Module) -> Option<(PathBuf, &'static str)> {
    let name = module.binary?;
    // PATH first
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let path = dir.join(name);
            if is_executable(&path) {
                return Some((path, "PATH"));
            }
        }
    }
    // Then module.paths
    for dir in module.paths {
        let path = Path::new(dir).join(name);
        if is_executable(&path) {
            return Some((path, *dir));
        }
    }
    None
}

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
    let output = Command::new(path)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    (module.version_parser?)(&text)
}

/// Детект статуса модуля.
/// Порядок вычисления: absent → disabled → error → unknown → ready/update_available.
#[allow(dead_code)]
pub fn detect(
    module: &Module,
    enabled: bool,
    available_version: Option<&str>,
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

    // 4. Проба версии
    let version = probe_version(module, &bin_path);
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

    // 5. Сравнение с версией из фида
    let is_update = available_version.map_or(false, |av| is_newer(&version, av));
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

/// Сравнивает версии (аналог `is_newer_version` в `update/compact.rs`).
fn is_newer(current: &str, candidate: &str) -> bool {
    use semver::Version;
    let parse = |v: &str| v.trim_start_matches('v').parse::<Version>().ok();
    match (parse(current), parse(candidate)) {
        (Some(curr), Some(cand)) => cand > curr,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::Path,
    };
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
        let path: &'static str = Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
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
        let path: &'static str = Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect(&module, true, None);
        assert_eq!(status.state, ModuleState::Error);
    }

    #[test]
    fn detect_unknown_when_elf_ident_but_not_runnable() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        let mut ident = [0u8; 20];
        ident[..4].copy_from_slice(b"\x7fELF");
        ident[4] = 2;
        ident[5] = 1;
        if cfg!(target_arch = "x86_64") {
            ident[18..20].copy_from_slice(&62u16.to_le_bytes());
        }
        fs::write(&bin, &ident).unwrap();
        set_exec(&bin);
        let mut module = test_module("mihomo");
        let path: &'static str = Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect(&module, true, None);
        assert_eq!(status.state, ModuleState::Unknown);
    }

    #[test]
    fn is_newer_compares_versions() {
        assert!(is_newer("1.19.0", "1.20.0"));
        assert!(!is_newer("1.20.0", "1.19.0"));
        assert!(!is_newer("1.19.0", "1.19.0"));
        assert!(!is_newer("not-a-version", "1.20.0"));
        assert!(!is_newer("1.19.0", "also-not-a-version"));
        assert!(is_newer("v1.19.0", "v1.20.0"));
    }

    #[test]
    fn probe_version_parses_valid_output() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        fs::write(
            &bin,
            "#!/bin/sh\necho 'Mihomo Meta v1.19.36 linux mipsle'\n",
        )
        .unwrap();
        set_exec(&bin);
        let module = test_module("mihomo");
        let version = probe_version(&module, &bin);
        assert_eq!(version, Some("1.19.36".to_string()));
    }

    #[test]
    fn probe_version_returns_none_for_garbage() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        fs::write(&bin, "#!/bin/sh\necho 'not a version'\n").unwrap();
        set_exec(&bin);
        let module = test_module("mihomo");
        let version = probe_version(&module, &bin);
        assert_eq!(version, None);
    }

    #[test]
    fn probe_version_returns_none_when_command_fails() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        fs::write(&bin, "#!/bin/sh\nexit 3\n").unwrap();
        set_exec(&bin);
        let module = test_module("mihomo");
        let version = probe_version(&module, &bin);
        assert_eq!(version, None);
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
}
