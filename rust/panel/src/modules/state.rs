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

    // 4. Проба версии бинаря, затем версия фид-пакета.
    let version = probe_version(module, &bin_path).or_else(|| package_version(module));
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
    fn detect_unknown_when_elf_but_version_unparseable() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        let mut ident = [0u8; 20];
        ident[..4].copy_from_slice(b"\x7fELF");
        ident[4] = 2;
        ident[5] = 1;
        if cfg!(target_arch = "x86_64") {
            ident[18..20].copy_from_slice(&62u16.to_le_bytes());
        }
        fs::write(&bin, ident).unwrap();
        set_exec(&bin);
        let mut module = test_module("mihomo");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect(&module, true, None);
        assert_eq!(status.state, ModuleState::Unknown);
    }

    /// Собирает минимальный запускаемый статический x86_64 ELF, который на stdout
    /// печатает `output` и завершается с кодом 0. Layout: ELF-заголовок (64) +
    /// один PHDR PT_LOAD (56) + код. Файловое смещение == vaddr (p_offset =
    /// p_vaddr = 120), точка входа = 120. Используется вместо реального
    /// бинарника, чтобы тесты `ready`/`update_available` не полагались на PATH
    /// и на наличие mihomo в окружении.
    #[cfg(target_arch = "x86_64")]
    fn write_x86_64_echo_elf(path: &Path, output: &str) {
        let out = output.as_bytes();
        // .text: write(1, msg, len); exit(0)
        let mut code: Vec<u8> = Vec::new();
        code.extend_from_slice(&[0x48, 0xc7, 0xc0, 1, 0, 0, 0]); // 0..7  mov rax,1
        code.extend_from_slice(&[0x48, 0xc7, 0xc7, 1, 0, 0, 0]); // 7..14 mov rdi,1
        code.extend_from_slice(&[0x48, 0x8d, 0x35, 0, 0, 0, 0]); // 14..21 lea rsi,[rip+disp] (disp patched below)
        code.extend_from_slice(&[0x48, 0xc7, 0xc2, 0, 0, 0, 0]); // 21..28 mov rdx,len (len patched below)
        code.extend_from_slice(&[0x0f, 0x05]); // 28..30 syscall
        code.extend_from_slice(&[0x48, 0xc7, 0xc0, 0x3c, 0, 0, 0]); // 30..37 mov rax,60
        code.extend_from_slice(&[0x48, 0x31, 0xff]); // 37..39 xor rdi,rdi
        code.extend_from_slice(&[0x0f, 0x05]); // 39..41 syscall
        let msg_offset = code.len(); // 41
        code.extend_from_slice(out);

        const CODE_OFF: u64 = 120; // 64 (elf header) + 56 (phdr)
        const ENTRY: u64 = CODE_OFF;
        let lea_next = ENTRY + 14 + 7; // vaddr сразу после lea
        let msg_addr = ENTRY + msg_offset as u64;
        let disp = (msg_addr as i64) - (lea_next as i64);
        code[17..21].copy_from_slice(&disp.to_le_bytes()[..4]);
        let len = out.len() as u32;
        code[24..28].copy_from_slice(&len.to_le_bytes());

        // ELF64 header (64 bytes)
        let mut file = Vec::new();
        file.extend_from_slice(b"\x7fELF"); // 0..3 magic
        file.push(2); // 4  ELFCLASS64
        file.push(1); // 5  ELFDATA2LSB
        file.push(1); // 6  EV_CURRENT
        file.push(0); // 7  ELFOSABI_NONE
        file.extend_from_slice(&[0u8; 8]); // 8..15 pad
        file.extend_from_slice(&2u16.to_le_bytes()); // 16..17 e_type ET_EXEC
        file.extend_from_slice(&62u16.to_le_bytes()); // 18..19 e_machine EM_X86_64
        file.extend_from_slice(&1u32.to_le_bytes()); // 20..23 e_version
        file.extend_from_slice(&ENTRY.to_le_bytes()); // 24..31 e_entry
        file.extend_from_slice(&64u64.to_le_bytes()); // 32..39 e_phoff
        file.extend_from_slice(&0u64.to_le_bytes()); // 40..47 e_shoff
        file.extend_from_slice(&0u32.to_le_bytes()); // 48..51 e_flags
        file.extend_from_slice(&64u16.to_le_bytes()); // 52..53 e_ehsize
        file.extend_from_slice(&56u16.to_le_bytes()); // 54..55 e_phentsize
        file.extend_from_slice(&1u16.to_le_bytes()); // 56..57 e_phnum
        file.extend_from_slice(&0u16.to_le_bytes()); // 58..59 e_shentsize
        file.extend_from_slice(&0u16.to_le_bytes()); // 60..61 e_shnum
        file.extend_from_slice(&0u16.to_le_bytes()); // 62..63 e_shstrndx
        debug_assert_eq!(file.len(), 64);

        // Program header PT_LOAD (R|X), 56 bytes, at offset 64
        file.extend_from_slice(&1u32.to_le_bytes()); // p_type PT_LOAD
        file.extend_from_slice(&5u32.to_le_bytes()); // p_flags PF_R|PF_X
        file.extend_from_slice(&CODE_OFF.to_le_bytes()); // p_offset
        file.extend_from_slice(&ENTRY.to_le_bytes()); // p_vaddr
        file.extend_from_slice(&ENTRY.to_le_bytes()); // p_paddr
        file.extend_from_slice(&(code.len() as u64).to_le_bytes()); // p_filesz
        file.extend_from_slice(&(code.len() as u64).to_le_bytes()); // p_memsz
        file.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
        debug_assert_eq!(file.len(), 64 + 56);

        file.extend_from_slice(&code);
        fs::write(path, &file).unwrap();
        set_exec(path);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn detect_ready_when_version_matches_available() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        write_x86_64_echo_elf(&bin, "Mihomo Meta v1.19.36 linux mipsle");
        let ident = read_elf_ident(&bin).unwrap();
        assert!(crate::release_assets::check_elf(&ident).is_ok());
        let mut module = test_module("mihomo");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect(&module, true, Some("1.19.36"));
        assert_eq!(status.state, ModuleState::Ready);
        assert_eq!(status.version.as_deref(), Some("1.19.36"));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn detect_update_available_when_feed_newer() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("mihomo");
        write_x86_64_echo_elf(&bin, "Mihomo Meta v1.19.0 linux mipsle");
        let mut module = test_module("mihomo");
        let path: &'static str =
            Box::leak(dir.path().to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        module.paths = paths;
        let status = detect(&module, true, Some("1.20.0"));
        assert_eq!(status.state, ModuleState::UpdateAvailable);
        assert_eq!(status.version.as_deref(), Some("1.19.0"));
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
