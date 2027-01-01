//! Установка модуля из фида канала панели (`opkg`/`apk`).

#[cfg(unix)]
use libc;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

use std::{
    collections::HashMap,
    fs,
    io::{self, BufReader, Read, Seek, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use flate2::read::MultiGzDecoder;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::modules::registry::Module;
use crate::modules::state::{self, probe_version, ModuleState};
use crate::packages;
use crate::release_assets::{bad, checksum, download, manifest};

pub(crate) const BINARY_LIMIT: u64 = 64 << 20;
const ARCHIVE_LIMIT: u64 = BINARY_LIMIT + (1 << 20);

const FEED_UPDATE_TIMEOUT: Duration = Duration::from_secs(65);
const INSTALL_TIMEOUT: Duration = Duration::from_secs(180);
const ERROR_LIMIT: usize = 2000;

type ModuleLock = Arc<tokio::sync::Mutex<()>>;
type Locks = Mutex<HashMap<&'static str, ModuleLock>>;

/// Мьютекс на модуль: параллельная установка того же модуля — 409.
pub(crate) fn lock_for(id: &'static str) -> ModuleLock {
    static LOCKS: OnceLock<Locks> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    locks
        .lock()
        .expect("module locks poisoned")
        .entry(id)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Временно добавляет строку `n2s-panel` в `opkg.conf`; `Drop` возвращает
/// исходное содержимое (или удаляет созданный файл).
struct FeedConf {
    path: PathBuf,
    original: Option<String>,
}

impl FeedConf {
    fn apply(etc_dir: &Path, channel: &str) -> io::Result<Self> {
        let path = etc_dir.join("opkg.conf");
        let original = match fs::read_to_string(&path) {
            Ok(text) => Some(text),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let line = format!(
            "src/gz n2s-panel {} {}",
            crate::update::feed_base_url(channel),
            crate::constants::KEENETIC_ARCH
        );
        let mut next = original
            .as_deref()
            .unwrap_or("")
            .lines()
            .filter(|l| !l.contains("n2s-panel"))
            .collect::<Vec<_>>()
            .join("\n");
        if !next.is_empty() {
            next.push('\n');
        }
        next.push_str(&line);
        next.push('\n');
        fs::write(&path, next)?;
        Ok(Self { path, original })
    }
}

impl Drop for FeedConf {
    fn drop(&mut self) {
        let _ = match &self.original {
            Some(text) => fs::write(&self.path, text),
            None => fs::remove_file(&self.path),
        };
    }
}

fn tail(text: &str) -> String {
    let text = text.trim();
    let start = text
        .char_indices()
        .rev()
        .nth(ERROR_LIMIT)
        .map_or(0, |(i, _)| i);
    text[start..].to_string()
}

/// Ставит `feed_package` модуля через `opkg`/`apk`.
/// Для opkg на время команды подключает фид канала панели (`feed_base_url`)
/// и выполняет `opkg update`; ошибка обновления — явная «фид недоступен».
pub(crate) async fn install_feed(
    module: &Module,
    manager: &Path,
    apk: bool,
    etc_dir: &Path,
    channel: &str,
) -> Result<(), String> {
    let pkg = module
        .feed_package
        .ok_or_else(|| format!("у модуля `{}` нет пакета фида", module.id))?;
    let _feed = if apk {
        None
    } else {
        Some(
            FeedConf::apply(etc_dir, channel)
                .map_err(|e| format!("не удалось подключить фид: {e}"))?,
        )
    };
    if !apk {
        let result =
            tokio::time::timeout(FEED_UPDATE_TIMEOUT, packages::command(manager, &["update"]))
                .await
                .map_err(|_| "фид недоступен: обновление индекса истекло".to_string())?
                .map_err(|e| format!("фид недоступен: {e}"))?;
        if !result.0 {
            return Err(format!("фид недоступен: {}", tail(&result.1)));
        }
    }
    let value = tokio::time::timeout(INSTALL_TIMEOUT, packages::execute(manager, apk, pkg))
        .await
        .map_err(|_| "время установки истекло".to_string())?
        .map_err(|e| format!("установка не выполнена: {e}"))?;
    if value["ok"] == true {
        Ok(())
    } else {
        Err(format!(
            "установка не выполнена: {}",
            tail(value["output"].as_str().unwrap_or_default())
        ))
    }
}

/// Доступные версии запрошенных пакетов из вывода `opkg list-upgradable`
/// (`pkg - installed - candidate`) или `apk list --upgradable`
/// (`pkg-version arch ...`).
pub(crate) fn parse_upgradable(
    rows: &str,
    apk: bool,
    packages: &[&str],
) -> HashMap<String, String> {
    let mut found = HashMap::new();
    for row in rows.lines() {
        if apk {
            let Some(token) = row.split_whitespace().next() else {
                continue;
            };
            for pkg in packages {
                let prefix = format!("{pkg}-");
                if let Some(version) = token.strip_prefix(&prefix) {
                    if version.starts_with(|c: char| c.is_ascii_digit()) {
                        found
                            .entry((*pkg).to_string())
                            .or_insert_with(|| version.to_string());
                    }
                }
            }
        } else {
            let fields: Vec<_> = row.split_whitespace().collect();
            if let [pkg, "-", _, "-", next] = fields.as_slice() {
                if packages.contains(pkg) {
                    found
                        .entry((*pkg).to_string())
                        .or_insert_with(|| (*next).to_string());
                }
            }
        }
    }
    found
}

/// Версии обновлений фид-пакетов модулей из фида канала панели: один
/// `opkg update` + `list-upgradable` (apk — `list --upgradable` на пакет).
/// Недоступность фида/менеджера — пустая карта (детект не падает из-за сети).
pub(crate) async fn available_versions(
    manager: &Path,
    apk: bool,
    etc_dir: &Path,
    channel: &str,
    packages: &[&str],
) -> HashMap<String, String> {
    if packages.is_empty() {
        return HashMap::new();
    }
    if apk {
        let mut found = HashMap::new();
        for pkg in packages {
            let result = tokio::time::timeout(
                FEED_UPDATE_TIMEOUT,
                packages::command(manager, &["list", "--upgradable", pkg]),
            )
            .await;
            if let Ok(Ok((true, rows))) = result {
                found.extend(parse_upgradable(&rows, true, &[pkg]));
            }
        }
        return found;
    }
    let Ok(_feed) = FeedConf::apply(etc_dir, channel) else {
        return HashMap::new();
    };
    let updated =
        tokio::time::timeout(FEED_UPDATE_TIMEOUT, packages::command(manager, &["update"])).await;
    if !matches!(updated, Ok(Ok((true, _)))) {
        return HashMap::new();
    }
    let result = tokio::time::timeout(
        FEED_UPDATE_TIMEOUT,
        packages::command(manager, &["list-upgradable"]),
    )
    .await;
    match result {
        Ok(Ok((true, rows))) => parse_upgradable(&rows, false, packages),
        _ => HashMap::new(),
    }
}

/// Доступные версии фид-пакетов модулей по каналу панели.
pub(crate) async fn module_available_versions(
    config: &nfqws2_config::Config,
    packages: &[&str],
) -> HashMap<String, String> {
    let Ok((manager, apk)) = packages::find_manager(true) else {
        return HashMap::new();
    };
    let channel = crate::update::read_channel(config);
    let etc = nfqws2_config::Resolver::current()
        .path(nfqws2_config::Key::EtcDir)
        .to_path_buf();
    available_versions(&manager, apk, &etc, &channel, packages).await
}

/// Проверяет staged-файл (static ELF, права 0755) и атомарно переносит в `dst`.
fn persist_checked(mut staged: NamedTempFile, len: u64, dst: &Path) -> io::Result<()> {
    if !(64..=BINARY_LIMIT).contains(&len) {
        return Err(bad("неверный размер бинаря"));
    }
    crate::release_assets::check_static_elf(staged.as_file_mut(), len)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    staged.as_file().sync_all()?;
    let dir = dst.parent().ok_or_else(|| bad("нет каталога установки"))?;
    staged.persist(dst)?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Распаковывает `.tar.gz` с ровно одним файлом `name`: SHA256 архива,
/// лимит 64 МБ, static ELF, атомарная замена `dst`.
pub(crate) fn unpack_archive(
    mut archive: fs::File,
    digest: [u8; 32],
    dst: &Path,
    name: &str,
) -> io::Result<()> {
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 16_384];
    loop {
        let count = archive.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    let actual: [u8; 32] = hash.finalize().into();
    if actual != digest {
        return Err(bad("не совпадает SHA256 архива"));
    }
    archive.rewind()?;
    let dir = dst.parent().ok_or_else(|| bad("нет каталога установки"))?;
    let mut staged = NamedTempFile::new_in(dir)?;
    let mut tar =
        tar::Archive::new(MultiGzDecoder::new(BufReader::new(archive)).take(ARCHIVE_LIMIT + 1));
    let mut found = false;
    for entry in tar.entries()? {
        let mut entry = entry?;
        let path = entry.path()?;
        let path = path.strip_prefix(".").unwrap_or(&path);
        if path != Path::new(name) || !entry.header().entry_type().is_file() || found {
            return Err(bad("неожиданный файл в архиве"));
        }
        let size = entry.size();
        if !(64..=BINARY_LIMIT).contains(&size) || io::copy(&mut entry, &mut staged)? != size {
            return Err(bad("неверный размер бинаря"));
        }
        found = true;
    }
    let mut decoded = tar.into_inner();
    io::copy(&mut decoded, &mut io::sink())?;
    if !found || decoded.limit() == 0 {
        return Err(bad("архив пуст или слишком велик"));
    }
    let len = staged.as_file().metadata()?.len();
    persist_checked(staged, len, dst)
}

/// Устанавливает одиночный файл: SHA256 файла, лимит 64 МБ, static ELF,
/// атомарная замена `dst`.
pub(crate) fn install_file(mut source: fs::File, digest: [u8; 32], dst: &Path) -> io::Result<()> {
    let dir = dst.parent().ok_or_else(|| bad("нет каталога установки"))?;
    let mut staged = NamedTempFile::new_in(dir)?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 16_384];
    let mut total: u64 = 0;
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > BINARY_LIMIT {
            return Err(bad("превышен размер бинаря"));
        }
        hash.update(&buffer[..count]);
        staged.write_all(&buffer[..count])?;
    }
    let actual: [u8; 32] = hash.finalize().into();
    if actual != digest {
        return Err(bad("не совпадает SHA256 файла"));
    }
    persist_checked(staged, total, dst)
}

/// Выбор источника установки: явный `feed|build|release` или первый
/// доступный по порядку `feed → build → release`.
pub(crate) fn select_source(
    module: &Module,
    module_dir: &Path,
    requested: Option<&str>,
) -> Result<&'static str, String> {
    let available = |source: &str| match source {
        "feed" => module.feed_package.is_some(),
        "build" => module
            .build_resource
            .is_some_and(|resource| module_dir.join(resource).is_file()),
        "release" => module.release_asset.is_some(),
        _ => false,
    };
    if let Some(source) = requested {
        if !matches!(source, "feed" | "build" | "release") {
            return Err(format!("неизвестный источник `{source}`"));
        }
        if !available(source) {
            return Err(format!(
                "источник `{source}` недоступен для модуля `{}`",
                module.id
            ));
        }
        return Ok(match source {
            "feed" => "feed",
            "build" => "build",
            _ => "release",
        });
    }
    ["feed", "build", "release"]
        .into_iter()
        .find(|source| available(source))
        .ok_or_else(|| format!("нет доступного источника установки для `{}`", module.id))
}

/// Целевой путь бинаря модуля — первый существующий каталог из `paths`.
pub(crate) fn target_path(module: &Module) -> Result<PathBuf, String> {
    let name = module
        .binary
        .ok_or_else(|| format!("у модуля `{}` нет бинаря", module.id))?;
    module
        .paths
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.parent().is_some_and(Path::is_dir))
        .ok_or_else(|| format!("нет доверенного каталога для установки `{name}`"))
}

/// Ставит модуль из ресурсов сборки (`assets::module_dir()`): файл ресурса
/// и `SHA256SUMS` рядом, проверка SHA256 и static ELF.
pub(crate) fn install_build(
    module: &Module,
    module_dir: &Path,
    dst: &Path,
) -> Result<String, String> {
    let resource = module
        .build_resource
        .ok_or_else(|| format!("у модуля `{}` нет ресурса сборки", module.id))?;
    let sums = fs::read(module_dir.join("SHA256SUMS"))
        .map_err(|e| format!("нет SHA256SUMS ресурсов сборки: {e}"))?;
    let digest = checksum(&sums, resource).map_err(|e| e.to_string())?;
    let source = fs::File::open(module_dir.join(resource))
        .map_err(|e| format!("нет ресурса сборки `{resource}`: {e}"))?;
    let name = module.binary.unwrap_or_default();
    let result = if resource.ends_with(".tar.gz") {
        unpack_archive(source, digest, dst, name)
    } else {
        install_file(source, digest, dst)
    };
    result.map_err(|e| e.to_string())?;
    Ok(format!(
        "установлен модуль `{}` из ресурсов сборки",
        module.id
    ))
}

/// Ставит модуль из GitHub Release: `SHA256SUMS`, загрузка с лимитом,
/// `.tar.gz` через `unpack_archive`, иначе `install_file`.
pub(crate) async fn install_release(
    module: &Module,
    repo: &str,
    dst: &Path,
) -> Result<String, String> {
    let template = module
        .release_asset
        .ok_or_else(|| format!("у модуля `{}` нет релизного артефакта", module.id))?;
    let arch = crate::release_assets::arch().map_err(|e| e.to_string())?;
    let asset = template.replace("{arch}", arch);
    let manifest = manifest(repo).await.map_err(|e| e.to_string())?;
    let tag = crate::release_assets::asset_tag(&manifest, &asset).map_err(|e| e.to_string())?;
    let base = format!("https://github.com/{repo}/releases/download/{tag}");
    let mut sums = Vec::new();
    download(&format!("{base}/SHA256SUMS"), &mut sums, 1 << 20, 15)
        .await
        .map_err(|e| e.to_string())?;
    let digest = checksum(&sums, &asset).map_err(|e| e.to_string())?;
    let dir = dst
        .parent()
        .ok_or_else(|| bad("нет каталога установки").to_string())?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let archive = tempfile::tempfile_in(dir).map_err(|e| e.to_string())?;
    let mut out = tokio::fs::File::from_std(archive);
    let is_archive = asset.ends_with(".tar.gz");
    let limit = if is_archive {
        ARCHIVE_LIMIT
    } else {
        BINARY_LIMIT
    };
    download(&format!("{base}/{asset}"), &mut out, limit, 180)
        .await
        .map_err(|e| e.to_string())?;
    let mut file = out.into_std().await;
    file.rewind().map_err(|e| e.to_string())?;
    let dst = dst.to_path_buf();
    let name = module.binary.unwrap_or_default().to_string();
    tokio::task::spawn_blocking(move || {
        if is_archive {
            unpack_archive(file, digest, &dst, &name)
        } else {
            install_file(file, digest, &dst)
        }
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    Ok(format!(
        "установлен модуль `{}` из выпуска {tag}",
        module.id
    ))
}

/// Проверяет свободное место на целевом разделе перед загрузкой бинаря.
/// Возвращает ошибку, если свободно менее `need` байт.
#[cfg(unix)]
pub(crate) fn ensure_free_space(dst: &Path, need: u64) -> io::Result<()> {
    let dir = dst.parent().ok_or_else(|| bad("нет каталога установки"))?;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| bad("путь к каталогу установки содержит нулевой байт"))?;
    let mut out: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut out) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let block = if out.f_frsize > 0 {
        out.f_frsize
    } else {
        out.f_bsize
    } as u64;
    let free = out.f_bavail as u64;
    if free.checked_mul(block).unwrap_or(0) < need {
        return Err(bad("недостаточно свободного места на разделе установки"));
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn ensure_free_space(_dst: &Path, _need: u64) -> io::Result<()> {
    Ok(())
}

/// Установка бинарного модуля с откатом при неудачной пробировке версии.
/// `dst` — целевой путь (владелец передаёт). `install(&dst)` подменяет файл
/// новым бинарём (проверка SHA256/ELF/размера и свободного места — внутри).
/// Перед подменой существующий файл сохраняется как `<dst>.prev-<ts>`.
/// После установки делается проба версии через `state::detect_with`; при
/// `error`/`unknown`/`absent` файл откатывается на `.prev` и возвращается
/// ошибка. При успехе `.prev` удаляется.
/// Установка бинарного модуля с откатом при неудачной пробировке версии.
/// `install(&dst)` подменяет файл новым бинарём (проверка SHA256/ELF/размера и
/// свободного места — внутри). Перед подменой существующий файл сохраняется как
/// `<dst>.prev-<ts>`. После установки делается проба версии через
/// `state::detect_with`; при `error`/`unknown`/`absent` файл откатывается на
/// `.prev` и возвращается ошибка. При успехе `.prev` удаляется.
pub(crate) async fn install_binary(
    module: &Module,
    dst: PathBuf,
    install: impl FnOnce(&Path) -> Result<(), String> + Send + 'static,
    enabled: bool,
    available_version: Option<&str>,
) -> Result<(), String> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let dir = dst
        .parent()
        .ok_or_else(|| bad("нет каталога установки").to_string())?;
    let name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| bad("нет имени бинаря").to_string())?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let prev_path = dir.join(format!("{name}.prev-{ts}"));

    let had_prev = dst.is_file();
    if had_prev {
        fs::copy(&dst, &prev_path).map_err(|e| e.to_string())?;
    }

    ensure_free_space(&dst, BINARY_LIMIT).map_err(|e| e.to_string())?;

    let install_result = {
        let dst = dst.clone();
        tokio::task::spawn_blocking(move || install(&dst))
            .await
            .map_err(|e| e.to_string())?
    };
    if let Err(error) = install_result {
        if had_prev {
            let _ = fs::rename(&prev_path, &dst);
        } else {
            let _ = fs::remove_file(&dst);
        }
        return Err(format!(
            "установка не удалась: {error}; старый бинар восстановлен"
        ));
    }

    let status = state::detect_with(module, enabled, available_version, probe_version);
    // У модуля без пробы версии (n2s-awg-engine, awgtun-cli) `unknown` — штатное
    // состояние установленного бинаря (ELF уже проверен), а не провал пробы.
    let probe_less = module.version_args.is_none() || module.version_parser.is_none();
    let accepted = matches!(
        status.state,
        ModuleState::Ready | ModuleState::UpdateAvailable
    ) || (probe_less && status.state == ModuleState::Unknown);
    if accepted {
        if had_prev {
            let _ = fs::remove_file(&prev_path);
        }
        Ok(())
    } else {
        let _ = fs::remove_file(&dst);
        if had_prev {
            let _ = fs::rename(&prev_path, &dst);
        }
        Err(format!(
            "проба версии не удалась ({}); старый бинар восстановлен",
            status.error
        ))
    }
}
#[cfg(test)]
pub(crate) fn test_static_elf() -> Vec<u8> {
    let wide = cfg!(target_pointer_width = "64");
    let le = cfg!(target_endian = "little");
    let machine: u16 = match std::env::consts::ARCH {
        "x86_64" => 62,
        "aarch64" => 183,
        "arm" => 40,
        "mips" => 8,
        _ => 0,
    };
    let (header_len, phdr_len) = if wide { (64, 56) } else { (52, 32) };
    let mut data = vec![0u8; header_len + phdr_len + 8];
    data[..4].copy_from_slice(b"\x7fELF");
    data[4] = if wide { 2 } else { 1 };
    data[5] = if le { 1 } else { 2 };
    data[6] = 1;
    let put = |data: &mut [u8], off: usize, bytes: &[u8]| {
        let ordered: Vec<u8> = if le {
            bytes.to_vec()
        } else {
            bytes.iter().rev().copied().collect()
        };
        data[off..off + ordered.len()].copy_from_slice(&ordered);
    };
    put(&mut data, 16, &2u16.to_le_bytes()); // ET_EXEC
    put(&mut data, 18, &machine.to_ne_bytes());
    put(&mut data, 20, &1u32.to_le_bytes());
    let phoff = header_len as u64;
    let phoff_bytes = phoff.to_le_bytes();
    put(
        &mut data,
        if wide { 32 } else { 28 },
        if wide {
            &phoff_bytes[..8]
        } else {
            &phoff_bytes[..4]
        },
    );
    put(
        &mut data,
        if wide { 54 } else { 42 },
        &(phdr_len as u16).to_ne_bytes(),
    );
    put(&mut data, if wide { 56 } else { 44 }, &1u16.to_ne_bytes());
    put(&mut data, header_len, &1u32.to_le_bytes()); // PT_LOAD
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::registry::ModuleKind;
    use crate::modules::{state, REGISTRY};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    fn temp_module(id: &'static str, dir: &Path) -> Module {
        let path: &'static str = Box::leak(dir.to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        Module {
            id,
            title: "Test",
            kind: ModuleKind::Binary,
            binary: Some(id),
            paths,
            version_args: None,
            version_parser: None,
            feed_package: Some("nfqws2-strategy-awgtun"),
            release_asset: None,
            build_resource: None,
            daemon: None,
        }
    }

    fn script(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn bundle(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
        use flate2::{write::GzEncoder, Compression};
        let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (name, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o755);
            h.set_cksum();
            tar.append_data(&mut h, name, &data[..]).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    fn archive_file(bytes: &[u8]) -> fs::File {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(bytes).unwrap();
        file.rewind().unwrap();
        file
    }

    #[test]
    fn unpack_archive_checks_sha256_elf_and_single_file() {
        let dir = tempdir().unwrap();
        let dst = dir.path().join("awgtun-cli");
        fs::write(&dst, b"previous").unwrap();
        let good = bundle(&[("stub-module", test_static_elf())]);
        let digest: [u8; 32] = Sha256::digest(&good).into();

        // SHA256 mismatch
        assert!(unpack_archive(archive_file(&good), [0; 32], &dst, "stub-module").is_err());
        assert_eq!(fs::read(&dst).unwrap(), b"previous");
        // не-ELF
        let not_elf = bundle(&[("stub-module", vec![0u8; 128])]);
        let not_elf_digest: [u8; 32] = Sha256::digest(&not_elf).into();
        assert!(
            unpack_archive(archive_file(&not_elf), not_elf_digest, &dst, "stub-module").is_err()
        );
        assert_eq!(fs::read(&dst).unwrap(), b"previous");
        // лишний файл в архиве
        let extra = bundle(&[("stub-module", test_static_elf()), ("other", b"x".to_vec())]);
        let extra_digest: [u8; 32] = Sha256::digest(&extra).into();
        assert!(unpack_archive(archive_file(&extra), extra_digest, &dst, "stub-module").is_err());
        assert_eq!(fs::read(&dst).unwrap(), b"previous");
        // success
        unpack_archive(archive_file(&good), digest, &dst, "stub-module").unwrap();
        assert_eq!(fs::read(&dst).unwrap(), test_static_elf());
    }

    #[test]
    fn install_file_checks_sha256_and_static_elf() {
        let dir = tempdir().unwrap();
        let dst = dir.path().join("awgtun-cli");
        fs::write(&dst, b"previous").unwrap();
        let good = test_static_elf();
        let digest: [u8; 32] = Sha256::digest(&good).into();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&good).unwrap();
        file.rewind().unwrap();
        assert!(install_file(file, [0; 32], &dst).is_err());
        assert_eq!(fs::read(&dst).unwrap(), b"previous");
        let mut bad_elf = tempfile::tempfile().unwrap();
        bad_elf.write_all(&[0u8; 128]).unwrap();
        bad_elf.rewind().unwrap();
        let bad_digest: [u8; 32] = Sha256::digest([0u8; 128]).into();
        assert!(install_file(bad_elf, bad_digest, &dst).is_err());
        assert_eq!(fs::read(&dst).unwrap(), b"previous");
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&good).unwrap();
        file.rewind().unwrap();
        install_file(file, digest, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), good);
    }

    #[test]
    fn install_build_verifies_sha256sums_and_static_elf() {
        let dir = tempdir().unwrap();
        let module_dir = dir.path().join("modules");
        fs::create_dir_all(&module_dir).unwrap();
        let dst = dir.path().join("bin").join("n2s-awg-engine");
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        let elf = test_static_elf();
        fs::write(module_dir.join("n2s-awg-engine"), &elf).unwrap();
        let digest_hex: String = Sha256::digest(&elf)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        fs::write(
            module_dir.join("SHA256SUMS"),
            format!("{digest_hex}  n2s-awg-engine\n"),
        )
        .unwrap();
        let _awgtun = REGISTRY.iter().find(|m| m.id == "awgtun-cli").unwrap();
        let module = Module {
            id: "n2s-awg-engine",
            title: "Engine",
            kind: ModuleKind::Binary,
            binary: Some("n2s-awg-engine"),
            paths: &["/tmp"],
            version_args: None,
            version_parser: None,
            feed_package: None,
            release_asset: None,
            build_resource: Some("n2s-awg-engine"),
            daemon: None,
        };
        install_build(&module, &module_dir, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), elf);
        // SHA256 mismatch → старый файл не тронут
        let other = test_static_elf();
        fs::write(
            module_dir.join("SHA256SUMS"),
            format!("{}  n2s-awg-engine\n", "0".repeat(64)),
        )
        .unwrap();
        let mut changed = other;
        changed[100] ^= 1;
        fs::write(module_dir.join("n2s-awg-engine"), &changed).unwrap();
        assert!(install_build(&module, &module_dir, &dst).is_err());
        assert_eq!(fs::read(&dst).unwrap(), elf);
    }

    #[test]
    fn select_source_prefers_feed_then_build_then_release() {
        let dir = tempdir().unwrap();
        let awgtun = REGISTRY.iter().find(|m| m.id == "awgtun-cli").unwrap();
        assert_eq!(select_source(awgtun, dir.path(), None), Ok("feed"));
        assert_eq!(select_source(awgtun, dir.path(), Some("feed")), Ok("feed"));
        assert!(select_source(awgtun, dir.path(), Some("build")).is_err());
        assert!(select_source(awgtun, dir.path(), Some("other")).is_err());
        let engine = Module {
            id: "n2s-awg-engine",
            title: "Engine",
            kind: ModuleKind::Binary,
            binary: Some("n2s-awg-engine"),
            paths: &["/tmp"],
            version_args: None,
            version_parser: None,
            feed_package: None,
            release_asset: Some("engine-{arch}.tar.gz"),
            build_resource: Some("n2s-awg-engine"),
            daemon: None,
        };
        assert_eq!(select_source(&engine, dir.path(), None), Ok("release"));
        fs::write(dir.path().join("n2s-awg-engine"), b"x").unwrap();
        assert_eq!(select_source(&engine, dir.path(), None), Ok("build"));
        assert_eq!(
            select_source(&engine, dir.path(), Some("build")),
            Ok("build")
        );
    }

    #[tokio::test]
    async fn install_feed_opkg_updates_feed_installs_and_redetects() {
        let dir = tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let etc = dir.path().join("etc");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&etc).unwrap();
        let conf = etc.join("opkg.conf");
        fs::write(&conf, "# fixture\nsrc/gz entware http://example.invalid\n").unwrap();
        let bin = bin_dir.join("awgtun-cli");
        let opkg = dir.path().join("opkg");
        script(
            &opkg,
            &format!(
                "#!/bin/sh\ncd \"$(dirname \"$0\")\" || exit 1\nprintf '%s\\n' \"$*\" >> calls\n\
                 if [ \"$1\" = update ]; then cp '{}' captured.conf; fi\n\
                 if [ \"$1\" = install ]; then printf 'fixture' > '{}' && chmod 755 '{}'; fi\n\
                 exit 0\n",
                conf.display(),
                bin.display(),
                bin.display()
            ),
        );
        let module = temp_module("awgtun-cli", &bin_dir);
        assert!(!state::detect(&module, true, None).installed);

        install_feed(&module, &opkg, false, &etc, "dev")
            .await
            .unwrap();

        let calls = fs::read_to_string(dir.path().join("calls")).unwrap();
        assert_eq!(calls, "update\ninstall nfqws2-strategy-awgtun\n");
        let captured = fs::read_to_string(dir.path().join("captured.conf")).unwrap();
        let expected = format!(
            "src/gz n2s-panel {}/{} {}",
            crate::constants::FEED_BASE_URL,
            crate::constants::FEED_DEV_PATH,
            crate::constants::KEENETIC_ARCH
        );
        assert!(captured.contains(&expected), "{captured}");
        assert_eq!(
            fs::read_to_string(&conf).unwrap(),
            "# fixture\nsrc/gz entware http://example.invalid\n"
        );
        let status = state::detect(&module, true, None);
        assert!(status.installed, "{status:?}");
    }

    #[tokio::test]
    async fn install_feed_opkg_reports_unavailable_feed_and_restores_conf() {
        let dir = tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let etc = dir.path().join("etc");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&etc).unwrap();
        let conf = etc.join("opkg.conf");
        let original = "# fixture\nsrc/gz entware http://example.invalid\n";
        fs::write(&conf, original).unwrap();
        let opkg = dir.path().join("opkg");
        script(
            &opkg,
            "#!/bin/sh\ncd \"$(dirname \"$0\")\" || exit 1\nprintf '%s\\n' \"$*\" >> calls\n\
             if [ \"$1\" = update ]; then echo 'wget: bad address' >&2; exit 1; fi\nexit 0\n",
        );
        let module = temp_module("awgtun-cli", &bin_dir);

        let err = install_feed(&module, &opkg, false, &etc, "stable")
            .await
            .unwrap_err();

        assert!(err.contains("фид недоступен"), "{err}");
        assert_eq!(
            fs::read_to_string(dir.path().join("calls")).unwrap(),
            "update\n"
        );
        assert_eq!(fs::read_to_string(&conf).unwrap(), original);
        assert!(!state::detect(&module, true, None).installed);
    }

    #[tokio::test]
    async fn install_feed_apk_installs_with_update_cache_without_opkg_conf() {
        let dir = tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let etc = dir.path().join("etc");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&etc).unwrap();
        let bin = bin_dir.join("awgtun-cli");
        let apk = dir.path().join("apk");
        script(
            &apk,
            &format!(
                "#!/bin/sh\ncd \"$(dirname \"$0\")\" || exit 1\nprintf '%s\\n' \"$*\" >> calls\n\
                 printf 'fixture' > '{}' && chmod 755 '{}'\nexit 0\n",
                bin.display(),
                bin.display()
            ),
        );
        let module = temp_module("awgtun-cli", &bin_dir);

        install_feed(&module, &apk, true, &etc, "stable")
            .await
            .unwrap();

        assert_eq!(
            fs::read_to_string(dir.path().join("calls")).unwrap(),
            "--update-cache add nfqws2-strategy-awgtun\n"
        );
        assert!(!etc.join("opkg.conf").exists());
    }

    #[test]
    fn ensure_free_space_rejects_when_too_little() {
        let dir = tempdir().unwrap();
        let dst = dir.path().join("awgtun-cli");
        assert!(ensure_free_space(&dst, u64::MAX).is_err());
    }

    #[tokio::test]
    async fn install_binary_keeps_previous_when_probe_fails() {
        let dir = tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let dst = bin_dir.join("awgtun-cli");
        fs::write(&dst, b"previous binary").unwrap();
        let module = Module {
            id: "awgtun-cli",
            title: "Test",
            kind: ModuleKind::Binary,
            binary: Some("awgtun-cli"),
            paths: &["/opt/bin", "/opt/sbin"],
            version_args: Some(&["-v"]),
            version_parser: Some(|output| {
                output
                    .trim()
                    .strip_prefix("Mihomo Meta ")
                    .map(|v| v.to_string())
            }),
            feed_package: Some("nfqws2-strategy-awgtun"),
            release_asset: None,
            build_resource: None,
            daemon: None,
        };
        let script = bin_dir.join("awgtun-cli");
        fs::write(&script, "#!/bin/sh\nexit 3\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path: &'static str = Box::leak(bin_dir.to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        // Переопределяем пути модуля на каталог с неисправным бинарём.
        let module = Module { paths, ..module };
        // Пишем исправный файл в цель, затем установка подменит его на плохой —
        // откат должен вернуть исправный.
        fs::write(&dst, b"previous binary").unwrap();

        let err = install_binary(
            &module,
            dst.clone(),
            move |_dst| {
                fs::write(_dst, b"bad new binary").unwrap();
                Ok(())
            },
            true,
            None,
        )
        .await
        .unwrap_err();
        assert!(err.contains("восстановлен"), "{err}");
        assert_eq!(fs::read(&dst).unwrap(), b"previous binary");
        assert!(!fs::read_dir(dir.path()).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains("prev")));
    }

    #[tokio::test]
    async fn install_binary_removes_prev_on_success() {
        let dir = tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let dst = bin_dir.join("awgtun-cli");
        fs::write(&dst, b"previous").unwrap();
        let module = Module {
            id: "awgtun-cli",
            title: "Test",
            kind: ModuleKind::Binary,
            binary: Some("awgtun-cli"),
            paths: &["/opt/bin", "/opt/sbin"],
            version_args: None,
            version_parser: Some(|output| {
                output
                    .trim()
                    .strip_prefix("Mihomo Meta ")
                    .map(|v| v.to_string())
            }),
            feed_package: Some("nfqws2-strategy-awgtun"),
            release_asset: None,
            build_resource: None,
            daemon: None,
        };
        let path: &'static str = Box::leak(bin_dir.to_string_lossy().into_owned().into_boxed_str());
        let paths: &'static [&'static str] = Box::leak(vec![path].into_boxed_slice());
        let module = Module { paths, ..module };

        let result = install_binary(&module, dst.clone(), |_| Ok(()), true, None).await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(fs::read(&dst).unwrap(), b"previous");
    }

    #[test]
    fn parse_upgradable_reads_opkg_and_apk_rows() {
        let packages = ["nfqws2-strategy-stub-module", "nfqws2-strategy-trace"];
        let opkg = "nfqws2-strategy-stub-module - 2.1.58 - 2.1.59\n\
                    nfqws2-strategy-trace - 2.1.58 - 2.1.59\n\
                    other - 1 - 2\n";
        let found = parse_upgradable(opkg, false, &packages);
        assert_eq!(
            found.get("nfqws2-strategy-stub-module").map(String::as_str),
            Some("2.1.59")
        );
        assert_eq!(
            found.get("nfqws2-strategy-trace").map(String::as_str),
            Some("2.1.59")
        );
        assert_eq!(found.len(), 2);

        let apk = "nfqws2-strategy-stub-module-2.1.59-r0 mipsel-3.4_kn {nfqws2-strategy-stub-module} (MIT)\n";
        let found = parse_upgradable(apk, true, &packages);
        assert_eq!(
            found.get("nfqws2-strategy-stub-module").map(String::as_str),
            Some("2.1.59-r0")
        );
        assert!(!found.contains_key("nfqws2-strategy-trace"));
    }

    #[tokio::test]
    async fn available_versions_opkg_queries_feed_and_restores_conf() {
        let dir = tempdir().unwrap();
        let etc = dir.path().join("etc");
        fs::create_dir_all(&etc).unwrap();
        let conf = etc.join("opkg.conf");
        let original = "# fixture\nsrc/gz entware http://example.invalid\n";
        fs::write(&conf, original).unwrap();
        let opkg = dir.path().join("opkg");
        script(
            &opkg,
            &format!(
                "#!/bin/sh\ncd \"$(dirname \"$0\")\" || exit 1\nprintf '%s\\n' \"$*\" >> calls\n\
                 if [ \"$1\" = update ]; then cp '{}' captured.conf; exit 0; fi\n\
                 if [ \"$1\" = list-upgradable ]; then \
                   echo 'nfqws2-strategy-stub-module - 2.1.58 - 2.1.59'; \
                   echo 'nfqws2-strategy-compact - 2.1.58 - 2.1.59'; exit 0; fi\n\
                 exit 1\n",
                conf.display()
            ),
        );
        let found = available_versions(
            &opkg,
            false,
            &etc,
            "dev",
            &["nfqws2-strategy-stub-module", "nfqws2-strategy-trace"],
        )
        .await;
        assert_eq!(
            found.get("nfqws2-strategy-stub-module").map(String::as_str),
            Some("2.1.59")
        );
        assert!(!found.contains_key("nfqws2-strategy-trace"));
        assert_eq!(
            fs::read_to_string(dir.path().join("calls")).unwrap(),
            "update\nlist-upgradable\n"
        );
        let captured = fs::read_to_string(dir.path().join("captured.conf")).unwrap();
        let expected = format!(
            "src/gz n2s-panel {}/{} {}",
            crate::constants::FEED_BASE_URL,
            crate::constants::FEED_DEV_PATH,
            crate::constants::KEENETIC_ARCH
        );
        assert!(captured.contains(&expected), "{captured}");
        assert_eq!(fs::read_to_string(&conf).unwrap(), original);
    }

    #[tokio::test]
    async fn available_versions_returns_empty_when_feed_unavailable() {
        let dir = tempdir().unwrap();
        let etc = dir.path().join("etc");
        fs::create_dir_all(&etc).unwrap();
        let conf = etc.join("opkg.conf");
        let original = "# fixture\n";
        fs::write(&conf, original).unwrap();
        let opkg = dir.path().join("opkg");
        script(&opkg, "#!/bin/sh\nexit 1\n");
        let found =
            available_versions(&opkg, false, &etc, "dev", &["nfqws2-strategy-stub-module"]).await;
        assert!(found.is_empty(), "{found:?}");
        assert_eq!(fs::read_to_string(&conf).unwrap(), original);
    }
}
