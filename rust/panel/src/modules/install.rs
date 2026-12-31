//! Установка модуля из фида канала панели (`opkg`/`apk`).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::modules::registry::Module;
use crate::packages;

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
        let mihomo = REGISTRY.iter().find(|m| m.id == "mihomo").unwrap();
        Module {
            id,
            title: "Test",
            kind: ModuleKind::Binary,
            binary: Some(id),
            paths,
            version_args: None,
            version_parser: mihomo.version_parser,
            feed_package: Some("nfqws2-strategy-mihomo"),
            release_asset: None,
            build_resource: None,
            daemon: None,
        }
    }

    fn script(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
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
        let bin = bin_dir.join("mihomo");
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
        let module = temp_module("mihomo", &bin_dir);
        assert!(!state::detect(&module, true, None).installed);

        install_feed(&module, &opkg, false, &etc, "dev")
            .await
            .unwrap();

        let calls = fs::read_to_string(dir.path().join("calls")).unwrap();
        assert_eq!(calls, "update\ninstall nfqws2-strategy-mihomo\n");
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
        let module = temp_module("mihomo", &bin_dir);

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
        let bin = bin_dir.join("mihomo");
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
        let module = temp_module("mihomo", &bin_dir);

        install_feed(&module, &apk, true, &etc, "stable")
            .await
            .unwrap();

        assert_eq!(
            fs::read_to_string(dir.path().join("calls")).unwrap(),
            "--update-cache add nfqws2-strategy-mihomo\n"
        );
        assert!(!etc.join("opkg.conf").exists());
    }
}
