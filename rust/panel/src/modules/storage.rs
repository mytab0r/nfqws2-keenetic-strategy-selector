//! Хранение флагов включённости модулей: `<data>/modules.json`.
//! Формат: `{"modules": {"<id>": true|false}}`.
//! Права 0600, атомарная запись через tmp+rename (Store::transaction).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

use nfqws2_store::Store;

const FILE: &str = "modules.json";

/// Состояние файла: идентификатор модуля → флаг включённости.
#[derive(Default, Deserialize, Serialize)]
pub struct ModulesState {
    pub modules: BTreeMap<String, bool>,
}

/// Флаг включённости модуля. По умолчанию `true` (включён), если файла нет
/// или модуля в нём нет.
#[allow(dead_code)] // потребитель: POST /api/modules/{id}/enabled (задача 1.5)
pub fn enabled(store: &Store, id: &str) -> io::Result<bool> {
    let state = read_state(store)?;
    Ok(state.modules.get(id).copied().unwrap_or(true))
}

/// Сохранить флаг включённости модуля атомарно (tmp+rename, 0600).
#[allow(dead_code)] // потребитель: POST /api/modules/{id}/enabled (задача 1.5)
pub fn set_enabled(store: &Store, id: &str, enabled: bool) -> io::Result<()> {
    let mut state = read_state(store)?;
    state.modules.insert(id.to_string(), enabled);
    store.transaction(|tx| tx.save(FILE, &state))?;
    Ok(())
}

/// Все флаги: идентификатор → включён.
pub fn all_enabled(store: &Store) -> io::Result<BTreeMap<String, bool>> {
    read_state(store).map(|s| s.modules)
}

/// Модули userspace-движка AWG. Отключение любого исключает движок из выбора
/// (`Runtime::engine_for`).
pub const ENGINE_MODULES: &[&str] = &["awgtun-cli"];

/// Включён ли userspace-движок (оба модуля движка включены).
pub fn engine_enabled(store: &Store) -> io::Result<bool> {
    let state = read_state(store)?;
    Ok(ENGINE_MODULES
        .iter()
        .all(|id| state.modules.get(*id).copied().unwrap_or(true)))
}

fn read_state(store: &Store) -> io::Result<ModulesState> {
    match store.read::<ModulesState>(FILE) {
        Ok(state) => Ok(state),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ModulesState::default()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};
    use tempfile::tempdir;

    fn temp_store() -> (tempfile::TempDir, Store) {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        (dir, store)
    }

    #[test]
    fn enabled_defaults_true_when_file_missing() {
        let (_dir, store) = temp_store();
        assert!(enabled(&store, "stub-module").unwrap());
    }

    #[test]
    fn set_and_read_enabled_roundtrip() {
        let (_dir, store) = temp_store();
        set_enabled(&store, "stub-module", false).unwrap();
        assert!(!enabled(&store, "stub-module").unwrap());
        set_enabled(&store, "stub-module", true).unwrap();
        assert!(enabled(&store, "stub-module").unwrap());
    }

    #[test]
    fn file_is_0600() {
        let (_dir, store) = temp_store();
        set_enabled(&store, "stub-module", false).unwrap();
        let path = store.root().join(FILE);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "modules.json должен быть 0600, получено {mode:o}"
        );
    }

    #[test]
    fn no_tmp_left_after_write() {
        let (_dir, store) = temp_store();
        set_enabled(&store, "stub-module", false).unwrap();
        assert!(!store.root().join(format!("{FILE}.tmp")).exists());
    }

    #[test]
    fn all_enabled_returns_all_flags() {
        let (_dir, store) = temp_store();
        set_enabled(&store, "stub-module", false).unwrap();
        set_enabled(&store, "other", true).unwrap();
        let all = all_enabled(&store).unwrap();
        assert_eq!(all.get("stub-module"), Some(&false));
        assert_eq!(all.get("other"), Some(&true));
    }
}
