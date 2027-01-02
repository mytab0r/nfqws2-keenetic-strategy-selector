//! Doctor: idempotent invariant checks with dry-run and backed-up healing.
use crate::address_pool::Pool;
use nfqws2_config::{Key, Resolver};
use nfqws2_router_command::Runner;
use nfqws2_store::Store;
use serde::Serialize;
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    process,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

mod proxy;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warn,
    Blocking,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub found: bool,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl Finding {
    fn clean() -> Self {
        Self {
            found: false,
            summary: String::new(),
            details: None,
        }
    }
    fn new(summary: impl Into<String>, details: Value) -> Self {
        Self {
            found: true,
            summary: summary.into(),
            details: Some(details),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outcome {
    pub action: &'static str,
    pub changed: bool,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
}

impl Outcome {
    fn noop() -> Self {
        Self {
            action: "noop",
            changed: false,
            summary: "нарушений не найдено".into(),
            backup: None,
        }
    }
    fn dry_run(summary: impl Into<String>) -> Self {
        Self {
            action: "would_heal",
            changed: true,
            summary: summary.into(),
            backup: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectEntry {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub auto: bool,
    pub finding: Finding,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectReport {
    pub checks: Vec<DetectEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealEntry {
    pub id: &'static str,
    pub title: &'static str,
    pub action: &'static str,
    pub changed: bool,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealReport {
    pub apply: bool,
    pub checks: Vec<HealEntry>,
}

pub struct Check {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub auto: bool,
    detect: fn(&Host<'_>) -> io::Result<Finding>,
    heal: fn(&Host<'_>, bool) -> io::Result<Outcome>,
    severity_for: Option<fn(&Finding) -> Severity>,
}

struct DoctorState {
    ts: String,
    backup_dir: Option<PathBuf>,
    backed_up: HashMap<String, PathBuf>,
}

pub struct Host<'a> {
    pub root: &'a Path,
    pub store: &'a Store,
    pub run: &'a dyn Runner,
    state: RefCell<DoctorState>,
}

impl<'a> Host<'a> {
    fn new(root: &'a Path, store: &'a Store, run: &'a dyn Runner) -> Self {
        Self {
            root,
            store,
            run,
            state: RefCell::new(DoctorState {
                ts: timestamp(),
                backup_dir: None,
                backed_up: HashMap::new(),
            }),
        }
    }

    fn document(&self) -> io::Result<Value> {
        crate::read(self.store)
    }

    fn backup_file(&self, rel: &str) -> io::Result<Option<PathBuf>> {
        let src = self.store.root().join(rel);
        self.backup_path(&src, rel)
    }

    fn backup_path(&self, src: &Path, key: &str) -> io::Result<Option<PathBuf>> {
        if !src.is_file() {
            return Ok(None);
        }
        let mut state = self.state.borrow_mut();
        if let Some(path) = state.backed_up.get(key) {
            return Ok(Some(path.clone()));
        }
        let dir = match &state.backup_dir {
            Some(dir) => dir.clone(),
            None => {
                let base = self.store.root().join("var/doctor");
                fs::create_dir_all(&base)?;
                let ts = state.ts.clone();
                let mut n = 0u32;
                loop {
                    let name = if n == 0 {
                        ts.clone()
                    } else {
                        format!("{ts}-{n}")
                    };
                    let candidate = base.join(name);
                    match fs::create_dir(&candidate) {
                        Ok(()) => break candidate,
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => n += 1,
                        Err(e) => return Err(e),
                    }
                }
            }
        };
        state.backup_dir = Some(dir.clone());
        let dst = dir.join(key);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, &dst)?;
        state.backed_up.insert(key.to_owned(), dst.clone());
        Ok(Some(dst))
    }

    fn journal(
        &self,
        check: &str,
        action: &str,
        before: Value,
        after: Value,
        backup: Option<&Path>,
    ) -> io::Result<()> {
        let dir = self.store.root().join("var/doctor");
        fs::create_dir_all(&dir)?;
        let record = json!({
            "ts": self.state.borrow().ts,
            "check": check,
            "action": action,
            "before": before,
            "after": after,
            "backup": backup.map(|p| p.display().to_string()),
        });
        let mut line = serde_json::to_vec(&record).map_err(io::Error::other)?;
        line.push(b'\n');
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("journal.jsonl"))?;
        file.write_all(&line)
    }

    /// Переносит устаревший `amneziawg.ko` и `amneziawg.version` в `var/quarantine`
    /// (обратимо), чтобы ядро не подхватывал модуль, собранный под другое ядро.
    fn quarantine_module_files(&self) -> io::Result<Option<PathBuf>> {
        let dir = self.store.root().join("var/quarantine");
        fs::create_dir_all(&dir)?;
        let ts = self.state.borrow().ts.clone();
        let mut moved: Option<PathBuf> = None;
        for name in ["amneziawg.ko", "amneziawg.version"] {
            let src = self.root.join(format!("{AWG_MODULE_DIR}/{name}"));
            if !src.is_file() {
                continue;
            }
            let mut dst = dir.join(format!("{ts}-{name}"));
            let mut n = 1;
            while dst.exists() {
                dst = dir.join(format!("{ts}-{name}-{n}"));
                n += 1;
            }
            fs::rename(&src, &dst)?;
            moved = Some(dst);
        }
        Ok(moved)
    }
}

const CHECKS: &[Check] = &[
    Check {
        id: "awg.receipt.stray_active",
        title: "Устаревший routing.active вне целей маршрутизации",
        severity: Severity::Blocking,
        auto: true,
        detect: detect_stray_active,
        heal: heal_stray_active,
        severity_for: None,
    },
    Check {
        id: "awg.receipt.dangling_target",
        title: "Цель маршрутизации без профиля",
        severity: Severity::Warn,
        auto: true,
        detect: detect_dangling_target,
        heal: heal_dangling_target,
        severity_for: None,
    },
    Check {
        id: "awg.engine.orphan_socket",
        title: "Сокет AWG без подтверждённого владельца",
        severity: Severity::Warn,
        auto: true,
        detect: detect_orphan_socket,
        heal: heal_orphan_socket,
        severity_for: None,
    },
    Check {
        id: "awg.engine.native_available",
        title: "Нативный AmneziaWG (kmod) доступен",
        severity: Severity::Info,
        auto: true,
        detect: detect_native_available,
        heal: heal_native_available,
        severity_for: Some(native_severity),
    },
    Check {
        id: "awg.engine.module_outdated",
        title: "Модуль amneziawg.ko собран под другое ядро",
        severity: Severity::Warn,
        auto: true,
        detect: detect_module_outdated,
        heal: heal_module_outdated,
        severity_for: None,
    },
    Check {
        id: "awg.address.panel_collision",
        title: "Дубликат адреса туннеля среди профилей панели",
        severity: Severity::Warn,
        auto: true,
        detect: detect_panel_collision,
        heal: heal_panel_collision,
        severity_for: None,
    },
    Check {
        id: "awg.address.foreign_owner",
        title: "Адрес туннеля занят чужим интерфейсом",
        severity: Severity::Warn,
        auto: true,
        detect: detect_foreign_owner,
        heal: heal_foreign_owner,
        severity_for: None,
    },
    Check {
        id: "awg.engine.foreign_go",
        title: "Запущен amneziawg-go вне супервизора панели",
        severity: Severity::Warn,
        auto: true,
        detect: detect_foreign_go,
        heal: heal_foreign_go,
        severity_for: None,
    },
    Check {
        id: "awg.rules.orphan_route",
        title: "Осиротевшие fwmark-правила/таблицы",
        severity: Severity::Warn,
        auto: true,
        detect: detect_orphan_route,
        heal: heal_orphan_route,
        severity_for: None,
    },
    Check {
        id: "rules.helper.stale",
        title: "Хелпер NFQUEUE bypass устарел",
        severity: Severity::Warn,
        auto: true,
        detect: detect_helper_stale,
        heal: heal_helper_stale,
        severity_for: None,
    },
    Check {
        id: "accel.landmark.foreign_boot",
        title: "Журнал ускорения AWG чужой загрузки",
        severity: Severity::Warn,
        auto: true,
        detect: detect_foreign_boot,
        heal: heal_foreign_boot,
        severity_for: None,
    },
    Check {
        id: "nfqws.go_hooks",
        title: "Go-хуки NFQUEUE в netfilter.d",
        severity: Severity::Warn,
        auto: true,
        detect: detect_go_hooks,
        heal: heal_go_hooks,
        severity_for: None,
    },
    Check {
        id: "fs.temp_residue",
        title: "Временные файлы от несуществующих интерфейсов",
        severity: Severity::Info,
        auto: true,
        detect: detect_temp_residue,
        heal: heal_temp_residue,
        severity_for: None,
    },
    Check {
        id: "panel.duplicate",
        title: "Два экземпляра панели на каталоге данных",
        severity: Severity::Warn,
        auto: true,
        detect: detect_panel_duplicate,
        heal: heal_panel_duplicate,
        severity_for: None,
    },
    Check {
        id: "awg.active_id.dangling",
        title: "active_id указывает на несуществующий или выключенный профиль",
        severity: Severity::Warn,
        auto: true,
        detect: detect_active_id_dangling,
        heal: heal_active_id_dangling,
        severity_for: None,
    },
    Check {
        id: "data.json.valid",
        title: "awg.json не парсится",
        severity: Severity::Blocking,
        auto: true,
        detect: detect_data_json_valid,
        heal: heal_data_json_valid,
        severity_for: None,
    },
    Check {
        id: "proxy.module.installed",
        title: "Модуль прокси (n2s-proxy / nfqws2-strategy-proxy) установлен и включён",
        severity: Severity::Warn,
        auto: true,
        detect: proxy::detect_module,
        heal: proxy::heal_module,
        severity_for: None,
    },
    Check {
        id: "proxy.process.running",
        title: "Процесс n2s-proxy запущен",
        severity: Severity::Warn,
        auto: true,
        detect: proxy::detect_process,
        heal: proxy::heal_process,
        severity_for: None,
    },
    Check {
        id: "proxy.port.listening",
        title: "Inbound-порты n2s-proxy слушаются",
        severity: Severity::Warn,
        auto: true,
        detect: proxy::detect_port,
        heal: proxy::heal_port,
        severity_for: None,
    },
    Check {
        id: "proxy.routing.objects",
        title: "nft n2s_proxy, ip rule pref 70 и таблица 17841 для зон route: proxy",
        severity: Severity::Warn,
        auto: true,
        detect: proxy::detect_routing,
        heal: proxy::heal_routing,
        severity_for: None,
    },
];

pub fn checks() -> &'static [Check] {
    CHECKS
}

pub fn detect(root: &Path, store: &Store, run: &dyn Runner) -> io::Result<DetectReport> {
    let host = Host::new(root, store, run);
    let mut entries = Vec::with_capacity(CHECKS.len());
    for check in CHECKS {
        // Catch errors from individual checks so one failing check doesn't break the whole detect
        let finding = match (check.detect)(&host) {
            Ok(f) => f,
            Err(e) => Finding::new(
                format!("ошибка детекта: {}", e),
                json!({ "check_id": check.id, "error": e.to_string() }),
            ),
        };
        let severity = check.severity_for.map_or(check.severity, |f| f(&finding));
        entries.push(DetectEntry {
            id: check.id,
            title: check.title,
            severity,
            auto: check.auto,
            finding,
        });
    }
    Ok(DetectReport { checks: entries })
}

pub fn heal(root: &Path, store: &Store, run: &dyn Runner, apply: bool) -> io::Result<HealReport> {
    heal_where(root, store, run, apply, |_| true)
}

/// Apply only `auto` checks of `Blocking` severity — the startup subset.
pub fn heal_auto_blocking(root: &Path, store: &Store, run: &dyn Runner) -> io::Result<HealReport> {
    heal_where(root, store, run, true, |c| {
        c.auto && matches!(c.severity, Severity::Blocking)
    })
}

/// Apply healing for specific check IDs. Unknown ID returns InvalidInput error.
pub fn heal_checks(
    root: &Path,
    store: &Store,
    run: &dyn Runner,
    apply: bool,
    ids: &[String],
) -> io::Result<HealReport> {
    // Validate all IDs exist first
    for id in ids {
        if !CHECKS.iter().any(|c| c.id == id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("неизвестная проверка: {id}"),
            ));
        }
    }
    heal_where(root, store, run, apply, |c| ids.iter().any(|id| id == c.id))
}

fn heal_where(
    root: &Path,
    store: &Store,
    run: &dyn Runner,
    apply: bool,
    keep: impl Fn(&Check) -> bool,
) -> io::Result<HealReport> {
    let host = Host::new(root, store, run);
    let mut entries = Vec::with_capacity(CHECKS.len());
    for check in CHECKS.iter().filter(|c| keep(c)) {
        // Catch errors from individual heals so one failing heal doesn't break the whole process
        let outcome = match (check.heal)(&host, apply) {
            Ok(o) => o,
            Err(e) => Outcome {
                action: "error",
                changed: false,
                summary: format!("ошибка лечения: {}", e),
                backup: None,
            },
        };
        entries.push(HealEntry {
            id: check.id,
            title: check.title,
            action: outcome.action,
            changed: outcome.changed,
            summary: outcome.summary,
            backup: outcome.backup,
        });
    }
    Ok(HealReport {
        apply,
        checks: entries,
    })
}

#[derive(Debug, Clone)]
struct ActiveChange {
    id: String,
    field: &'static str,
    active: bool,
    expected: bool,
}

fn string_ids(value: &Value) -> HashSet<&str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

fn stray_changes(doc: &Value) -> Vec<ActiveChange> {
    let Some(owner) = doc["rust_static_routing"].as_object() else {
        return Vec::new();
    };
    let ids = |key: &str| -> HashSet<&str> { owner.get(key).map(string_ids).unwrap_or_default() };
    let targets = ids("targets");
    let committed = ids("committed_targets");
    let disabled = ids("disabled_replacements");
    let mut changes = Vec::new();
    for row in doc["servers"].as_array().into_iter().flatten() {
        let Some(id) = row["id"].as_str() else {
            continue;
        };
        let allowed = targets.contains(id) || committed.contains(id) || disabled.contains(id);
        let target = targets.contains(id) || committed.contains(id);
        for field in ["config", "applied_config"] {
            let routing = &row[field]["routing"];
            if !routing.is_object() {
                continue;
            }
            let active = routing["active"] == true;
            let zones_enabled = routing["zones"]
                .as_array()
                .is_some_and(|zones| zones.iter().any(|zone| zone["enabled"] == true));
            let expected = if !allowed {
                false
            } else if target && zones_enabled {
                true
            } else {
                active
            };
            if expected != active {
                changes.push(ActiveChange {
                    id: id.to_owned(),
                    field,
                    active,
                    expected,
                });
            }
        }
    }
    changes
}

fn changes_json(changes: &[ActiveChange]) -> Value {
    Value::Array(
        changes
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "field": c.field,
                    "before": c.active,
                    "after": c.expected,
                })
            })
            .collect(),
    )
}

fn detect_stray_active(host: &Host<'_>) -> io::Result<Finding> {
    let doc = host.document()?;
    let changes = stray_changes(&doc);
    if changes.is_empty() {
        return Ok(Finding::clean());
    }
    Ok(Finding::new(
        format!("профилей с неверным routing.active: {}", changes.len()),
        json!({ "changes": changes_json(&changes) }),
    ))
}

fn heal_stray_active(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let doc = host.document()?;
    let changes = stray_changes(&doc);
    if changes.is_empty() {
        return Ok(Outcome::noop());
    }
    let summary = format!("нормализовано routing.active: {}", changes.len());
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let backup = host.backup_file("awg.json")?;
    let mut applied = Vec::new();
    crate::edit_document(host.store, |doc| {
        let current = stray_changes(doc);
        for change in &current {
            if let Some(row) = doc["servers"]
                .as_array_mut()
                .and_then(|rows| rows.iter_mut().find(|row| row["id"] == change.id))
            {
                row[change.field]["routing"]["active"] = json!(change.expected);
            }
        }
        applied = current;
        Ok(())
    })?;
    if applied.is_empty() {
        return Ok(Outcome::noop());
    }
    let backup_str = backup.as_ref().map(|p| p.display().to_string());
    host.journal(
        "awg.receipt.stray_active",
        "normalize_active",
        json!({ "changes": changes_json(&applied) }),
        json!({ "changes": changes_json(&applied), "applied": true }),
        backup.as_deref(),
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary,
        backup: backup_str,
    })
}

fn dangling_ids(doc: &Value) -> Vec<&str> {
    let Some(owner) = doc["rust_static_routing"].as_object() else {
        return Vec::new();
    };
    let servers = doc["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["id"].as_str())
        .collect::<HashSet<_>>();
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for key in ["targets", "committed_targets"] {
        for id in owner
            .get(key)
            .map(string_ids)
            .unwrap_or_default()
            .into_iter()
            .filter(|id| !servers.contains(id) && seen.insert(*id))
        {
            found.push(id);
        }
    }
    found
}

fn detect_dangling_target(host: &Host<'_>) -> io::Result<Finding> {
    let doc = host.document()?;
    let ids = dangling_ids(&doc);
    if ids.is_empty() {
        return Ok(Finding::clean());
    }
    Ok(Finding::new(
        format!("целей без профиля: {}", ids.len()),
        json!({ "ids": ids }),
    ))
}

fn heal_dangling_target(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let doc = host.document()?;
    let ids = dangling_ids(&doc);
    if ids.is_empty() {
        return Ok(Outcome::noop());
    }
    let summary = format!("удалено висячих целей: {}", ids.len());
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let backup = host.backup_file("awg.json")?;
    let mut removed = Vec::new();
    crate::edit_document(host.store, |doc| {
        let live = doc["servers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row["id"].as_str().map(str::to_owned))
            .collect::<HashSet<String>>();
        if let Some(owner) = doc["rust_static_routing"].as_object_mut() {
            for key in ["targets", "committed_targets"] {
                let Some(list) = owner.get_mut(key).and_then(Value::as_array_mut) else {
                    continue;
                };
                list.retain(|value| {
                    let keep = value.as_str().is_some_and(|id| live.contains(id));
                    if !keep {
                        if let Some(id) = value.as_str() {
                            removed.push(id.to_owned());
                        }
                    }
                    keep
                });
            }
        }
        Ok(())
    })?;
    if removed.is_empty() {
        return Ok(Outcome::noop());
    }
    let backup_str = backup.as_ref().map(|p| p.display().to_string());
    host.journal(
        "awg.receipt.dangling_target",
        "remove_dangling_target",
        json!({ "ids": ids }),
        json!({ "removed": removed }),
        backup.as_deref(),
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary,
        backup: backup_str,
    })
}

fn valid_awg_iface(name: &str) -> bool {
    name.strip_prefix("awg")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(target_os = "linux")]
fn socket_owned(root: &Path, iface: &str) -> bool {
    crate::client::doctor_socket_owned(root, iface).unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn socket_owned(_: &Path, _: &str) -> bool {
    false
}

fn orphan_sockets(root: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let dir = root.join("var/run/amneziawg");
    let entries = match fs::read_dir(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        other => other?,
    };
    // Grace: panel may have created the socket but not yet written/validated the
    // receipt during restart. A current-boot receipt means it's ours — skip it.
    let run_dir = root.join("var/run/amneziawg");
    let current_boot = fs::read_to_string(root.join("proc/sys/kernel/random/boot_id"))
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| v.len() == 36);
    let mut owned_recent: HashSet<String> = HashSet::new();
    if let Ok(entries) = fs::read_dir(&run_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(iface) = name.strip_suffix(".n2s-native.json") else {
                continue;
            };
            if !valid_awg_iface(iface) {
                continue;
            }
            let content = match fs::read_to_string(entry.path()) {
                Ok(c) => c,
                Err(_) => continue,
            };
            if let Ok(receipt) = serde_json::from_str::<Value>(&content) {
                if let (Some(boot), Some(iface2)) =
                    (receipt["boot"].as_str(), receipt["iface"].as_str())
                {
                    if let Some(ref cb) = current_boot {
                        if boot == cb && iface2 == iface {
                            owned_recent.insert(iface.to_owned());
                        }
                    }
                }
            }
        }
    }
    let mut orphans = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(iface) = name.to_str().and_then(|n| n.strip_suffix(".sock")) else {
            continue;
        };
        if !valid_awg_iface(iface) {
            continue;
        }
        if owned_recent.contains(iface) {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        #[cfg(unix)]
        if !meta.file_type().is_socket() {
            continue;
        }
        #[cfg(not(unix))]
        let _ = &meta;
        if !socket_owned(root, iface) {
            orphans.push((iface.to_owned(), path));
        }
    }
    orphans.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(orphans)
}

fn detect_orphan_socket(host: &Host<'_>) -> io::Result<Finding> {
    let orphans = orphan_sockets(host.root)?;
    if orphans.is_empty() {
        return Ok(Finding::clean());
    }
    let ifaces = orphans.iter().map(|(iface, _)| iface).collect::<Vec<_>>();
    Ok(Finding::new(
        format!("осиротевших сокетов AWG: {}", ifaces.len()),
        json!({ "ifaces": ifaces }),
    ))
}

fn heal_orphan_socket(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let orphans = orphan_sockets(host.root)?;
    if orphans.is_empty() {
        return Ok(Outcome::noop());
    }
    let summary = format!("удалено осиротевших сокетов AWG: {}", orphans.len());
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let mut removed = Vec::new();
    for (iface, socket) in orphans {
        if socket_owned(host.root, &iface) {
            continue;
        }
        let deadline = Instant::now() + Duration::from_secs(4);
        match host.run.run("ip", &["link", "del", &iface], deadline) {
            Ok(_) => {}
            Err(error) if !host.root.join("sys/class/net").join(&iface).exists() => {
                let _ = error;
            }
            Err(error) => return Err(error),
        }
        match fs::remove_file(&socket) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
        removed.push(iface);
    }
    if removed.is_empty() {
        return Ok(Outcome::noop());
    }
    host.journal(
        "awg.engine.orphan_socket",
        "remove_socket",
        json!({ "ifaces": removed }),
        json!({ "removed": true }),
        None,
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary,
        backup: None,
    })
}

fn native_severity(finding: &Finding) -> Severity {
    if finding.found {
        Severity::Warn
    } else {
        Severity::Info
    }
}

fn native_details(native: &Value) -> Value {
    json!({
        "usable": native["usable"],
        "reason": native["reason"],
        "kernel_release": native["kernel_release"],
        "module_vermagic": native["module_vermagic"],
        "module_path": native["module_path"],
        "wireguard": native["wireguard"],
        "obfs_module": native["obfs_module"],
        "amneziawg_loaded": native["amneziawg_loaded"],
    })
}

fn detect_native_available(host: &Host<'_>) -> io::Result<Finding> {
    let native = crate::kernel::native_awg(host.root);
    // Native firmware path is eligible when detected && obfs_module (same as select_engine)
    let eligible = crate::kernel::native_firmware_eligible(&native);
    if !native["detected"].as_bool().unwrap_or(false) {
        return Ok(Finding::clean());
    }
    // Check for vermagic mismatch specifically
    let kernel_release = native["kernel_release"].as_str().unwrap_or_default();
    let module_vermagic = native["module_vermagic"].as_str().unwrap_or_default();
    let amneziawg_loaded = native["amneziawg_loaded"].as_bool().unwrap_or(false);
    let module_path = native["module_path"].as_str().is_some();
    let vermagic_mismatch = !amneziawg_loaded
        && module_path
        && !kernel_release.is_empty()
        && module_vermagic != kernel_release;
    if vermagic_mismatch {
        return Ok(Finding::new(
            format!(
                "нативный AmneziaWG доступен, но модуль собран под другое ядро: модуль vermagic={module_vermagic} != kernel {kernel_release}"
            ),
            native_details(&native),
        ));
    }
    if !eligible {
        let reason = native["reason"].as_str().unwrap_or_default();
        return Ok(Finding::new(
            format!("нативный AmneziaWG недоступен: {reason}"),
            native_details(&native),
        ));
    }
    Ok(Finding::clean())
}

fn heal_native_available(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let native = crate::kernel::native_awg(host.root);
    if native["usable"] == true || native["detected"] != true {
        return Ok(Outcome::noop());
    }
    // Only the vermagic-mismatch case is auto-healable: stale module/version file.
    let kernel_release = native["kernel_release"].as_str().unwrap_or_default();
    let module_vermagic = native["module_vermagic"].as_str().unwrap_or_default();
    let amneziawg_loaded = native["amneziawg_loaded"].as_bool().unwrap_or(false);
    let module_path = native["module_path"].as_str().is_some();
    let vermagic_mismatch = !amneziawg_loaded
        && module_path
        && !kernel_release.is_empty()
        && module_vermagic != kernel_release;
    if !vermagic_mismatch {
        return Ok(Outcome::noop());
    }
    let summary = "устаревший amneziawg.ko и версия перенесены в карантин".to_owned();
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let backup = host.quarantine_module_files()?;
    let backup_str = backup.as_ref().map(|p| p.display().to_string());
    host.journal(
        "awg.engine.native_available",
        "quarantine_stale_module",
        json!({ "module_vermagic": module_vermagic, "kernel_release": kernel_release }),
        json!({ "quarantined": backup_str }),
        backup.as_deref(),
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary,
        backup: backup_str,
    })
}

const AWG_VERSION_FILE: &str = "opt/etc/awg-manager/modules/amneziawg.version";
const AWG_MODULE_DIR: &str = "opt/etc/awg-manager/modules";

// FLAGS from awg-rules/src/kernel/acceleration.rs:24-32 - used to validate GoPreferences sysctls
const FLAGS: [&str; 7] = [
    "net.netfilter.nf_conntrack_fastnat",
    "net.netfilter.nf_conntrack_fastroute",
    "net.netfilter.nf_conntrack_fastnat_xfrm",
    "net.netfilter.nf_conntrack_fastpath_esp",
    "net.core.swnat",
    "net.hwnat.extif_offload",
    "net.hwnat.ppe_enabled",
];

fn detect_module_outdated(host: &Host<'_>) -> io::Result<Finding> {
    let native = crate::kernel::native_awg(host.root);
    let kernel = native["kernel_release"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if kernel.is_empty() {
        return Ok(Finding::clean());
    }
    let module_path = native["module_path"].as_str().map(str::to_string);
    let module_vermagic = native["module_vermagic"].as_str().map(str::to_string);
    let version_file_vermagic = fs::read_to_string(host.root.join(AWG_VERSION_FILE))
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let module_mismatch =
        module_path.is_some() && module_vermagic.as_deref() != Some(kernel.as_str());
    let version_mismatch = version_file_vermagic
        .as_deref()
        .is_some_and(|v| v != kernel);
    if !module_mismatch && !version_mismatch {
        return Ok(Finding::clean());
    }
    let problem = match (&module_path, &module_vermagic) {
        (Some(_), Some(v)) if module_mismatch => {
            format!("amneziawg.ko vermagic {v} != kernel {kernel}")
        }
        (Some(_), None) if module_mismatch => {
            format!("amneziawg.ko vermagic не распознан (kernel {kernel})")
        }
        _ => format!(
            "{} {} != kernel {kernel}",
            AWG_VERSION_FILE,
            version_file_vermagic.as_deref().unwrap_or("?")
        ),
    };
    let summary = format!("{problem}; старый модуль/версия перенесен в карантин");
    let mut details = json!({
        "module_path": module_path,
        "module_vermagic": module_vermagic,
        "kernel_release": kernel,
        "version_file": AWG_VERSION_FILE,
        "action": "quarantine_stale_module",
    });
    if let Some(v) = version_file_vermagic {
        details["version_file_vermagic"] = json!(v);
    }
    Ok(Finding::new(summary, details))
}

fn heal_module_outdated(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let finding = detect_module_outdated(host)?;
    if !finding.found {
        return Ok(Outcome::noop());
    }
    let summary = "устаревший amneziawg.ko и версия перенесены в карантин".to_owned();
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let backup = host.quarantine_module_files()?;
    let backup_str = backup.as_ref().map(|p| p.display().to_string());
    host.journal(
        "awg.engine.module_outdated",
        "quarantine_stale_module",
        finding.details.unwrap_or_default(),
        json!({ "quarantined": backup_str }),
        backup.as_deref(),
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary,
        backup: backup_str,
    })
}

/// awg.address.foreign_owner — адрес туннеля занят чужим интерфейсом.
/// Безопасное авто-решение: никогда не трогаем чужой интерфейс ОС.
/// Переаллоцируем адрес профиля панели через address_pool (дубликат адреса уходит
/// в свободный слот /24), бэкап + журнал. Резервные/loopback адреса — только отчёт.
fn heal_foreign_owner(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let finding = detect_foreign_owner(host)?;
    if !finding.found {
        return Ok(Outcome::noop());
    }
    let conflicts = finding
        .details
        .as_ref()
        .and_then(|d| d["conflicts"].as_array())
        .cloned()
        .unwrap_or_default();
    // reserved or own_endpoint conflicts cannot be resolved by reallocating a panel address
    // (they are a config error, not a foreign-interface takeover). Report them as-is.
    let non_reserved: Vec<Value> = conflicts
        .iter()
        .filter(|c| c["reserved"] != true && c["own_endpoint"] != true)
        .cloned()
        .collect();
    if non_reserved.is_empty() {
        return Ok(Outcome::noop());
    }
    let summary = format!(
        "переаллоцировано конфликтующих адресов профилей: {}",
        non_reserved.len(),
    );
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let running_config = host
        .run
        .run(
            "ndmc",
            &["-c", "show running-config"],
            Instant::now() + Duration::from_secs(6),
        )
        .unwrap_or_default();
    let backup = host.backup_file("awg.json")?;
    let mut moved = Vec::new();
    crate::edit_document(host.store, |doc| {
        let conflict_ids: HashSet<String> = non_reserved
            .iter()
            .filter_map(|c| c["id"].as_str().map(str::to_owned))
            .collect();
        let mut addr_to_ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in doc["servers"].as_array().into_iter().flatten() {
            let Some(id) = row["id"].as_str() else {
                continue;
            };
            if !conflict_ids.contains(id) {
                continue;
            }
            for field in ["config", "applied_config"] {
                let Some(addresses) = row[field]["peers"][0]["address"].as_str() else {
                    continue;
                };
                for addr in addresses
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if let Some(ip) = addr.split('/').next().filter(|s| !s.is_empty()) {
                        let ids = addr_to_ids.entry(ip.to_owned()).or_default();
                        if !ids.iter().any(|seen| seen == id) {
                            ids.push(id.to_owned());
                        }
                    }
                }
            }
        }
        for (ip_str, ids) in addr_to_ids {
            let Ok(old_ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            let IpAddr::V4(old_v4) = old_ip else { continue };
            let octets = old_v4.octets();
            let pool = Pool {
                network: Ipv4Addr::new(octets[0], octets[1], octets[2], 0),
            };
            for id in ids {
                let Some(new_ip) = pool.first_free(host.run, doc, &running_config)? else {
                    continue;
                };
                let Some(row) = doc["servers"]
                    .as_array_mut()
                    .and_then(|rows| rows.iter_mut().find(|row| row["id"] == id.as_str()))
                else {
                    continue;
                };
                let mut before = String::new();
                let mut after = String::new();
                for field in ["config", "applied_config"] {
                    let Some(addresses) = row[field]["peers"][0]["address"].as_str() else {
                        continue;
                    };
                    let mut rewritten = Vec::new();
                    let mut changed = false;
                    for entry in addresses.split(',') {
                        let entry = entry.trim();
                        let (ip, suffix) = match entry.split_once('/') {
                            Some((ip, suffix)) => (ip, format!("/{suffix}")),
                            None => (entry, String::new()),
                        };
                        if ip != ip_str {
                            rewritten.push(entry.to_owned());
                            continue;
                        }
                        changed = true;
                        if before.is_empty() {
                            before = entry.trim().to_owned();
                            after = format!("{new_ip}{suffix}");
                        }
                        rewritten.push(format!("{new_ip}{suffix}"));
                    }
                    if changed {
                        row[field]["peers"][0]["address"] = Value::String(rewritten.join(", "));
                    }
                }
                if !before.is_empty() {
                    moved.push(crate::address_pool::Reallocation { id, before, after });
                }
            }
        }
        Ok(())
    })?;
    if moved.is_empty() {
        return Ok(Outcome::noop());
    }
    let mut before = Vec::new();
    let mut after = Vec::new();
    for m in &moved {
        before.push(json!({ "id": m.id, "address": m.before }));
        after.push(json!({ "id": m.id, "address": m.after }));
    }
    host.journal(
        "awg.address.foreign_owner",
        "reallocate_address",
        json!({ "changes": before }),
        json!({ "changes": after }),
        backup.as_deref(),
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary: format!("переаллоцировано конфликтующих адресов: {}", moved.len()),
        backup: backup.as_ref().map(|p| p.display().to_string()),
    })
}

fn heal_panel_duplicate(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let finding = detect_panel_duplicate(host)?;
    if !finding.found {
        return Ok(Outcome::noop());
    }
    let details = finding.details.as_ref().cloned().unwrap_or_default();
    let http_pids: Vec<u32> = details["http_pids"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_u64().map(|u| u as u32))
                .collect()
        })
        .unwrap_or_default();
    let dns_pids: Vec<u32> = details["dns_pids"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_u64().map(|u| u as u32))
                .collect()
        })
        .unwrap_or_default();
    let current_pid = process::id();
    // Stop only the extra stale duplicate: a pid owning only one port and not current.
    // Never kill the current pid, never kill unrelated processes.
    let mut to_stop = Vec::new();
    for pid in http_pids.iter().chain(dns_pids.iter()) {
        if *pid == current_pid {
            continue;
        }
        if http_pids.contains(pid) && dns_pids.contains(pid) {
            // same process owns both ports — normal, not a duplicate
            continue;
        }
        to_stop.push(*pid);
    }
    to_stop.sort();
    to_stop.dedup();
    let summary = format!("остановлено лишних процессов панели: {}", to_stop.len());
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let mut killed = Vec::new();
    let mut errors = Vec::new();
    for pid in to_stop {
        let deadline = Instant::now() + Duration::from_secs(5);
        let term = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
        if term != 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::NotFound {
                continue;
            }
            errors.push(format!("pid {pid}: SIGTERM: {e}"));
            continue;
        }
        let mut exited = false;
        while Instant::now() < deadline {
            if process_alive(pid) {
                std::thread::sleep(Duration::from_millis(100));
            } else {
                exited = true;
                break;
            }
        }
        if !exited {
            let _ = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
            std::thread::sleep(Duration::from_millis(200));
            if process_alive(pid) {
                errors.push(format!("pid {pid}: не завершён после KILL"));
                continue;
            }
        }
        killed.push(pid);
    }
    host.journal(
        "panel.duplicate",
        "stop_duplicate_panel",
        json!({ "http_pids": http_pids, "dns_pids": dns_pids }),
        json!({ "killed": killed, "errors": errors }),
        None,
    )?;
    Ok(Outcome {
        action: "healed",
        changed: !killed.is_empty(),
        summary,
        backup: None,
    })
}

fn heal_active_id_dangling(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let finding = detect_active_id_dangling(host)?;
    if !finding.found {
        return Ok(Outcome::noop());
    }
    let active_id = finding
        .details
        .as_ref()
        .and_then(|d| d["active_id"].as_str())
        .unwrap_or("")
        .to_owned();
    let summary =
        format!("выбран первый включённый профиль вместо невалидного active_id '{active_id}'");
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let doc = host.document()?;
    let servers = doc["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["config"]["enabled"] == true)
        .filter_map(|row| row["id"].as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    let new_active = servers.into_iter().next();
    let backup = host.backup_file("awg.json")?;
    let mut changed_id: Option<String> = None;
    crate::edit_document(host.store, |doc| {
        match new_active {
            Some(id) => {
                if doc["active_id"] != id {
                    doc["active_id"] = json!(id);
                    changed_id = Some(id);
                }
            }
            None => {
                if !doc["active_id"].is_null() && doc["active_id"].as_str() != Some("") {
                    doc["active_id"] = json!(null);
                    changed_id = Some(String::new());
                }
            }
        }
        Ok(())
    })?;
    match changed_id {
        Some(id) => {
            let backup_str = backup.as_ref().map(|p| p.display().to_string());
            host.journal(
                "awg.active_id.dangling",
                "reset_active_id",
                json!({ "before": active_id }),
                json!({ "after": id }),
                backup.as_deref(),
            )?;
            Ok(Outcome {
                action: "healed",
                changed: true,
                summary: if id.is_empty() {
                    "active_id очищен: нет включённых профилей".into()
                } else {
                    format!("active_id установлен в '{id}'")
                },
                backup: backup_str,
            })
        }
        None => Ok(Outcome::noop()),
    }
}

fn heal_panel_collision(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let finding = detect_panel_collision(host)?;
    if !finding.found {
        return Ok(Outcome::noop());
    }
    let count = finding
        .details
        .as_ref()
        .and_then(|d| d["collisions"].as_array())
        .map(Vec::len)
        .unwrap_or(0);
    if !apply {
        return Ok(Outcome::dry_run(format!(
            "переаллокация дубликатов адресов: {count}"
        )));
    }
    let running_config = host
        .run
        .run(
            "ndmc",
            &["-c", "show running-config"],
            Instant::now() + Duration::from_secs(6),
        )
        .unwrap_or_default();
    let backup = host.backup_file("awg.json")?;
    let mut moved = Vec::new();
    crate::edit_document(host.store, |doc| {
        moved = crate::address_pool::reallocate_duplicates(doc, host.run, &running_config)?;
        Ok(())
    })?;
    if moved.is_empty() {
        return Ok(Outcome::noop());
    }
    let mut before = Vec::new();
    let mut after = Vec::new();
    for m in &moved {
        before.push(json!({ "id": m.id, "address": m.before }));
        after.push(json!({ "id": m.id, "address": m.after }));
    }
    host.journal(
        "awg.address.panel_collision",
        "reallocate_address",
        json!({ "changes": before }),
        json!({ "changes": after }),
        backup.as_deref(),
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary: format!("переаллоцировано дубликатов адресов: {}", moved.len()),
        backup: backup.as_ref().map(|p| p.display().to_string()),
    })
}

/// awg.address.panel_collision — адреса peers[0].address уникальны среди профилей
/// нормализовать адрес (сравнивать IP без префикса, поддерживать список через запятую)
fn detect_panel_collision(host: &Host<'_>) -> io::Result<Finding> {
    let doc = host.document()?;
    let mut addr_to_ids: HashMap<String, HashSet<String>> = HashMap::new();
    for row in doc["servers"].as_array().into_iter().flatten() {
        let Some(id) = row["id"].as_str() else {
            continue;
        };
        let mut seen_for_id: HashSet<String> = HashSet::new();
        for field in ["config", "applied_config"] {
            if let Some(addresses) = row[field]["peers"][0]["address"].as_str() {
                if addresses.is_empty() {
                    continue;
                }
                // Split by comma, normalize each (strip prefix)
                for addr in addresses
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let ip = addr.split('/').next().unwrap_or("");
                    if !ip.is_empty() && seen_for_id.insert(ip.to_owned()) {
                        addr_to_ids
                            .entry(ip.to_owned())
                            .or_default()
                            .insert(id.to_owned());
                    }
                }
            }
        }
    }
    let mut collisions = Vec::new();
    for (addr, ids) in addr_to_ids {
        if ids.len() > 1 {
            collisions.push(json!({ "address": addr, "ids": ids.into_iter().collect::<Vec<_>>() }));
        }
    }
    if collisions.is_empty() {
        return Ok(Finding::clean());
    }
    Ok(Finding::new(
        format!("дубликаты адресов: {}", collisions.len()),
        json!({ "collisions": collisions }),
    ))
}

/// awg.address.foreign_owner — адрес туннеля занят чужим интерфейсом (nwg*, чужой awg*)
/// нормализовать адрес (сравнивать IP без префикса, поддерживать список через запятую)
/// Mirror busy condition from check_path_parsed (client/linux.rs:136-149):
/// conflict only if iface is up OR has routes OR link absent
/// Skip reserved addrs (loopback/multicast/unspecified, host==endpoint ip)
fn detect_foreign_owner(host: &Host<'_>) -> io::Result<Finding> {
    let doc = host.document()?;
    let mut conflicts = Vec::new();

    // Collect panel-managed interfaces
    let panel_ifaces: HashSet<String> = doc["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            row["config"]["client_iface"]
                .as_str()
                .or_else(|| row["config"]["interface"].as_str())
                .or_else(|| row["applied_config"]["client_iface"].as_str())
                .or_else(|| row["applied_config"]["interface"].as_str())
                .map(str::to_owned)
        })
        .collect();

    // Collect profile endpoints for reserved addr check
    let mut profile_endpoints: HashSet<IpAddr> = HashSet::new();
    for row in doc["servers"].as_array().into_iter().flatten() {
        for field in ["config", "applied_config"] {
            if let Some(endpoint) = row[field]["endpoint"].as_str() {
                if let Ok(addr) = endpoint.parse::<std::net::SocketAddr>() {
                    profile_endpoints.insert(addr.ip());
                }
            }
        }
    }

    // Use ip -o addr show via runner to get IP assignments
    let addr_out = host.run.run(
        "ip",
        &["-o", "addr", "show"],
        Instant::now() + Duration::from_secs(4),
    )?;
    let link_out = host.run.run(
        "ip",
        &["-o", "link", "show"],
        Instant::now() + Duration::from_secs(4),
    )?;
    // Get routes to check for routed interfaces
    let route_out = host
        .run
        .run(
            "ip",
            &["-4", "route", "show"],
            Instant::now() + Duration::from_secs(4),
        )
        .unwrap_or_default();

    // Build map of interface -> IPs
    let mut iface_ips: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in addr_out.lines() {
        let mut tokens = line.split_ascii_whitespace();
        tokens.next(); // index
        let Some(dev) = tokens.next() else { continue };
        let dev = dev.trim_end_matches(':').split('@').next().unwrap_or("");
        if dev.is_empty() {
            continue;
        }
        let mut rest = line
            .split_ascii_whitespace()
            .skip_while(|t| *t != "inet" && *t != "inet6");
        rest.next();
        let Some(host) = rest.next() else { continue };
        if let Some(ip_str) = host.split('/').next() {
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                iface_ips.entry(dev.to_owned()).or_default().push(ip);
            }
        }
    }

    // Build link info for up/down status
    let mut iface_up: HashMap<String, bool> = HashMap::new();
    for line in link_out.lines() {
        let mut tokens = line.split_ascii_whitespace();
        let (Some(_), Some(dev)) = (tokens.next(), tokens.next()) else {
            continue;
        };
        let dev = dev.trim_end_matches(':').to_owned();
        let up = tokens
            .find(|t| t.starts_with('<') && t.ends_with('>'))
            .is_some_and(|flags| {
                flags[1..flags.len() - 1]
                    .split(',')
                    .any(|flag| flag == "UP")
            });
        iface_up.insert(dev.clone(), up);
    }

    // Build set of interfaces that have routes (from both ip -4 and ip -6 route show)
    // Mirror check_path_parsed: use windows(2) to find "dev" token
    let mut iface_routed: HashSet<String> = HashSet::new();
    let route6_out = host
        .run
        .run(
            "ip",
            &["-6", "route", "show"],
            Instant::now() + Duration::from_secs(4),
        )
        .unwrap_or_default();
    for line in route_out.lines().chain(route6_out.lines()) {
        let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0] == "dev" {
                iface_routed.insert(pair[1].to_owned());
                break;
            }
        }
    }

    // Check each profile's tunnel address against foreign interfaces
    for row in doc["servers"].as_array().into_iter().flatten() {
        let Some(id) = row["id"].as_str() else {
            continue;
        };
        for field in ["config", "applied_config"] {
            let addresses = row[field]["peers"][0]["address"].as_str().unwrap_or("");
            if addresses.is_empty() {
                continue;
            }
            for addr in addresses
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let host_ip = addr.split('/').next().unwrap_or("");
                if let Ok(ip) = host_ip.parse::<IpAddr>() {
                    // Reserved addresses are conflicts unconditionally (check_path rejects them, linux.rs:136-137)
                    let is_reserved = ip.is_loopback() || ip.is_multicast() || ip.is_unspecified();
                    let is_own_endpoint = profile_endpoints.contains(&ip);

                    if is_reserved {
                        conflicts.push(json!({
                            "id": id,
                            "address": addr,
                            "conflict_ip": ip.to_string(),
                            "reserved": true,
                            "own_endpoint": is_own_endpoint,
                        }));
                    }

                    // Check if this IP is assigned to any interface
                    for (iface, ips) in &iface_ips {
                        if ips.contains(&ip) && !panel_ifaces.contains(iface) {
                            // Mirror busy condition from check_path_parsed:
                            // conflict only if iface is up OR has routes OR link absent
                            let up = *iface_up.get(iface).unwrap_or(&false);
                            let routed = iface_routed.contains(iface);
                            let link_absent = !iface_up.contains_key(iface); // link not in `ip link show`
                            let busy = up || routed || link_absent;
                            if busy || is_own_endpoint {
                                conflicts.push(json!({
                                    "id": id,
                                    "address": addr,
                                    "conflict_iface": iface,
                                    "conflict_ip": ip.to_string(),
                                    "iface_up": up,
                                    "iface_routed": routed,
                                    "link_absent": link_absent,
                                    "reserved": is_reserved,
                                    "own_endpoint": is_own_endpoint,
                                }));
                            }
                        }
                    }
                }
            }
        }
    }

    if conflicts.is_empty() {
        return Ok(Finding::clean());
    }
    // Deduplicate conflicts by (id, conflict_ip, conflict_iface) - prefer applied_config
    // when both config and applied_config produce the same conflict
    let mut seen = HashSet::new();
    let deduped: Vec<Value> = conflicts
        .into_iter()
        .filter(|c| {
            let id = c["id"].as_str().unwrap_or("").to_owned();
            let ip = c["conflict_ip"].as_str().unwrap_or("").to_owned();
            let iface = c["conflict_iface"].as_str().unwrap_or("").to_owned();
            let key = (id, ip, iface);
            seen.insert(key)
        })
        .collect();
    Ok(Finding::new(
        format!("адрес конфликтует с чужим интерфейсом: {}", deduped.len()),
        json!({ "conflicts": deduped }),
    ))
}

/// awg.engine.foreign_go — завершаем только чужие amneziawg-go (не панель, не сам процесс).
/// TERM, затем KILL после ожидания. journal pid/действия до действия.
fn heal_foreign_go(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let finding = detect_foreign_go(host)?;
    if !finding.found {
        return Ok(Outcome::noop());
    }
    let pids = finding
        .details
        .as_ref()
        .and_then(|d| d["pids"].as_array())
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| v.as_u64().map(|u| u as u32))
        .collect::<Vec<_>>();
    if pids.is_empty() {
        return Ok(Outcome::noop());
    }
    let current_pid = process::id();
    let summary = format!("завершено чужих amneziawg-go: {}", pids.len());
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let mut killed = Vec::new();
    let mut errors = Vec::new();
    for pid in &pids {
        if *pid == current_pid {
            errors.push(format!("pid {pid} — текущий процесс панели, пропущен"));
            continue;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        // TERM first
        let term = unsafe { libc::kill(*pid as i32, libc::SIGTERM) };
        if term != 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::NotFound {
                continue; // process already gone
            }
            errors.push(format!("pid {pid}: SIGTERM: {e}"));
            continue;
        }
        // Wait up to ~2s for exit
        let mut exited = false;
        while Instant::now() < deadline {
            if process_alive(*pid) {
                std::thread::sleep(Duration::from_millis(100));
            } else {
                exited = true;
                break;
            }
        }
        if !exited {
            // KILL
            let _ = unsafe { libc::kill(*pid as i32, libc::SIGKILL) };
            std::thread::sleep(Duration::from_millis(200));
            if process_alive(*pid) {
                errors.push(format!("pid {pid}: не завершён после KILL"));
                continue;
            }
        }
        killed.push(*pid);
    }
    host.journal(
        "awg.engine.foreign_go",
        "terminate_foreign_go",
        json!({ "pids": pids }),
        json!({ "killed": killed, "errors": errors }),
        None,
    )?;
    Ok(Outcome {
        action: "healed",
        changed: !killed.is_empty(),
        summary: if errors.is_empty() {
            summary
        } else {
            format!("{summary}; ошибки: {}", errors.join("; "))
        },
        backup: None,
    })
}

/// awg.engine.foreign_go — запущенный amneziawg-go не под супервизором панели
/// Owner pid хранится в sidecar-receipt `/var/run/amneziawg/<iface>.n2s-native.json`
/// (rust/awg-profile/src/client/linux/receipt.rs:14-28,62)
/// Match argv[0] basename == "amneziawg-go" (panel launcher argv0 is launch-awg-client)
/// Validate receipt: boot == /proc/sys/kernel/random/boot_id, iface matches filename
fn detect_foreign_go(host: &Host<'_>) -> io::Result<Finding> {
    // Collect panel-managed PIDs from receipts with validation
    let mut panel_pids: HashSet<u32> = HashSet::new();
    let current_boot = fs::read_to_string(host.root.join("proc/sys/kernel/random/boot_id"))
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| v.len() == 36);
    let run_dir = host.root.join("var/run/amneziawg");
    if run_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&run_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".n2s-native.json") {
                    let path = entry.path();
                    if let Ok(content) = fs::read_to_string(&path) {
                        if let Ok(receipt) = serde_json::from_str::<Value>(&content) {
                            // Validate receipt: boot matches current boot
                            if let (Some(boot), Some(pid), Some(iface)) = (
                                receipt["boot"].as_str(),
                                receipt["pid"].as_u64(),
                                receipt["iface"].as_str(),
                            ) {
                                if let Some(ref current_boot) = current_boot {
                                    if boot != current_boot {
                                        continue; // Receipt from another boot, not valid
                                    }
                                }
                                // Validate iface matches filename
                                let expected_iface =
                                    name.strip_suffix(".n2s-native.json").unwrap_or("");
                                if iface == expected_iface {
                                    panel_pids.insert(pid as u32);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Check /proc for amneziawg-go processes (filesystem-only)
    let proc_dir = host.root.join("proc");
    let mut foreign = Vec::new();

    if proc_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&proc_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Ok(pid) = name.parse::<u32>() {
                    if !panel_pids.contains(&pid) {
                        // Check cmdline for amneziawg-go: match argv[0] basename
                        let cmdline_path = proc_dir.join(&name).join("cmdline");
                        if let Ok(cmdline_bytes) = fs::read(&cmdline_path) {
                            let cmdline = String::from_utf8_lossy(&cmdline_bytes);
                            // argv[0] is first null-separated string
                            if let Some(argv0) = cmdline.split('\0').next() {
                                let basename = Path::new(argv0)
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("");
                                if basename == "amneziawg-go" {
                                    foreign.push(pid);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if foreign.is_empty() {
        return Ok(Finding::clean());
    }
    Ok(Finding::new(
        format!(
            "обнаружен amneziawg-go вне панели: {} процесс(ов)",
            foreign.len()
        ),
        json!({ "pids": foreign }),
    ))
}

/// Проверить, жив ли процесс (Linux /proc).
fn process_alive(pid: u32) -> bool {
    let proc = format!("/proc/{pid}");
    if std::fs::metadata(proc).is_err() {
        return false;
    }
    let rc = unsafe { libc::kill(pid as i32, 0) };
    rc == 0 || io::Error::last_os_error().kind() != io::ErrorKind::NotFound
}

/// awg.rules.orphan_route — fwmark-правила/таблицы, которых нет в receipt и в текущей политике
/// mark/table вычисляются nested_socket_selector(iface) (client.rs:13-22:
/// mark 0xa0000000|slot, table 828+slot%72).
/// expected_pairs только для профилей с config.enabled && client.enabled && rust_managed
/// и double_tunnel_id, который резолвится в известный профиль (failover.rs:158-160).
/// iface = client_iface или awg{index} (configured_iface, client.rs:701-713).
/// pref 60 = lookup rule, pref 61 = prohibit rule (both for same fwmark, both -4 and -6 per nested.rs:288-310).
/// Owned prohibit = any expected pair with matching fwmark.
/// Сканируем только таблицы панели: 700, 4070 (legacy), 828..899 (Rust), 900..998 (Go).
/// Правила Keenetic (fwmark 0x0ffffxxx, таблицы 4096+) не наши и не считаются осиротевшими.
/// Propagate runner errors (don't swallow)
fn detect_orphan_route(host: &Host<'_>) -> io::Result<Finding> {
    let items = orphan_route_items(host)?;
    if items.is_empty() {
        return Ok(Finding::clean());
    }
    let rendered = render_orphan_routes(&items);
    Ok(Finding::new(
        format!("осиротевших fwmark-правил/таблиц: {}", rendered.len()),
        json!({ "orphan_rules": rendered }),
    ))
}

#[derive(Debug, Clone)]
enum OrphanRouteItem {
    Rule {
        family: &'static str,
        pref: Option<u32>,
        line: String,
    },
    Table {
        family: &'static str,
        table: u32,
        lines: Vec<String>,
    },
}

impl OrphanRouteItem {
    fn render(&self) -> Vec<String> {
        match self {
            Self::Rule { family, line, .. } => vec![format!("{family} {line}")],
            Self::Table {
                family,
                table,
                lines,
            } => lines
                .iter()
                .map(|line| format!("{family} table {table}: {line}"))
                .collect(),
        }
    }
}

fn render_orphan_routes(items: &[OrphanRouteItem]) -> Vec<String> {
    items.iter().flat_map(OrphanRouteItem::render).collect()
}

fn orphan_route_items(host: &Host<'_>) -> io::Result<Vec<OrphanRouteItem>> {
    let doc = host.document()?;
    let mut orphan_rules = Vec::new();

    // Build expected (mark, table) pairs from active profiles WITH double_tunnel_id
    let mut expected_pairs = HashSet::new();
    // Collect server ids for double_tunnel_id resolution
    let server_ids: HashSet<&str> = doc["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["id"].as_str())
        .collect();

    for row in doc["servers"].as_array().into_iter().flatten() {
        // Engine condition: config.enabled && client.enabled && rust_managed (failover.rs:171-173)
        if row["config"]["enabled"] != true
            || row["config"]["client"]["enabled"] != true
            || row["config"]["client"]["rust_managed"] != true
        {
            continue;
        }
        // double_tunnel_id must resolve to a known profile in servers (failover.rs:158-160)
        let double_tunnel_id = row["config"]["client"]["double_tunnel_id"]
            .as_str()
            .or_else(|| row["applied_config"]["client"]["double_tunnel_id"].as_str())
            .unwrap_or("");
        if double_tunnel_id.is_empty() || !server_ids.contains(double_tunnel_id) {
            continue;
        }
        // iface = client_iface or awg{index} (configured_iface, client.rs:701-713)
        let iface = row["config"]["client_iface"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                // fallback: awg{index} - find index in servers array
                doc["servers"]
                    .as_array()
                    .and_then(|arr| arr.iter().position(|r| r["id"] == row["id"]))
                    .map(|idx| format!("awg{}", idx))
                    .unwrap_or_default()
            });
        if iface.is_empty() {
            continue;
        }
        if let Ok((mark, table)) = crate::client::nested_socket_selector(&iface) {
            expected_pairs.insert((mark, table));
        }
    }

    // Check ip rule list for both families (-4 and -6) - propagate errors
    for family in ["-4", "-6"] {
        let rules = host.run.run(
            "ip",
            &[family, "rule", "show"],
            Instant::now() + Duration::from_secs(4),
        )?;
        for line in rules.lines() {
            if line.contains("fwmark") {
                // Parse fwmark from line (format: "fwmark 0x1000/0x1000 lookup 4096")
                // pref 60 = lookup rule, pref 61 = prohibit rule (no table)
                // "60: fwmark 0xa0000000/0xa0000000 lookup 828"
                // "61: fwmark 0xa0000000/0xa0000000 prohibit"
                let parts: Vec<&str> = line.split_whitespace().collect();
                let pref = parts
                    .first()
                    .and_then(|s| s.trim_end_matches(':').parse::<u32>().ok());
                // Skip pref number if present
                let start_idx = if pref.is_some() { 1 } else { 0 };
                let mut fwmark: Option<u32> = None;
                let mut table: Option<u32> = None;
                let mut is_prohibit = false;
                let mut i = start_idx;
                while i < parts.len() {
                    match parts[i] {
                        "fwmark" => {
                            if i + 1 < parts.len() {
                                let fwmark_str = parts[i + 1].split('/').next().unwrap_or("");
                                if let Ok(m) =
                                    u32::from_str_radix(fwmark_str.trim_start_matches("0x"), 16)
                                {
                                    fwmark = Some(m);
                                }
                            }
                            i += 2;
                        }
                        "lookup" => {
                            if i + 1 < parts.len() {
                                if let Ok(t) = parts[i + 1].parse::<u32>() {
                                    table = Some(t);
                                }
                            }
                            i += 2;
                        }
                        "prohibit" => {
                            is_prohibit = true;
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
                if let Some(fwmark) = fwmark {
                    // Наши метки: 0x1xxxxxxx legacy/Go или 0xaxxxxxxx Rust nested.
                    // У Keenetic метки 0x0ffffxxx — старшая тетрада 0x0.
                    let owned_mark = fwmark >> 28 == 0xa || fwmark & 0x1000_0000 != 0;
                    let orphan = if !owned_mark {
                        false
                    } else if is_prohibit {
                        // Owned prohibit = any expected pair with matching fwmark
                        !expected_pairs.iter().any(|(m, _)| *m == fwmark)
                    } else if let Some(table) = table {
                        // Owned lookup = exact (fwmark, table) match
                        !expected_pairs.contains(&(fwmark, table))
                    } else {
                        false
                    };
                    if orphan {
                        orphan_rules.push(OrphanRouteItem::Rule {
                            family,
                            pref,
                            line: line.to_owned(),
                        });
                    }
                }
            }
        }
    }

    // Check route tables: one `ip -4/-6 route show table all` per family, then group
    // by table number instead of one `ip route show table N` call per table.
    // Owned tables: 700, 4070 (legacy), 828..899 (Rust), 900..998 (Go).
    let owned_tables: HashSet<u32> = expected_pairs.iter().map(|(_, t)| *t).collect();
    for family in ["-4", "-6"] {
        let routes = host.run.run(
            "ip",
            &[family, "route", "show", "table", "all"],
            Instant::now() + Duration::from_secs(6),
        )?;
        let mut by_table: HashMap<u32, Vec<String>> = HashMap::new();
        for line in routes.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut tokens = trimmed.split_ascii_whitespace();
            let mut table_opt: Option<u32> = None;
            while let Some(tok) = tokens.next() {
                if tok == "table" {
                    if let Some(t) = tokens.next().and_then(|t| t.parse::<u32>().ok()) {
                        table_opt = Some(t);
                    }
                    break;
                }
            }
            if let Some(table) = table_opt {
                if !owned_tables.contains(&table) {
                    by_table.entry(table).or_default().push(trimmed.to_owned());
                }
            }
        }
        for (table, lines) in by_table {
            orphan_rules.push(OrphanRouteItem::Table {
                family,
                table,
                lines,
            });
        }
    }

    Ok(orphan_rules)
}

/// Лечение `awg.rules.orphan_route` — только по явному подтверждению:
/// удаляем fwmark-правила с известным pref и чистим таблицы, в которых нет
/// владельца; перед удалением фиксируем снимок в журнале.
fn heal_orphan_route(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let items = orphan_route_items(host)?;
    if items.is_empty() {
        return Ok(Outcome::noop());
    }
    let before = render_orphan_routes(&items);
    let summary = format!("осиротевших fwmark-правил/таблиц: {}", before.len());
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let mut ops = Vec::new();
    for item in &items {
        let deadline = Instant::now() + Duration::from_secs(4);
        match item {
            OrphanRouteItem::Rule {
                family,
                pref: Some(pref),
                ..
            } => {
                host.run.run(
                    "ip",
                    &[family, "rule", "del", "pref", &pref.to_string()],
                    deadline,
                )?;
                ops.push(json!({ "op": "rule_del", "family": family, "pref": pref }));
            }
            OrphanRouteItem::Rule { .. } => {}
            OrphanRouteItem::Table { family, table, .. } => {
                host.run.run(
                    "ip",
                    &[family, "route", "flush", "table", &table.to_string()],
                    deadline,
                )?;
                ops.push(json!({ "op": "route_flush", "family": family, "table": table }));
            }
        }
    }
    // Rules without numeric pref are intentionally skipped — deleting by fwmark
    // alone would drop unrelated rules; they remain reported.
    host.journal(
        "awg.rules.orphan_route",
        "remove_orphan_routes",
        json!({ "orphan_rules": before }),
        json!({ "ops": ops }),
        None,
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary,
        backup: None,
    })
}

/// rules.helper.stale — helper лежит в conf_dir = parent каталога nfqws2_conf
/// (Resolver::new_at(host.root).path(Key::Nfqws2Conf)), сравниваем побайтно
/// с встроенным HELPER из bypass/hooks.rs
const EMBEDDED_HELPER: &str =
    include_str!("../../../internal/services/nfqws2/scripts/nfqueue-bypass.sh");

fn helper_path(root: &Path) -> io::Result<PathBuf> {
    let resolver = Resolver::new_at(root);
    let nfqws2_conf = resolver.path(Key::Nfqws2Conf);
    let conf_dir = nfqws2_conf
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| io::Error::other("нет каталога конфигурации NFQWS2"))?;
    Ok(conf_dir.join("nfqws-strategy-bypass.sh"))
}

fn helper_stale(path: &Path) -> io::Result<bool> {
    if !path.is_file() {
        return Ok(true);
    }
    Ok(fs::read(path)? != EMBEDDED_HELPER.as_bytes())
}

fn detect_helper_stale(host: &Host<'_>) -> io::Result<Finding> {
    let helper_path = helper_path(host.root)?;
    if !helper_path.is_file() {
        return Ok(Finding::new(
            "хелпер NFQUEUE bypass отсутствует",
            json!({ "path": helper_path.display().to_string() }),
        ));
    }
    let current = fs::read(&helper_path).unwrap_or_default();
    let embedded = EMBEDDED_HELPER.as_bytes();
    Ok(if current != embedded {
        Finding::new(
            "хелпер NFQUEUE bypass отличается от встроенного (побайтное сравнение)",
            json!({ "path": helper_path.display().to_string(), "current_len": current.len(), "expected_len": embedded.len() }),
        )
    } else {
        Finding::clean()
    })
}

fn heal_helper_stale(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let helper_path = helper_path(host.root)?;
    if !helper_stale(&helper_path)? {
        return Ok(Outcome::noop());
    }
    let summary = "хелпер NFQUEUE bypass перезаписан из встроенного".to_owned();
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let before = fs::read(&helper_path).ok();
    let backup = host.backup_path(&helper_path, "nfqws-strategy-bypass.sh")?;
    if let Some(parent) = helper_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&helper_path, EMBEDDED_HELPER)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&helper_path, fs::Permissions::from_mode(0o755))?;
    }
    let backup_str = backup.as_ref().map(|p| p.display().to_string());
    host.journal(
        "rules.helper.stale",
        "rewrite_helper",
        json!({ "path": helper_path.display().to_string(), "len": before.as_ref().map(Vec::len) }),
        json!({ "path": helper_path.display().to_string(), "len": EMBEDDED_HELPER.len() }),
        backup.as_deref(),
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary,
        backup: backup_str,
    })
}

/// accel.landmark.foreign_boot — awg-acceleration-state.json чужого boot_id/не парсится
/// landmark лежит в store root (`host.store.root().join("awg-acceleration-state.json")`),
/// проверяем поля GoPreferences точно как в awg-rules (deny_unknown_fields):
/// owner="nfqws2-strategy/awg-acceleration", version=1, boot_id (valid UUID),
/// sysctls: только FLAGS -> "0" (required), native_ppe: optional только "hardware"/"software" -> false
fn detect_foreign_boot(host: &Host<'_>) -> io::Result<Finding> {
    let accel_path = host.store.root().join("awg-acceleration-state.json");
    if !accel_path.is_file() {
        return Ok(Finding::clean());
    }
    let content = fs::read_to_string(&accel_path).unwrap_or_default();

    // Parse with deny_unknown_fields to mirror GoPreferences exactly
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct GoPreferences {
        owner: String,
        version: u8,
        boot_id: String,
        sysctls: std::collections::BTreeMap<String, String>,
        #[serde(default)]
        native_ppe: std::collections::BTreeMap<String, bool>,
        #[serde(default, rename = "guards_owned")]
        _guards_owned: bool,
    }

    let parsed: Result<GoPreferences, _> = serde_json::from_str(&content);
    if parsed.is_err() {
        return Ok(Finding::new(
            "awg-acceleration-state.json не парсится или имеет неизвестные поля",
            json!({ "path": "awg-acceleration-state.json" }),
        ));
    }
    let prefs = parsed.unwrap();

    // Validate owner
    if prefs.owner != "nfqws2-strategy/awg-acceleration" {
        return Ok(Finding::new(
            "журнал ускорения AWG: неверный owner",
            json!({ "path": "awg-acceleration-state.json", "expected_owner": "nfqws2-strategy/awg-acceleration", "actual_owner": prefs.owner }),
        ));
    }

    // Validate version
    if prefs.version != 1 {
        return Ok(Finding::new(
            "журнал ускорения AWG: неверная версия",
            json!({ "path": "awg-acceleration-state.json", "expected_version": 1, "actual_version": prefs.version }),
        ));
    }

    // Validate boot_id format (UUID v4)
    if prefs.boot_id.len() != 36
        || !prefs.boot_id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return Ok(Finding::new(
            "журнал ускорения AWG: неверный boot_id",
            json!({ "path": "awg-acceleration-state.json", "boot_id": prefs.boot_id }),
        ));
    }

    // Validate sysctls: optional (Go allows empty {}), keys only from FLAGS, value.parse::<u32>() == 0
    // Align with Go's check_parked_handoff (acceleration.rs:188-195)
    for (key, value) in &prefs.sysctls {
        if !FLAGS.contains(&key.as_str()) {
            return Ok(Finding::new(
                "журнал ускорения AWG: неизвестный sysctl",
                json!({ "path": "awg-acceleration-state.json", "invalid_key": key }),
            ));
        }
        if value.parse::<u32>() != Ok(0) {
            return Ok(Finding::new(
                "журнал ускорения AWG: sysctl не равен 0",
                json!({ "path": "awg-acceleration-state.json", "key": key, "value": value }),
            ));
        }
    }

    // Validate native_ppe: optional, keys only "hardware"/"software", values must be false
    for (key, enabled) in &prefs.native_ppe {
        if !matches!(key.as_str(), "hardware" | "software") {
            return Ok(Finding::new(
                "журнал ускорения AWG: неизвестный native_ppe ключ",
                json!({ "path": "awg-acceleration-state.json", "invalid_key": key }),
            ));
        }
        if *enabled {
            return Ok(Finding::new(
                "журнал ускорения AWG: native_ppe enabled=true недопустимо",
                json!({ "path": "awg-acceleration-state.json", "key": key }),
            ));
        }
    }

    // Check boot_id matches current boot
    let current_boot = fs::read_to_string(host.root.join("proc/sys/kernel/random/boot_id"))
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| v.len() == 36);
    if let Some(boot) = current_boot {
        if prefs.boot_id != boot {
            return Ok(Finding::new(
                "журнал ускорения AWG от чужой загрузки",
                json!({ "path": "awg-acceleration-state.json", "stored_boot_id": prefs.boot_id, "current_boot_id": boot }),
            ));
        }
    } else {
        // No current boot_id available - if we have a valid landmark with a boot_id, it's from another boot
        return Ok(Finding::new(
            "журнал ускорения AWG от чужой загрузки (текущий boot_id недоступен)",
            json!({ "path": "awg-acceleration-state.json", "stored_boot_id": prefs.boot_id }),
        ));
    }
    Ok(Finding::clean())
}

fn quarantine(host: &Host<'_>, filename: &str) -> io::Result<PathBuf> {
    let src = host.store.root().join(filename);
    let dir = host.store.root().join("var/quarantine");
    fs::create_dir_all(&dir)?;
    let base = format!("{}-{}", host.state.borrow().ts, filename);
    let mut dst = dir.join(&base);
    let mut n = 1;
    while dst.exists() {
        dst = dir.join(format!("{base}-{n}"));
        n += 1;
    }
    fs::rename(&src, &dst)?;
    Ok(dst)
}

fn heal_foreign_boot(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    if !detect_foreign_boot(host)?.found {
        return Ok(Outcome::noop());
    }
    let summary = "журнал ускорения AWG перенесён в карантин".to_owned();
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let dst = quarantine(host, "awg-acceleration-state.json")?;
    host.journal(
        "accel.landmark.foreign_boot",
        "quarantine",
        json!({ "path": "awg-acceleration-state.json" }),
        json!({ "path": dst.display().to_string() }),
        None,
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary,
        backup: None,
    })
}

/// nfqws.go_hooks — явный список имён 90-awg2.sh, 91-awg2-multi.sh, 92-awg2-fw4.sh, 93-nfqws-dns.sh
/// × каталоги /opt/etc/ndm/netfilter.d и /etc/nfqws2-strategy (из paths.rs)
fn go_hooks(host: &Host<'_>) -> io::Result<Vec<String>> {
    const HOOK_NAMES: [&str; 4] = [
        "90-awg2.sh",
        "91-awg2-multi.sh",
        "92-awg2-fw4.sh",
        "93-nfqws-dns.sh",
    ];
    const HOOK_DIRS: [&str; 2] = ["opt/etc/ndm/netfilter.d", "etc/nfqws2-strategy"];
    let mut found = Vec::new();
    for dir in HOOK_DIRS {
        let dir_path = host.root.join(dir);
        if !dir_path.is_dir() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&dir_path) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if HOOK_NAMES.contains(&name.as_str()) {
                    found.push(format!("{dir}/{name}"));
                }
            }
        }
    }
    found.sort();
    Ok(found)
}

fn detect_go_hooks(host: &Host<'_>) -> io::Result<Finding> {
    let found = go_hooks(host)?;
    if found.is_empty() {
        return Ok(Finding::clean());
    }
    Ok(Finding::new(
        format!("Go-хуки NFQUEUE: {}", found.len()),
        json!({ "hooks": found }),
    ))
}

/// Лечение `nfqws.go_hooks`: переносим чужие хуки в карантин каталога данных,
/// с журналом (обратимо).
fn heal_go_hooks(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let hooks = go_hooks(host)?;
    if hooks.is_empty() {
        return Ok(Outcome::noop());
    }
    let summary = format!("Go-хуки NFQUEUE: {}", hooks.len());
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let dir = host.store.root().join("var/quarantine");
    fs::create_dir_all(&dir)?;
    let ts = host.state.borrow().ts.clone();
    let mut moved = Vec::new();
    for rel in &hooks {
        let src = host.root.join(rel);
        let name = Path::new(rel)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("hook");
        let base = format!("{ts}-{name}");
        let mut dst = dir.join(&base);
        let mut n = 1;
        while dst.exists() {
            dst = dir.join(format!("{base}-{n}"));
            n += 1;
        }
        match fs::rename(&src, &dst) {
            Ok(()) => moved.push(json!({ "from": rel, "to": dst.display().to_string() })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if moved.is_empty() {
        return Ok(Outcome::noop());
    }
    host.journal(
        "nfqws.go_hooks",
        "quarantine_go_hooks",
        json!({ "hooks": hooks }),
        json!({ "moved": moved }),
        None,
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary: format!("Go-хуки перенесены в карантин: {}", moved.len()),
        backup: None,
    })
}

/// fs.temp_residue — .n2s-write-*, *.n2s-native.json от несуществующих интерфейсов
/// Рекурсивный обход store.root() (пропуск .store) для .n2s-write-*
/// valid_ifaces включают fallback client_iface пустой → awg{i} (client.rs:701-709)
fn temp_residues(host: &Host<'_>) -> io::Result<Vec<PathBuf>> {
    let doc = host.document()?;
    let mut valid_ifaces: HashSet<String> = HashSet::new();
    for (i, row) in doc["servers"].as_array().into_iter().flatten().enumerate() {
        let iface = row["config"]["client_iface"]
            .as_str()
            .or_else(|| row["applied_config"]["client_iface"].as_str())
            .unwrap_or("");
        if iface.is_empty() {
            // Fallback: awg{i} per client.rs:701-709
            valid_ifaces.insert(format!("awg{i}"));
        } else {
            valid_ifaces.insert(iface.to_owned());
        }
    }
    let run_dir = host.root.join("var/run/amneziawg");
    if run_dir.is_dir() {
        // живой сокет — интерфейс существует, его receipt не мусор
        for entry in fs::read_dir(&run_dir).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(iface) = name.strip_suffix(".sock") {
                valid_ifaces.insert(iface.to_owned());
            }
        }
    }
    let mut residues = Vec::new();
    // Check var/run/amneziawg for .n2s-native.json and .n2s-nested.json files
    if run_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&run_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".n2s-native.json")
                    || name.ends_with(".n2s-nested.json")
                    || name.ends_with(".double-tunnel.json")
                {
                    let iface = name
                        .strip_suffix(".n2s-native.json")
                        .or_else(|| name.strip_suffix(".n2s-nested.json"))
                        .or_else(|| name.strip_suffix(".double-tunnel.json"))
                        .unwrap_or("");
                    if !valid_ifaces.contains(iface) {
                        residues.push(entry.path());
                    }
                }
            }
        }
    }
    // Recursive walk store.root() for .n2s-write-* (skip .store dir)
    fn walk_for_residues(dir: &Path, residues: &mut Vec<PathBuf>) -> io::Result<()> {
        if dir.file_name().and_then(|s| s.to_str()) == Some(".store") {
            return Ok(());
        }
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(".n2s-write-") && path.is_file() {
                    residues.push(path.clone());
                }
                if path.is_dir() {
                    walk_for_residues(&path, residues)?;
                }
            }
        }
        Ok(())
    }
    walk_for_residues(host.store.root(), &mut residues)?;
    Ok(residues)
}

fn detect_temp_residue(host: &Host<'_>) -> io::Result<Finding> {
    let residues = temp_residues(host)?;
    if residues.is_empty() {
        return Ok(Finding::clean());
    }
    let files = residues
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>();
    Ok(Finding::new(
        format!("временные файлы мёртвых интерфейсов: {}", files.len()),
        json!({ "files": files }),
    ))
}

fn heal_temp_residue(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let residues = temp_residues(host)?;
    if residues.is_empty() {
        return Ok(Outcome::noop());
    }
    let summary = format!("удалено временных файлов: {}", residues.len());
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let before = residues
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>();
    let mut removed = Vec::new();
    for path in residues {
        match fs::remove_file(&path) {
            Ok(()) => removed.push(path.display().to_string()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if removed.is_empty() {
        return Ok(Outcome::noop());
    }
    host.journal(
        "fs.temp_residue",
        "remove_temp_files",
        json!({ "files": before }),
        json!({ "removed": removed }),
        None,
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary,
        backup: None,
    })
}

/// panel.duplicate — два процесса/слушателя на каталоге данных
/// HTTP порт из store.root()/ports.json panel_port (fallback 8090)
/// DNS порт из store.root()/dnsserver.json dns_port (fallback 5355)
/// Duplicate = HTTP :panel_port pid != DNS :dns_port pid (same process owning both is normal)
/// Check TCP LISTEN (st==0A) in /proc/net/tcp{,6} for HTTP
/// Check UDP (state 07) in /proc/net/udp{,6} for DNS
/// Map inode→pid via /proc/*/fd
fn detect_panel_duplicate(host: &Host<'_>) -> io::Result<Finding> {
    // Read panel_port from store.root()/ports.json (fallback 8090)
    let panel_port = fs::read_to_string(host.store.root().join("ports.json"))
        .ok()
        .and_then(|c| serde_json::from_str::<Value>(&c).ok())
        .and_then(|v| v["panel_port"].as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(8090);

    // Read dns_port from store.root()/dnsserver.json (fallback 5355)
    let dns_port = fs::read_to_string(host.store.root().join("dnsserver.json"))
        .ok()
        .and_then(|c| serde_json::from_str::<Value>(&c).ok())
        .and_then(|v| v["dns_port"].as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(5355);

    // Build inode -> pid mapping from /proc/*/fd
    let mut inode_to_pid: HashMap<String, u32> = HashMap::new();
    let proc_dir = host.root.join("proc");
    if proc_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&proc_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Ok(pid) = name.parse::<u32>() {
                    if pid == 0 {
                        continue;
                    }
                    let fd_dir = proc_dir.join(&name).join("fd");
                    if let Ok(fd_entries) = fs::read_dir(&fd_dir) {
                        for fd_entry in fd_entries.flatten() {
                            if let Ok(target) = fs::read_link(fd_entry.path()) {
                                if let Some(target_str) = target.to_str() {
                                    if let Some(inode_str) = target_str.strip_prefix("socket:[") {
                                        if let Some(inode_str) = inode_str.strip_suffix(']') {
                                            inode_to_pid.insert(inode_str.to_owned(), pid);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut http_pids: HashSet<u32> = HashSet::new();
    let mut dns_pids: HashSet<u32> = HashSet::new();

    // Check TCP LISTEN (st==0A) for HTTP panel port in /proc/net/tcp{,6}
    for path in [
        host.root.join("proc/net/tcp"),
        host.root.join("proc/net/tcp6"),
    ] {
        if let Ok(content) = fs::read_to_string(&path) {
            for line in content.lines().skip(1) {
                let fields: Vec<&str> = line.split_ascii_whitespace().collect();
                if fields.len() < 10 {
                    continue;
                }
                let state = fields[3]; // st field
                if state != "0A" {
                    continue; // Only LISTEN state
                }
                let local_addr = fields[1]; // format: 0100007F:1F90 (IP:PORT in hex)
                if let Some(port_hex) = local_addr.split(':').nth(1) {
                    if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                        if port == panel_port {
                            let inode = fields[9]; // inode field
                            if let Some(pid) = inode_to_pid.get(inode).copied() {
                                if pid != 0 {
                                    http_pids.insert(pid);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Check UDP (state 07) for DNS port in /proc/net/udp{,6}
    for path in [
        host.root.join("proc/net/udp"),
        host.root.join("proc/net/udp6"),
    ] {
        if let Ok(content) = fs::read_to_string(&path) {
            for line in content.lines().skip(1) {
                let fields: Vec<&str> = line.split_ascii_whitespace().collect();
                if fields.len() < 10 {
                    continue;
                }
                let state = fields[3]; // st field
                if state != "07" {
                    continue; // Only UDP listening (state 07)
                }
                let local_addr = fields[1]; // format: 0100007F:14EB (IP:PORT in hex)
                if let Some(port_hex) = local_addr.split(':').nth(1) {
                    if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                        if port == dns_port {
                            let inode = fields[9]; // inode field
                            if let Some(pid) = inode_to_pid.get(inode).copied() {
                                if pid != 0 {
                                    dns_pids.insert(pid);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Duplicate = HTTP pid differs from DNS pid (same process owning both is normal)
    // Only flag if both ports have listeners AND they're different pids
    let http_single = http_pids.len() == 1;
    let dns_single = dns_pids.len() == 1;
    let different_pids = http_single && dns_single && http_pids != dns_pids;

    if !different_pids {
        return Ok(Finding::clean());
    }
    Ok(Finding::new(
        format!(
            "панель: HTTP порт {} (pid {:?}) и DNS порт {} (pid {:?}) — разные процессы",
            panel_port, http_pids, dns_port, dns_pids
        ),
        json!({ "http_port": panel_port, "http_pids": http_pids.into_iter().collect::<Vec<_>>(), "dns_port": dns_port, "dns_pids": dns_pids.into_iter().collect::<Vec<_>>() }),
    ))
}

/// awg.active_id.dangling — active_id существует и enabled
fn detect_active_id_dangling(host: &Host<'_>) -> io::Result<Finding> {
    let doc = host.document()?;
    let active_id = doc["active_id"].as_str().unwrap_or("");
    if active_id.is_empty() {
        return Ok(Finding::clean());
    }
    let found = doc["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|row| row["id"] == active_id && row["config"]["enabled"] == true);
    if found {
        return Ok(Finding::clean());
    }
    Ok(Finding::new(
        format!(
            "active_id '{}' указывает на несуществующий или выключенный профиль",
            active_id
        ),
        json!({ "active_id": active_id }),
    ))
}

/// data.json.valid — awg.json парсится
/// clean only on NotFound; other read errors = finding
fn detect_data_json_valid(host: &Host<'_>) -> io::Result<Finding> {
    // Read and parse awg.json directly to avoid validation errors from the store
    let awg_path = host.store.root().join("awg.json");
    let content = match fs::read_to_string(&awg_path) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Finding::clean()),
        Err(e) => {
            return Ok(Finding::new(
                format!("awg.json read error: {}", e),
                json!({ "error": e.to_string() }),
            ))
        }
    };
    match serde_json::from_str::<Value>(&content) {
        Ok(_) => Ok(Finding::clean()),
        Err(e) => Ok(Finding::new(
            format!("awg.json не парсится: {}", e),
            json!({}),
        )),
    }
}

/// data.json.valid — рекурсивное восстановление повреждённого awg.json без потери байт:
/// бэкап повреждённого файла, восстановление последнего валидного бэкапа из
/// doctor backup area, иначе — валидный минимальный документ с сохранением копии оригинала.
fn heal_data_json_valid(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let awg_path = host.store.root().join("awg.json");
    let content = match fs::read_to_string(&awg_path) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Outcome::noop()),
        Err(e) => {
            return Ok(Outcome {
                action: "error",
                changed: false,
                summary: format!("awg.json read error: {e}"),
                backup: None,
            });
        }
    };
    if serde_json::from_str::<Value>(&content).is_ok() {
        return Ok(Outcome::noop());
    }
    let summary = "восстановлен повреждённый awg.json".to_owned();
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    // 1) backup corrupt file
    let corrupt_backup = host.backup_path(&awg_path, "awg.json.corrupt")?;
    // 2) try restore latest valid backup from var/doctor
    let doctor_dir = host.store.root().join("var/doctor");
    let mut restored = false;
    if doctor_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&doctor_dir) {
            let mut candidates: Vec<PathBuf> = entries
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            candidates.sort();
            candidates.reverse(); // newest first
            for dir in candidates {
                let bak = dir.join("awg.json");
                if bak.is_file() {
                    if let Ok(text) = fs::read_to_string(&bak) {
                        if serde_json::from_str::<Value>(&text).is_ok() {
                            match fs::copy(&bak, &awg_path) {
                                Ok(_) => {
                                    restored = true;
                                    break;
                                }
                                Err(_) => continue,
                            }
                        }
                    }
                }
            }
        }
    }
    // 3) else replace with valid minimal document
    if !restored {
        let minimal = json!({
            "active_id": "",
            "servers": []
        });
        fs::write(&awg_path, serde_json::to_string_pretty(&minimal).unwrap())?;
    }
    let backup_str = corrupt_backup.as_ref().map(|p| p.display().to_string());
    host.journal(
        "data.json.valid",
        "recover_awg_json",
        json!({ "error": "awg.json не парсится", "corrupt_backup": backup_str }),
        json!({ "restored_from_backup": restored, "minimal": !restored }),
        corrupt_backup.as_deref(),
    )?;
    Ok(Outcome {
        action: "healed",
        changed: true,
        summary,
        backup: backup_str,
    })
}

fn timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}-{:02}{:02}{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        responses: Mutex<HashMap<(String, Vec<String>), String>>,
    }

    impl MockRunner {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                responses: Mutex::new(HashMap::new()),
            }
        }
        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().unwrap().clone()
        }
        fn with_response(&self, program: &str, args: &[&str], response: &str) {
            self.responses.lock().unwrap().insert(
                (
                    program.to_owned(),
                    args.iter().map(|a| (*a).to_owned()).collect(),
                ),
                response.to_owned(),
            );
        }
    }

    impl Runner for MockRunner {
        fn run(&self, program: &str, args: &[&str], _: Instant) -> io::Result<String> {
            self.calls.lock().unwrap().push((
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect(),
            ));
            let key = (
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect(),
            );
            if let Some(resp) = self.responses.lock().unwrap().get(&key) {
                return Ok(resp.clone());
            }
            Ok(String::new())
        }
    }

    fn entry<'a>(report: &'a DetectReport, id: &str) -> &'a DetectEntry {
        report
            .checks
            .iter()
            .find(|c| c.id == id)
            .expect("check present")
    }

    fn heal_entry<'a>(report: &'a HealReport, id: &str) -> &'a HealEntry {
        report
            .checks
            .iter()
            .find(|c| c.id == id)
            .expect("check present")
    }

    fn stray_doc() -> Value {
        json!({
            "active_id": "warp",
            "routing": {"mode": "zones", "domain_source": "resolve"},
            "rust_static_routing": {
                "revision": 118, "committed_revision": 118, "pending_commit": false,
                "targets": ["target"], "committed_targets": ["target"]
            },
            "servers": [
                {"id": "warp", "config": {
                    "endpoint": "162.159.195.5:2408",
                    "peers": [{"address": "10.13.13.1/24"}],
                    "password":
        "PASSWORD-SECRET",
                    "enabled": true,
                    "client": {"enabled": true, "rust_managed": true, "standby": false},
                    "routing": {"mode": "zones", "domain_source": "resolve", "active": true,
                        "zones": [{"enabled": true, "domains": ["example.test"]}]}
                }},
                {"id": "target", "config": {
                    "endpoint": "192.0.2.1:51820",
                    "peers": [{"address": "10.13.13.2/24"}],
                    "enabled": true,
                    "client": {"enabled": true, "standby": false},
                    "routing": {"mode": "zones", "domain_source": "resolve", "active": false,
                        "zones": [{"enabled": true, "domains": ["full:site.example"]}]}
                }}
            ]
        })
    }

    fn minimal_doc() -> Value {
        // Use stray_doc as base since it passes validation
        let mut doc = stray_doc();
        doc["active_id"] = json!("a");
        // Keep only one server (the "warp" one) and modify it minimally
        if let Some(servers) = doc["servers"].as_array_mut() {
            servers.truncate(1);
            if let Some(server) = servers.first_mut() {
                server["id"] = json!("a");
                server["name"] = json!("test");
                server["config"]["endpoint"] = json!("1.2.3.4:51820");
                server["config"]["peers"] = json!([]); // empty peers like original
                server["config"]["install"] = json!("apt");
                server["config"]["client"]["enabled"] = json!(true);
                server["config"]["protocol"] = json!("awg");
                server["config"]["protocol_version"] = json!("3.1");
                server["config"]["traffic_obfuscation"] = json!(true);
                server["config"]["conn"] = json!({"host": "", "port": 22, "user": "root", "auth_kind": "password", "known_key": ""});
                // Keep private_key and password from stray_doc
                server["config"]["private_key"] = json!("PRIVATE-KEY-SECRET");
                server["config"]["password"] = json!("PASSWORD-SECRET");
                server["config"]["listen_port"] = json!(51820);
                server["config"]["address"] = json!("10.13.13.1/24");
                server["config"]["subnet"] = json!("10.13.13.0/24");
                server["config"]["mtu"] = json!(1420);
                server["config"]["dns"] = json!("1.1.1.1");
                server["config"]["wan_iface"] = json!("");
                server["config"]["obf"] = json!({"jc": 4, "jmin": 8, "jmax": 80, "s1": 0, "s2": 0, "s3": 0, "s4": 0, "h1": "1", "h2": "2", "h3": "3", "h4": "4", "i1": "", "i2": "", "i3": "", "i4": "", "i5": ""});
                server["config"]["routing"] = json!({"mode": "off", "zones": [], "mtu": 1420, "domain_source": "resolve", "active": false});
                server["config"]["interface"] = json!("awg0");
                server["config"]["client_iface"] = json!("awg0");
                server["config"]["deployed_at"] = json!(0);
                // applied_config must be a full valid profile config to pass validation
                server["applied_config"] = server["config"].clone();
                server["applied_config"]["socket_mark"] = json!(4096);
                server["applied_config"]["client"] = json!({"enabled": true});
                server["enabled"] = json!(true); // add enabled field
            }
        }
        doc
    }

    #[test]
    fn registry_is_extensible_and_ids_unique() {
        let reg = checks();
        assert!(!reg.is_empty());
        let ids = reg.iter().map(|c| c.id).collect::<HashSet<_>>();
        assert_eq!(ids.len(), reg.len());
        let stray = reg
            .iter()
            .find(|c| c.id == "awg.receipt.stray_active")
            .unwrap();
        assert!(stray.auto);
        let dangling = reg
            .iter()
            .find(|c| c.id == "awg.receipt.dangling_target")
            .unwrap();
        assert!(dangling.auto);
        let orphan = reg
            .iter()
            .find(|c| c.id == "awg.engine.orphan_socket")
            .unwrap();
        assert!(orphan.auto);
    }

    #[test]
    fn stray_active_detects_heals_with_backup_and_journal_without_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let original = serde_json::to_vec_pretty(&stray_doc()).unwrap();
        fs::write(store.root().join("awg.json"), &original).unwrap();
        let run = MockRunner::new();

        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.receipt.stray_active");
        assert!(found.finding.found);
        let report_text = serde_json::to_string(&report).unwrap();
        for secret in [
            "PRIVATE-KEY-SECRET",
            "PASSWORD-SECRET",
            "private_key",
            "password",
        ] {
            assert!(!report_text.contains(secret));
        }

        let ids = ["awg.receipt.stray_active".to_owned()];
        let dry = heal_checks(root, &store, &run, false, &ids).unwrap();
        let dry_entry = heal_entry(&dry, "awg.receipt.stray_active");
        assert_eq!(dry_entry.action, "would_heal");
        assert_eq!(fs::read(store.root().join("awg.json")).unwrap(), original);
        assert!(!store.root().join("var/doctor").exists());

        let applied = heal_checks(root, &store, &run, true, &ids).unwrap();
        let applied_entry = heal_entry(&applied, "awg.receipt.stray_active");
        assert_eq!(applied_entry.action, "healed");
        assert!(applied_entry.backup.is_some());
        let doc = crate::read(&store).unwrap();
        assert_eq!(doc["servers"][0]["config"]["routing"]["active"], false);
        assert_eq!(doc["servers"][1]["config"]["routing"]["active"], true);

        let backup = PathBuf::from(applied_entry.backup.as_ref().unwrap());
        assert!(backup.starts_with(store.root().join("var/doctor")));
        assert_eq!(fs::read(&backup).unwrap(), original);

        let journal = fs::read_to_string(store.root().join("var/doctor/journal.jsonl")).unwrap();
        assert_eq!(journal.lines().count(), 1);
        let line: Value = serde_json::from_str(journal.lines().next().unwrap()).unwrap();
        assert_eq!(line["check"], "awg.receipt.stray_active");
        assert_eq!(line["action"], "normalize_active");
        for secret in ["PRIVATE-KEY-SECRET", "PASSWORD-SECRET"] {
            assert!(!journal.contains(secret));
        }

        let before_second = fs::read(store.root().join("awg.json")).unwrap();
        let again = heal_checks(root, &store, &run, true, &ids).unwrap();
        assert_eq!(
            heal_entry(&again, "awg.receipt.stray_active").action,
            "noop"
        );
        assert_eq!(
            fs::read(store.root().join("awg.json")).unwrap(),
            before_second
        );
        assert_eq!(
            fs::read_to_string(store.root().join("var/doctor/journal.jsonl"))
                .unwrap()
                .lines()
                .count(),
            1
        );
    }

    #[test]
    fn dangling_target_is_removed_from_receipt_with_backup() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let mut doc = stray_doc();
        doc["rust_static_routing"]["targets"] = json!(["target", "ghost"]);
        doc["rust_static_routing"]["committed_targets"] = json!(["target", "ghost"]);
        let original = serde_json::to_vec_pretty(&doc).unwrap();
        fs::write(store.root().join("awg.json"), &original).unwrap();
        let run = MockRunner::new();

        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.receipt.dangling_target");
        assert!(found.finding.found);
        assert!(serde_json::to_string(&found.finding)
            .unwrap()
            .contains("ghost"));

        let applied = heal(root, &store, &run, true).unwrap();
        let applied_entry = heal_entry(&applied, "awg.receipt.dangling_target");
        assert_eq!(applied_entry.action, "healed");
        let saved = crate::read(&store).unwrap();
        assert_eq!(saved["rust_static_routing"]["targets"], json!(["target"]));
        assert_eq!(
            saved["rust_static_routing"]["committed_targets"],
            json!(["target"])
        );
        let backup = PathBuf::from(applied_entry.backup.as_ref().unwrap());
        assert_eq!(fs::read(backup).unwrap(), original);

        let again = detect(root, &store, &run).unwrap();
        assert!(!entry(&again, "awg.receipt.dangling_target").finding.found);
    }

    #[test]
    fn orphan_socket_removes_socket_and_link_but_live_owner_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let dir = root.join("var/run/amneziawg");
        fs::create_dir_all(&dir).unwrap();
        let socket_path = dir.join("awg1.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();

        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.engine.orphan_socket");
        assert!(found.finding.found);
        assert!(serde_json::to_string(&found.finding)
            .unwrap()
            .contains("awg1"));

        let dry = heal(root, &store, &run, false).unwrap();
        assert_eq!(
            heal_entry(&dry, "awg.engine.orphan_socket").action,
            "would_heal"
        );
        assert!(socket_path.exists());

        let applied = heal(root, &store, &run, true).unwrap();
        assert_eq!(
            heal_entry(&applied, "awg.engine.orphan_socket").action,
            "healed"
        );
        assert!(!socket_path.exists());
        assert!(run.calls().iter().any(|(program, args)| program == "ip"
            && args == &["link".to_owned(), "del".to_owned(), "awg1".to_owned()]));

        // A socket with a confirmed panel receipt and process must survive.
        drop(listener);
        for path in [
            "proc/sys/kernel/random".to_owned(),
            format!("proc/{}", std::process::id()),
            "sys/class/net/awg1".to_owned(),
        ] {
            fs::create_dir_all(root.join(path)).unwrap();
        }
        let boot = "01010101-0101-0101-0101-010101010101";
        fs::write(root.join("proc/sys/kernel/random/boot_id"), boot).unwrap();
        fs::write(root.join("sys/class/net/awg1/ifindex"), "9").unwrap();
        let listener2 = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let pid = std::process::id();
        let proc_dir = root.join("proc").join(pid.to_string());
        let executable = std::env::current_exe().unwrap();
        let exe_meta = fs::metadata(&executable).unwrap();
        use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt};
        let _ = symlink(&executable, proc_dir.join("exe"));
        fs::write(proc_dir.join("cmdline"), b"amneziawg-go\0-f\0awg1\0").unwrap();
        fs::write(
            proc_dir.join("stat"),
            format!("{pid} (awg) S {} 500", "0 ".repeat(18)),
        )
        .unwrap();
        let sock_meta = fs::symlink_metadata(&socket_path).unwrap();
        let record = json!({
            "version": 1,
            "boot": boot,
            "id": "profile",
            "iface": "awg1",
            "config": vec![1u8; 32],
            "keys": vec![1u8; 32],
            "pid": pid,
            "started": 500,
            "executable": [exe_meta.dev(), exe_meta.ino()],
            "ifindex": 9,
            "socket": format!(
                "{}:{}:{}:{}",
                sock_meta.dev(),
                sock_meta.ino(),
                sock_meta.ctime(),
                sock_meta.ctime_nsec()
            ),
            "nested": null
        });
        let receipt = socket_path.with_extension("n2s-native.json");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&receipt)
            .unwrap();
        file.write_all(&serde_json::to_vec(&record).unwrap())
            .unwrap();
        drop(file);
        let _listener = listener2;
        let report = detect(root, &store, &run).unwrap();
        assert!(!entry(&report, "awg.engine.orphan_socket").finding.found);
        let calls_before = run.calls().len();
        let applied = heal(root, &store, &run, true).unwrap();
        assert_eq!(
            heal_entry(&applied, "awg.engine.orphan_socket").action,
            "noop"
        );
        assert!(socket_path.exists() && receipt.exists());
        // Manual checks may re-run read-only detect via runner; no mutations allowed.
        let mutations = run.calls()[calls_before..]
            .iter()
            .filter(|(program, args)| {
                program != "ip"
                    || args.iter().any(|a| {
                        matches!(a.as_str(), "del" | "flush" | "add" | "replace" | "change")
                    })
            })
            .cloned()
            .collect::<Vec<_>>();
        assert!(mutations.is_empty(), "unexpected mutations: {mutations:?}");
    }
    fn native_root(root: &Path, vermagic: Option<&str>, loaded: bool) {
        fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
        fs::write(
            root.join("proc/version"),
            "Linux version 4.9-ndm-6 (builder@host) #1\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/modules"),
            "wireguard 123 0 - Live 0x0\nxt_WGOBFS 12 0 - Live 0x0\n",
        )
        .unwrap();
        fs::write(root.join("proc/sys/kernel/osrelease"), "4.9-ndm-6\n").unwrap();
        if loaded {
            fs::create_dir_all(root.join("sys/module/amneziawg")).unwrap();
        } else if let Some(vermagic) = vermagic {
            let dir = root.join("opt/etc/awg-manager/modules");
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("amneziawg.ko"),
                format!("vermagic={vermagic} SMP mod_unload\n"),
            )
            .unwrap();
        }
    }

    fn files_under(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path.clone());
                }
                out.push(path);
            }
        }
        out.sort();
        out
    }

    #[test]
    fn native_available_reports_vermagic_mismatch_without_mutation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        native_root(root, Some("4.9-ndm-5"), false);
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let before = files_under(root);

        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.engine.native_available");
        assert!(found.finding.found);
        assert_eq!(found.severity, Severity::Warn);
        assert!(found.auto);
        assert!(
            found.finding.summary.contains("4.9-ndm-5"),
            "{}",
            found.finding.summary
        );
        assert!(
            found.finding.summary.contains("4.9-ndm-6"),
            "{}",
            found.finding.summary
        );
        let details = found.finding.details.as_ref().unwrap();
        // Vermagic mismatch makes the native path unusable; panel falls back to userspace.
        assert_eq!(details["usable"], false);
        assert_eq!(details["module_vermagic"], "4.9-ndm-5");
        assert_eq!(details["kernel_release"], "4.9-ndm-6");
        assert_eq!(details["wireguard"], true);
        assert_eq!(details["obfs_module"], true);
        assert_eq!(details["amneziawg_loaded"], false);
        assert_eq!(files_under(root), before);
    }

    #[test]
    fn native_available_ok_with_matching_module_or_loaded_module() {
        for (vermagic, loaded) in [(Some("4.9-ndm-6"), false), (None, true)] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            native_root(root, vermagic, loaded);
            let store = Store::open(root.join("data")).unwrap();
            let run = MockRunner::new();
            let report = detect(root, &store, &run).unwrap();
            let found = entry(&report, "awg.engine.native_available");
            assert!(!found.finding.found, "{vermagic:?} {loaded}");
            assert_eq!(found.severity, Severity::Info);
            assert!(found.auto);
            let healed = heal(root, &store, &run, true).unwrap();
            assert_eq!(
                heal_entry(&healed, "awg.engine.native_available").action,
                "noop"
            );
        }
    }

    #[test]
    fn module_outdated_reports_vermagic_mismatch_and_manual_heal() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        native_root(root, Some("4.9-ndm-5"), false);
        fs::write(
            root.join("opt/etc/awg-manager/modules/amneziawg.version"),
            "4.9-ndm-5\n",
        )
        .unwrap();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let before = files_under(root);

        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.engine.module_outdated");
        assert!(found.finding.found);
        assert_eq!(found.severity, Severity::Warn);
        assert!(found.auto);
        assert!(
            found
                .finding
                .summary
                .contains("vermagic 4.9-ndm-5 != kernel 4.9-ndm-6"),
            "{}",
            found.finding.summary
        );
        assert!(
            found.finding.summary.contains("карантин"),
            "{}",
            found.finding.summary
        );
        assert!(
            !found
                .finding
                .summary
                .contains("packaging/build-amneziawg-module.sh"),
            "{}",
            found.finding.summary
        );
        let details = found.finding.details.as_ref().unwrap();
        assert_eq!(
            details["module_path"],
            "opt/etc/awg-manager/modules/amneziawg.ko"
        );
        assert_eq!(details["module_vermagic"], "4.9-ndm-5");
        assert_eq!(details["kernel_release"], "4.9-ndm-6");
        assert_eq!(details["version_file_vermagic"], "4.9-ndm-5");
        assert!(details["action"]
            .as_str()
            .unwrap()
            .contains("quarantine_stale_module"));
        assert_eq!(files_under(root), before);

        let ids = ["awg.engine.module_outdated".to_owned()];
        let dry = heal_checks(root, &store, &run, false, &ids).unwrap();
        assert_eq!(
            heal_entry(&dry, "awg.engine.module_outdated").action,
            "would_heal"
        );
        assert_eq!(files_under(root), before);
        let healed = heal_checks(root, &store, &run, true, &ids).unwrap();
        let healed = heal_entry(&healed, "awg.engine.module_outdated");
        assert_eq!(healed.action, "healed");
        assert!(healed.changed);
        assert!(!root
            .join("opt/etc/awg-manager/modules/amneziawg.ko")
            .exists());
        assert!(!root
            .join("opt/etc/awg-manager/modules/amneziawg.version")
            .exists());
        // Detect after heal: clean
        let again = detect(root, &store, &run).unwrap();
        assert!(!entry(&again, "awg.engine.module_outdated").finding.found);
    }

    #[test]
    fn module_outdated_clean_when_vermagic_matches_kernel() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        native_root(root, Some("4.9-ndm-6"), false);
        fs::write(
            root.join("opt/etc/awg-manager/modules/amneziawg.version"),
            "4.9-ndm-6\n",
        )
        .unwrap();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.engine.module_outdated");
        assert!(!found.finding.found);
        let healed = heal(root, &store, &run, true).unwrap();
        assert_eq!(
            heal_entry(&healed, "awg.engine.module_outdated").action,
            "noop"
        );
    }

    #[test]
    fn module_outdated_clean_when_module_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        native_root(root, None, true);
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let report = detect(root, &store, &run).unwrap();
        assert!(!entry(&report, "awg.engine.module_outdated").finding.found);
    }

    #[test]
    fn panel_collision_detects_duplicate_addresses() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = json!({
            "servers": [
                {"id": "a", "config": {"endpoint": "1.2.3.4:51820", "peers": [{"address": "10.0.0.1/24"}], "install": "apt"}},
                {"id": "b", "config": {"endpoint": "1.2.3.5:51820", "peers": [{"address": "10.0.0.1/24"}], "install": "apt"}},
                {"id": "c", "config": {"endpoint": "1.2.3.6:51820", "peers": [{"address": "10.0.0.2/24"}], "install": "apt"}},
            ]
        });
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.address.panel_collision");
        assert!(found.finding.found);
        let details = found.finding.details.as_ref().unwrap();
        assert_eq!(details["collisions"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn panel_collision_clean_when_unique() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = json!({
            "servers": [
                {"id": "a", "config": {"endpoint": "1.2.3.4:51820", "peers": [{"address": "10.0.0.1/24"}], "install": "apt"}},
                {"id": "b", "config": {"endpoint": "1.2.3.5:51820", "peers": [{"address": "10.0.0.2/24"}], "install": "apt"}},
            ]
        });
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.address.panel_collision");
        assert!(!found.finding.found);
    }

    #[test]
    fn panel_collision_heal_reallocates_duplicate_after_confirm() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let mut doc = stray_doc();
        doc["active_id"] = json!("warp");
        doc["servers"][0]["config"]["peers"][0]["address"] = json!("10.13.13.1/24");
        doc["servers"][1]["config"]["peers"][0]["address"] = json!("10.13.13.1/24");
        let original = doc.to_string();
        fs::write(store.root().join("awg.json"), &original).unwrap();
        let id = ["awg.address.panel_collision".to_owned()];

        let dry = heal_checks(root, &store, &run, false, &id).unwrap();
        assert_eq!(
            heal_entry(&dry, "awg.address.panel_collision").action,
            "would_heal"
        );
        assert_eq!(
            fs::read_to_string(store.root().join("awg.json")).unwrap(),
            original
        );

        let applied = heal_checks(root, &store, &run, true, &id).unwrap();
        let he = heal_entry(&applied, "awg.address.panel_collision");
        assert_eq!(he.action, "healed");
        assert!(he.changed);
        let backup = he.backup.clone().expect("backup path");
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);

        let healed: Value =
            serde_json::from_str(&fs::read_to_string(store.root().join("awg.json")).unwrap())
                .unwrap();
        assert_eq!(
            healed["servers"][0]["config"]["peers"][0]["address"],
            "10.13.13.1/24"
        );
        assert_eq!(
            healed["servers"][1]["config"]["peers"][0]["address"],
            "10.13.13.2/24"
        );
        // Ключи и endpoint не тронуты.
        assert_eq!(
            healed["servers"][1]["config"]["endpoint"],
            doc["servers"][1]["config"]["endpoint"]
        );
        assert_eq!(
            healed["servers"][1]["config"]["private_key"],
            doc["servers"][1]["config"]["private_key"]
        );
        let journal = fs::read_to_string(store.root().join("var/doctor/journal.jsonl")).unwrap();
        assert!(!journal.contains("PRIVATE-KEY-SECRET"));
        assert!(!journal.contains("PASSWORD-SECRET"));
        assert!(journal.contains("10.13.13.2/24"));

        let again = heal_checks(root, &store, &run, true, &id).unwrap();
        assert_eq!(
            heal_entry(&again, "awg.address.panel_collision").action,
            "noop"
        );
    }

    #[test]
    fn foreign_owner_detects_conflict() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Mock ip addr output with nwg1 having 10.0.0.1/24
        run.with_response("ip", &["-o", "addr", "show"], "1: lo    inet 127.0.0.1/8 scope host lo\n2: nwg1    inet 10.0.0.1/24 scope global nwg1\n");
        run.with_response(
            "ip",
            &["-o", "link", "show"],
            "1: lo: <LOOPBACK,UP> mtu 65536\n2: nwg1: <POINTOPOINT,UP> mtu 1420\n",
        );
        run.with_response("ip", &["-4", "route", "show"], "default via 192.168.1.1 dev eth0\n10.0.0.1 dev nwg1 proto kernel scope link src 10.0.0.1");
        run.with_response("ip", &["-6", "route", "show"], "");
        // Use stray_doc as base since it passes validation
        let mut doc = stray_doc();
        // Modify first server to have the conflicting address
        if let Some(servers) = doc["servers"].as_array_mut() {
            if let Some(server) = servers.first_mut() {
                server["id"] = json!("a");
                server["name"] = json!("test");
                server["config"]["endpoint"] = json!("1.2.3.4:51820");
                server["config"]["client_iface"] = json!("awg1");
                server["config"]["peers"] = json!([{"address": "10.0.0.1/24"}]);
                server["config"]["install"] = json!("apt");
            }
        }
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.address.foreign_owner");
        assert!(found.finding.found);
        let details = found.finding.details.as_ref().unwrap();
        // May detect same conflict in both config and applied_config - check at least 1
        assert!(!details["conflicts"].as_array().unwrap().is_empty());
    }

    #[test]
    fn foreign_owner_clean_when_down_iface_with_route() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // nwg1 is DOWN but has a route
        run.with_response("ip", &["-o", "addr", "show"], "1: lo    inet 127.0.0.1/8 scope host lo\n2: nwg1    inet 10.0.0.1/24 scope global nwg1\n");
        run.with_response(
            "ip",
            &["-o", "link", "show"],
            "1: lo: <LOOPBACK,UP> mtu 65536\n2: nwg1: <POINTOPOINT> mtu 1420\n",
        );
        // nwg1 has a route (via) even though down
        run.with_response(
            "ip",
            &["-4", "route", "show"],
            "10.0.0.1 dev nwg1 proto kernel scope link src 10.0.0.1",
        );
        run.with_response("ip", &["-6", "route", "show"], "");
        let mut doc = stray_doc();
        if let Some(servers) = doc["servers"].as_array_mut() {
            if let Some(server) = servers.first_mut() {
                server["id"] = json!("a");
                server["name"] = json!("test");
                server["config"]["endpoint"] = json!("1.2.3.4:51820");
                server["config"]["client_iface"] = json!("awg1");
                server["config"]["peers"] = json!([{"address": "10.0.0.1/24"}]);
                server["config"]["install"] = json!("apt");
            }
        }
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.address.foreign_owner");
        // Should flag because iface has routes (busy condition)
        assert!(found.finding.found);
    }

    #[test]
    fn foreign_owner_detects_reserved_addr() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Loopback address conflict
        run.with_response(
            "ip",
            &["-o", "addr", "show"],
            "1: lo    inet 127.0.0.1/8 scope host lo\n",
        );
        run.with_response(
            "ip",
            &["-o", "link", "show"],
            "1: lo: <LOOPBACK,UP> mtu 65536\n",
        );
        run.with_response("ip", &["-4", "route", "show"], "");
        run.with_response("ip", &["-6", "route", "show"], "");
        let mut doc = stray_doc();
        if let Some(servers) = doc["servers"].as_array_mut() {
            if let Some(server) = servers.first_mut() {
                server["id"] = json!("a");
                server["name"] = json!("test");
                server["config"]["endpoint"] = json!("1.2.3.4:51820");
                server["config"]["client_iface"] = json!("awg1");
                server["config"]["peers"] = json!([{"address": "127.0.0.1/24"}]); // loopback
                server["config"]["install"] = json!("apt");
            }
        }
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.address.foreign_owner");
        // Should flag because reserved address (loopback)
        assert!(found.finding.found);
        let details = found.finding.details.as_ref().unwrap();
        let conflicts = details["conflicts"].as_array().unwrap();
        assert!(conflicts.iter().any(|c| c["reserved"] == true));
    }

    #[test]
    fn foreign_go_detects_foreign_process() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Write a valid awg.json first
        let doc = minimal_doc();
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        // Create a valid receipt for supervised pid 1234
        fs::create_dir_all(root.join("var/run/amneziawg")).unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        let boot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            format!("{}\n", boot),
        )
        .unwrap();
        let receipt = json!({
            "version": 1,
            "boot": boot,
            "id": "profile",
            "iface": "awg1",
            "config": vec![1u8; 32],
            "keys": vec![1u8; 32],
            "pid": 1234,
            "started": 500,
            "executable": [1, 2],
            "ifindex": 9,
            "socket": "1:2:3:4",
            "nested": null
        });
        fs::write(
            root.join("var/run/amneziawg/awg1.n2s-native.json"),
            receipt.to_string(),
        )
        .unwrap();
        // Create a fake proc entry for FOREIGN amneziawg-go (pid 5678)
        fs::create_dir_all(root.join("proc/5678")).unwrap();
        fs::write(
            root.join("proc/5678/cmdline"),
            "/usr/bin/amneziawg-go\0-f\0awg2\0",
        )
        .unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.engine.foreign_go");
        assert!(found.finding.found);
        assert!(found.finding.summary.contains("процесс"));
    }

    #[test]
    fn foreign_go_clean_when_supervised() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Write a valid awg.json first
        let doc = minimal_doc();
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        // Create a valid receipt for supervised pid 1234
        fs::create_dir_all(root.join("var/run/amneziawg")).unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        let boot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            format!("{}\n", boot),
        )
        .unwrap();
        let receipt = json!({
            "version": 1,
            "boot": boot,
            "id": "profile",
            "iface": "awg1",
            "config": vec![1u8; 32],
            "keys": vec![1u8; 32],
            "pid": 1234,
            "started": 500,
            "executable": [1, 2],
            "ifindex": 9,
            "socket": "1:2:3:4",
            "nested": null
        });
        fs::write(
            root.join("var/run/amneziawg/awg1.n2s-native.json"),
            receipt.to_string(),
        )
        .unwrap();
        // Create a proc entry for the SAME supervised pid (argv0 is launch-awg-client)
        fs::create_dir_all(root.join("proc/1234")).unwrap();
        fs::write(
            root.join("proc/1234/cmdline"),
            "/usr/bin/launch-awg-client\0-f\0awg1\0",
        )
        .unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.engine.foreign_go");
        assert!(!found.finding.found);
    }

    #[test]
    fn foreign_go_clean_when_amneziawg_go_with_valid_receipt() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = minimal_doc();
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        // Create a valid receipt for supervised pid 1234
        fs::create_dir_all(root.join("var/run/amneziawg")).unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        let boot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            format!("{}\n", boot),
        )
        .unwrap();
        let receipt = json!({
            "version": 1,
            "boot": boot,
            "id": "profile",
            "iface": "awg1",
            "config": vec![1u8; 32],
            "keys": vec![1u8; 32],
            "pid": 1234,
            "started": 500,
            "executable": [1, 2],
            "ifindex": 9,
            "socket": "1:2:3:4",
            "nested": null
        });
        fs::write(
            root.join("var/run/amneziawg/awg1.n2s-native.json"),
            receipt.to_string(),
        )
        .unwrap();
        // Create a proc entry for the SAME supervised pid but argv0 is amneziawg-go (clean because receipt validates)
        fs::create_dir_all(root.join("proc/1234")).unwrap();
        fs::write(
            root.join("proc/1234/cmdline"),
            "/opt/usr/bin/amneziawg-go\0-f\0awg1\0",
        )
        .unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.engine.foreign_go");
        assert!(!found.finding.found);
    }

    #[test]
    fn foreign_go_detects_foreign_boot_receipt() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = minimal_doc();
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        // Create a receipt with FOREIGN boot_id
        fs::create_dir_all(root.join("var/run/amneziawg")).unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n",
        )
        .unwrap();
        let foreign_boot = "ffffffff-1111-2222-3333-444444444444";
        let receipt = json!({
            "version": 1,
            "boot": foreign_boot,
            "id": "profile",
            "iface": "awg1",
            "config": vec![1u8; 32],
            "keys": vec![1u8; 32],
            "pid": 1234,
            "started": 500,
            "executable": [1, 2],
            "ifindex": 9,
            "socket": "1:2:3:4",
            "nested": null
        });
        fs::write(
            root.join("var/run/amneziawg/awg1.n2s-native.json"),
            receipt.to_string(),
        )
        .unwrap();
        // Create a proc entry for the pid
        fs::create_dir_all(root.join("proc/1234")).unwrap();
        fs::write(
            root.join("proc/1234/cmdline"),
            "/opt/usr/bin/amneziawg-go\0-f\0awg1\0",
        )
        .unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.engine.foreign_go");
        assert!(found.finding.found);
        assert!(found.finding.summary.contains("процесс"));
    }

    #[test]
    fn foreign_go_clean_when_none() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = minimal_doc();
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.engine.foreign_go");
        assert!(!found.finding.found);
    }

    #[test]
    fn orphan_route_detects_fwmark_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Orphan rule in legacy table 998
        run.with_response(
            "ip",
            &["-4", "rule", "show"],
            "0:	fwmark 0x10000000/0x10000000 lookup 998\n",
        );
        run.with_response(
            "ip",
            &["-4", "route", "show", "table", "998"],
            "default via 1.2.3.4",
        );
        let mut doc = minimal_doc();
        doc["servers"][0]["config"]["client"]["enabled"] = json!(false);
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.rules.orphan_route");
        assert!(found.finding.found);
    }

    #[test]
    fn orphan_route_ignores_keenetic_policy_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        run.with_response(
            "ip",
            &["-4", "rule", "show"],
            "100:\tfrom all fwmark 0xffffaaa lookup 4096\n",
        );
        run.with_response(
            "ip",
            &["-4", "route", "show", "table", "4096"],
            "default via 1.2.3.4",
        );
        let mut doc = minimal_doc();
        doc["servers"][0]["config"]["client"]["enabled"] = json!(false);
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.rules.orphan_route");
        assert!(!found.finding.found, "{:?}", found.finding);
    }

    #[test]
    fn orphan_route_detects_prohibit_rule() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Prohibit rule without lookup (pref 61)
        run.with_response(
            "ip",
            &["-4", "rule", "show"],
            "61:	fwmark 0xa0000000/0xa0000000 prohibit\n",
        );
        run.with_response("ip", &["-4", "route", "show", "table", "828"], "");
        let mut doc = minimal_doc();
        doc["servers"][0]["config"]["client"]["enabled"] = json!(false);
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.rules.orphan_route");
        assert!(found.finding.found);
    }

    #[test]
    fn orphan_route_clean_when_owned() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Use table 828 (first in Rust range 828..899) with mark 0xa0000000 (slot 0)
        // Profile with double_tunnel_id gets the expected pair - mock both families
        run.with_response(
            "ip",
            &["-4", "rule", "show"],
            "60:	fwmark 0xa0000000/0xa0000000 lookup 828\n",
        );
        run.with_response(
            "ip",
            &["-6", "rule", "show"],
            "60:	fwmark 0xa0000000/0xa0000000 lookup 828\n",
        );
        run.with_response("ip", &["-4", "route", "show", "table", "828"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "828"], "");
        // Also mock legacy tables to be empty
        run.with_response("ip", &["-4", "route", "show", "table", "700"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "700"], "");
        run.with_response("ip", &["-4", "route", "show", "table", "4070"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "4070"], "");
        for t in 4096..=4108 {
            run.with_response("ip", &["-4", "route", "show", "table", &t.to_string()], "");
            run.with_response("ip", &["-6", "route", "show", "table", &t.to_string()], "");
        }
        // Create a doc with double_tunnel_id (not outer) - need two profiles: inner and outer
        let mut doc = minimal_doc();
        if let Some(servers) = doc["servers"].as_array_mut() {
            // First profile (inner)
            if let Some(server) = servers.first_mut() {
                server["config"]["enabled"] = json!(true);
                server["config"]["client"]["enabled"] = json!(true);
                server["config"]["client"]["rust_managed"] = json!(true);
                server["config"]["client"]["double_tunnel_id"] = json!("outer-profile");
                server["applied_config"]["client"]["double_tunnel_id"] = json!("outer-profile");
                server["config"]["client_iface"] = json!("awg0");
            }
            // Add outer profile
            servers.push(json!({
                "id": "outer-profile",
                "config": {
                    "endpoint": "1.2.3.4:51820",
                    "peers": [],
                    "install": "apt",
                    "enabled": true,
                    "client": {"enabled": true, "rust_managed": true, "standby": false},
                    "client_iface": "awg1",
                    "protocol": "awg",
                    "protocol_version": "3.1",
                    "traffic_obfuscation": true,
                    "conn": {"host": "", "port": 22, "user": "root", "auth_kind": "password", "known_key": ""},
                    "listen_port": 51820,
                    "address": "10.13.13.1/24",
                    "subnet": "10.13.13.0/24",
                    "mtu": 1420,
                    "dns": "1.1.1.1",
                    "wan_iface": "",
                    "obf": {"jc": 4, "jmin": 8, "jmax": 80, "s1": 0, "s2": 0, "s3": 0, "s4": 0, "h1": "1", "h2": "2", "h3": "3", "h4": "4", "i1": "", "i2": "", "i3": "", "i4": "", "i5": ""},
                    "routing": {"mode": "off", "zones": [], "mtu": 1420, "domain_source": "resolve", "active": false},
                    "interface": "awg1",
                    "deployed_at": 0
                }
            }));
        }
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.rules.orphan_route");
        assert!(!found.finding.found);
    }

    #[test]
    fn orphan_route_clean_when_owned_prohibit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Valid prohibit rule (pref 61) for same fwmark - should be clean - mock both families
        run.with_response(
            "ip",
            &["-4", "rule", "show"],
            "61:	fwmark 0xa0000000/0xa0000000 prohibit\n",
        );
        run.with_response(
            "ip",
            &["-6", "rule", "show"],
            "61:	fwmark 0xa0000000/0xa0000000 prohibit\n",
        );
        run.with_response("ip", &["-4", "route", "show", "table", "828"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "828"], "");
        // Also mock legacy tables to be empty
        run.with_response("ip", &["-4", "route", "show", "table", "700"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "700"], "");
        run.with_response("ip", &["-4", "route", "show", "table", "4070"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "4070"], "");
        for t in 4096..=4108 {
            run.with_response("ip", &["-4", "route", "show", "table", &t.to_string()], "");
            run.with_response("ip", &["-6", "route", "show", "table", &t.to_string()], "");
        }
        // Create a doc with double_tunnel_id - need two profiles
        let mut doc = minimal_doc();
        if let Some(servers) = doc["servers"].as_array_mut() {
            // First profile (inner)
            if let Some(server) = servers.first_mut() {
                server["config"]["enabled"] = json!(true);
                server["config"]["client"]["enabled"] = json!(true);
                server["config"]["client"]["rust_managed"] = json!(true);
                server["config"]["client"]["double_tunnel_id"] = json!("outer-profile");
                server["applied_config"]["client"]["double_tunnel_id"] = json!("outer-profile");
                server["config"]["client_iface"] = json!("awg0");
            }
            // Add outer profile
            servers.push(json!({
                "id": "outer-profile",
                "config": {
                    "endpoint": "1.2.3.4:51820",
                    "peers": [],
                    "install": "apt",
                    "enabled": true,
                    "client": {"enabled": true, "rust_managed": true, "standby": false},
                    "client_iface": "awg1",
                    "protocol": "awg",
                    "protocol_version": "3.1",
                    "traffic_obfuscation": true,
                    "conn": {"host": "", "port": 22, "user": "root", "auth_kind": "password", "known_key": ""},
                    "listen_port": 51820,
                    "address": "10.13.13.1/24",
                    "subnet": "10.13.13.0/24",
                    "mtu": 1420,
                    "dns": "1.1.1.1",
                    "wan_iface": "",
                    "obf": {"jc": 4, "jmin": 8, "jmax": 80, "s1": 0, "s2": 0, "s3": 0, "s4": 0, "h1": "1", "h2": "2", "h3": "3", "h4": "4", "i1": "", "i2": "", "i3": "", "i4": "", "i5": ""},
                    "routing": {"mode": "off", "zones": [], "mtu": 1420, "domain_source": "resolve", "active": false},
                    "interface": "awg1",
                    "deployed_at": 0
                }
            }));
        }
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.rules.orphan_route");
        assert!(!found.finding.found);
    }

    #[test]
    fn orphan_route_detects_rust_managed_false() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Owned nested rule (pref 60, fwmark 0xa0000000 lookup 828) - but profile has rust_managed=false
        run.with_response(
            "ip",
            &["-4", "rule", "show"],
            "60:	fwmark 0xa0000000/0xa0000000 lookup 828\n",
        );
        run.with_response(
            "ip",
            &["-6", "rule", "show"],
            "60:	fwmark 0xa0000000/0xa0000000 lookup 828\n",
        );
        run.with_response("ip", &["-4", "route", "show", "table", "828"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "828"], "");
        // Also mock legacy tables to be empty
        run.with_response("ip", &["-4", "route", "show", "table", "700"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "700"], "");
        run.with_response("ip", &["-4", "route", "show", "table", "4070"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "4070"], "");
        for t in 4096..=4108 {
            run.with_response("ip", &["-4", "route", "show", "table", &t.to_string()], "");
            run.with_response("ip", &["-6", "route", "show", "table", &t.to_string()], "");
        }
        // Profile with rust_managed=false should not own the rule even though rule matches
        let mut doc = minimal_doc();
        if let Some(servers) = doc["servers"].as_array_mut() {
            if let Some(server) = servers.first_mut() {
                server["config"]["enabled"] = json!(true);
                server["config"]["client"]["enabled"] = json!(true);
                server["config"]["client"]["rust_managed"] = json!(false); // Not rust managed
                server["config"]["client"]["double_tunnel_id"] = json!("outer-profile");
                server["config"]["client_iface"] = json!("awg0");
            }
        }
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.rules.orphan_route");
        assert!(found.finding.found);
    }

    #[test]
    fn orphan_route_detects_dangling_double_tunnel_id() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Owned nested rule (pref 60, fwmark 0xa0000000 lookup 828) - but double_tunnel_id points to non-existent outer
        run.with_response(
            "ip",
            &["-4", "rule", "show"],
            "60:	fwmark 0xa0000000/0xa0000000 lookup 828\n",
        );
        run.with_response(
            "ip",
            &["-6", "rule", "show"],
            "60:	fwmark 0xa0000000/0xa0000000 lookup 828\n",
        );
        run.with_response("ip", &["-4", "route", "show", "table", "828"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "828"], "");
        // Also mock legacy tables to be empty
        run.with_response("ip", &["-4", "route", "show", "table", "700"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "700"], "");
        run.with_response("ip", &["-4", "route", "show", "table", "4070"], "");
        run.with_response("ip", &["-6", "route", "show", "table", "4070"], "");
        for t in 4096..=4108 {
            run.with_response("ip", &["-4", "route", "show", "table", &t.to_string()], "");
            run.with_response("ip", &["-6", "route", "show", "table", &t.to_string()], "");
        }
        // Profile with dangling double_tunnel_id (outer profile doesn't exist)
        let mut doc = minimal_doc();
        if let Some(servers) = doc["servers"].as_array_mut() {
            if let Some(server) = servers.first_mut() {
                server["config"]["enabled"] = json!(true);
                server["config"]["client"]["enabled"] = json!(true);
                server["config"]["client"]["rust_managed"] = json!(true);
                server["config"]["client"]["double_tunnel_id"] = json!("non-existent-outer");
                server["config"]["client_iface"] = json!("awg0");
            }
        }
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.rules.orphan_route");
        assert!(found.finding.found);
    }

    #[test]
    fn foreign_owner_detects_reserved_addr_no_iface() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // No foreign interface, but reserved addr
        run.with_response("ip", &["-o", "addr", "show"], "");
        run.with_response("ip", &["-o", "link", "show"], "");
        run.with_response("ip", &["-4", "route", "show"], "");
        run.with_response("ip", &["-6", "route", "show"], "");
        let mut doc = stray_doc();
        if let Some(servers) = doc["servers"].as_array_mut() {
            if let Some(server) = servers.first_mut() {
                server["id"] = json!("a");
                server["name"] = json!("test");
                server["config"]["endpoint"] = json!("1.2.3.4:51820");
                server["config"]["client_iface"] = json!("awg1");
                server["config"]["peers"] = json!([{"address": "127.0.0.1/24"}]); // loopback
                server["config"]["install"] = json!("apt");
            }
        }
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.address.foreign_owner");
        // Should flag because reserved address (loopback) even with no foreign iface
        assert!(found.finding.found);
        let details = found.finding.details.as_ref().unwrap();
        let conflicts = details["conflicts"].as_array().unwrap();
        assert!(conflicts.iter().any(|c| c["reserved"] == true));
        assert_eq!(conflicts.len(), 1); // Exactly one conflict, not duplicated
    }

    #[test]
    fn foreign_owner_dedup_applied_config_duplicate() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Foreign interface nwg1 has 10.0.0.1/24
        run.with_response("ip", &["-o", "addr", "show"], "1: lo    inet 127.0.0.1/8 scope host lo\n2: nwg1    inet 10.0.0.1/24 scope global nwg1\n");
        run.with_response(
            "ip",
            &["-o", "link", "show"],
            "1: lo: <LOOPBACK,UP> mtu 65536\n2: nwg1: <POINTOPOINT,UP> mtu 1420\n",
        );
        run.with_response(
            "ip",
            &["-4", "route", "show"],
            "10.0.0.1 dev nwg1 proto kernel scope link src 10.0.0.1",
        );
        run.with_response("ip", &["-6", "route", "show"], "");
        // Both config and applied_config have the same conflicting address
        let mut doc = stray_doc();
        if let Some(servers) = doc["servers"].as_array_mut() {
            if let Some(server) = servers.first_mut() {
                server["id"] = json!("a");
                server["name"] = json!("test");
                server["config"]["endpoint"] = json!("1.2.3.4:51820");
                server["config"]["client_iface"] = json!("awg1");
                server["config"]["peers"] = json!([{"address": "10.0.0.1/24"}]);
                server["config"]["install"] = json!("apt");
                server["applied_config"] = server["config"].clone(); // Duplicate
            }
        }
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.address.foreign_owner");
        assert!(found.finding.found);
        let details = found.finding.details.as_ref().unwrap();
        let conflicts = details["conflicts"].as_array().unwrap();
        assert_eq!(conflicts.len(), 1); // Should be deduplicated to 1
    }

    #[test]
    fn helper_stale_detects_modified() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Use Resolver path for nfqws2_conf - Entware default is /opt/etc/nfqws2/nfqws2.conf
        fs::create_dir_all(root.join("opt/etc/nfqws2")).unwrap();
        fs::write(root.join("opt/etc/nfqws2/nfqws2.conf"), "").unwrap();
        fs::write(
            root.join("opt/etc/nfqws2/nfqws-strategy-bypass.sh"),
            "#!/bin/sh\n# Modified\n",
        )
        .unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "rules.helper.stale");
        assert!(found.finding.found);
    }

    #[test]
    fn helper_stale_clean_when_valid() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // conf_dir = parent of nfqws2_conf = /opt/etc/nfqws2
        fs::create_dir_all(root.join("opt/etc/nfqws2")).unwrap();
        // Include the actual embedded helper content for byte-for-byte comparison
        const EMBEDDED: &str =
            include_str!("../../../internal/services/nfqws2/scripts/nfqueue-bypass.sh");
        fs::write(
            root.join("opt/etc/nfqws2/nfqws-strategy-bypass.sh"),
            EMBEDDED,
        )
        .unwrap();
        // Also need to create nfqws2.conf so the conf_dir logic works
        fs::write(root.join("opt/etc/nfqws2/nfqws2.conf"), "").unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "rules.helper.stale");
        assert!(!found.finding.found);
    }

    #[test]
    fn foreign_boot_detects_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        fs::create_dir_all(store.root()).unwrap(); // store.root() is the data dir
        let boot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        // Write a valid GoPreferences structure with a different boot_id
        let content = json!({
            "owner": "nfqws2-strategy/awg-acceleration",
            "version": 1,
            "boot_id": boot,
            "sysctls": {
                "net.netfilter.nf_conntrack_fastnat": "0",
                "net.netfilter.nf_conntrack_fastroute": "0",
                "net.netfilter.nf_conntrack_fastnat_xfrm": "0",
                "net.netfilter.nf_conntrack_fastpath_esp": "0",
                "net.core.swnat": "0",
                "net.hwnat.extif_offload": "0",
                "net.hwnat.ppe_enabled": "0"
            }
        });
        fs::write(
            store.root().join("awg-acceleration-state.json"),
            content.to_string(),
        )
        .unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            "ffffffff-1111-2222-3333-444444444444\n",
        )
        .unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "accel.landmark.foreign_boot");
        assert!(found.finding.found);
        assert!(found.finding.summary.contains("чужой загрузки"));
    }

    #[test]
    fn foreign_boot_detects_invalid_json() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        fs::create_dir_all(store.root()).unwrap();
        fs::write(store.root().join("awg-acceleration-state.json"), "not json").unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "accel.landmark.foreign_boot");
        assert!(found.finding.found);
        assert!(found.finding.summary.contains("не парсится"));
    }

    #[test]
    fn foreign_boot_clean_when_match() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        fs::create_dir_all(store.root()).unwrap();
        let boot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let content = json!({
            "owner": "nfqws2-strategy/awg-acceleration",
            "version": 1,
            "boot_id": boot,
            "sysctls": {
                "net.netfilter.nf_conntrack_fastnat": "0",
                "net.netfilter.nf_conntrack_fastroute": "0",
                "net.netfilter.nf_conntrack_fastnat_xfrm": "0",
                "net.netfilter.nf_conntrack_fastpath_esp": "0",
                "net.core.swnat": "0",
                "net.hwnat.extif_offload": "0",
                "net.hwnat.ppe_enabled": "0"
            }
        });
        fs::write(
            store.root().join("awg-acceleration-state.json"),
            content.to_string(),
        )
        .unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            format!("{}\n", boot),
        )
        .unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "accel.landmark.foreign_boot");
        assert!(!found.finding.found);
    }

    #[test]
    fn go_hooks_detects_hooks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        fs::create_dir_all(root.join("opt/etc/ndm/netfilter.d")).unwrap();
        fs::write(
            root.join("opt/etc/ndm/netfilter.d/93-nfqws-dns.sh"),
            "# AWG2 split-routing firewall hook — managed by nfqws2-strategy. DO NOT EDIT.\n",
        )
        .unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "nfqws.go_hooks");
        assert!(found.finding.found);
        let details = found.finding.details.as_ref().unwrap();
        assert_eq!(details["hooks"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn go_hooks_clean_when_none() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        fs::create_dir_all(root.join("opt/etc/ndm/netfilter.d")).unwrap();
        fs::write(root.join("opt/etc/ndm/netfilter.d/10-other.sh"), "# other").unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "nfqws.go_hooks");
        assert!(!found.finding.found);
    }

    #[test]
    fn temp_residue_detects_orphan_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Mock responses for other checks that use runner
        run.with_response("ip", &["-o", "addr", "show"], "");
        run.with_response("ip", &["-o", "link", "show"], "");
        run.with_response("ip", &["-4", "rule", "show"], "");
        let doc = json!({"servers": [{"id": "a", "config": {"endpoint": "1.2.3.4:51820", "peers": [], "install": "apt", "client_iface": "awg1"}}]});
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        fs::create_dir_all(root.join("var/run/amneziawg")).unwrap();
        fs::write(root.join("var/run/amneziawg/awg2.n2s-native.json"), "{}").unwrap();
        // .n2s-write-* goes in store.root() now
        fs::write(store.root().join(".n2s-write-temp"), "temp").unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "fs.temp_residue");
        assert!(found.finding.found);
        let details = found.finding.details.as_ref().unwrap();
        assert_eq!(details["files"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn temp_residue_clean_when_none() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = json!({"servers": [{"id": "a", "config": {"endpoint": "1.2.3.4:51820", "peers": [], "install": "apt", "client_iface": "awg1"}}]});
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        fs::create_dir_all(root.join("var/run/amneziawg")).unwrap();
        fs::write(root.join("var/run/amneziawg/awg1.n2s-native.json"), "{}").unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "fs.temp_residue");
        assert!(!found.finding.found);
    }

    #[test]
    fn panel_duplicate_detects_different_pids() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Create ports.json with panel_port 8090
        fs::write(store.root().join("ports.json"), r#"{"panel_port":8090}"#).unwrap();
        // Create dnsserver.json with dns_port 5355
        fs::write(store.root().join("dnsserver.json"), r#"{"dns_port":5355}"#).unwrap();
        // Create proc/net/tcp with one HTTP listener on 8090 (1F9A in hex)
        fs::create_dir_all(root.join("proc/net")).unwrap();
        fs::write(root.join("proc/net/tcp"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n\
01: 0100007F:1F9A 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 2\n").unwrap();
        fs::write(root.join("proc/net/tcp6"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n").unwrap();
        // Create proc/net/udp with one DNS listener on 5355 (14EB in hex)
        // State 07 = UDP listening
        fs::write(root.join("proc/net/udp"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n\
01: 0100007F:14EB 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 3\n").unwrap();
        fs::write(root.join("proc/net/udp6"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n").unwrap();
        // Create proc entries with fd symlinks to map inodes to PIDs
        // HTTP (inode 2) -> pid 100, DNS (inode 3) -> pid 200 (different pids = duplicate)
        fs::create_dir_all(root.join("proc/100/fd")).unwrap();
        fs::create_dir_all(root.join("proc/200/fd")).unwrap();
        std::os::unix::fs::symlink("socket:[2]", root.join("proc/100/fd/0")).unwrap();
        std::os::unix::fs::symlink("socket:[3]", root.join("proc/200/fd/0")).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "panel.duplicate");
        assert!(found.finding.found);
        assert!(found.finding.summary.contains("8090"));
        assert!(found.finding.summary.contains("5355"));
    }

    #[test]
    fn panel_duplicate_clean_when_same_pid() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Create ports.json with panel_port 8090
        fs::write(store.root().join("ports.json"), r#"{"panel_port":8090}"#).unwrap();
        // Create dnsserver.json with dns_port 5355
        fs::write(store.root().join("dnsserver.json"), r#"{"dns_port":5355}"#).unwrap();
        // Create proc/net/tcp with one HTTP listener on 8090
        fs::create_dir_all(root.join("proc/net")).unwrap();
        fs::write(root.join("proc/net/tcp"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n\
01: 0100007F:1F9A 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 2\n").unwrap();
        fs::write(root.join("proc/net/tcp6"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n").unwrap();
        // Create proc/net/udp with one DNS listener on 5355
        fs::write(root.join("proc/net/udp"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n\
01: 0100007F:14EB 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 3\n").unwrap();
        fs::write(root.join("proc/net/udp6"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n").unwrap();
        // Same process (pid 100) owns both HTTP and DNS -> not a duplicate
        fs::create_dir_all(root.join("proc/100/fd")).unwrap();
        std::os::unix::fs::symlink("socket:[2]", root.join("proc/100/fd/0")).unwrap();
        std::os::unix::fs::symlink("socket:[3]", root.join("proc/100/fd/1")).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "panel.duplicate");
        assert!(!found.finding.found);
    }

    #[test]
    fn panel_duplicate_clean_when_no_listeners() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // No ports.json or dnsserver.json -> fallbacks used, but no listeners
        fs::create_dir_all(root.join("proc/net")).unwrap();
        fs::write(root.join("proc/net/tcp"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n").unwrap();
        fs::write(root.join("proc/net/tcp6"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n").unwrap();
        fs::write(root.join("proc/net/udp"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n").unwrap();
        fs::write(root.join("proc/net/udp6"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n").unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "panel.duplicate");
        assert!(!found.finding.found);
    }

    #[test]
    fn active_id_dangling_detects_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = json!({
            "active_id": "missing",
            "servers": [
                {"id": "a", "config": {"endpoint": "1.2.3.4:51820", "peers": [], "install": "apt", "enabled": true}},
            ]
        });
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.active_id.dangling");
        assert!(found.finding.found);
        assert!(found.finding.summary.contains("missing"));
    }

    #[test]
    fn active_id_dangling_clean_when_valid() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = json!({
            "active_id": "a",
            "servers": [
                {"id": "a", "config": {"endpoint": "1.2.3.4:51820", "peers": [], "install": "apt", "enabled": true}},
            ]
        });
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "awg.active_id.dangling");
        assert!(!found.finding.found);
    }

    #[test]
    fn data_json_valid_detects_invalid() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // Don't use Store::open since it validates the JSON
        // Just test the detection logic directly by creating a Host with a fake store
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        // Write invalid JSON directly without going through store
        let awg_path = store.root().join("awg.json");
        fs::write(&awg_path, "not valid json").unwrap();
        // Use detect_with_path to bypass validation
        let host = Host::new(root, &store, &run);
        let finding = detect_data_json_valid(&host).unwrap();
        assert!(finding.found);
        assert!(finding.summary.contains("не парсится"));
        assert!(run.calls().is_empty());
    }

    #[test]
    fn data_json_valid_clean_when_valid() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = json!({"servers": [{"id": "a", "config": {"endpoint": "1.2.3.4:51820", "peers": [], "install": "apt"}}]});
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        let found = entry(&report, "data.json.valid");
        assert!(!found.finding.found);
    }

    #[test]
    fn auto_heal_helper_stale_rewrites_embedded() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let dir = root.join("opt/etc/nfqws2");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("nfqws2.conf"), "").unwrap();
        let helper = dir.join("nfqws-strategy-bypass.sh");
        fs::write(&helper, "#!/bin/sh\n# Modified\n").unwrap();

        let dry = heal(root, &store, &run, false).unwrap();
        assert_eq!(heal_entry(&dry, "rules.helper.stale").action, "would_heal");
        assert_eq!(
            fs::read_to_string(&helper).unwrap(),
            "#!/bin/sh\n# Modified\n"
        );

        let applied = heal(root, &store, &run, true).unwrap();
        let applied_entry = heal_entry(&applied, "rules.helper.stale");
        assert_eq!(applied_entry.action, "healed");
        assert_eq!(fs::read_to_string(&helper).unwrap(), EMBEDDED_HELPER);
        let backup = PathBuf::from(applied_entry.backup.as_ref().unwrap());
        assert_eq!(
            fs::read_to_string(backup).unwrap(),
            "#!/bin/sh\n# Modified\n"
        );
        assert!(store.root().join("var/doctor/journal.jsonl").is_file());

        let again = heal(root, &store, &run, true).unwrap();
        assert_eq!(heal_entry(&again, "rules.helper.stale").action, "noop");
    }

    #[test]
    fn auto_heal_foreign_boot_quarantines_state() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let content = json!({
            "owner": "nfqws2-strategy/awg-acceleration",
            "version": 1,
            "boot_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "sysctls": {}
        });
        let state = store.root().join("awg-acceleration-state.json");
        fs::write(&state, content.to_string()).unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            "ffffffff-1111-2222-3333-444444444444\n",
        )
        .unwrap();

        let dry = heal(root, &store, &run, false).unwrap();
        assert_eq!(
            heal_entry(&dry, "accel.landmark.foreign_boot").action,
            "would_heal"
        );
        assert!(state.is_file());

        let applied = heal(root, &store, &run, true).unwrap();
        assert_eq!(
            heal_entry(&applied, "accel.landmark.foreign_boot").action,
            "healed"
        );
        assert!(!state.exists());
        let qdir = store.root().join("var/quarantine");
        let moved = fs::read_dir(&qdir)
            .unwrap()
            .flatten()
            .find(|e| {
                e.file_name()
                    .to_string_lossy()
                    .ends_with("awg-acceleration-state.json")
            })
            .expect("quarantined file");
        assert_eq!(
            fs::read_to_string(moved.path()).unwrap(),
            content.to_string()
        );

        let again = heal(root, &store, &run, true).unwrap();
        assert_eq!(
            heal_entry(&again, "accel.landmark.foreign_boot").action,
            "noop"
        );
    }

    #[test]
    fn auto_heal_temp_residue_removes_orphans_keeps_live() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = json!({"servers": [{"id": "a", "config": {"endpoint": "1.2.3.4:51820", "peers": [], "install": "apt", "client_iface": "awg1"}}]});
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let run_dir = root.join("var/run/amneziawg");
        fs::create_dir_all(&run_dir).unwrap();
        let orphan_state = run_dir.join("awg2.n2s-native.json");
        let live_state = run_dir.join("awg1.n2s-native.json");
        let temp = store.root().join(".n2s-write-abc");
        fs::write(&orphan_state, "{}").unwrap();
        fs::write(&live_state, "{}").unwrap();
        fs::write(&temp, "temp").unwrap();

        let dry = heal(root, &store, &run, false).unwrap();
        assert_eq!(heal_entry(&dry, "fs.temp_residue").action, "would_heal");
        assert!(orphan_state.is_file());

        let applied = heal(root, &store, &run, true).unwrap();
        assert_eq!(heal_entry(&applied, "fs.temp_residue").action, "healed");
        assert!(!orphan_state.exists());
        assert!(!temp.exists());
        assert!(live_state.is_file());

        let again = heal(root, &store, &run, true).unwrap();
        assert_eq!(heal_entry(&again, "fs.temp_residue").action, "noop");
    }

    #[test]
    fn manual_heal_foreign_owner_reports_without_confirm() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        run.with_response(
            "ip",
            &["-o", "addr", "show"],
            "2: nwg4    inet 10.77.16.137/24 scope global nwg4\n",
        );
        run.with_response(
            "ip",
            &["-o", "link", "show"],
            "2: nwg4: <POINTOPOINT,UP> mtu 1420\n",
        );
        let mut doc = minimal_doc();
        doc["servers"][0]["config"]["client_iface"] = json!("awg1");
        doc["servers"][0]["config"]["peers"] = json!([{"address": "10.77.16.137/24"}]);
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        assert!(entry(&report, "awg.address.foreign_owner").finding.found);
        let id = ["awg.address.foreign_owner".to_owned()];
        let dry = heal_checks(root, &store, &run, false, &id).unwrap();
        let he = heal_entry(&dry, "awg.address.foreign_owner");
        assert_eq!(he.action, "would_heal");
        // Address was NOT changed during dry run
        let before = fs::read_to_string(store.root().join("awg.json")).unwrap();
        let applied = heal_checks(root, &store, &run, true, &id).unwrap();
        let he = heal_entry(&applied, "awg.address.foreign_owner");
        assert_eq!(he.action, "healed");
        assert!(he.changed);
        assert!(he.summary.contains("переаллоцировано"), "{}", he.summary);
        // Address changed
        let after = fs::read_to_string(store.root().join("awg.json")).unwrap();
        assert_ne!(before, after);
        // Detect after heal: clean
        let again = detect(root, &store, &run).unwrap();
        assert!(!entry(&again, "awg.address.foreign_owner").finding.found);
    }

    #[test]
    fn manual_heal_orphan_route_requires_confirm_then_cleans() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        run.with_response(
            "ip",
            &["-4", "rule", "show"],
            "60:\tfwmark 0x10000000/0x10000000 lookup 998\n",
        );
        let mut doc = minimal_doc();
        doc["servers"][0]["config"]["client"]["enabled"] = json!(false);
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        let report = detect(root, &store, &run).unwrap();
        assert!(entry(&report, "awg.rules.orphan_route").finding.found);
        let id = ["awg.rules.orphan_route".to_owned()];
        let dry = heal_checks(root, &store, &run, false, &id).unwrap();
        assert_eq!(
            heal_entry(&dry, "awg.rules.orphan_route").action,
            "would_heal"
        );
        assert!(!run.calls().iter().any(|(_, args)| {
            args.iter().any(|a| a == "del") || args.iter().any(|a| a == "flush")
        }));
        let applied = heal_checks(root, &store, &run, true, &id).unwrap();
        assert_eq!(
            heal_entry(&applied, "awg.rules.orphan_route").action,
            "healed"
        );
        assert!(run.calls().iter().any(|(_, args)| {
            args == &[
                "-4".to_owned(),
                "rule".to_owned(),
                "del".to_owned(),
                "pref".to_owned(),
                "60".to_owned(),
            ]
        }));
        let journal = fs::read_to_string(store.root().join("var/doctor/journal.jsonl")).unwrap();
        assert!(journal.contains("awg.rules.orphan_route"), "{journal}");
    }

    #[test]
    fn manual_heal_go_hooks_requires_confirm_then_quarantines() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let hooks_dir = root.join("opt/etc/ndm/netfilter.d");
        fs::create_dir_all(&hooks_dir).unwrap();
        let hook = hooks_dir.join("93-nfqws-dns.sh");
        fs::write(&hook, "# hook").unwrap();
        let report = detect(root, &store, &run).unwrap();
        assert!(entry(&report, "nfqws.go_hooks").finding.found);
        let id = ["nfqws.go_hooks".to_owned()];
        let dry = heal_checks(root, &store, &run, false, &id).unwrap();
        assert_eq!(heal_entry(&dry, "nfqws.go_hooks").action, "would_heal");
        assert!(hook.exists());
        let applied = heal_checks(root, &store, &run, true, &id).unwrap();
        assert_eq!(heal_entry(&applied, "nfqws.go_hooks").action, "healed");
        assert!(!hook.exists());
        let quarantined = fs::read_dir(store.root().join("var/quarantine"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect::<Vec<_>>();
        assert!(
            quarantined.iter().any(|n| n.ends_with("-93-nfqws-dns.sh")),
            "{quarantined:?}"
        );
        let report = detect(root, &store, &run).unwrap();
        assert!(!entry(&report, "nfqws.go_hooks").finding.found);
    }

    #[test]
    fn manual_heal_panel_duplicate_reports_without_confirm() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        fs::write(store.root().join("ports.json"), r#"{"panel_port":8090}"#).unwrap();
        fs::write(store.root().join("dnsserver.json"), r#"{"dns_port":5355}"#).unwrap();
        fs::create_dir_all(root.join("proc/net")).unwrap();
        fs::write(
            root.join("proc/net/tcp"),
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n01: 0100007F:1F9A 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 2\n",
        )
        .unwrap();
        fs::write(root.join("proc/net/tcp6"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n").unwrap();
        fs::write(
            root.join("proc/net/udp"),
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n01: 0100007F:14EB 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 3\n",
        )
        .unwrap();
        fs::write(root.join("proc/net/udp6"), "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n").unwrap();
        fs::create_dir_all(root.join("proc/100/fd")).unwrap();
        fs::create_dir_all(root.join("proc/200/fd")).unwrap();
        std::os::unix::fs::symlink("socket:[2]", root.join("proc/100/fd/0")).unwrap();
        std::os::unix::fs::symlink("socket:[3]", root.join("proc/200/fd/0")).unwrap();
        let report = detect(root, &store, &run).unwrap();
        assert!(entry(&report, "panel.duplicate").finding.found);
        let id = ["panel.duplicate".to_owned()];
        let dry = heal_checks(root, &store, &run, false, &id).unwrap();
        assert_eq!(heal_entry(&dry, "panel.duplicate").action, "would_heal");
        let applied = heal_checks(root, &store, &run, true, &id).unwrap();
        let he = heal_entry(&applied, "panel.duplicate");
        assert_eq!(he.action, "healed");
        // Fake pids in test env cannot be killed; changed may be false.
        // Journal records the attempt
        let journal = fs::read_to_string(store.root().join("var/doctor/journal.jsonl")).unwrap();
        assert!(journal.contains("panel.duplicate"), "{journal}");
    }

    #[test]
    fn manual_heal_active_id_dangling_reports_without_confirm() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = json!({
            "active_id": "missing",
            "servers": [
                {"id": "a", "config": {"endpoint": "1.2.3.4:51820", "peers": [], "install": "apt", "enabled": true}},
            ]
        });
        let original = doc.to_string();
        fs::write(store.root().join("awg.json"), &original).unwrap();
        let report = detect(root, &store, &run).unwrap();
        assert!(entry(&report, "awg.active_id.dangling").finding.found);
        let id = ["awg.active_id.dangling".to_owned()];
        let dry = heal_checks(root, &store, &run, false, &id).unwrap();
        assert_eq!(
            heal_entry(&dry, "awg.active_id.dangling").action,
            "would_heal"
        );
        let applied = heal_checks(root, &store, &run, true, &id).unwrap();
        let he = heal_entry(&applied, "awg.active_id.dangling");
        assert_eq!(he.action, "healed");
        assert!(he.changed);
        // active_id now points to the only enabled server "a"
        let healed = fs::read_to_string(store.root().join("awg.json")).unwrap();
        assert!(healed.contains("\"active_id\":\"a\"") || healed.contains("\"active_id\": \"a\""));
        // Detect after heal: clean
        let again = detect(root, &store, &run).unwrap();
        assert!(!entry(&again, "awg.active_id.dangling").finding.found);
    }

    #[test]
    fn foreign_go_heal_is_auto_and_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let run = MockRunner::new();
        let doc = minimal_doc();
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n",
        )
        .unwrap();
        // Foreign amneziawg-go pid 5678 on interface awg2, no panel receipt.
        fs::create_dir_all(root.join("proc/5678")).unwrap();
        fs::write(
            root.join("proc/5678/cmdline"),
            "/usr/bin/amneziawg-go\0-f\0awg2\0",
        )
        .unwrap();
        fs::create_dir_all(root.join("var/run/amneziawg")).unwrap();
        let socket = root.join("var/run/amneziawg/awg2.sock");
        fs::write(&socket, "sock").unwrap();
        fs::create_dir_all(root.join("sys/class/net/awg2")).unwrap();

        let report = detect(root, &store, &run).unwrap();
        assert!(entry(&report, "awg.engine.foreign_go").finding.found);

        let ids = ["awg.engine.foreign_go".to_owned()];
        let before = run.calls().len();
        let dry = heal_checks(root, &store, &run, false, &ids).unwrap();
        assert_eq!(
            heal_entry(&dry, "awg.engine.foreign_go").action,
            "would_heal"
        );
        assert_eq!(run.calls().len(), before, "dry run must not run anything");

        let applied = heal_checks(root, &store, &run, true, &ids).unwrap();
        let he = heal_entry(&applied, "awg.engine.foreign_go");
        assert_eq!(he.action, "healed");
        // Fake pid 5678 in test env cannot be killed -> changed=false, but action=healed.
        // Read-only: no runner calls made (foreign_go uses libc::kill).
        assert_eq!(
            run.calls().len(),
            before,
            "read-only heal must not call runner"
        );
        // FS preserved (nothing to kill in test env)
        assert!(socket.is_file());
        assert!(root.join("sys/class/net/awg2").is_dir());
        assert_eq!(
            fs::read_to_string(store.root().join("awg.json")).unwrap(),
            doc.to_string()
        );
        // Journal records the terminate attempt
        let journal = fs::read_to_string(store.root().join("var/doctor/journal.jsonl")).unwrap();
        assert!(journal.contains("terminate_foreign_go"), "{journal}");
    }
}
