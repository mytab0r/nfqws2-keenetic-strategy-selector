//! Doctor: idempotent invariant checks with dry-run and backed-up healing.
use nfqws2_router_command::Runner;
use nfqws2_store::Store;
use serde::Serialize;
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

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
        if !src.is_file() {
            return Ok(None);
        }
        let mut state = self.state.borrow_mut();
        if let Some(path) = state.backed_up.get(rel) {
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
        let dst = dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src, &dst)?;
        state.backed_up.insert(rel.into(), dst.clone());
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
        auto: false,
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
        auto: false,
        detect: detect_native_available,
        heal: heal_native_available,
        severity_for: Some(native_severity),
    },
    Check {
        id: "awg.engine.module_outdated",
        title: "Модуль amneziawg.ko собран под другое ядро",
        severity: Severity::Warn,
        auto: false,
        detect: detect_module_outdated,
        heal: heal_module_outdated,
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
        let finding = (check.detect)(&host)?;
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
    let host = Host::new(root, store, run);
    let mut entries = Vec::with_capacity(CHECKS.len());
    for check in CHECKS {
        let outcome = (check.heal)(&host, apply)?;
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
    if native["usable"] == true || native["detected"] != true {
        return Ok(Finding::clean());
    }
    let reason = native["reason"].as_str().unwrap_or_default();
    Ok(Finding::new(
        format!("нативный AmneziaWG недоступен: {reason}"),
        native_details(&native),
    ))
}

fn heal_native_available(host: &Host<'_>, _apply: bool) -> io::Result<Outcome> {
    let native = crate::kernel::native_awg(host.root);
    if native["usable"] == true || native["detected"] != true {
        return Ok(Outcome::noop());
    }
    Ok(Outcome {
        action: "manual",
        changed: false,
        summary: format!(
            "требуется ручное вмешательство: {}",
            native["reason"].as_str().unwrap_or_default()
        ),
        backup: None,
    })
}

const AWG_VERSION_FILE: &str = "opt/etc/awg-manager/modules/amneziawg.version";
const AWG_REBUILD: &str = "пересборка модуля под текущее ядро: packaging/build-amneziawg-module.sh";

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
    let summary = format!("{problem}; {AWG_REBUILD}");
    let mut details = json!({
        "module_path": module_path,
        "module_vermagic": module_vermagic,
        "kernel_release": kernel,
        "version_file": AWG_VERSION_FILE,
        "rebuild": AWG_REBUILD,
    });
    if let Some(v) = version_file_vermagic {
        details["version_file_vermagic"] = json!(v);
    }
    Ok(Finding::new(summary, details))
}

fn heal_module_outdated(host: &Host<'_>, _apply: bool) -> io::Result<Outcome> {
    let finding = detect_module_outdated(host)?;
    if !finding.found {
        return Ok(Outcome::noop());
    }
    Ok(Outcome {
        action: "manual",
        changed: false,
        summary: format!("требуется ручное вмешательство: {}", finding.summary),
        backup: None,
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
    }

    impl MockRunner {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
            }
        }
        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Runner for MockRunner {
        fn run(&self, program: &str, args: &[&str], _: Instant) -> io::Result<String> {
            self.calls.lock().unwrap().push((
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect(),
            ));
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
                    "peers": [],
                    "private_key": "PRIVATE-KEY-SECRET",
                    "password":
        "PASSWORD-SECRET",
                    "enabled": true,
                    "client": {"enabled": true, "rust_managed": true, "standby": false},
                    "routing": {"mode": "zones", "domain_source": "resolve", "active": true,
                        "zones": [{"enabled": true, "domains": ["example.test"]}]}
                }},
                {"id": "target", "config": {
                    "endpoint": "192.0.2.1:51820",
                    "peers": [],
                    "enabled": true,
                    "client": {"enabled": true, "standby": false},
                    "routing": {"mode": "zones", "domain_source": "resolve", "active": false,
                        "zones": [{"enabled": true, "domains": ["full:site.example"]}]}
                }}
            ]
        })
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
        assert!(!dangling.auto);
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

        let dry = heal(root, &store, &run, false).unwrap();
        let dry_entry = heal_entry(&dry, "awg.receipt.stray_active");
        assert_eq!(dry_entry.action, "would_heal");
        assert_eq!(fs::read(store.root().join("awg.json")).unwrap(), original);
        assert!(!store.root().join("var/doctor").exists());

        let applied = heal(root, &store, &run, true).unwrap();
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
        let again = heal(root, &store, &run, true).unwrap();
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
        assert!(run.calls().is_empty());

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
        assert_eq!(run.calls().len(), calls_before);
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
        assert!(!found.auto);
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
        assert_eq!(details["usable"], false);
        assert_eq!(details["module_vermagic"], "4.9-ndm-5");
        assert_eq!(details["kernel_release"], "4.9-ndm-6");
        assert_eq!(details["wireguard"], true);
        assert_eq!(details["obfs_module"], true);
        assert_eq!(details["amneziawg_loaded"], false);
        assert_eq!(files_under(root), before);
        assert!(run.calls().is_empty());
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
            assert!(!found.auto);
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
        assert!(!found.auto);
        assert!(
            found
                .finding
                .summary
                .contains("vermagic 4.9-ndm-5 != kernel 4.9-ndm-6"),
            "{}",
            found.finding.summary
        );
        assert!(
            found.finding.summary.contains("пересбор"),
            "{}",
            found.finding.summary
        );
        assert!(
            found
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
        assert!(details["rebuild"]
            .as_str()
            .unwrap()
            .contains("packaging/build-amneziawg-module.sh"));
        assert_eq!(files_under(root), before);

        let healed = heal(root, &store, &run, true).unwrap();
        let healed = heal_entry(&healed, "awg.engine.module_outdated");
        assert_eq!(healed.action, "manual");
        assert!(!healed.changed);
        assert_eq!(files_under(root), before);
        assert!(run.calls().is_empty());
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
}
