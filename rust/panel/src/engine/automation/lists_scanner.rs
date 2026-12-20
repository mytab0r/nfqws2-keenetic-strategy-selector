//! Background pass: one geosite category per cycle becomes a target list, the
//! list is measured by the existing matrix run (which records the winning
//! strategies on the list itself), and the winner becomes a service for that
//! category. Only domains the winning strategy actually measured reach the
//! service: a strategy proven on the whole composition is not evidence for an
//! unmeasured subset of it, so nothing is split into subgroups.
use super::{candidates, invalid, picker, read, write_state};
use crate::{
    blockcheck::Permit,
    data,
    editor::services::{execute, read_document, Input, Operation},
    geo,
    http::{blocking, Shared},
};
use nfqws2_config::{
    service_profiles::{Document, Group, Service},
    Config,
};
use nfqws2_store::Store;
use serde_json::{json, Value};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

const RUN_TARGETS: usize = 64;
const EXTRACT_LIMIT: u64 = 200;
/// One cycle per gap: a matrix run keeps the router busy for minutes.
const GAP: u64 = 15 * 60;
const RUN_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const MARKER: &str = "n2s-lists";
const CURSOR: &str = "lists_scanner_cursor";
const LAST_AT: &str = "lists_scanner_last_at";
const LAST: &str = "lists_scanner_last";
const ERROR: &str = "lists_scanner_last_error";
const DONE: &str = "lists_scanner_done";
static RUNNING: AtomicBool = AtomicBool::new(false);
struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}
/// State of the last completed cycle, shown by the automation status.
pub(crate) fn status(v: &Value) -> Value {
    json!({"enabled": v["lists_scanner"] == true, "last": v[LAST], "last_at": v[LAST_AT],
        "done": v[DONE].as_u64().unwrap_or(0), "error": v[ERROR]})
}

pub(crate) fn ensure_list(db: &Store, name: &str, entries: Vec<String>) -> io::Result<data::List> {
    db.transaction(|tx| data::merge_list(db, tx, name, entries))
}
pub(crate) fn run_request(list: &data::List, strategies: Vec<Value>, config: Config) -> Value {
    let mut targets = list.domains.clone().unwrap_or_default();
    targets.extend(list.ips.clone().unwrap_or_default());
    targets.truncate(RUN_TARGETS);
    json!({"legacy":false,"targets":targets,"threads":4,"auto":false,
        "list_id":list.id,"list_name":list.name,"strategies":strategies,"config":config})
}
/// A portable, stable service id for a category name.
pub(crate) fn service_id(category: &str) -> String {
    let slug: String = category
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed: String = slug.trim_matches('-').chars().take(64).collect();
    let trimmed = trimmed.trim_end_matches('-');
    if trimmed.is_empty() {
        return "geo".into();
    }
    trimmed.to_owned()
}
pub(crate) fn category_service(category: &str, entries: &[String], strategy: &str) -> Service {
    Service {
        id: service_id(category),
        name: category.trim().to_owned(),
        enabled: true,
        groups: vec![Group {
            id: service_id(category),
            name: MARKER.into(),
            kind: "domains".into(),
            entries: entries.to_vec(),
            strategy: strategy.to_owned(),
        }],
    }
}
/// Only a service this scanner wrote is editable again; a manual service that
/// happens to share the id is left alone.
fn owned(service: &Service) -> bool {
    service.groups.iter().any(|g| g.name == MARKER)
}
/// Rewrite this scanner's service in place, add it when absent. False = no write.
pub(crate) fn upsert(doc: &mut Document, service: &Service) -> bool {
    match doc.services.iter().position(|s| s.id == service.id) {
        Some(index) if owned(&doc.services[index]) => {
            if doc.services[index] == *service {
                return false;
            }
            doc.services[index] = service.clone();
            true
        }
        Some(_) => false,
        None => {
            doc.services.push(service.clone());
            true
        }
    }
}
/// Write the whole document through the editor. A rejected compile (a zone
/// overlap with any other service included) fails the write and leaves the
/// stored document untouched.
pub(crate) fn save_services(cfg: &Config, services: Vec<Service>) -> io::Result<bool> {
    let (_, revision) = read_document(cfg)?;
    let saved = execute(
        cfg,
        Operation::Save(Input {
            services,
            revision: revision.to_owned(),
        }),
    )?;
    Ok(saved["restart_required"] == true)
}
pub(crate) fn apply(cfg: &Config, service: &Service) -> io::Result<bool> {
    let (mut doc, _) = read_document(cfg)?;
    if !upsert(&mut doc, service) {
        return Ok(false);
    }
    save_services(cfg, doc.services)
}

/// Domains the winner really measured. Without them there is no service.
fn confirmed(row: &Value) -> Vec<String> {
    row["per_target"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["ok"] == true)
        .filter_map(|p| p["host"].as_str())
        .map(str::to_owned)
        .collect()
}

async fn scan(s: Shared, permit: Arc<Permit>) -> io::Result<()> {
    let state = s.clone();
    let step = blocking(move || {
        let categories = geo::geosite_categories(&state.store, &state.config.data_dir)?;
        let v = read(&state.store)?;
        let cursor = v[CURSOR].as_u64().unwrap_or(0) as usize % categories.len().max(1);
        let Some((geo, category)) = categories.get(cursor).cloned() else {
            return Ok((None, None));
        };
        let entries =
            geo::extract_category(&state.config.data_dir, &geo, &category, EXTRACT_LIMIT)?;
        let list = ensure_list(&state.store, &format!("{geo}:{category}"), entries)?;
        let mut config = state.config.clone();
        config.load_from_nfqws2_conf()?;
        Ok((
            Some((cursor + 1, category)),
            Some(run_request(&list, candidates::load(&state)?, config)),
        ))
    })
    .await
    .map_err(|e| io::Error::other(e.1))?;
    let Some((cursor, category)) = step.0 else {
        return Ok(());
    };
    let report = crate::runs::start_matrix(s.clone(), step.1.unwrap(), permit)
        .await
        .map_err(|e| io::Error::other(e.1))?;
    let id = report["id"]
        .as_str()
        .ok_or_else(|| invalid("прогон не вернул ID"))?
        .to_owned();
    let deadline = tokio::time::Instant::now() + RUN_TIMEOUT;
    loop {
        if s.runs
            .live()
            .await
            .is_none_or(|(active, _)| active != id.as_str())
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline || !RUNNING.load(Ordering::Acquire) {
            crate::runs::cancel_matching(&s, &id).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let state = s.clone();
    let winner = blocking(move || {
        let report = state
            .store
            .read_limited::<Value>(&format!("runs/{id}.json"), 16 << 20)?;
        picker::winner(&report)
    })
    .await
    .map_err(|e| io::Error::other(e.1))?;
    let domains = confirmed(&winner);
    if domains.is_empty() {
        return Err(invalid("победитель не подтвердил ни одного домена списка"));
    }
    let service = category_service(
        &category,
        &domains,
        winner["args"].as_str().unwrap_or_default(),
    );
    let restart = apply(&s.config, &service)?;
    if restart {
        // One category per cycle, so the batch is this single service.
        let _lock = super::lifecycle::OPERATIONS.lock().await;
        let state = s.clone();
        blocking(move || super::lifecycle::restart_locked(&state))
            .await
            .map_err(|e| io::Error::other(e.1))?;
    }
    record(&s, &category, cursor)?;
    Ok(())
}
fn record(s: &Shared, category: &str, cursor: usize) -> io::Result<()> {
    s.store.transaction(|tx| {
        let mut v = read(&s.store)?;
        v[CURSOR] = json!(cursor);
        v[LAST_AT] = json!(nfqws2_awg_profile::now());
        v[LAST] = json!(category);
        v[ERROR] = json!("");
        v[DONE] = json!(v[DONE].as_u64().unwrap_or(0) + 1);
        write_state(tx, v)
    })
}

pub(crate) async fn scheduled(s: Shared) -> io::Result<()> {
    if RUNNING.load(Ordering::Acquire)
        || s.active_test.load(Ordering::Acquire)
        || s.auto_pick.running()
    {
        return Ok(());
    }
    let state = s.clone();
    let due_state = state.clone();
    let due = blocking(move || {
        let v = read(&due_state.store)?;
        if v["lists_scanner"] != true {
            return Ok(false);
        }
        let last = v[LAST_AT].as_u64().unwrap_or(0);
        Ok(last == 0 || nfqws2_awg_profile::now().saturating_sub(last) >= GAP)
    })
    .await
    .map_err(|e| io::Error::other(e.1))?;
    if !due
        || RUNNING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return Ok(());
    }
    // A run in progress is never interrupted: the permit is held for the cycle.
    let permit = Arc::new(Permit::acquire(&s.active_test)?);
    let _guard = Guard;
    if let Err(e) = scan(state.clone(), permit).await {
        state.store.transaction(|tx| {
            let mut v = read(&state.store)?;
            v[ERROR] = json!(e.to_string());
            v[LAST_AT] = json!(nfqws2_awg_profile::now());
            write_state(tx, v)
        })?;
        state
            .logs
            .append("automation", "warn", &format!("lists scanner: {e}"));
    }
    Ok(())
}
#[cfg(test)]
mod tests;
