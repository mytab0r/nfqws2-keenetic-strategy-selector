//! Проверки прокси-модуля: бинарь `n2s-proxy`, процесс, inbound-порты и
//! kernel-объекты зон `route: "proxy"` (nft `n2s_proxy`, ip rule pref 70
//! lookup 17841, local default route таблицы 17841).
//! Константы зеркалят `rust/awg-rules/src/kernel/plan.rs` (PROXY_*): зависимость
//! awg-profile → awg-rules запрещена (обратная).
use super::{Finding, Host, Outcome};
use serde_json::{json, Value};
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const PROXY_PREF: &str = "70";
const PROXY_TABLE: u32 = 17841;
const PROXY_MARK: u32 = 0x0008_0000;
const PROXY_NFT_TABLE: &str = "n2s_proxy";
const PROXY_TPROXY_PORT: u16 = 7893;
const TRUSTED_PATHS: &[&str] = &["opt/bin", "opt/sbin", "opt/usr/bin", "usr/bin", "usr/sbin"];
const DEFAULT_SOCKS5: &str = "127.0.0.1:7890";
const DEFAULT_HTTP: &str = "127.0.0.1:7891";
const DEFAULT_TPROXY: &str = "0.0.0.0:7893";

fn proxy_binary(root: &Path) -> Option<PathBuf> {
    TRUSTED_PATHS
        .iter()
        .map(|p| root.join(p).join("n2s-proxy"))
        .find(|p| p.is_file())
}

fn module_disabled(host: &Host<'_>) -> bool {
    let Ok(text) = fs::read_to_string(host.store.root().join("modules.json")) else {
        return false;
    };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    doc["modules"]["proxy"] == json!(false)
}

pub(super) fn detect_module(host: &Host<'_>) -> io::Result<Finding> {
    let binary = proxy_binary(host.root);
    if binary.is_none() {
        return Ok(Finding::new(
            "модуль n2s-proxy не установлен (пакет nfqws2-strategy-proxy)",
            json!({
                "binary": Value::Null,
                "hint": "установите модуль proxy из панели (пакет nfqws2-strategy-proxy)"
            }),
        ));
    }
    if module_disabled(host) {
        return Ok(Finding::new(
            "модуль proxy отключён в modules.json",
            json!({
                "binary": binary.map(|p| p.display().to_string()),
                "enabled": false,
                "hint": "включите модуль proxy в панели"
            }),
        ));
    }
    Ok(Finding::clean())
}

pub(super) fn heal_module(_host: &Host<'_>, _apply: bool) -> io::Result<Outcome> {
    // Установка пакета и включение модуля — действия пользователя в панели.
    Ok(Outcome::noop())
}

fn proxy_pids(host: &Host<'_>) -> Vec<u32> {
    let Ok(entries) = fs::read_dir(host.root.join("proc")) else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let text = String::from_utf8_lossy(&cmdline);
        let argv0 = text.split('\0').next().unwrap_or("");
        let base = Path::new(argv0)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if base == "n2s-proxy" {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

pub(super) fn detect_process(host: &Host<'_>) -> io::Result<Finding> {
    let pids = proxy_pids(host);
    if pids.is_empty() {
        return Ok(Finding::new(
            "процесс n2s-proxy не запущен",
            json!({ "pids": [], "hint": "запустите прокси в панели или дождитесь автолечения" }),
        ));
    }
    Ok(Finding::clean())
}

pub(super) fn heal_process(_host: &Host<'_>, _apply: bool) -> io::Result<Outcome> {
    // Процесс перезапускает панель (proxy::ensure_running); доктор только диагностирует.
    Ok(Outcome::noop())
}

fn inbound_addrs(data_dir: &Path) -> Vec<String> {
    let doc = fs::read_to_string(data_dir.join("proxy.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok());
    let get = |key: &str, default: &str| {
        doc.as_ref()
            .and_then(|d| d["inbound"][key].as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(default)
            .to_owned()
    };
    vec![
        get("socks5", DEFAULT_SOCKS5),
        get("http", DEFAULT_HTTP),
        get("tproxy", DEFAULT_TPROXY),
    ]
}

fn listening_ports(host: &Host<'_>) -> Vec<u16> {
    let mut ports = Vec::new();
    for rel in ["proc/net/tcp", "proc/net/tcp6"] {
        let Ok(text) = fs::read_to_string(host.root.join(rel)) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_ascii_whitespace().collect();
            if fields.len() < 4 || fields[3] != "0A" {
                continue;
            }
            if let Some(port) = fields[1]
                .rsplit_once(':')
                .and_then(|(_, p)| u16::from_str_radix(p, 16).ok())
            {
                ports.push(port);
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

pub(super) fn detect_port(host: &Host<'_>) -> io::Result<Finding> {
    let addrs = inbound_addrs(host.store.root());
    let listening = listening_ports(host);
    let mut missing = Vec::new();
    for addr in &addrs {
        let Some(port) = addr
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
        else {
            continue;
        };
        if !listening.contains(&port) {
            missing.push(addr.clone());
        }
    }
    if missing.is_empty() {
        return Ok(Finding::clean());
    }
    Ok(Finding::new(
        format!(
            "inbound-порты n2s-proxy не слушаются: {}",
            missing.join(", ")
        ),
        json!({
            "missing": missing,
            "listening": listening,
            "tproxy_port": PROXY_TPROXY_PORT,
            "hint": "перезапустите прокси в панели"
        }),
    ))
}

pub(super) fn heal_port(_host: &Host<'_>, _apply: bool) -> io::Result<Outcome> {
    // Перезапуск делает панель (proxy::ensure_running); здесь только детект.
    Ok(Outcome::noop())
}

/// Включённые зоны `route: "proxy"` при неотключённой маршрутизации.
fn proxy_zones(doc: &Value) -> Vec<String> {
    if doc["routing"]["mode"].as_str() == Some("off") {
        return Vec::new();
    }
    let mut names = Vec::new();
    let collect = |zones: Option<&Value>, names: &mut Vec<String>| {
        for z in zones.and_then(Value::as_array).into_iter().flatten() {
            if z["enabled"] == json!(true)
                && z["route"].as_str() == Some("proxy")
                && z["waiting_for_connection"] != json!(true)
            {
                names.push(
                    z["name"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("proxy")
                        .to_owned(),
                );
            }
        }
    };
    collect(doc["routing"].get("zones"), &mut names);
    for row in doc["servers"].as_array().into_iter().flatten() {
        collect(row["config"]["routing"].get("zones"), &mut names);
    }
    names
}

fn after<'a>(w: &'a [&str], key: &str) -> Option<&'a str> {
    w.iter()
        .position(|t| *t == key)
        .and_then(|i| w.get(i + 1))
        .copied()
}

fn rule_is_ours(line: &str) -> bool {
    let parse = |s: &str| {
        s.strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .map_or_else(
                || s.parse::<u32>().ok(),
                |hex| u32::from_str_radix(hex, 16).ok(),
            )
    };
    let w: Vec<&str> = line.split_ascii_whitespace().collect();
    let pref = w.first() == Some(&"70:") || (w.first() == Some(&"pref") && w.get(1) == Some(&"70"));
    let mark = after(&w, "fwmark").is_some_and(|v| {
        let (value, mask) = v.split_once('/').unwrap_or((v, "0xffffffff"));
        parse(value) == Some(PROXY_MARK) && parse(mask) == Some(0xffff_ffff)
    });
    let table = after(&w, "lookup")
        .or_else(|| after(&w, "table"))
        .and_then(|v| v.parse::<u32>().ok())
        == Some(PROXY_TABLE);
    pref && mark && table
}

fn nft_prerouting_has_tproxy(out: &str) -> bool {
    let Some(start) = out.find("chain prerouting") else {
        return false;
    };
    let rest = &out[start + "chain prerouting".len()..];
    let block = rest.find("chain ").map_or(rest, |i| &rest[..i]);
    block.contains("tproxy")
}

fn line_touches_proxy_rule(line: &str) -> bool {
    let w: Vec<&str> = line.split_ascii_whitespace().collect();
    w.first() == Some(&"70:")
        || (w.first() == Some(&"pref") && w.get(1) == Some(&"70"))
        || after(&w, "lookup")
            .or_else(|| after(&w, "table"))
            .and_then(|v| v.parse::<u32>().ok())
            == Some(PROXY_TABLE)
}

fn route_is_ours(line: &str) -> bool {
    let w: Vec<&str> = line.split_ascii_whitespace().collect();
    w.first() == Some(&"local")
        && w.contains(&"default")
        && after(&w, "dev") == Some("lo")
        && after(&w, "proto") == Some("242")
}

#[derive(Default)]
struct Drift {
    zones: Vec<String>,
    missing: Vec<&'static str>,
    conflicts: Vec<&'static str>,
    errors: Vec<String>,
}

fn routing_drift(host: &Host<'_>, doc: &Value) -> Drift {
    let zones = proxy_zones(doc);
    let mut d = Drift {
        zones,
        ..Default::default()
    };
    if d.zones.is_empty() {
        return d;
    }
    let deadline = || Instant::now() + Duration::from_secs(4);
    let nft = host.run.run(
        "nft",
        &["list", "table", "inet", PROXY_NFT_TABLE],
        deadline(),
    );
    let nft_ok = match nft {
        Ok(out) => {
            out.contains(&format!("table inet {PROXY_NFT_TABLE}"))
                && out.contains("chain prerouting")
                && out.contains("chain output")
                && out.contains("meta l4proto tcp")
                && nft_prerouting_has_tproxy(&out)
                && out.contains(&PROXY_TPROXY_PORT.to_string())
        }
        Err(e) => {
            d.errors.push(format!("nft list: {e}"));
            false
        }
    };
    if !nft_ok {
        d.missing.push("nft");
    }
    for (flag, rule_tag, route_tag) in [("-4", "rule4", "route4"), ("-6", "rule6", "route6")] {
        match host.run.run("ip", &[flag, "rule", "show"], deadline()) {
            Ok(out) => {
                let mut ours = false;
                for line in out.lines().filter(|l| !l.trim().is_empty()) {
                    if rule_is_ours(line) {
                        ours = true;
                    } else if line_touches_proxy_rule(line) {
                        d.conflicts.push(rule_tag);
                    }
                }
                if !ours {
                    d.missing.push(rule_tag);
                }
            }
            Err(e) => {
                d.errors.push(format!("ip {flag} rule show: {e}"));
                d.missing.push(rule_tag);
            }
        }
        match host.run.run(
            "ip",
            &[flag, "route", "show", "table", &PROXY_TABLE.to_string()],
            deadline(),
        ) {
            Ok(out) => {
                let mut ours = false;
                let mut foreign = false;
                for line in out.lines().filter(|l| !l.trim().is_empty()) {
                    if route_is_ours(line) {
                        ours = true;
                    } else {
                        foreign = true;
                    }
                }
                if foreign {
                    d.conflicts.push(route_tag);
                }
                if !ours {
                    d.missing.push(route_tag);
                }
            }
            Err(e) => {
                d.errors.push(format!("ip {flag} route show: {e}"));
                d.missing.push(route_tag);
            }
        }
    }
    d.conflicts.sort_unstable();
    d.conflicts.dedup();
    d
}

pub(super) fn detect_routing(host: &Host<'_>) -> io::Result<Finding> {
    let Ok(doc) = host.document() else {
        return Ok(Finding::clean());
    };
    let d = routing_drift(host, &doc);
    if d.missing.is_empty() && d.conflicts.is_empty() && d.errors.is_empty() {
        return Ok(Finding::clean());
    }
    Ok(Finding::new(
        format!(
            "объекты прокси-маршрутизации неполны (зоны: {}): нет {}",
            d.zones.join(", "),
            d.missing.join(", ")
        ),
        json!({
            "zones": d.zones,
            "missing": d.missing,
            "conflicts": d.conflicts,
            "errors": d.errors
        }),
    ))
}

pub(super) fn heal_routing(host: &Host<'_>, apply: bool) -> io::Result<Outcome> {
    let Ok(doc) = host.document() else {
        return Ok(Outcome::noop());
    };
    let d = routing_drift(host, &doc);
    if d.missing.is_empty() && d.conflicts.is_empty() {
        if d.errors.is_empty() {
            return Ok(Outcome::noop());
        }
        return Ok(Outcome {
            action: "manual",
            changed: false,
            summary: format!(
                "nft/ip недоступны ({}); объекты прокси не проверены",
                d.errors.join("; ")
            ),
            backup: None,
        });
    }
    let ops_to_do: Vec<&'static str> = ["rule4", "rule6", "route4", "route6"]
        .into_iter()
        .filter(|tag| d.missing.contains(tag) && !d.conflicts.contains(tag))
        .collect();
    let nft_missing = d.missing.contains(&"nft");
    let summary = if ops_to_do.is_empty() && !nft_missing {
        format!(
            "слоты прокси заняты чужими записями ({}), не трогаем",
            d.conflicts.join(", ")
        )
    } else {
        format!(
            "добавить объекты прокси: {}; чужие не тронуты{}",
            ops_to_do.join(", "),
            if nft_missing {
                "; nft n2s_proxy восстановит применение маршрутизации панелью"
            } else {
                ""
            }
        )
    };
    if !apply {
        return Ok(Outcome::dry_run(summary));
    }
    let mut ops = Vec::new();
    for tag in &ops_to_do {
        let flag = if tag.ends_with('4') { "-4" } else { "-6" };
        let deadline = Instant::now() + Duration::from_secs(4);
        if tag.starts_with("rule") {
            host.run.run(
                "ip",
                &[
                    flag,
                    "rule",
                    "add",
                    "pref",
                    PROXY_PREF,
                    "fwmark",
                    &format!("{PROXY_MARK:#x}"),
                    "lookup",
                    &PROXY_TABLE.to_string(),
                ],
                deadline,
            )?;
            ops.push(json!({ "op": "rule_add", "family": flag }));
        } else {
            host.run.run(
                "ip",
                &[
                    flag,
                    "route",
                    "add",
                    "local",
                    "default",
                    "dev",
                    "lo",
                    "table",
                    &PROXY_TABLE.to_string(),
                    "proto",
                    "242",
                ],
                deadline,
            )?;
            ops.push(json!({ "op": "route_add", "family": flag }));
        }
    }
    if ops.is_empty() {
        return Ok(Outcome {
            action: "manual",
            changed: false,
            summary,
            backup: None,
        });
    }
    host.journal(
        "proxy.routing.objects",
        "add_proxy_objects",
        json!({ "missing": d.missing, "conflicts": d.conflicts, "zones": d.zones }),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::detect;
    use nfqws2_router_command::Runner;
    use nfqws2_store::Store;
    use std::sync::Mutex;

    struct Fake {
        rule4: Mutex<bool>,
        rule6: Mutex<bool>,
        route4: Mutex<bool>,
        route6: Mutex<bool>,
        nft: Mutex<bool>,
        nft_text: Mutex<Option<String>>,
        foreign_rule4: Mutex<Option<String>>,
        foreign_route4: Mutex<Option<String>>,
        fail_all: bool,
        calls: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl Fake {
        fn ok() -> Self {
            Self {
                rule4: Mutex::new(true),
                rule6: Mutex::new(true),
                route4: Mutex::new(true),
                route6: Mutex::new(true),
                nft: Mutex::new(true),
                nft_text: Mutex::new(None),
                foreign_rule4: Mutex::new(None),
                foreign_route4: Mutex::new(None),
                fail_all: false,
                calls: Mutex::new(Vec::new()),
            }
        }
        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Runner for Fake {
        fn run(&self, program: &str, args: &[&str], _: Instant) -> io::Result<String> {
            self.calls.lock().unwrap().push((
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect(),
            ));
            if self.fail_all {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no tool"));
            }
            match (program, args) {
                ("nft", ["list", "table", "inet", "n2s_proxy"]) => {
                    if *self.nft.lock().unwrap() {
                        Ok(self.nft_text.lock().unwrap().clone().unwrap_or_else(|| {
                            "table inet n2s_proxy {\n chain prerouting { ip daddr 1.2.3.4 meta l4proto tcp tproxy ip to :7893 }\n chain output { }\n}".into()
                        }))
                    } else {
                        Err(io::Error::new(io::ErrorKind::NotFound, "no table"))
                    }
                }
                ("ip", ["-4", "rule", "show"]) => {
                    let mut out = String::new();
                    if let Some(f) = self.foreign_rule4.lock().unwrap().as_ref() {
                        out.push_str(f);
                        out.push('\n');
                    }
                    if *self.rule4.lock().unwrap() {
                        out.push_str("70: from all fwmark 0x80000 lookup 17841\n");
                    }
                    Ok(out)
                }
                ("ip", ["-6", "rule", "show"]) => Ok(if *self.rule6.lock().unwrap() {
                    "70: from all fwmark 0x80000 lookup 17841".into()
                } else {
                    String::new()
                }),
                ("ip", ["-4", "route", "show", "table", "17841"]) => {
                    let mut out = String::new();
                    if let Some(f) = self.foreign_route4.lock().unwrap().as_ref() {
                        out.push_str(f);
                        out.push('\n');
                    }
                    if *self.route4.lock().unwrap() {
                        out.push_str("local default dev lo table 17841 proto 242 scope host\n");
                    }
                    Ok(out)
                }
                ("ip", ["-6", "route", "show", "table", "17841"]) => {
                    Ok(if *self.route6.lock().unwrap() {
                        "local default dev lo table 17841 proto 242 metric 1024 pref medium".into()
                    } else {
                        String::new()
                    })
                }
                ("ip", ["-4", "rule", "add", ..]) => {
                    *self.rule4.lock().unwrap() = true;
                    Ok(String::new())
                }
                ("ip", ["-6", "rule", "add", ..]) => {
                    *self.rule6.lock().unwrap() = true;
                    Ok(String::new())
                }
                ("ip", ["-4", "route", "add", ..]) => {
                    *self.route4.lock().unwrap() = true;
                    Ok(String::new())
                }
                ("ip", ["-6", "route", "add", ..]) => {
                    *self.route6.lock().unwrap() = true;
                    Ok(String::new())
                }
                _ => Err(io::Error::new(io::ErrorKind::Unsupported, "unexpected")),
            }
        }
    }

    fn proxy_doc() -> Value {
        json!({
            "routing": {"mode": "zones"},
            "servers": [{
                "id": "s",
                "config": {
                    "endpoint": "",
                    "peers": [],
                    "routing": {
                        "mode": "zones",
                        "zones": [
                            {"name": "px", "enabled": true, "route": "proxy", "ips": ["198.51.100.0/24"]},
                            {"name": "dir", "enabled": true, "route": "direct", "ips": ["192.0.2.0/24"]}
                        ]
                    }
                }
            }]
        })
    }

    fn setup(doc: &Value) -> (tempfile::TempDir, Store) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        fs::write(store.root().join("awg.json"), doc.to_string()).unwrap();
        (tmp, store)
    }

    #[test]
    fn routing_objects_apply_and_are_idempotent() {
        let (tmp, store) = setup(&proxy_doc());
        let root = tmp.path();
        let fake = Fake::ok();
        *fake.rule6.lock().unwrap() = false;
        *fake.route6.lock().unwrap() = false;
        let host = Host::new(root, &store, &fake);
        let found = detect_routing(&host).unwrap();
        assert!(found.found, "{found:?}");
        let dry = heal_routing(&host, false).unwrap();
        assert_eq!(dry.action, "would_heal");
        assert!(fake
            .calls()
            .iter()
            .all(|(_, a)| !a.iter().any(|x| x == "add")));
        let healed = heal_routing(&host, true).unwrap();
        assert_eq!(healed.action, "healed");
        assert!(healed.changed);
        let calls = fake.calls();
        assert!(calls
            .iter()
            .any(|(_, a)| { a.join(" ") == "-6 rule add pref 70 fwmark 0x80000 lookup 17841" }));
        assert!(calls.iter().any(|(_, a)| a
            .join(" ")
            .starts_with("-6 route add local default dev lo table 17841 proto 242")));
        assert!(!detect_routing(&host).unwrap().found);
        assert_eq!(heal_routing(&host, true).unwrap().action, "noop");
    }

    #[test]
    fn routing_heal_never_touches_foreign_rules_or_routes() {
        let (tmp, store) = setup(&proxy_doc());
        let root = tmp.path();
        let fake = Fake::ok();
        *fake.rule4.lock().unwrap() = false;
        *fake.route4.lock().unwrap() = false;
        *fake.rule6.lock().unwrap() = false;
        *fake.foreign_rule4.lock().unwrap() =
            Some("70: from all fwmark 0x1234/0xffff lookup 9999".into());
        *fake.foreign_route4.lock().unwrap() = Some("10.0.0.0/8 dev eth0".into());
        let host = Host::new(root, &store, &fake);
        let found = detect_routing(&host).unwrap();
        assert!(found.found);
        let details = found.details.as_ref().unwrap();
        assert!(details["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "rule4"));
        assert!(details["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "route4"));
        let healed = heal_routing(&host, true).unwrap();
        assert_eq!(healed.action, "healed");
        let calls = fake.calls();
        // Чужие rule4/route4 не добавляются/не удаляются; rule6 добавлен.
        assert!(calls
            .iter()
            .any(|(_, a)| a.join(" ").starts_with("-6 rule add ")));
        assert!(!calls
            .iter()
            .any(|(_, a)| a.join(" ").starts_with("-4 rule add ")));
        assert!(!calls
            .iter()
            .any(|(_, a)| a.join(" ").starts_with("-4 route add ")));
        assert!(!calls
            .iter()
            .any(|(_, a)| a.iter().any(|x| x == "del" || x == "flush")));
        assert!(
            *fake.foreign_rule4.lock().unwrap()
                == Some("70: from all fwmark 0x1234/0xffff lookup 9999".into())
        );
    }

    #[test]
    fn missing_nft_is_reported_and_heal_manual() {
        let (tmp, store) = setup(&proxy_doc());
        let fake = Fake::ok();
        *fake.nft.lock().unwrap() = false;
        let host = Host::new(tmp.path(), &store, &fake);
        let found = detect_routing(&host).unwrap();
        assert!(found.found);
        let healed = heal_routing(&host, true).unwrap();
        assert_eq!(healed.action, "manual");
        assert!(!healed.changed);
        assert!(
            healed.summary.contains("nft n2s_proxy"),
            "{}",
            healed.summary
        );
    }

    #[test]
    fn old_mask_rule_is_not_ours() {
        assert!(rule_is_ours("70: from all fwmark 0x80000 lookup 17841"));
        assert!(rule_is_ours(
            "70: from all fwmark 0x80000/0xffffffff lookup 17841"
        ));
        assert!(!rule_is_ours(
            "70: from all fwmark 0x80000/0xff000000 lookup 17841"
        ));
        assert!(!rule_is_ours("70: from all fwmark 0x80001 lookup 17841"));
    }

    #[test]
    fn nft_tproxy_only_in_output_is_not_ours() {
        let (tmp, store) = setup(&proxy_doc());
        let fake = Fake::ok();
        *fake.nft_text.lock().unwrap() = Some(
            "table inet n2s_proxy {\n chain prerouting { ip daddr 1.2.3.4 meta l4proto tcp }\n chain output { meta l4proto tcp tproxy ip to :7893 }\n}".into(),
        );
        let host = Host::new(tmp.path(), &store, &fake);
        assert!(detect_routing(&host).unwrap().found);
        // tproxy только в output (prerouting без tproxy) — не наш nft.
        let out = "table inet n2s_proxy {\n chain prerouting { ip daddr 1.2.3.4 meta l4proto tcp }\n chain output { meta l4proto tcp tproxy ip to :7893 }\n}";
        assert!(!nft_prerouting_has_tproxy(out));
        assert!(nft_prerouting_has_tproxy(
            "table inet n2s_proxy {\n chain prerouting { meta l4proto tcp tproxy ip to :7893 }\n chain output { }\n}"
        ));
    }

    #[test]
    fn routing_detect_survives_missing_nft_ip() {
        let (tmp, store) = setup(&proxy_doc());
        let mut fake = Fake::ok();
        fake.fail_all = true;
        let host = Host::new(tmp.path(), &store, &fake);
        let found = detect_routing(&host).unwrap();
        assert!(found.found);
        let details = found.details.as_ref().unwrap();
        assert!(!details["errors"].as_array().unwrap().is_empty());
    }

    #[test]
    fn module_process_port_detection() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = Store::open(root.join("data")).unwrap();
        let fake = Fake::ok();
        let host = Host::new(root, &store, &fake);
        assert!(detect_module(&host).unwrap().found);
        assert!(detect_process(&host).unwrap().found);
        assert!(detect_port(&host).unwrap().found);

        fs::create_dir_all(root.join("opt/bin")).unwrap();
        fs::write(root.join("opt/bin/n2s-proxy"), b"x").unwrap();
        assert!(!detect_module(&host).unwrap().found);
        fs::write(
            store.root().join("modules.json"),
            json!({"modules": {"proxy": false}}).to_string(),
        )
        .unwrap();
        assert!(detect_module(&host).unwrap().found);

        fs::create_dir_all(root.join("proc/4242")).unwrap();
        fs::write(root.join("proc/4242/cmdline"), "n2s-proxy\0run\0").unwrap();
        assert!(!detect_process(&host).unwrap().found);

        let mut tcp = String::from("sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n");
        for port in [7890u16, 7891, 7893] {
            tcp.push_str(&format!(
                "0: 0100007F:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1000 1\n"
            ));
        }
        fs::create_dir_all(root.join("proc/net")).unwrap();
        fs::write(root.join("proc/net/tcp"), &tcp).unwrap();
        assert!(!detect_port(&host).unwrap().found);
        fs::write(
            root.join("proc/net/tcp"),
            tcp.lines().take(3).collect::<Vec<_>>().join("\n"),
        )
        .unwrap();
        let missing = detect_port(&host).unwrap();
        assert!(missing.found);
        assert_eq!(
            missing.details.unwrap()["missing"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn registry_contains_new_proxy_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(tmp.path().join("d")).unwrap();
        let report = detect(tmp.path(), &store, &Fake::ok()).unwrap();
        assert!(report
            .checks
            .iter()
            .any(|c| c.id == "proxy.routing.objects"));
        assert!(report
            .checks
            .iter()
            .any(|c| c.id == "proxy.module.installed"));
        assert!(report
            .checks
            .iter()
            .any(|c| c.id == "proxy.process.running"));
        assert!(report.checks.iter().any(|c| c.id == "proxy.port.listening"));
    }
}
