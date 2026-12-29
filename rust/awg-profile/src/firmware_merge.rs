//! Транзакция `ndmc` для экспорта профиля в прошивку (change 3.4.2).
//!
//! Выполняет шаги `ndmc -c <cmd>` последовательно, снимает дифф
//! `show running-config` до/после и откатывает уже применённые шаги в
//! обратном порядке при первой же ошибке.

use crate::{
    address_pool::Pool,
    firmware_config::{self, AmneziaObfuscation, WireguardConfig},
};
use nfqws2_router_command::Runner;
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
    time::Instant,
};

/// Один шаг транзакции: команда и её откат (выполняется в обратном порядке).
#[derive(Debug, Clone)]
pub struct Step {
    pub forward: String,
    pub rollback: String,
}

/// Результат успешной транзакции.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub applied: Vec<String>,
    pub diff: String,
}

/// Выполнить шаги транзакции `ndmc`.
///
/// При ошибке на шаге `k` откатываются уже применённые шаги `0..k` в
/// обратном порядке (их `rollback`-команды) и возвращается ошибка шага `k`.
pub fn transact(run: &dyn Runner, steps: &[Step], deadline: Instant) -> io::Result<Transaction> {
    let before = running_config(run, deadline)?;
    let mut applied: Vec<String> = Vec::with_capacity(steps.len());
    let mut rollbacks: Vec<String> = Vec::with_capacity(steps.len());
    for step in steps {
        match run.run("ndmc", &["-c", &step.forward], deadline) {
            Ok(_) => {
                applied.push(step.forward.clone());
                rollbacks.push(step.rollback.clone());
            }
            Err(error) => {
                for rolled in rollbacks.iter().rev().filter(|r| !r.is_empty()) {
                    let _ = run.run("ndmc", &["-c", rolled], deadline);
                }
                return Err(error);
            }
        }
    }
    let after = running_config(run, deadline)?;
    Ok(Transaction {
        applied,
        diff: diff_text(&before, &after),
    })
}

fn running_config(run: &dyn Runner, deadline: Instant) -> io::Result<String> {
    run.run("ndmc", &["-c", "show running-config"], deadline)
}

/// Построчный дифф: строки, которые есть в `after`, но нет в `before`,
/// в порядке `after` (добавленные). Порядок `before` не важен для диффа
/// конфига — достаточно множества текущих строк.
fn diff_text(before: &str, after: &str) -> String {
    let before: HashSet<&str> = before.lines().collect();
    let mut added: Vec<String> = Vec::new();
    for line in after.lines() {
        if !before.contains(line) {
            added.push(format!("+ {line}"));
        }
    }
    added.join("\n")
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn asc_empty(asc: &AmneziaObfuscation) -> bool {
    asc.jc.is_none()
        && asc.jmin.is_none()
        && asc.jmax.is_none()
        && [&asc.s1, &asc.s2, &asc.s3, &asc.s4]
            .iter()
            .all(|v| v.is_none())
        && [&asc.h1, &asc.h2, &asc.h3, &asc.h4]
            .iter()
            .all(|v| v.is_none())
        && [&asc.i1, &asc.i2, &asc.i3, &asc.i4, &asc.i5]
            .iter()
            .all(|v| v.is_none())
}

fn obf_json(base: &Value, asc: &AmneziaObfuscation) -> Value {
    let mut obf = base.clone();
    if let Some(v) = asc.jc {
        obf["jc"] = json!(v);
    }
    if let Some(v) = asc.jmin {
        obf["jmin"] = json!(v);
    }
    if let Some(v) = asc.jmax {
        obf["jmax"] = json!(v);
    }
    for (key, value) in [
        ("s1", &asc.s1),
        ("s2", &asc.s2),
        ("s3", &asc.s3),
        ("s4", &asc.s4),
    ] {
        if let Some(text) = value {
            obf[key] = text
                .parse::<u16>()
                .map(|n| json!(n))
                .unwrap_or_else(|_| json!(text));
        }
    }
    for (key, value) in [
        ("h1", &asc.h1),
        ("h2", &asc.h2),
        ("h3", &asc.h3),
        ("h4", &asc.h4),
        ("i1", &asc.i1),
        ("i2", &asc.i2),
        ("i3", &asc.i3),
        ("i4", &asc.i4),
        ("i5", &asc.i5),
    ] {
        if let Some(text) = value {
            obf[key] = json!(text);
        }
    }
    obf
}

/// Собрать профиль панели из блока `interface WireguardN` прошивки (design §2.2).
/// `iface` — имя туннеля `nwgN`, соответствующее `WireguardN`.
pub fn profile_from_config(cfg: &WireguardConfig, iface: &str, now: u64) -> io::Result<Value> {
    let num = iface
        .strip_prefix("nwg")
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| invalid(format!("ожидается имя nwgN, получено: {iface}")))?;
    if cfg.iface != format!("Wireguard{num}") {
        return Err(invalid(format!(
            "интерфейс {iface} не соответствует блоку {}",
            cfg.iface
        )));
    }
    let peer = cfg
        .peers
        .first()
        .ok_or_else(|| invalid(format!("в {} нет пира", cfg.iface)))?;
    let endpoint = peer
        .endpoint
        .ok_or_else(|| invalid(format!("в {} нет endpoint пира", cfg.iface)))?;
    let private_key = cfg
        .private_key
        .as_deref()
        .filter(|k| !k.is_empty())
        .ok_or_else(|| invalid(format!("в {} нет приватного ключа", cfg.iface)))?;

    let base = crate::conf::base();
    let empty = asc_empty(&cfg.asc);
    let mut profile = base.clone();
    let address = cfg
        .address
        .map(|ip| {
            let ip = match ip {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(_) => return String::new(),
            };
            let [a, b, c, _] = ip.octets();
            profile["subnet"] = json!(format!("{a}.{b}.{c}.0/24"));
            format!("{ip}/24")
        })
        .unwrap_or_default();
    profile["enabled"] = json!(cfg.enabled);
    profile["protocol"] = json!(if empty { "wireguard" } else { "awg" });
    profile["protocol_version"] = json!(if empty {
        ""
    } else if [
        &cfg.asc.i1,
        &cfg.asc.i2,
        &cfg.asc.i3,
        &cfg.asc.i4,
        &cfg.asc.i5,
    ]
    .iter()
    .any(|v| v.is_some())
    {
        "1.5"
    } else {
        "1.0"
    });
    profile["traffic_obfuscation"] = json!(!empty);
    profile["install"] = json!("imported");
    profile["private_key"] = json!(private_key);
    profile["public_key"] = json!(peer.public_key);
    profile["listen_port"] = json!(cfg.listen_port.unwrap_or(51820));
    profile["mtu"] = json!(cfg.mtu.unwrap_or(1420));
    profile["endpoint"] = json!(endpoint.to_string());
    profile["obf"] = obf_json(&base["obf"], &cfg.asc);
    profile["iface_source"] = json!("firmware");
    profile["interface"] = json!(iface);
    profile["client_iface"] = json!(iface);
    profile["peers"] = json!([{
        "id": "router",
        "name": "Router (imported)",
        "private_key": private_key,
        "public_key": peer.public_key,
        "psk": peer.preshared_key.clone().unwrap_or_default(),
        "address": address,
        "allowed_ips": peer.allowed_ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
        "keepalive": peer.persistent_keepalive_interval.unwrap_or(25),
        "is_router": true,
        "has_private": true,
        "created_at": now,
    }]);
    profile["client"]["peer_id"] = json!("router");
    crate::firmware::set_firmware_link(&mut profile, iface, &peer.public_key, now);
    Ok(profile)
}

fn asc_tokens(obf: &Value) -> Option<String> {
    let mut tokens = Vec::new();
    for key in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"] {
        if let Some(n) = obf[key].as_u64() {
            tokens.push(format!("{key}={n}"));
        } else if let Some(s) = obf[key].as_str().filter(|s| !s.is_empty()) {
            tokens.push(format!("{key}={s}"));
        }
    }
    for key in ["h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"] {
        if let Some(s) = obf[key].as_str().filter(|s| !s.is_empty()) {
            tokens.push(format!("{key}={s}"));
        }
    }
    (!tokens.is_empty()).then(|| tokens.join(" "))
}

fn expected_asc(obf: &Value) -> AmneziaObfuscation {
    let num = |key: &str| obf[key].as_u64().and_then(|v| u8::try_from(v).ok());
    let width = |key: &str| obf[key].as_u64().and_then(|v| u16::try_from(v).ok());
    let text = |key: &str| {
        obf[key]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    AmneziaObfuscation {
        jc: num("jc"),
        jmin: width("jmin"),
        jmax: width("jmax"),
        s1: obf["s1"]
            .as_u64()
            .map(|n| n.to_string())
            .or_else(|| text("s1")),
        s2: obf["s2"]
            .as_u64()
            .map(|n| n.to_string())
            .or_else(|| text("s2")),
        s3: obf["s3"]
            .as_u64()
            .map(|n| n.to_string())
            .or_else(|| text("s3")),
        s4: obf["s4"]
            .as_u64()
            .map(|n| n.to_string())
            .or_else(|| text("s4")),
        h1: text("h1"),
        h2: text("h2"),
        h3: text("h3"),
        h4: text("h4"),
        i1: text("i1"),
        i2: text("i2"),
        i3: text("i3"),
        i4: text("i4"),
        i5: text("i5"),
    }
}

fn asc_supported(expected: &AmneziaObfuscation, actual: &AmneziaObfuscation) -> bool {
    let pair = |a: Option<u8>, b: Option<u8>| a.is_none() || a == b;
    let pair16 = |a: Option<u16>, b: Option<u16>| a.is_none() || a == b;
    let pair_s = |a: &Option<String>, b: &Option<String>| a.is_none() || a == b;
    pair(expected.jc, actual.jc)
        && pair16(expected.jmin, actual.jmin)
        && pair16(expected.jmax, actual.jmax)
        && pair_s(&expected.s1, &actual.s1)
        && pair_s(&expected.s2, &actual.s2)
        && pair_s(&expected.s3, &actual.s3)
        && pair_s(&expected.s4, &actual.s4)
        && pair_s(&expected.h1, &actual.h1)
        && pair_s(&expected.h2, &actual.h2)
        && pair_s(&expected.h3, &actual.h3)
        && pair_s(&expected.h4, &actual.h4)
        && pair_s(&expected.i1, &actual.i1)
        && pair_s(&expected.i2, &actual.i2)
        && pair_s(&expected.i3, &actual.i3)
        && pair_s(&expected.i4, &actual.i4)
        && pair_s(&expected.i5, &actual.i5)
}

fn export_steps(cfg: &Value, slot: u8, address: &str) -> io::Result<Vec<Step>> {
    let peer = &cfg["peers"][0];
    let prefix = format!("interface Wireguard{slot}");
    let rollback = format!("no interface Wireguard{slot}");
    let mut steps = vec![Step {
        forward: format!("{prefix} create"),
        rollback,
    }];
    let private = peer["private_key"]
        .as_str()
        .filter(|v| !v.is_empty())
        .or_else(|| cfg["private_key"].as_str().filter(|v| !v.is_empty()))
        .ok_or_else(|| invalid("в профиле нет приватного ключа"))?;
    steps.push(Step {
        forward: format!("{prefix} wireguard private-key {private}"),
        rollback: String::new(),
    });
    if let Some(port) = cfg["listen_port"].as_u64() {
        steps.push(Step {
            forward: format!("{prefix} wireguard listen-port {port}"),
            rollback: String::new(),
        });
    }
    if let Some(mtu) = cfg["mtu"].as_u64() {
        steps.push(Step {
            forward: format!("{prefix} wireguard mtu {mtu}"),
            rollback: String::new(),
        });
    }
    if let Some(asc) = asc_tokens(&cfg["obf"]) {
        steps.push(Step {
            forward: format!("{prefix} wireguard asc {asc}"),
            rollback: String::new(),
        });
    }
    if !address.is_empty() {
        steps.push(Step {
            forward: format!("{prefix} ip address {address}"),
            rollback: String::new(),
        });
    }
    let public_key = peer["public_key"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| invalid("в профиле нет публичного ключа пира"))?;
    steps.push(Step {
        forward: format!("{prefix} wireguard peer {public_key}"),
        rollback: String::new(),
    });
    if let Some(endpoint) = peer["endpoint"]
        .as_str()
        .filter(|v| !v.is_empty())
        .or_else(|| cfg["endpoint"].as_str().filter(|v| !v.is_empty()))
    {
        steps.push(Step {
            forward: format!("{prefix} wireguard peer {public_key} endpoint {endpoint}"),
            rollback: String::new(),
        });
    }
    if let Some(psk) = peer["psk"].as_str().filter(|v| !v.is_empty()) {
        steps.push(Step {
            forward: format!("{prefix} wireguard peer {public_key} preshared-key {psk}"),
            rollback: String::new(),
        });
    }
    if let Some(allowed) = peer["allowed_ips"].as_str().filter(|v| !v.is_empty()) {
        steps.push(Step {
            forward: format!("{prefix} wireguard peer {public_key} allowed-ips {allowed}"),
            rollback: String::new(),
        });
    }
    if let Some(keepalive) = peer["keepalive"].as_u64().filter(|v| *v > 0) {
        steps.push(Step {
            forward: format!(
                "{prefix} wireguard peer {public_key} persistent-keepalive-interval {keepalive}"
            ),
            rollback: String::new(),
        });
    }
    Ok(steps)
}

fn parse_cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (ip, prefix) = text.trim().split_once('/')?;
    let ip = ip.parse::<IpAddr>().ok()?;
    let prefix = prefix.parse::<u8>().ok()?;
    Some((ip, prefix))
}

fn redact_diff(diff: &str) -> String {
    diff.lines()
        .map(|line| {
            let secret = ["private-key", "preshared-key"]
                .iter()
                .any(|key| line.contains(key));
            if secret {
                "+ <ключ скрыт>".to_owned()
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

struct PeerPool {
    pool: Pool,
    own: Option<(IpAddr, u8)>,
    text: String,
}

fn peer_pool(cfg: &Value) -> io::Result<PeerPool> {
    let address = cfg["peers"][0]["address"].as_str().unwrap_or("").to_owned();
    let own = parse_cidr(&address);
    let subnet = cfg["subnet"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(Pool::parse)
        .transpose()?;
    let pool = match (subnet, own) {
        (Some(pool), _) => pool,
        (None, Some((IpAddr::V4(ip), prefix))) => Pool::parse(&format!("{ip}/{prefix}"))?,
        _ => Pool::parse("10.13.13.0/24")?,
    };
    Ok(PeerPool {
        pool,
        own,
        text: address,
    })
}

/// Экспорт профиля в прошивку (design §2.3, §2.4): конфликты → ошибка,
/// свободный слот → транзакция `ndmc` → проверка capability (обфускация
/// прочитана назад), иначе откат созданного слота. При успехе профиль в
/// документе привязывается к `nwgN` (`client_iface`, `firmware_link`).
pub fn export_to_firmware(
    run: &dyn Runner,
    doc: &mut Value,
    server_id: &str,
    now: u64,
    deadline: Instant,
) -> io::Result<Value> {
    let rows = doc["servers"]
        .as_array()
        .ok_or_else(|| invalid("в документе нет профилей"))?;
    let index = rows
        .iter()
        .position(|row| row["id"].as_str() == Some(server_id))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "подключение не найдено"))?;
    let cfg = rows[index]["config"].clone();
    let key = cfg["public_key"].as_str().unwrap_or("");
    if key.is_empty() {
        return Err(invalid("в профиле нет публичного ключа"));
    }
    let endpoint = cfg["endpoint"]
        .as_str()
        .and_then(|v| v.parse::<SocketAddr>().ok())
        .ok_or_else(|| invalid("в профиле нет корректного endpoint"))?;
    let running = running_config(run, deadline)?;
    let configs = firmware_config::parse_running_config(&running)
        .map_err(|e| invalid(format!("running-config: {e}")))?;
    for existing in &configs {
        let has_key = existing.peers.iter().any(|p| p.public_key == key);
        if has_key {
            return Err(invalid(format!(
                "linked: профиль уже есть на прошивке ({})",
                existing.iface
            )));
        }
        if existing
            .peers
            .iter()
            .any(|p| p.endpoint.is_some_and(|e| e.ip() == endpoint.ip()))
        {
            return Err(invalid(format!(
                "endpoint_conflict: {} уже использует {}",
                existing.iface,
                endpoint.ip()
            )));
        }
    }
    let PeerPool {
        pool,
        own,
        text: address_text,
    } = peer_pool(&cfg)?;
    let own_v4 = match own {
        Some((IpAddr::V4(v4), _)) => Some(v4),
        Some((IpAddr::V6(_), _)) => return Err(invalid("поддерживаются только IPv4-адреса")),
        None => None,
    };
    if let Some(ip) = own_v4 {
        if let Some(conflict) = configs.iter().find(|wg| wg.address == Some(IpAddr::V4(ip))) {
            return Err(invalid(format!(
                "address_conflict: адрес {ip} уже занят {}",
                conflict.iface
            )));
        }
    }
    let mut occupied = pool.occupied(run, doc, &running)?;
    if let Some(ip) = own_v4 {
        occupied.remove(&ip);
    }
    let address = match own_v4 {
        Some(ip) if !occupied.contains(&ip) && pool.contains(ip) => address_text,
        _ => {
            let ip = pool
                .first_free(run, doc, &running)?
                .ok_or_else(|| invalid("в подсети нет свободного адреса"))?;
            format!("{ip}/24")
        }
    };
    let slot = firmware_config::free_slot(&running)
        .map_err(|e| invalid(format!("running-config: {e}")))?
        .ok_or_else(|| invalid("нет свободного слота WireguardN"))?;
    let steps = export_steps(&cfg, slot, &address)?;
    let tx = transact(run, &steps, deadline)?;
    let after = running_config(run, deadline)?;
    let expected = expected_asc(&cfg["obf"]);
    let verified = firmware_config::parse_running_config(&after)
        .ok()
        .and_then(|configs| {
            configs
                .into_iter()
                .find(|c| c.iface == format!("Wireguard{slot}"))
        })
        .is_some_and(|block| {
            block.peers.iter().any(|p| p.public_key == key) && asc_supported(&expected, &block.asc)
        });
    if !verified {
        let rollback = format!("no interface Wireguard{slot}");
        let _ = run.run("ndmc", &["-c", &rollback], deadline);
        return Err(invalid("прошивка не поддерживает профиль AWG"));
    }
    let iface = format!("nwg{slot}");
    let row = &mut doc["servers"][index]["config"];
    row["client_iface"] = json!(iface);
    row["iface_source"] = json!("firmware");
    row["peers"][0]["address"] = json!(address);
    crate::firmware::set_firmware_link(row, &iface, key, now);
    Ok(json!({
        "iface": iface,
        "slot": slot,
        "address": address,
        "applied": tx.applied.len(),
        "diff": redact_diff(&tx.diff),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;

    #[derive(Clone, Debug)]
    struct Call {
        args: Vec<String>,
    }

    type MockResponse = (String, Vec<String>, Result<String, ()>);

    struct MockRunner {
        responses: Mutex<Vec<MockResponse>>,
        calls: Mutex<Vec<Call>>,
    }

    impl MockRunner {
        fn new() -> Self {
            Self {
                responses: Mutex::new(Vec::new()),
                calls: Mutex::new(Vec::new()),
            }
        }
        fn push(&self, program: &str, args: &[&str], response: Result<&str, ()>) {
            self.responses.lock().unwrap().push((
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect(),
                response.map(str::to_owned),
            ));
        }
    }

    impl Runner for MockRunner {
        fn run(&self, program: &str, args: &[&str], _: Instant) -> io::Result<String> {
            self.calls.lock().unwrap().push(Call {
                args: args.iter().map(|a| (*a).to_owned()).collect(),
            });
            let key = (
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>(),
            );
            let mut responses = self.responses.lock().unwrap();
            if let Some(pos) = responses.iter().position(|(p, a, _)| {
                p.as_str() == key.0.as_str() && a.as_slice() == key.1.as_slice()
            }) {
                let (_, _, response) = responses.remove(pos);
                match response {
                    Ok(output) => Ok(output),
                    Err(()) => Err(io::Error::other("ndmc rejected")),
                }
            } else {
                Ok(String::new())
            }
        }
    }

    impl MockRunner {
        fn calls(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }
    }

    const BEFORE: &str = "interface GigabitEthernet0\n    description WAN\n!\n";
    const AFTER: &str = "interface GigabitEthernet0\n    description WAN\n\
        interface Wireguard0\n    wireguard private-key KEY\n!\n";

    #[test]
    fn transact_applies_all_steps_and_returns_diff() {
        let run = MockRunner::new();
        run.push("ndmc", &["-c", "show running-config"], Ok(BEFORE));
        run.push("ndmc", &["-c", "interface Wireguard0 create"], Ok(""));
        run.push("ndmc", &["-c", "interface Wireguard0 peer KEY"], Ok(""));
        run.push("ndmc", &["-c", "show running-config"], Ok(AFTER));

        let steps = [
            Step {
                forward: "interface Wireguard0 create".into(),
                rollback: "no interface Wireguard0".into(),
            },
            Step {
                forward: "interface Wireguard0 peer KEY".into(),
                rollback: "no interface Wireguard0 peer KEY".into(),
            },
        ];
        let tx = transact(&run, &steps, Instant::now() + Duration::from_secs(5)).unwrap();
        assert_eq!(
            tx.applied,
            vec![
                "interface Wireguard0 create".to_owned(),
                "interface Wireguard0 peer KEY".to_owned()
            ]
        );
        assert!(tx.diff.contains("+ interface Wireguard0"));
        assert!(tx.diff.contains("+     wireguard private-key KEY"));

        let calls = run.calls();
        assert_eq!(calls[0].args, ["-c", "show running-config"]);
        assert_eq!(calls[1].args, ["-c", "interface Wireguard0 create"]);
        assert_eq!(calls[2].args, ["-c", "interface Wireguard0 peer KEY"]);
        assert_eq!(calls[3].args, ["-c", "show running-config"]);
    }

    #[test]
    fn transact_rolls_back_applied_steps_on_error() {
        let run = MockRunner::new();
        run.push("ndmc", &["-c", "show running-config"], Ok(BEFORE));
        run.push("ndmc", &["-c", "interface Wireguard0 create"], Ok(""));
        run.push("ndmc", &["-c", "interface Wireguard0 peer KEY"], Err(()));
        run.push("ndmc", &["-c", "no interface Wireguard0"], Ok(""));
        run.push("ndmc", &["-c", "show running-config"], Ok(BEFORE));

        let steps = [
            Step {
                forward: "interface Wireguard0 create".into(),
                rollback: "no interface Wireguard0".into(),
            },
            Step {
                forward: "interface Wireguard0 peer KEY".into(),
                rollback: "no interface Wireguard0 peer KEY".into(),
            },
        ];
        let err = transact(&run, &steps, Instant::now() + Duration::from_secs(5)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);

        let calls = run.calls();
        // apply create, apply peer (fails), rollback create — в любом порядке вызовов
        assert!(calls
            .iter()
            .any(|c| c.args == ["-c", "interface Wireguard0 create"]));
        assert!(calls
            .iter()
            .any(|c| c.args == ["-c", "interface Wireguard0 peer KEY"]));
        assert!(calls
            .iter()
            .any(|c| c.args == ["-c", "no interface Wireguard0"]));
        // rollback 2 (peer) не должен вызываться, так как шаг 2 не применялся
        assert!(!calls
            .iter()
            .any(|c| c.args == ["-c", "no interface Wireguard0 peer KEY"]));
    }

    #[test]
    fn diff_excludes_unchanged_lines() {
        let before = "interface Wireguard0\n    wireguard private-key KEY\n!\n";
        let after = before;
        let diff = diff_text(before, after);
        assert!(diff.is_empty());
    }

    const PRIV: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    const PUB: &str = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=";

    #[test]
    fn firmware_import_profile_from_running_config_keeps_firmware_fields() {
        let text = format!(
            "interface Wireguard6\n\
             \x20   ip address 10.77.16.137/24\n\
             \x20   wireguard private-key {PRIV}\n\
             \x20   wireguard listen-port 51820\n\
             \x20   wireguard mtu 1380\n\
             \x20   wireguard peer {PUB}\n\
             \x20       endpoint 203.0.113.1:443\n\
             \x20       allowed-ips 0.0.0.0/0\n\
             \x20       persistent-keepalive-interval 25\n\
             \x20   wireguard asc jc=4 jmin=8 jmax=80 s1=0 h1=1 i1=<t>\n\
             \x20   description Office\n\
             \x20   no down\n\
             !\n"
        );
        let configs = firmware_config::parse_running_config(&text).unwrap();
        let profile = profile_from_config(&configs[0], "nwg6", 1000).unwrap();
        assert_eq!(profile["iface_source"], "firmware");
        assert_eq!(profile["client_iface"], "nwg6");
        assert_eq!(profile["enabled"], true);
        assert_eq!(profile["private_key"], PRIV);
        assert_eq!(profile["public_key"], PUB);
        assert_eq!(profile["endpoint"], "203.0.113.1:443");
        assert_eq!(profile["mtu"], 1380);
        assert_eq!(profile["peers"][0]["address"], "10.77.16.137/24");
        assert_eq!(profile["peers"][0]["public_key"], PUB);
        assert_eq!(profile["peers"][0]["keepalive"], 25);
        assert_eq!(profile["obf"]["jc"], 4);
        assert_eq!(profile["obf"]["h1"], "1");
        assert_eq!(profile["obf"]["i1"], "<t>");
        assert_eq!(profile["protocol_version"], "1.5");
        assert_eq!(profile["firmware_link"]["iface"], "nwg6");
        assert_eq!(profile["firmware_link"]["peer_pubkey"], PUB);
        assert_eq!(profile["firmware_link"]["linked_at"], 1000);
    }

    #[test]
    fn firmware_export_transacts_and_links_profile() {
        let before = "interface GigabitEthernet0\n    description WAN\n!\n";
        let after = format!(
            "interface Wireguard0\n\
             \x20   wireguard private-key {PRIV}\n\
             \x20   wireguard peer {PUB}\n\
             !\n"
        );
        let profile = serde_json::json!({
            "public_key": PUB,
            "private_key": PRIV,
            "endpoint": "203.0.113.1:443",
            "listen_port": 51820,
            "mtu": 1420,
            "subnet": "10.13.13.0/24",
            "obf": {},
            "peers": [{
                "public_key": PUB,
                "private_key": PRIV,
                "endpoint": "203.0.113.1:443",
                "address": "10.13.13.1/24",
                "allowed_ips": "",
                "keepalive": 25,
                "psk": ""
            }]
        });
        let mut doc = serde_json::json!({
            "servers": [{"id": "s1", "name": "Test", "config": profile.clone()}]
        });
        let run = MockRunner::new();
        for _ in 0..2 {
            run.push("ndmc", &["-c", "show running-config"], Ok(before));
        }
        run.push("ip", &["-o", "addr", "show"], Ok(""));
        let steps = export_steps(&profile, 0, "10.13.13.1/24").unwrap();
        for step in &steps {
            run.push("ndmc", &["-c", &step.forward], Ok(""));
        }
        for _ in 0..2 {
            run.push("ndmc", &["-c", "show running-config"], Ok(&after));
        }
        let report = export_to_firmware(
            &run,
            &mut doc,
            "s1",
            2000,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(report["iface"], "nwg0");
        assert_eq!(report["address"], "10.13.13.1/24");
        assert!(!report.to_string().contains(PRIV));
        assert!(!report["diff"].as_str().unwrap().contains(PRIV));
        let cfg = &doc["servers"][0]["config"];
        assert_eq!(cfg["client_iface"], "nwg0");
        assert_eq!(cfg["iface_source"], "firmware");
        assert_eq!(cfg["firmware_link"]["iface"], "nwg0");
        assert_eq!(cfg["firmware_link"]["peer_pubkey"], PUB);
        assert!(run
            .calls()
            .iter()
            .any(|c| c.args == ["-c", "interface Wireguard0 create"]));
    }

    #[test]
    fn firmware_import_profile_persists_and_rejects_linked_duplicate() {
        let dir = tempfile::tempdir().unwrap();
        let store = nfqws2_store::Store::open(dir.path()).unwrap();
        let text = format!(
            "interface Wireguard6\n\
             \x20   wireguard private-key {PRIV}\n\
             \x20   wireguard peer {PUB}\n\
             \x20       endpoint 203.0.113.1:443\n\
             \x20       allowed-ips 0.0.0.0/0\n\
             \x20   description Office\n\
             !\n"
        );
        let configs = firmware_config::parse_running_config(&text).unwrap();
        let cfg = profile_from_config(&configs[0], "nwg6", 1000).unwrap();
        crate::import_firmware_profile(&store, cfg.clone(), "Office").unwrap();
        let doc = crate::read(&store).unwrap();
        let imported = doc["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == "Office")
            .unwrap();
        assert_eq!(imported["config"]["client_iface"], "nwg6");
        assert_eq!(imported["config"]["iface_source"], "firmware");
        assert_eq!(imported["config"]["private_key"], PRIV);
        let err = crate::import_firmware_profile(&store, cfg, "Again").unwrap_err();
        assert!(err.to_string().contains("linked"));
    }

    #[test]
    fn firmware_export_rejects_endpoint_conflict_before_ndmc_changes() {
        let before = format!(
            "interface Wireguard0\n\
             \x20   wireguard peer {PUB}\n\
             \x20       endpoint 203.0.113.1:443\n\
             !\n"
        );
        let doc = serde_json::json!({
            "servers": [{
                "id": "s1",
                "name": "Test",
                "config": {
                    "public_key": "OTHER",
                    "endpoint": "203.0.113.1:443",
                    "obf": {},
                    "peers": [{"address": "10.13.13.1/24"}]
                }
            }]
        });
        let mut doc = doc;
        let run = MockRunner::new();
        run.push("ndmc", &["-c", "show running-config"], Ok(&before));
        let err = export_to_firmware(
            &run,
            &mut doc,
            "s1",
            2000,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("endpoint_conflict"));
        assert_eq!(
            doc["servers"][0]["config"]["client_iface"],
            serde_json::Value::Null
        );
    }
}
