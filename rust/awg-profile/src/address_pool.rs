//! Аллокатор пула адресов /24 для AWG-профилей.
//!
//! Свободный адрес — первый хост подсети /24 (.1..=.254), который не занят
//! ни в одном из трёх источников:
//!  - `ip -o addr show` (адреса, присвоенные живым интерфейсам),
//!  - `allowed-ips` пиров из `show running-config` (прошивка, `nwg*`),
//!  - адреса `peers[0].address` всех профилей в `awg.json` (панель).
//!
//! Сетевой и широковещательный адреса никогда не раздаются.
//!
//! Это шаг 3.3.1 change `rust-awg-selfheal`. Переаллокация дубля — 3.3.2
//! (`reallocate_duplicates`), выбор свободного слота при экспорте — 3.4.1.
#![allow(dead_code)]
use nfqws2_router_command::Runner;
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

/// Подсеть /24 в форме `A.B.C.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pool {
    pub network: Ipv4Addr,
}

const PREFIX: u32 = 24;
#[allow(dead_code)]
const MASK: u32 = 0xFFFFFF00;

impl Pool {
    /// Распарсить `A.B.C.0/24`. Маска должна быть ровно /24.
    pub fn parse(subnet: &str) -> io::Result<Self> {
        let (ip, prefix) = subnet
            .split_once('/')
            .ok_or_else(|| io::Error::other(format!("подсеть без префикса: {subnet}")))?;
        let ip: Ipv4Addr = ip
            .parse()
            .map_err(|_| io::Error::other(format!("неверный адрес подсети: {subnet}")))?;
        let prefix: u32 = prefix
            .parse()
            .map_err(|_| io::Error::other(format!("неверная маска подсети: {subnet}")))?;
        if prefix != PREFIX {
            return Err(io::Error::other(format!(
                "требуется подсеть /24, получен /{prefix}"
            )));
        }
        let network = Ipv4Addr::from(u32::from(ip) & MASK);
        Ok(Self { network })
    }

    /// Широковещательный адрес подсети (последний).
    pub fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | !MASK)
    }

    /// Поддерживает ли адрес эту подсеть (исключая сетевой и широковещательный).
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        let n = u32::from(ip);
        let network = u32::from(self.network);
        let broadcast = u32::from(self.broadcast());
        n & MASK == network && n != network && n != broadcast
    }

    /// Первая временная точка размещения хоста (.1).
    pub fn first_host(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | 1)
    }

    /// Последняя временная точка размещения хоста (.254).
    pub fn last_host(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.broadcast()) - 1)
    }

    /// Все занятые адреса подсети из трёх источников.
    pub fn occupied(
        &self,
        run: &dyn Runner,
        doc: &Value,
        running_config: &str,
    ) -> io::Result<HashSet<Ipv4Addr>> {
        let mut occupied = HashSet::new();
        occupied.insert(self.network);
        occupied.insert(self.broadcast());

        // 1) `ip -o addr show` — адреса живых интерфейсов.
        let out = run.run(
            "ip",
            &["-o", "addr", "show"],
            Instant::now() + Duration::from_secs(4),
        )?;
        for line in out.lines() {
            if let Some(ip) = parse_addr_line(line) {
                if self.contains(ip) {
                    occupied.insert(ip);
                }
            }
        }

        // 2) `allowed-ips` пиров из `show running-config` (прошивка, `nwg*`).
        if let Ok(configs) = crate::firmware_config::parse_running_config(running_config) {
            for cfg in configs {
                for peer in &cfg.peers {
                    for ip in &peer.allowed_ips {
                        if let IpAddr::V4(ip) = ip {
                            if self.contains(*ip) {
                                occupied.insert(*ip);
                            }
                        }
                    }
                }
            }
        }

        // 3) адреса `peers[0].address` всех профилей (config + applied_config).
        for row in doc["servers"].as_array().into_iter().flatten() {
            for field in ["config", "applied_config"] {
                let Some(addresses) = row[field]["peers"][0]["address"].as_str() else {
                    continue;
                };
                if addresses.is_empty() {
                    continue;
                }
                for addr in addresses
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let Some(ip_str) = addr.split('/').next() else {
                        continue;
                    };
                    if let Ok(IpAddr::V4(ip)) = ip_str.parse::<IpAddr>() {
                        if self.contains(ip) {
                            occupied.insert(ip);
                        }
                    }
                }
            }
        }

        Ok(occupied)
    }

    /// Первый свободный адрес подсети, незанятый ни в одном источнике.
    /// `None` если подседь исчерпан.
    pub fn first_free(
        &self,
        run: &dyn Runner,
        doc: &Value,
        running_config: &str,
    ) -> io::Result<Option<Ipv4Addr>> {
        let occupied = self.occupied(run, doc, running_config)?;
        let mut ip = self.first_host();
        let last = self.last_host();
        loop {
            if !occupied.contains(&ip) {
                return Ok(Some(ip));
            }
            if ip == last {
                return Ok(None);
            }
            ip = Ipv4Addr::from(u32::from(ip) + 1);
        }
    }
}

/// Переаллокация адреса пира в документе `awg.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reallocation {
    pub id: String,
    pub before: String,
    pub after: String,
}

/// Переаллоцировать дубликаты адресов среди профилей: в каждой группе
/// одинаковый IP сохраняет профиль с наименьшим id, остальные получают первый
/// свободный адрес своей /24 из пула. Меняется только IP в `peers[0].address`
/// (`config` и `applied_config`, префикс сохраняется); ключи и endpoint не
/// трогаются.
pub fn reallocate_duplicates(
    doc: &mut Value,
    run: &dyn Runner,
    running_config: &str,
) -> io::Result<Vec<Reallocation>> {
    let mut addr_to_ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in doc["servers"].as_array().into_iter().flatten() {
        let Some(id) = row["id"].as_str() else {
            continue;
        };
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

    let mut moved = Vec::new();
    let collisions: Vec<(String, Vec<String>)> = addr_to_ids
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .collect();
    for (ip_str, ids) in collisions {
        let Ok(IpAddr::V4(old_ip)) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        let pool = Pool {
            network: Ipv4Addr::from(u32::from(old_ip) & MASK),
        };
        // Первый id сохраняет адрес, остальные переаллоцируются.
        for id in ids.into_iter().skip(1) {
            let Some(new_ip) = pool.first_free(run, doc, running_config)? else {
                return Err(io::Error::other(format!(
                    "подсеть {}/24 исчерпана при переаллокации {id}",
                    pool.network
                )));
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
                let mut rewrite = |entry: &str| -> Option<String> {
                    let (ip, suffix) = match entry.split_once('/') {
                        Some((ip, suffix)) => (ip, format!("/{suffix}")),
                        None => (entry, String::new()),
                    };
                    if ip.trim() != ip_str {
                        return None;
                    }
                    let replaced = format!("{new_ip}{suffix}");
                    if before.is_empty() {
                        before = entry.trim().to_owned();
                        after = replaced.clone();
                    }
                    Some(replaced)
                };
                let mut changed = false;
                let mut rewritten = Vec::new();
                for entry in addresses.split(',') {
                    let entry = entry.trim();
                    match rewrite(entry) {
                        Some(replaced) => {
                            changed = true;
                            rewritten.push(replaced);
                        }
                        None => rewritten.push(entry.to_owned()),
                    }
                }
                if changed {
                    row[field]["peers"][0]["address"] = Value::String(rewritten.join(", "));
                }
            }
            if !before.is_empty() {
                moved.push(Reallocation { id, before, after });
            }
        }
    }
    Ok(moved)
}

/// Извлечь IPv4-адрес из строки `ip -o addr show`:
/// `2: nwg1    inet 10.0.0.1/24 scope global nwg1`.
fn parse_addr_line(line: &str) -> Option<Ipv4Addr> {
    let mut rest = line
        .split_ascii_whitespace()
        .skip_while(|t| *t != "inet" && *t != "inet6");
    rest.next()?;
    let host = rest.next()?;
    let ip_str = host.split('/').next()?;
    match ip_str.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;
    use std::time::Instant;

    struct MockRunner {
        responses: Mutex<Vec<(String, Vec<String>, String)>>,
    }

    impl MockRunner {
        fn new() -> Self {
            Self {
                responses: Mutex::new(Vec::new()),
            }
        }
        fn with_response(&self, program: &str, args: &[&str], response: &str) {
            self.responses.lock().unwrap().push((
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect(),
                response.to_owned(),
            ));
        }
    }

    impl Runner for MockRunner {
        fn run(&self, program: &str, args: &[&str], _: Instant) -> io::Result<String> {
            let key = (
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>(),
            );
            let mut responses = self.responses.lock().unwrap();
            if let Some(pos) = responses.iter().position(|(p, a, _)| {
                p.as_str() == key.0.as_str() && a.as_slice() == key.1.as_slice()
            }) {
                let (_, _, response) = responses.remove(pos);
                Ok(response)
            } else {
                Ok(String::new())
            }
        }
    }

    fn doc_with_address(address: &str) -> Value {
        json!({
            "servers": [
                {"id": "a", "config": {
                    "endpoint": "1.2.3.4:51820",
                    "peers": [{"address": address}],
                    "install": "apt",
                }},
            ]
        })
    }

    #[test]
    fn pool_parse_accepts_slash24() {
        let pool = Pool::parse("10.13.13.0/24").unwrap();
        assert_eq!(pool.network, "10.13.13.0".parse::<Ipv4Addr>().unwrap());
        assert_eq!(
            pool.broadcast(),
            "10.13.13.255".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(pool.first_host(), "10.13.13.1".parse::<Ipv4Addr>().unwrap());
        assert_eq!(
            pool.last_host(),
            "10.13.13.254".parse::<Ipv4Addr>().unwrap()
        );
        assert!(pool.contains("10.13.13.5".parse::<Ipv4Addr>().unwrap()));
        assert!(!pool.contains("10.13.14.5".parse::<Ipv4Addr>().unwrap()));
        assert!(!pool.contains("10.13.13.0".parse::<Ipv4Addr>().unwrap()));
        assert!(!pool.contains("10.13.13.255".parse::<Ipv4Addr>().unwrap()));
    }

    #[test]
    fn pool_parse_rejects_wrong_prefix() {
        assert!(Pool::parse("10.13.13.0/16").is_err());
        assert!(Pool::parse("10.13.13.0/25").is_err());
        assert!(Pool::parse("not-a-subnet").is_err());
        assert!(Pool::parse("10.13.13.0").is_err());
    }

    #[test]
    fn first_free_returns_dot_one_when_empty() {
        let pool = Pool::parse("10.13.13.0/24").unwrap();
        let run = MockRunner::new();
        let doc = json!({"servers": []});
        let free = pool.first_free(&run, &doc, "").unwrap();
        assert_eq!(free, Some("10.13.13.1".parse().unwrap()));
    }

    #[test]
    fn first_free_skips_ip_addr_show_addresses() {
        let pool = Pool::parse("10.13.13.0/24").unwrap();
        let run = MockRunner::new();
        run.with_response(
            "ip",
            &["-o", "addr", "show"],
            "1: lo    inet 127.0.0.1/8 scope host lo\n\
             2: nwg4    inet 10.13.13.1/24 scope global nwg4\n\
             3: eth0    inet 192.168.1.1/24 scope global eth0\n",
        );
        let doc = json!({"servers": []});
        let free = pool.first_free(&run, &doc, "").unwrap();
        assert_eq!(free, Some("10.13.13.2".parse().unwrap()));
    }

    #[test]
    fn first_free_skips_running_config_allowed_ips() {
        let pool = Pool::parse("10.13.13.0/24").unwrap();
        let run = MockRunner::new();
        let running_config = concat!(
            "interface Wireguard0\n",
            "        wireguard peer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
            "            allowed-ips 10.13.13.1/32\n",
            "!\n",
        );
        let doc = json!({"servers": []});
        let free = pool.first_free(&run, &doc, running_config).unwrap();
        assert_eq!(free, Some("10.13.13.2".parse().unwrap()));
    }

    #[test]
    fn first_free_skips_profile_addresses() {
        let pool = Pool::parse("10.13.13.0/24").unwrap();
        let run = MockRunner::new();
        let doc = doc_with_address("10.13.13.1/24");
        let free = pool.first_free(&run, &doc, "").unwrap();
        assert_eq!(free, Some("10.13.13.2".parse().unwrap()));
    }

    #[test]
    fn first_free_wraps_around_taken_low_addresses() {
        let pool = Pool::parse("10.13.13.0/24").unwrap();
        let run = MockRunner::new();
        run.with_response(
            "ip",
            &["-o", "addr", "show"],
            "2: nwg1    inet 10.13.13.1/24 scope global nwg1\n",
        );
        let doc = doc_with_address("10.13.13.2/24");
        let free = pool.first_free(&run, &doc, "").unwrap();
        assert_eq!(free, Some("10.13.13.3".parse().unwrap()));
    }

    #[test]
    fn first_free_none_when_pool_exhausted() {
        let pool = Pool::parse("10.13.13.0/24").unwrap();
        let run = MockRunner::new();
        let lines: String = (1..=254)
            .map(|n| format!("2: nwg{n}    inet 10.13.13.{n}/24 scope global nwg{n}\n"))
            .collect();
        run.with_response("ip", &["-o", "addr", "show"], &lines);
        let doc = json!({"servers": []});
        let free = pool.first_free(&run, &doc, "").unwrap();
        assert_eq!(free, None);
    }

    #[test]
    fn parse_addr_line_ignores_ipv6_and_non_inet() {
        assert_eq!(
            parse_addr_line("1: lo    inet 127.0.0.1/8 scope host lo\n"),
            Some("127.0.0.1".parse().unwrap())
        );
        assert_eq!(
            parse_addr_line("2: nwg1    inet6 ::1/128 scope host\n"),
            None
        );
        assert_eq!(
            parse_addr_line("3: eth0    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff\n"),
            None
        );
    }

    #[test]
    fn reallocate_duplicates_moves_only_duplicate_peer_address() {
        let run = MockRunner::new();
        let mut doc = json!({
            "servers": [
                {"id": "a", "config": {
                    "endpoint": "1.2.3.4:51820",
                    "private_key": "SECRET-A",
                    "peers": [{"address": "10.13.13.1/24", "public_key": "PUB-A"}],
                }},
                {"id": "b", "config": {
                    "endpoint": "1.2.3.5:51820",
                    "private_key": "SECRET-B",
                    "peers": [{"address": "10.13.13.1/24", "public_key": "PUB-B"}],
                }, "applied_config": {
                    "endpoint": "1.2.3.5:51820",
                    "peers": [{"address": "10.13.13.1/24"}],
                }},
            ]
        });
        let moved = reallocate_duplicates(&mut doc, &run, "").unwrap();
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].id, "b");
        assert_eq!(moved[0].before, "10.13.13.1/24");
        assert_eq!(moved[0].after, "10.13.13.2/24");
        let by_id = |id: &str| {
            doc["servers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == id)
                .unwrap()
                .clone()
        };
        assert_eq!(by_id("a")["config"]["peers"][0]["address"], "10.13.13.1/24");
        assert_eq!(by_id("b")["config"]["peers"][0]["address"], "10.13.13.2/24");
        assert_eq!(
            by_id("b")["applied_config"]["peers"][0]["address"],
            "10.13.13.2/24"
        );
        assert_eq!(by_id("b")["config"]["private_key"], "SECRET-B");
        assert_eq!(by_id("b")["config"]["peers"][0]["public_key"], "PUB-B");
        assert_eq!(by_id("b")["config"]["endpoint"], "1.2.3.5:51820");
        // Идемпотентность: повторный прогон ничего не меняет.
        assert!(reallocate_duplicates(&mut doc, &run, "")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn reallocate_duplicates_skips_running_config_allowed_ips() {
        let run = MockRunner::new();
        let mut doc = doc_with_address("10.13.13.1/24");
        let mut second = doc["servers"][0].clone();
        second["id"] = json!("b");
        doc["servers"].as_array_mut().unwrap().push(second);
        let running_config = concat!(
            "interface Wireguard0\n",
            "        wireguard peer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
            "            allowed-ips 10.13.13.2/32\n",
            "!\n",
        );
        let moved = reallocate_duplicates(&mut doc, &run, running_config).unwrap();
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].id, "b");
        assert_eq!(moved[0].after, "10.13.13.3/24");
    }
}
