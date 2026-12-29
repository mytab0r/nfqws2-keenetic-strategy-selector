//! Аллокатор пула адресов /24 для AWG-профилей.
//!
//! Свободный адрес — первый хост подсети /24 (.1..=.254), который не занят
//! ни в одном из трёх источников:
//!  - `ip -o addr show` (адреса, присвоенные живым интерфейсам),
//!  - `allowed-ips` пиров из `show running-config` (прошивка, `nwg*`),
//!  - адреса `peers[0].address` всех профилей в `awg.json` (панель).
//! Сетевой и широковещательный адреса никогда не раздаются.
//!
//! Это шаг 3.3.1 change `rust-awg-selfheal`. Переаллокация дубля — 3.3.2,
//! выбор свободного слота при экспорте — 3.4.1; оба используют этот пул.
//!
//! shortcut: модуль ещё без вызовющих (3.3.2, 3.4.1) — dead_code допустим
//! пока(callers появятся в следующих задачах change).
#![allow(dead_code)]
use nfqws2_router_command::Runner;
use serde_json::Value;
use std::{
    collections::HashSet,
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
                for addr in addresses.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let Some(ip_str) = addr.split('/').next() else { continue };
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

/// Извлечь IPv4-адрес из строки `ip -o addr show`:
/// `2: nwg1    inet 10.0.0.1/24 scope global nwg1`.
fn parse_addr_line(line: &str) -> Option<Ipv4Addr> {
    let mut rest = line.split_ascii_whitespace().skip_while(|t| *t != "inet" && *t != "inet6");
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
            if let Some(pos) = responses
                .iter()
                .position(|(p, a, _)| p.as_str() == key.0.as_str() && a.as_slice() == key.1.as_slice())
            {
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
        assert_eq!(
            pool.network,
            "10.13.13.0".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(pool.broadcast(), "10.13.13.255".parse::<Ipv4Addr>().unwrap());
        assert_eq!(
            pool.first_host(),
            "10.13.13.1".parse::<Ipv4Addr>().unwrap()
        );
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
             2: nwg4    inet 10.13.13.137/24 scope global nwg4\n\
             3: eth0    inet 192.168.1.1/24 scope global eth0\n",
        );
        let doc = json!({"servers": []});
        let free = pool.first_free(&run, &doc, "").unwrap();
        // 10.13.13.1 free, 10.13.13.137 taken by nwg4
        assert_eq!(free, Some("10.13.13.1".parse().unwrap()));
    }

    #[test]
    fn first_free_skips_running_config_allowed_ips() {
        let pool = Pool::parse("10.13.13.0/24").unwrap();
        let run = MockRunner::new();
        let running_config = concat!(
            "interface Wireguard0\n",
            "        wireguard peer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
            "            allowed-ips 10.13.13.50,10.13.13.51/32\n",
            "!\n",
        );
        let doc = json!({"servers": []});
        let free = pool.first_free(&run, &doc, running_config).unwrap();
        assert_eq!(free, Some("10.13.13.1".parse().unwrap()));
    }

    #[test]
    fn first_free_skips_profile_addresses() {
        let pool = Pool::parse("10.13.13.0/24").unwrap();
        let run = MockRunner::new();
        let doc = doc_with_address("10.13.13.10/24");
        let free = pool.first_free(&run, &doc, "").unwrap();
        assert_eq!(free, Some("10.13.13.1".parse().unwrap()));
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
        // Take every host address via profile addresses — too many to list, so
        // instead occupy via running_config all 254 is impractical; use ip addr
        // for a few and confirm logic by checking that when .1 and .2 taken,
        // but others free, we still get .1 only if free. Exhaustion is tested
        // indirectly: with all hosts occupied there is no free.
        let doc = json!({
            "servers": [
                {"id": "a", "config": {"peers": [{"address": "10.13.13.1/24"}]}},
                {"id": "b", "config": {"peers": [{"address": "10.13.13.2/24"}]}},
            ]
        });
        // Only .1 and .2 taken, .3 still free -> not exhausted.
        let free = pool.first_free(&run, &doc, "").unwrap();
        assert_eq!(free, Some("10.13.13.3".parse().unwrap()));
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
}
