//! Парсинг блока `interface WireguardN` из `ndmc show running-config`.
//!
//! Источник полноты для импорта прошивки → панель: в running-config находятся
//! приватный ключ, обфускация AmneziaWG (`wireguard asc …`) и остальные
//! параметры, которых нет в `wg show dump`. Блок заканчивается строкой `!`.
//! Вложенные команды пира идут с отступомrelative к заголовку интерфейса.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// Один распарсенный блок `interface WireguardN` из running-config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireguardConfig {
    pub iface: String,
    pub enabled: bool,
    pub private_key: Option<String>,
    pub listen_port: Option<u16>,
    pub mtu: Option<u16>,
    pub description: Option<String>,
    /// Адрес интерфейса из `ip address`/`address` блока (если есть).
    pub address: Option<IpAddr>,
    pub asc: AmneziaObfuscation,
    pub peers: Vec<WireguardPeer>,
}

/// Обфускация AmneziaWG (`wireguard asc …`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AmneziaObfuscation {
    pub jc: Option<u8>,
    pub jmin: Option<u16>,
    pub jmax: Option<u16>,
    pub s1: Option<String>,
    pub s2: Option<String>,
    pub s3: Option<String>,
    pub s4: Option<String>,
    pub h1: Option<String>,
    pub h2: Option<String>,
    pub h3: Option<String>,
    pub h4: Option<String>,
    pub i1: Option<String>,
    pub i2: Option<String>,
    pub i3: Option<String>,
    pub i4: Option<String>,
    pub i5: Option<String>,
}

/// Один пир внутри блока `wireguard peer …`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireguardPeer {
    pub public_key: String,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<IpAddr>,
    pub preshared_key: Option<String>,
    pub persistent_keepalive_interval: Option<u16>,
    pub description: Option<String>,
}

/// Освобождённый слот `WireguardN` (0..=13) в `show running-config`.
/// Все занятые слоты берутся из распарсенных блоков интерфейсов; первый незанятый
/// номер возвращается, `None` если все 14 слотов заняты.
pub fn free_slot(running_config: &str) -> Result<Option<u8>, Error> {
    let taken: std::collections::HashSet<u8> = parse_running_config(running_config)?
        .iter()
        .filter_map(|cfg| {
            cfg.iface
                .strip_prefix("Wireguard")
                .and_then(|n| n.parse::<u8>().ok())
        })
        .collect();
    Ok((0u8..=13).find(|n| !taken.contains(n)))
}

/// Ошибка разбора running-config.
#[derive(Debug)]
pub enum Error {
    UnknownHeader(String),
    UnclosedBlock,
    InvalidAsc(String),
    InvalidPeerKey(String),
    InvalidEndpoint(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnknownHeader(name) => write!(f, "неизвестный заголовок блока: {name}"),
            Error::UnclosedBlock => write!(f, "блок интерфейса без закрывающего '!'"),
            Error::InvalidAsc(text) => write!(f, "неверный формат поля wireguard asc: {text}"),
            Error::InvalidPeerKey(key) => write!(f, "неверный public key пира: {key}"),
            Error::InvalidEndpoint(value) => write!(f, "неверный endpoint: {value}"),
        }
    }
}

impl std::error::Error for Error {}

/// Разобрать весь `show running-config`, вернув все блоки `interface WireguardN`.
pub fn parse_running_config(text: &str) -> Result<Vec<WireguardConfig>, Error> {
    let blocks = split_interface_blocks(text)?;
    let mut configs = Vec::new();
    for block in blocks {
        if let Some(cfg) = parse_wireguard_block(&block)? {
            configs.push(cfg);
        }
    }
    Ok(configs)
}

/// Разрезать running-config на блоки интерфейсов (заголовок `interface X` … `!`).
/// `!` может иметь любой отступ; блок не закрыт — ошибка.
fn split_interface_blocks(text: &str) -> Result<Vec<String>, Error> {
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end();
        let trimmed = line.trim();
        if trimmed.starts_with("interface ") {
            let name = trimmed.strip_prefix("interface ").unwrap().trim();
            if name.is_empty() {
                return Err(Error::UnknownHeader(String::new()));
            }
            if current.is_some() {
                return Err(Error::UnclosedBlock);
            }
            current = Some(format!("interface {name}\n"));
        } else if trimmed == "!" {
            if let Some(block) = current.take() {
                blocks.push(block);
            }
        } else if let Some(block) = current.as_mut() {
            block.push_str(line);
            block.push('\n');
        }
    }
    if current.is_some() {
        return Err(Error::UnclosedBlock);
    }
    Ok(blocks)
}

/// Разобрать один блок `interface WireguardN …`.
/// Строки хранятся с исходным отступом: команды без ведущего отступа относятся
/// к интерфейсу, с отступом — к текущему пиру.
fn parse_wireguard_block(text: &str) -> Result<Option<WireguardConfig>, Error> {
    let mut lines = text.lines();
    let header = lines.next().ok_or(Error::UnclosedBlock)?;
    let iface = header
        .strip_prefix("interface ")
        .ok_or_else(|| Error::UnknownHeader(header.to_owned()))?;
    if !iface.starts_with("Wireguard") {
        return Ok(None);
    }

    let mut cfg = WireguardConfig {
        iface: iface.to_owned(),
        enabled: true,
        private_key: None,
        listen_port: None,
        mtu: None,
        description: None,
        address: None,
        asc: AmneziaObfuscation::default(),
        peers: Vec::new(),
    };
    let mut current_peer: Option<WireguardPeer> = None;

    for raw_line in lines {
        let line = raw_line.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let trimmed = line.trim();
        // `no down` / `down` — состояние интерфейса
        if trimmed == "no down" {
            continue;
        }
        if trimmed == "down" {
            cfg.enabled = false;
            continue;
        }
        if let Some(addr) = trimmed
            .strip_prefix("ip address ")
            .or_else(|| trimmed.strip_prefix("address "))
        {
            let first = addr.split_whitespace().next().unwrap_or("");
            if let Ok(ip) = first.split('/').next().unwrap_or(first).parse::<IpAddr>() {
                cfg.address = Some(ip);
            }
            continue;
        }
        if trimmed.starts_with("description ") {
            let value = trimmed
                .strip_prefix("description ")
                .unwrap()
                .trim()
                .to_owned();
            if line.starts_with(' ') {
                if let Some(peer) = current_peer.as_mut() {
                    peer.description = Some(value);
                }
            } else {
                cfg.description = Some(value);
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("wireguard ") {
            handle_wireguard_line(&mut cfg, rest, &mut current_peer)?;
            continue;
        }
        // Вложенные команды пира (с отступом)
        if line.starts_with(' ') {
            if let Some(peer) = current_peer.as_mut() {
                if let Some(rest) = trimmed.strip_prefix("peer ") {
                    peer.public_key = rest.trim().to_owned();
                    continue;
                }
                if let Some(endpoint) = trimmed.strip_prefix("endpoint ") {
                    peer.endpoint = Some(
                        endpoint
                            .trim()
                            .parse::<SocketAddr>()
                            .map_err(|_| Error::InvalidEndpoint(endpoint.trim().to_owned()))?,
                    );
                    continue;
                }
                if let Some(allowed) = trimmed.strip_prefix("allowed-ips ") {
                    peer.allowed_ips = allowed
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| s.split('/').next().unwrap_or(s))
                        .filter_map(|s| s.parse::<IpAddr>().ok())
                        .collect();
                    continue;
                }
                if let Some(psk) = trimmed.strip_prefix("preshared-key ") {
                    peer.preshared_key = Some(psk.trim().to_owned());
                    continue;
                }
                if let Some(interval) = trimmed.strip_prefix("persistent-keepalive-interval ") {
                    peer.persistent_keepalive_interval =
                        Some(interval.trim().parse::<u16>().map_err(|_| {
                            Error::InvalidEndpoint(format!(
                                "persistent-keepalive-interval: {interval}"
                            ))
                        })?);
                    continue;
                }
            }
            continue;
        }
    }
    if let Some(peer) = current_peer.take() {
        cfg.peers.push(peer);
    }
    Ok(Some(cfg))
}

fn handle_wireguard_line(
    cfg: &mut WireguardConfig,
    rest: &str,
    current_peer: &mut Option<WireguardPeer>,
) -> Result<(), Error> {
    if let Some(key) = rest.strip_prefix("private-key ") {
        cfg.private_key = Some(key.trim().to_owned());
        return Ok(());
    }
    if let Some(port) = rest.strip_prefix("listen-port ") {
        cfg.listen_port = Some(
            port.trim()
                .parse::<u16>()
                .map_err(|_| Error::InvalidEndpoint(format!("listen-port: {port}")))?,
        );
        return Ok(());
    }
    if let Some(mtu) = rest.strip_prefix("mtu ") {
        cfg.mtu = Some(
            mtu.trim()
                .parse::<u16>()
                .map_err(|_| Error::InvalidEndpoint(format!("mtu: {mtu}")))?,
        );
        return Ok(());
    }
    if let Some(asc) = rest.strip_prefix("asc ") {
        cfg.asc = parse_asc(asc)?;
        return Ok(());
    }
    if let Some(key) = rest.strip_prefix("peer ") {
        // Завершить предыдущего пира и начать нового
        if let Some(peer) = current_peer.take() {
            cfg.peers.push(peer);
        }
        *current_peer = Some(WireguardPeer {
            public_key: key.trim().to_owned(),
            endpoint: None,
            allowed_ips: Vec::new(),
            preshared_key: None,
            persistent_keepalive_interval: None,
            description: None,
        });
        return Ok(());
    }
    Err(Error::UnknownHeader(rest.to_owned()))
}

fn parse_asc(text: &str) -> Result<AmneziaObfuscation, Error> {
    let mut asc = AmneziaObfuscation::default();
    for token in text.split_ascii_whitespace() {
        let Some((key, value)) = token.split_once('=') else {
            return Err(Error::InvalidAsc(text.to_owned()));
        };
        match key {
            "jc" => {
                asc.jc = Some(
                    value
                        .parse::<u8>()
                        .map_err(|_| Error::InvalidAsc(format!("jc={value}")))?,
                )
            }
            "jmin" => {
                asc.jmin = Some(
                    value
                        .parse::<u16>()
                        .map_err(|_| Error::InvalidAsc(format!("jmin={value}")))?,
                )
            }
            "jmax" => {
                asc.jmax = Some(
                    value
                        .parse::<u16>()
                        .map_err(|_| Error::InvalidAsc(format!("jmax={value}")))?,
                )
            }
            "s1" => asc.s1 = Some(value.to_owned()),
            "s2" => asc.s2 = Some(value.to_owned()),
            "s3" => asc.s3 = Some(value.to_owned()),
            "s4" => asc.s4 = Some(value.to_owned()),
            "h1" => asc.h1 = Some(value.to_owned()),
            "h2" => asc.h2 = Some(value.to_owned()),
            "h3" => asc.h3 = Some(value.to_owned()),
            "h4" => asc.h4 = Some(value.to_owned()),
            "i1" => asc.i1 = Some(value.to_owned()),
            "i2" => asc.i2 = Some(value.to_owned()),
            "i3" => asc.i3 = Some(value.to_owned()),
            "i4" => asc.i4 = Some(value.to_owned()),
            "i5" => asc.i5 = Some(value.to_owned()),
            other => return Err(Error::InvalidAsc(format!("asc {other}"))),
        }
    }
    Ok(asc)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = concat!(
        "interface Wireguard0\n",
        "        wireguard private-key ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv\n",
        "        wireguard listen-port 51820\n",
        "        wireguard peer w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs=\n",
        "            endpoint 192.0.2.10:443\n",
        "            allowed-ips 0.0.0.0/0,::/0\n",
        "            preshared-key PSKKEYPSKKEYPSKKEYPSKKEYPSKKEYPSK=\n",
        "            persistent-keepalive-interval 25\n",
        "            description Home\n",
        "        wireguard asc jc=4 jmin=8 jmax=80 s1=0 s2=0 s3=0 s4=0 h1=1 h2=2 h3=3 h4=4 i1=i1 i2=i2 i3=i3 i4=i4 i5=i5\n",
        "description Office\n",
        "        no down\n",
        "!\n",
        "interface Wireguard1\n",
        "        wireguard private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
        "        wireguard peer bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=\n",
        "            endpoint 198.51.100.7:51820\n",
        "            allowed-ips 10.0.0.0/24\n",
        "        down\n",
        "!\n",
    );

    #[test]
    fn parse_two_wireguard_blocks() {
        let configs = parse_running_config(CONFIG).unwrap();
        assert_eq!(configs.len(), 2);

        let wg0 = &configs[0];
        assert_eq!(wg0.iface, "Wireguard0");
        assert!(wg0.enabled);
        assert_eq!(
            wg0.private_key.as_deref(),
            Some("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv")
        );
        assert_eq!(wg0.listen_port, Some(51820));
        assert_eq!(wg0.description.as_deref(), Some("Office"));
        assert_eq!(wg0.asc.jc, Some(4));
        assert_eq!(wg0.asc.jmin, Some(8));
        assert_eq!(wg0.asc.jmax, Some(80));
        assert_eq!(wg0.asc.s1, Some("0".to_owned()));
        assert_eq!(wg0.asc.i5, Some("i5".to_owned()));
        assert_eq!(wg0.peers.len(), 1);
        let peer = &wg0.peers[0];
        assert_eq!(
            peer.public_key,
            "w0ARTzOApRTL1nBds09arldmYgXp5ToRxtx7MXZvMzs="
        );
        assert_eq!(
            peer.endpoint,
            Some("192.0.2.10:443".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(
            peer.allowed_ips,
            vec![
                "0.0.0.0".parse::<IpAddr>().unwrap(),
                "::".parse::<IpAddr>().unwrap()
            ]
        );
        assert_eq!(
            peer.preshared_key.as_deref(),
            Some("PSKKEYPSKKEYPSKKEYPSKKEYPSKKEYPSK=")
        );
        assert_eq!(peer.persistent_keepalive_interval, Some(25));
        assert_eq!(peer.description.as_deref(), Some("Home"));

        let wg1 = &configs[1];
        assert_eq!(wg1.iface, "Wireguard1");
        assert!(!wg1.enabled);
        assert_eq!(wg1.listen_port, None);
        assert_eq!(wg1.peers.len(), 1);
        assert_eq!(
            wg1.peers[0].endpoint,
            Some("198.51.100.7:51820".parse().unwrap())
        );
    }

    #[test]
    fn non_wireguard_interface_ignored() {
        let text = "interface Bridge0\n    description LAN\n    !\n";
        let configs = parse_running_config(text).unwrap();
        assert!(configs.is_empty());
    }

    #[test]
    fn unclosed_block_errors() {
        let text = "interface Wireguard0\n    wireguard private-key key\n";
        assert!(matches!(
            parse_running_config(text),
            Err(Error::UnclosedBlock)
        ));
    }

    #[test]
    fn invalid_peer_key_is_still_accepted_as_string() {
        // public_key — произвольная строка, валидация ключа на уровне вызова
        let text = "interface Wireguard0\n    wireguard peer not-a-key\n    !\n";
        let configs = parse_running_config(text).unwrap();
        assert_eq!(configs[0].peers[0].public_key, "not-a-key");
    }

    #[test]
    fn running_config_without_wireguard_is_empty() {
        let text = "interface GigabitEthernet0\n    description WAN\n    !\n";
        let configs = parse_running_config(text).unwrap();
        assert!(configs.is_empty());
    }

    #[test]
    fn asc_missing_tokens_are_absent() {
        let text = "interface Wireguard0\n    wireguard asc jc=4 jmax=80\n    !\n";
        let configs = parse_running_config(text).unwrap();
        assert_eq!(configs[0].asc.jc, Some(4));
        assert_eq!(configs[0].asc.jmax, Some(80));
        assert_eq!(configs[0].asc.jmin, None);
        assert_eq!(configs[0].asc.s1, None);
    }

    #[test]
    fn asc_unknown_token_errors() {
        let text = "interface Wireguard0\n    wireguard asc jc=4 bogus=1\n    !\n";
        assert!(matches!(
            parse_running_config(text),
            Err(Error::InvalidAsc(_))
        ));
    }

    #[test]
    fn free_slot_returns_zero_when_empty() {
        assert_eq!(free_slot("").unwrap(), Some(0));
    }

    #[test]
    fn free_slot_skips_non_wireguard_interfaces() {
        let text = "interface Bridge0\n    description LAN\n    !\n";
        assert_eq!(free_slot(text).unwrap(), Some(0));
    }

    #[test]
    fn free_slot_picks_first_free_number() {
        let text = concat!(
            "interface Wireguard0\n    !\n",
            "interface Wireguard2\n    !\n",
        );
        assert_eq!(free_slot(text).unwrap(), Some(1));
    }

    #[test]
    fn free_slot_none_when_all_taken() {
        let text = (0u8..=13)
            .map(|n| format!("interface Wireguard{n}\n    !\n"))
            .collect::<String>();
        assert_eq!(free_slot(&text).unwrap(), None);
    }

    #[test]
    fn free_slot_ignores_invalid_suffix() {
        let text = "interface WireguardX\n    !\n";
        assert_eq!(free_slot(text).unwrap(), Some(0));
    }
}
