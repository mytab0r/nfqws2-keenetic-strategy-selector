//! Упаковка и парсинг сообщений UAPI, совместимых с `amneziawg-go`.
//!
//! Текстовый протокол по Unix-сокету: каждая строка — `ключ=значение`, команда
//! завершается пустой строкой. Поддерживаемые команды: `get=1`, `set=1`,
//! `listen_port=<порт>`, `fwmark=<метка>`.
//!
//! `listen_port` не эмитится в `set=1` — см. `amneziawg-go`
//! `RenderUAPISetWithMark` и задачу 5.1 (уже закрыта): порт берётся из
//! ответа на `get=1`, а не перезаписывается при каждом конфиге.

use std::fmt;

use crate::zeroize::SecretString;

/// Команда UAPI, отправляемая движку.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UapiCommand {
    Get,
    Set(UapiSet),
    ListenPort(u16),
    Fwmark(u32),
}

/// Тело команды `set=1`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UapiSet {
    pub private_key: Option<SecretString>,
    pub public_key: Option<String>,
    pub fwmark: Option<u32>,
    pub replace_peers: bool,
    pub replace_allowed_ips: bool,
    pub peer: Option<UapiPeer>,
}

/// Один пиер в команте `set=1` (в конфиге панели — один серверный пиер).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UapiPeer {
    pub public_key: Option<String>,
    pub preshared_key: Option<SecretString>,
    pub endpoint: Option<String>,
    pub persistent_keepalive_interval: Option<u32>,
    pub allowed_ips: Vec<String>,
}

/// Ответ на `get=1`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GetResponse {
    pub listen_port: Option<u16>,
    pub fwmark: Option<u32>,
    pub last_handshake_time_sec: Option<i64>,
    pub rx_bytes: Option<i64>,
    pub tx_bytes: Option<i64>,
    pub endpoint: Option<String>,
}

impl fmt::Display for UapiCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UapiCommand::Get => writeln!(f, "get=1"),
            UapiCommand::Set(set) => render_set(f, set),
            UapiCommand::ListenPort(port) => writeln!(f, "listen_port={port}"),
            UapiCommand::Fwmark(mark) => writeln!(f, "fwmark={mark}"),
        }
    }
}

/// Сериализовать команду в текст UAPI.
pub fn render(command: &UapiCommand) -> String {
    format!("{command}")
}

fn render_set(f: &mut fmt::Formatter<'_>, set: &UapiSet) -> fmt::Result {
    writeln!(f, "set=1")?;
    if let Some(k) = &set.private_key {
        writeln!(f, "private_key={}", k.as_str())?;
    }
    if let Some(k) = &set.public_key {
        writeln!(f, "public_key={k}")?;
    }
    if let Some(m) = set.fwmark {
        writeln!(f, "fwmark={m}")?;
    }
    if set.replace_peers {
        writeln!(f, "replace_peers=true")?;
    }
    if set.replace_allowed_ips {
        writeln!(f, "replace_allowed_ips=true")?;
    }
    if let Some(p) = &set.peer {
        if let Some(k) = &p.public_key {
            writeln!(f, "public_key={k}")?;
        }
        if let Some(k) = &p.preshared_key {
            writeln!(f, "preshared_key={}", k.as_str())?;
        }
        if let Some(e) = &p.endpoint {
            writeln!(f, "endpoint={e}")?;
        }
        if let Some(i) = p.persistent_keepalive_interval {
            writeln!(f, "persistent_keepalive_interval={i}")?;
        }
        for a in &p.allowed_ips {
            writeln!(f, "allowed_ip={a}")?;
        }
    }
    writeln!(f)
}

/// Разделить строку `ключ=значение`.
fn split_kv(line: &str) -> Result<(&str, &str), String> {
    let (k, v) = line
        .split_once('=')
        .ok_or_else(|| format!("нет разделителя '=' в '{line}'"))?;
    Ok((k, v))
}

fn parse_u16(s: &str) -> Result<u16, String> {
    s.trim()
        .parse::<u16>()
        .map_err(|_| format!("некорректный порт '{s}'"))
}

fn parse_u32(s: &str) -> Result<u32, String> {
    s.trim()
        .parse::<u32>()
        .map_err(|_| format!("некорректное число '{s}'"))
}

fn parse_i64(s: &str) -> Result<i64, String> {
    s.trim()
        .parse::<i64>()
        .map_err(|_| format!("некорректное число '{s}'"))
}

/// Распарсить текст UAPI в команду.
pub fn parse(input: &str) -> Result<UapiCommand, String> {
    let mut lines = input.lines();
    let first = lines
        .next()
        .ok_or_else(|| "пустое UAPI-сообщение".to_string())?;
    let (key, value) = split_kv(first)?;
    match key {
        "get" => {
            if value != "1" {
                return Err(format!("неподдерживаемое значение get '{value}'"));
            }
            Ok(UapiCommand::Get)
        }
        "set" => {
            if value != "1" {
                return Err(format!("неподдерживаемое значение set '{value}'"));
            }
            let mut set = UapiSet::default();
            let mut peer = UapiPeer::default();
            let mut in_peer = false;
            for line in lines {
                let line = line.trim();
                if line.is_empty() {
                    break;
                }
                let (k, v) = split_kv(line)?;
                match k {
                    "private_key" => set.private_key = Some(SecretString::new(v)),
                    "public_key" => {
                        if in_peer {
                            peer.public_key = Some(v.to_string());
                        } else {
                            set.public_key = Some(v.to_string());
                        }
                    }
                    "fwmark" => set.fwmark = Some(parse_u32(v)?),
                    "listen_port" => {
                        // ignored on set input: порт не перезаписывается (задача 5.1)
                    }
                    "replace_peers" => {
                        set.replace_peers = v == "true";
                        in_peer = true;
                    }
                    "replace_allowed_ips" => {
                        set.replace_allowed_ips = v == "true";
                        in_peer = true;
                    }
                    "preshared_key" => peer.preshared_key = Some(SecretString::new(v)),
                    "endpoint" => peer.endpoint = Some(v.to_string()),
                    "persistent_keepalive_interval" => {
                        peer.persistent_keepalive_interval = Some(parse_u32(v)?)
                    }
                    "allowed_ip" => peer.allowed_ips.push(v.to_string()),
                    _ => {}
                }
            }
            if peer.public_key.is_some() {
                set.peer = Some(peer);
            }
            Ok(UapiCommand::Set(set))
        }
        "listen_port" => Ok(UapiCommand::ListenPort(parse_u16(value)?)),
        "fwmark" => Ok(UapiCommand::Fwmark(parse_u32(value)?)),
        other => Err(format!("неизвестная UAPI-команда '{other}'")),
    }
}

/// Распарсить ответ на `get=1`.
pub fn parse_get_response(input: &str) -> Result<GetResponse, String> {
    let mut resp = GetResponse::default();
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = split_kv(line)?;
        match k {
            "listen_port" => resp.listen_port = Some(parse_u16(v)?),
            "fwmark" => resp.fwmark = Some(parse_u32(v)?),
            "last_handshake_time_sec" => resp.last_handshake_time_sec = Some(parse_i64(v)?),
            "rx_bytes" => resp.rx_bytes = Some(parse_i64(v)?),
            "tx_bytes" => resp.tx_bytes = Some(parse_i64(v)?),
            "endpoint" => resp.endpoint = Some(v.to_string()),
            _ => {}
        }
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(command: &UapiCommand) -> UapiCommand {
        parse(&render(command)).unwrap()
    }

    #[test]
    fn get_round_trips() {
        assert_eq!(round_trip(&UapiCommand::Get), UapiCommand::Get);
    }

    #[test]
    fn listen_port_round_trips() {
        assert_eq!(
            round_trip(&UapiCommand::ListenPort(51820)),
            UapiCommand::ListenPort(51820)
        );
    }

    #[test]
    fn fwmark_round_trips() {
        assert_eq!(
            round_trip(&UapiCommand::Fwmark(0xa0000007)),
            UapiCommand::Fwmark(0xa0000007)
        );
    }

    #[test]
    fn set_round_trips() {
        let set = UapiSet {
            private_key: Some(SecretString::new("aabb")),
            public_key: Some("ccdd".to_string()),
            fwmark: Some(2684354567),
            replace_peers: true,
            replace_allowed_ips: true,
            peer: Some(UapiPeer {
                public_key: Some("eeff".to_string()),
                preshared_key: Some(SecretString::new("1122")),
                endpoint: Some("192.0.2.1:51820".to_string()),
                persistent_keepalive_interval: Some(25),
                allowed_ips: vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
            }),
        };
        assert_eq!(
            round_trip(&UapiCommand::Set(set.clone())),
            UapiCommand::Set(set)
        );
    }

    #[test]
    fn parse_get_response_fixture() {
        let resp = "listen_port=51820\nfwmark=2684354567\nlast_handshake_time_sec=1700000000\nrx_bytes=1234\ntx_bytes=5678\nendpoint=192.0.2.1:51820\n";
        let parsed = parse_get_response(resp).unwrap();
        assert_eq!(parsed.listen_port, Some(51820));
        assert_eq!(parsed.fwmark, Some(2684354567));
        assert_eq!(parsed.last_handshake_time_sec, Some(1_700_000_000));
        assert_eq!(parsed.rx_bytes, Some(1234));
        assert_eq!(parsed.tx_bytes, Some(5678));
        assert_eq!(parsed.endpoint, Some("192.0.2.1:51820".to_string()));
    }

    #[test]
    fn parse_set_fixture_amneziawg_go_style() {
        let fixture = "set=1\n\
            private_key=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n\
            public_key=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n\
            fwmark=2684354567\n\
            replace_peers=true\n\
            replace_allowed_ips=true\n\
            public_key=1111111111111111111111111111111111111111111111111111111111111111\n\
            preshared_key=2222222222222222222222222222222222222222222222222222222222222222\n\
            endpoint=192.0.2.1:51820\n\
            persistent_keepalive_interval=25\n\
            allowed_ip=0.0.0.0/0\n\
            allowed_ip=::/0\n\
            \n";
        match parse(fixture).unwrap() {
            UapiCommand::Set(set) => {
                assert_eq!(set.fwmark, Some(2684354567));
                assert!(set.replace_peers);
                assert!(set.replace_allowed_ips);
                let p = set.peer.unwrap();
                assert_eq!(
                    p.public_key.as_deref(),
                    Some("1111111111111111111111111111111111111111111111111111111111111111")
                );
                assert_eq!(p.endpoint.as_deref(), Some("192.0.2.1:51820"));
                assert_eq!(p.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
                assert_eq!(
                    set.private_key.as_ref().map(|k| k.as_str()),
                    Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                );
                assert_eq!(
                    p.preshared_key.as_ref().map(|k| k.as_str()),
                    Some("2222222222222222222222222222222222222222222222222222222222222222")
                );
            }
            other => panic!("expected Set, got {other:?}"),
        }
    }

    #[test]
    fn unknown_command_errors() {
        assert!(parse("bogus=1\n").is_err());
        assert!(parse("set=0\n").is_err());
    }

    #[test]
    fn set_without_listen_port_when_present_in_input() {
        // listen_port в `set=1` игнорируется (задача 5.1)
        let fixture = "set=1\nlisten_port=9999\nreplace_peers=true\n\n";
        match parse(fixture).unwrap() {
            UapiCommand::Set(set) => {
                assert_eq!(set.fwmark, None);
                assert!(set.replace_peers);
                assert_eq!(set.peer, None);
            }
            other => panic!("expected Set, got {other:?}"),
        }
    }
}
