//! Интеграционные тесты парсера/сериализатора UAPI на фикстурах,
//! повторяющих формат `amneziawg-go` (текстовый UAPI по Unix-сокету).
//! См. эталон `internal/services/awg/uapi.go` (Go) и задачу 5.1:
//! `listen_port` не эмитится в `set=1`.

use n2s_awg_engine::uapi::{parse, parse_get_response, render, UapiCommand, UapiPeer, UapiSet};

fn round_trip(command: &UapiCommand) -> UapiCommand {
    parse(&render(command)).unwrap()
}

#[test]
fn get_command_round_trips() {
    assert_eq!(round_trip(&UapiCommand::Get), UapiCommand::Get);
}

#[test]
fn listen_port_command_round_trips() {
    assert_eq!(
        round_trip(&UapiCommand::ListenPort(51820)),
        UapiCommand::ListenPort(51820)
    );
    assert_eq!(
        round_trip(&UapiCommand::ListenPort(0)),
        UapiCommand::ListenPort(0)
    );
}

#[test]
fn fwmark_command_round_trips() {
    assert_eq!(
        round_trip(&UapiCommand::Fwmark(0xa0000007)),
        UapiCommand::Fwmark(0xa0000007)
    );
}

#[test]
fn set_device_only_round_trips() {
    let set = UapiSet {
        private_key: Some("aabb".into()),
        public_key: Some("ccdd".into()),
        fwmark: Some(2684354567),
        replace_peers: true,
        replace_allowed_ips: true,
        peer: None,
    };
    assert_eq!(
        round_trip(&UapiCommand::Set(set.clone())),
        UapiCommand::Set(set)
    );
}

#[test]
fn set_with_peer_round_trips() {
    let set = UapiSet {
        private_key: Some("priv".into()),
        public_key: Some("pub".into()),
        fwmark: Some(1),
        replace_peers: true,
        replace_allowed_ips: true,
        peer: Some(UapiPeer {
            public_key: Some("peerpub".into()),
            preshared_key: Some("psk".into()),
            endpoint: Some("192.0.2.1:51820".into()),
            persistent_keepalive_interval: Some(25),
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
        }),
    };
    assert_eq!(
        round_trip(&UapiCommand::Set(set.clone())),
        UapiCommand::Set(set)
    );
}

#[test]
fn fixture_get_response_parses_all_fields() {
    let resp = "listen_port=51820\n\
        fwmark=2684354567\n\
        last_handshake_time_sec=1700000000\n\
        rx_bytes=1234\n\
        tx_bytes=5678\n\
        endpoint=192.0.2.1:51820\n";
    let parsed = parse_get_response(resp).unwrap();
    assert_eq!(parsed.listen_port, Some(51820));
    assert_eq!(parsed.fwmark, Some(2684354567));
    assert_eq!(parsed.last_handshake_time_sec, Some(1_700_000_000));
    assert_eq!(parsed.rx_bytes, Some(1234));
    assert_eq!(parsed.tx_bytes, Some(5678));
    assert_eq!(parsed.endpoint, Some("192.0.2.1:51820".into()));
}

#[test]
fn fixture_set_amneziawg_go_style_parses() {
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
        }
        other => panic!("expected Set, got {other:?}"),
    }
}

#[test]
fn listen_port_in_set_is_ignored_task_5_1() {
    // listen_port в `set=1` не перезаписывает порт устройства (amneziawg-go parity)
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

#[test]
fn unknown_command_errors() {
    assert!(parse("bogus=1\n").is_err());
    assert!(parse("set=0\n").is_err());
    assert!(parse("get=2\n").is_err());
    assert!(parse("\n").is_err());
}

#[test]
fn rendered_set_has_trailing_blank_line() {
    let set = UapiSet::default();
    let rendered = render(&UapiCommand::Set(set));
    assert!(
        rendered.ends_with("\n\n"),
        "set=1 must end with blank line: {rendered:?}"
    );
}

#[test]
fn rendered_set_never_emits_listen_port() {
    let set = UapiSet {
        fwmark: Some(7),
        ..Default::default()
    };
    let rendered = render(&UapiCommand::Set(set));
    assert!(
        !rendered.contains("listen_port"),
        "set must not emit listen_port: {rendered:?}"
    );
}
