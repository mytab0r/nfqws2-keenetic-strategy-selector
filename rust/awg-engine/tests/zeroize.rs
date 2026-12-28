//! Интеграционные тесты: приватные ключи не попадают в отладочный вывод
//! (прокси для логов и stderr) при сохранении совместимости UAPI-протокола
//! (задача 2.1.3 change `rust-awg-engine`).

use n2s_awg_engine::uapi::{parse as parse_command, render, UapiCommand, UapiPeer, UapiSet};
use n2s_awg_engine::zeroize::SecretString;

fn key() -> SecretString {
    SecretString::new("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
}

fn psk() -> SecretString {
    SecretString::new("2222222222222222222222222222222222222222222222222222222222222222")
}

#[test]
fn debug_of_set_command_masks_private_key() {
    let set = UapiSet {
        private_key: Some(key()),
        public_key: Some(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string(),
        ),
        fwmark: Some(2684354567),
        replace_peers: true,
        replace_allowed_ips: true,
        peer: Some(UapiPeer {
            public_key: Some(
                "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            ),
            preshared_key: Some(psk()),
            endpoint: Some("192.0.2.1:51820".to_string()),
            persistent_keepalive_interval: Some(25),
            allowed_ips: vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
        }),
    };
    let command = UapiCommand::Set(set);
    let debug = format!("{command:?}");
    let binding = key();
    let secret = binding.as_str();
    assert!(
        !debug.contains(secret),
        "приватный ключ не должен попасть в Debug-вывод: {debug}"
    );
    assert!(
        !debug.contains("2222222222222222222222222222222222222222222222222222222222222222"),
        "preshared ключ не должен попасть в Debug-вывод: {debug}"
    );
}

#[test]
fn debug_of_peer_masks_preshared_key() {
    let peer = UapiPeer {
        public_key: Some("abc".to_string()),
        preshared_key: Some(psk()),
        endpoint: None,
        persistent_keepalive_interval: None,
        allowed_ips: vec![],
    };
    let debug = format!("{peer:?}");
    assert!(
        !debug.contains(psk().as_str()),
        "preshared ключ не должен попасть в Debug пиера: {debug}"
    );
}

#[test]
fn rendered_set_still_carries_private_key_over_uapi() {
    let set = UapiSet {
        private_key: Some(key()),
        public_key: Some("pub".to_string()),
        fwmark: None,
        replace_peers: true,
        replace_allowed_ips: true,
        peer: None,
    };
    let rendered = render(&UapiCommand::Set(set));
    assert!(
        rendered.contains(
            "private_key=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ),
        "ключ должен передаваться по протоколу UAPI: {rendered}"
    );
}

#[test]
fn rendered_set_is_parseable_round_trip() {
    let set = UapiSet {
        private_key: Some(key()),
        public_key: Some("pub".to_string()),
        fwmark: None,
        replace_peers: true,
        replace_allowed_ips: true,
        peer: Some(UapiPeer {
            public_key: Some("peerpub".to_string()),
            preshared_key: Some(psk()),
            endpoint: Some("192.0.2.1:51820".to_string()),
            persistent_keepalive_interval: Some(25),
            allowed_ips: vec!["0.0.0.0/0".to_string()],
        }),
    };
    let parsed = parse_command(&render(&UapiCommand::Set(set.clone()))).unwrap();
    assert_eq!(parsed, UapiCommand::Set(set));
}

#[test]
fn secret_value_not_in_stderr_style_output() {
    // Прокси для "ключ не попадает в stderr/журнал": отладочный вывод
    // (Debug/Display), который пишет панель в лог, не должен содержать ключ.
    let command = UapiCommand::Set(UapiSet {
        private_key: Some(key()),
        ..Default::default()
    });
    let debug = format!("{command:?}");
    assert!(!debug.contains(key().as_str()));
    // Display — это рендеринг протокола (ключ туда и должен попасть),
    // а не лог: прокси для stderr/лога — только Debug.
}
