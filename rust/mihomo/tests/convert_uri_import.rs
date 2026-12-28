//! Интеграционное доказательство пункта 1.4.1: все семь новых конвертеров
//! (vless, trojan, ss, hysteria2, mieru, ovpn, trusttunnel) 존재하는,
//! компилируются и возвращают узлы корректного типа; секреты не утекают в
//! тексты ошибок.
//!
//! На базовой ревизии (без фикса) эти модули отсутствуют, поэтому тест не
//! компилируется — красный прогон red_green. С фиксом — компилируется и
//! проходит — зелёный.

use nfqws2_mihomo::convert::{
    parse_hysteria2_uri, parse_mieru_uri, parse_ovpn, parse_ss_uri, parse_trojan_uri,
    parse_trusttunnel_conf, parse_trusttunnel_uri, parse_vless_uri,
};

#[test]
fn vless_uri_parses() {
    let p = parse_vless_uri(
        "vless://a419983f-6b5e-4c2a-9d1e-7f3b8c2a1d4e@1.2.3.4:443?security=tls&type=tcp#n",
    )
    .unwrap();
    assert_eq!(p["type"], "vless");
    assert_eq!(p["server"], "1.2.3.4");
    assert_eq!(p["port"], 443);
    assert_eq!(p["uuid"], "a419983f-6b5e-4c2a-9d1e-7f3b8c2a1d4e");
}

#[test]
fn trojan_uri_parses() {
    let p = parse_trojan_uri("trojan://pass@1.2.3.4:443?sni=example.com#n").unwrap();
    assert_eq!(p["type"], "trojan");
    assert_eq!(p["server"], "1.2.3.4");
    assert_eq!(p["password"], "pass");
}

#[test]
fn ss_uri_parses() {
    let p = parse_ss_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:8388#n").unwrap();
    assert_eq!(p["type"], "ss");
    assert_eq!(p["server"], "1.2.3.4");
    assert_eq!(p["cipher"], "aes-256-gcm");
}

#[test]
fn hysteria2_uri_parses() {
    let p = parse_hysteria2_uri("hysteria2://pass@1.2.3.4:443?sni=example.com#n").unwrap();
    assert_eq!(p["type"], "hysteria2");
    assert_eq!(p["server"], "1.2.3.4");
}

#[test]
fn mieru_uri_parses() {
    let p = parse_mieru_uri("mieru://pass@1.2.3.4:443?sni=example.com#n").unwrap();
    assert_eq!(p["type"], "mieru");
    assert_eq!(p["server"], "1.2.3.4");
}

#[test]
fn ovpn_parses() {
    let ovpn = "client\nremote 1.2.3.4 1194\nproto udp\ncipher AES-256-GCM\nauth SHA256\n";
    let p = parse_ovpn(ovpn).unwrap();
    assert_eq!(p["type"], "openvpn");
    assert_eq!(p["server"], "1.2.3.4");
    assert_eq!(p["port"], 1194);
}

#[test]
fn trusttunnel_conf_parses() {
    let conf = "server=vpn.example.com\nport=443\nusername=u\npassword=p\n";
    let p = parse_trusttunnel_conf(conf).unwrap();
    assert_eq!(p["type"], "trusttunnel");
    assert_eq!(p["server"], "vpn.example.com");
    assert_eq!(p["port"], 443);
}

#[test]
fn trusttunnel_uri_parses() {
    let p = parse_trusttunnel_uri("trusttunnel://u:p@vpn.example.com:443#n").unwrap();
    assert_eq!(p["type"], "trusttunnel");
    assert_eq!(p["username"], "u");
    assert_eq!(p["password"], "p");
}

#[test]
fn secrets_not_in_error_messages() {
    // Каждая ошибка упоминает только имя поля/правило, а не значение секрета.
    let err = parse_vless_uri("vless://not-a-uuid@1.2.3.4:443").unwrap_err();
    assert!(!err.to_string().contains("not-a-uuid"));

    let err = parse_ss_uri("ss://Y2lwaGVybGVzc29sZDpwYXNz@1.2.3.4:8388").unwrap_err();
    assert!(!err.to_string().contains("pass"));

    let err = parse_hysteria2_uri("hysteria2://secret-password@1.2.3.4:0").unwrap_err();
    assert!(!err.to_string().contains("secret-password"));

    let err = parse_trusttunnel_uri("trusttunnel://u:secret123@host:notaport").unwrap_err();
    assert!(!err.to_string().contains("secret123"));

    let err = parse_ovpn("remote bad:port\n<key>\nSECRET-KEY-DATA\n</key>\n").unwrap_err();
    assert!(!err.to_string().contains("SECRET-KEY-DATA"));
}
