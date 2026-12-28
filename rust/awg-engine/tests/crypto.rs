//! Тестовые векторы для криптографии движка AmneziaWG:
//! обфускация AWG (Jc/Jmin/Jmax/S1/S2/H1–H4) и handshake Noise IKpsk2.
//! Вся криптография — через проверенные крейты (snow, x25519-dalek,
//! chacha20poly1305, blake2). Самописной криптографии нет.

use n2s_awg_engine::crypto::{
    blake2s_hash, deobfuscate_packet, junk_packets, obfuscate_packet, Initiator, Obfuscation,
    Responder,
};
use n2s_awg_engine::crypto::{PSK_LEN, X25519_KEY_LEN};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

// Статические ключи для тестов (фиксированные, не секретные).
const TEST_STATIC: [u8; X25519_KEY_LEN] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32,
];
const TEST_PSK: [u8; PSK_LEN] = [
    32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9,
    8, 7, 6, 5, 4, 3, 2, 1,
];

#[test]
fn blake2s_hash_is_deterministic() {
    let a = blake2s_hash(b"amneziawg-kdf");
    let b = blake2s_hash(b"amneziawg-kdf");
    assert_eq!(a, b);
    assert_ne!(a, blake2s_hash(b"amneziawg-other"));
}

#[test]
fn obfuscation_default_values() {
    let obfs = Obfuscation::default();
    assert_eq!(obfs.jc, 0);
    assert_eq!(obfs.jmin, 0);
    assert_eq!(obfs.jmax, 0);
    assert_eq!(obfs.s1, 0);
    assert_eq!(obfs.s2, 0);
    assert_eq!(obfs.h1, 0);
    assert_eq!(obfs.h2, 0);
    assert_eq!(obfs.h3, 0);
    assert_eq!(obfs.h4, 0);
}

#[test]
fn junk_packets_count_matches_jc() {
    let obfs = Obfuscation {
        jc: 5,
        jmin: 10,
        jmax: 100,
        ..Default::default()
    };
    let pkts = junk_packets(&obfs);
    assert_eq!(pkts.len(), 5);
    for p in &pkts {
        assert_eq!(p.len(), 10);
    }
}

#[test]
fn junk_packets_disabled_when_jc_zero() {
    let obfs = Obfuscation::default();
    assert!(junk_packets(&obfs).is_empty());
}

#[test]
fn obfuscate_packet_magic_and_padding() {
    let obfs = Obfuscation {
        h1: 0xDEAD_BEEF,
        s1: 8,
        ..Default::default()
    };
    let pkt = obfuscate_packet(&obfs, obfs.h1, b"payload");
    let bytes = pkt.to_bytes();
    assert_eq!(&bytes[0..4], &obfs.h1.to_le_bytes());
    assert_eq!(&bytes[4..11], b"payload");
    assert_eq!(&bytes[11..], &[0u8; 8]);
}

#[test]
fn obfuscate_packet_data_magic_no_padding() {
    let obfs = Obfuscation {
        h3: 0xCAFE_BABE,
        ..Default::default()
    };
    let pkt = obfuscate_packet(&obfs, obfs.h3, b"data");
    let bytes = pkt.to_bytes();
    assert_eq!(&bytes[0..4], &obfs.h3.to_le_bytes());
    assert_eq!(&bytes[4..], b"data");
}

#[test]
fn deobfuscate_packet_round_trip() {
    let obfs = Obfuscation {
        h1: 0xDEAD_BEEF,
        h2: 0xCAFE_BABE,
        h3: 0x1234_5678,
        h4: 0x9ABC_DEF0,
        s1: 4,
        s2: 2,
        ..Default::default()
    };
    let cases: &[(u32, &[u8])] = &[
        (obfs.h1, b"initiation"),
        (obfs.h2, b"response"),
        (obfs.h3, b"data1"),
        (obfs.h4, b"data2"),
    ];
    for &(magic, payload) in cases {
        let bytes = obfuscate_packet(&obfs, magic, payload).to_bytes();
        let (got_magic, got_payload) = deobfuscate_packet(&obfs, &bytes).unwrap();
        assert_eq!(got_magic, magic);
        assert_eq!(got_payload, payload);
    }
}

#[test]
fn deobfuscate_packet_rejects_unknown_magic() {
    let obfs = Obfuscation::default();
    let mut data = [0u8; 12];
    data[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    assert!(deobfuscate_packet(&obfs, &data).is_err());
}

#[test]
fn deobfuscate_packet_rejects_too_short() {
    let obfs = Obfuscation::default();
    assert!(deobfuscate_packet(&obfs, &[1u8; 3]).is_err());
}

#[test]
fn handshake_ikpsk2_round_trip() {
    // Генерируем настоящие пары статических ключей (из приватного ключа выводим
    // публичный), чтобы Initiator и Responder могли расшифровать статические
    // ключи друг друга в паттерне IK.
    let initiator_static = StaticSecret::from(TEST_STATIC);
    let initiator_public = X25519PublicKey::from(&initiator_static);
    let responder_static = StaticSecret::from(TEST_PSK);
    let responder_public = X25519PublicKey::from(&responder_static);

    let mut initiator = Initiator::new(
        initiator_static.as_bytes(),
        responder_public.as_bytes(),
        &TEST_STATIC,
    )
    .expect("initiator build");
    let mut responder = Responder::new(
        responder_static.as_bytes(),
        initiator_public.as_bytes(),
        &TEST_STATIC,
    )
    .expect("responder build");

    let mut msg1 = [0u8; 2048];
    let n1 = initiator
        .write_initiation(b"", &mut msg1)
        .expect("write initiation");
    let msg1 = &msg1[..n1];

    let mut payload = [0u8; 2048];
    let p1 = responder
        .read_initiation(msg1, &mut payload)
        .expect("read initiation");
    assert_eq!(&payload[..p1], b"");

    let mut msg2 = [0u8; 2048];
    let n2 = responder
        .write_response(b"", &mut msg2)
        .expect("write response");
    let msg2 = &msg2[..n2];

    let mut payload = [0u8; 2048];
    let p2 = initiator
        .read_response(msg2, &mut payload)
        .expect("read response");
    assert_eq!(&payload[..p2], b"");

    let _it = initiator.into_transport().expect("initiator transport");
    let _rt = responder.into_transport().expect("responder transport");
}

#[test]
fn handshake_ikpsk2_transport_encrypt_decrypt() {
    // Генерируем настоящие пары статических ключей.
    let initiator_static = StaticSecret::from(TEST_STATIC);
    let initiator_public = X25519PublicKey::from(&initiator_static);
    let responder_static = StaticSecret::from(TEST_PSK);
    let responder_public = X25519PublicKey::from(&responder_static);

    let mut initiator = Initiator::new(
        initiator_static.as_bytes(),
        responder_public.as_bytes(),
        &TEST_STATIC,
    )
    .expect("initiator build");
    let mut responder = Responder::new(
        responder_static.as_bytes(),
        initiator_public.as_bytes(),
        &TEST_STATIC,
    )
    .expect("responder build");

    let mut msg1 = [0u8; 2048];
    let n1 = initiator
        .write_initiation(b"", &mut msg1)
        .expect("write initiation");
    let mut payload = [0u8; 2048];
    responder
        .read_initiation(&msg1[..n1], &mut payload)
        .expect("read initiation");

    let mut msg2 = [0u8; 2048];
    let n2 = responder
        .write_response(b"", &mut msg2)
        .expect("write response");
    let mut payload = [0u8; 2048];
    initiator
        .read_response(&msg2[..n2], &mut payload)
        .expect("read response");

    let mut it_transport = initiator.into_transport().expect("initiator transport");
    let mut rt_transport = responder.into_transport().expect("responder transport");

    let plaintext = b"amneziawg handshake test payload";
    let mut ct = vec![0u8; plaintext.len() + 16];
    let ct_len = it_transport
        .write_message(plaintext, &mut ct)
        .expect("initiator write_message");
    let ct = &ct[..ct_len];

    let mut pt = vec![0u8; plaintext.len()];
    let pt_len = rt_transport
        .read_message(ct, &mut pt)
        .expect("responder read_message");
    assert_eq!(&pt[..pt_len], plaintext);

    // Обратное направление.
    let mut ct2 = vec![0u8; plaintext.len() + 16];
    let ct2_len = rt_transport
        .write_message(plaintext, &mut ct2)
        .expect("responder write_message");
    let ct2 = &ct2[..ct2_len];
    let mut pt2 = vec![0u8; plaintext.len()];
    let pt2_len = it_transport
        .read_message(ct2, &mut pt2)
        .expect("initiator read_message");
    assert_eq!(&pt2[..pt2_len], plaintext);
}
