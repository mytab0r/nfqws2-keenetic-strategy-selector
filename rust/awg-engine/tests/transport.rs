//! Интеграционный тест data-транспорта: handshake двух экземпляров движка
//! + ping-эхо через зашифрованный транспорт (loopback, без реального TUN).
//!
//! Проверка задачи 2.2.2 (data-транспорт, таймеры, переотправка).

use n2s_awg_engine::crypto::{Initiator, Responder, PSK_LEN, X25519_KEY_LEN};
use n2s_awg_engine::transport::{PeerTimers, TransportSession};
use snow::TransportState;
use x25519_dalek::{PublicKey, StaticSecret};

// Фиксированные тестовые ключи (не секретные).
const INIT_STATIC: [u8; X25519_KEY_LEN] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32,
];
const RESP_STATIC: [u8; X25519_KEY_LEN] = [
    32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9,
    8, 7, 6, 5, 4, 3, 2, 1,
];
const TEST_PSK: [u8; PSK_LEN] = [
    9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 9, 8,
];

/// Ручной Noise IKpsk2 между двумя экземплярами, возвращает пару
/// транспортных сессий (A->B, B->A). Два независимых рукопожатия с одинаковыми
/// статическими ключами дают одинаковые транспортные ключи (детерминистичный
/// KDF), как у двух реальных экземпляров движка.
fn engine_pair() -> (TransportSession, TransportSession) {
    let initiator_static = StaticSecret::from(INIT_STATIC);
    let initiator_public = PublicKey::from(&initiator_static);
    let responder_static = StaticSecret::from(RESP_STATIC);
    let responder_public = PublicKey::from(&responder_static);

    fn run_handshake(
        initiator_static: &[u8; X25519_KEY_LEN],
        initiator_public: &[u8; X25519_KEY_LEN],
        responder_static: &[u8; X25519_KEY_LEN],
        responder_public: &[u8; X25519_KEY_LEN],
        psk: &[u8; PSK_LEN],
    ) -> (TransportState, TransportState) {
        use x25519_dalek::StaticSecret;

        let initiator_static = StaticSecret::from(*initiator_static);
        let responder_static = StaticSecret::from(*responder_static);
        let mut initiator = Initiator::new(initiator_static.as_bytes(), responder_public, psk)
            .expect("initiator build");
        let mut responder = Responder::new(responder_static.as_bytes(), initiator_public, psk)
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

        (
            initiator.into_transport().expect("initiator transport"),
            responder.into_transport().expect("responder transport"),
        )
    }

    let (tx_ab, rx_ab) = run_handshake(
        &INIT_STATIC,
        initiator_public.as_bytes(),
        &RESP_STATIC,
        responder_public.as_bytes(),
        &TEST_PSK,
    );
    // Обратное направление: те же ключи, другая пара состояний (как у двух
    // независимых экземпляров движка).
    let (tx_ba, rx_ba) = run_handshake(
        &INIT_STATIC,
        initiator_public.as_bytes(),
        &RESP_STATIC,
        responder_public.as_bytes(),
        &TEST_PSK,
    );

    (
        TransportSession::new(tx_ab, rx_ba),
        TransportSession::new(tx_ba, rx_ab),
    )
}

#[test]
fn handshake_then_ping_echo() {
    let (mut a, mut b) = engine_pair();

    // A -> B: ping
    let mut out = vec![0u8; 20];
    let n = a.encrypt(b"ping", &mut out).expect("A encrypt");
    let ct = &out[..n];

    // B -> шифр дешифруется
    let mut pt = vec![0u8; 4];
    let m = b.decrypt(ct, &mut pt).expect("B decrypt");
    assert_eq!(&pt[..m], b"ping");

    // B -> A: эхо
    let mut out2 = vec![0u8; 20];
    let n2 = b.encrypt(b"echo", &mut out2).expect("B encrypt");
    let ct2 = &out2[..n2];

    let mut pt2 = vec![0u8; 4];
    let m2 = a.decrypt(ct2, &mut pt2).expect("A decrypt echo");
    assert_eq!(&pt2[..m2], b"echo");
}

#[test]
fn transport_timers_track_activity() {
    let timers = PeerTimers::new();

    // Свежие таймеры — keepalive/rekey ещё не наступили.
    assert!(!timers.keepalive_due(10));
    assert!(!timers.rekey_due(60));

    // После данных keepalive не нужен.
    let mut t = timers.clone();
    t.mark_data_recv();
    assert!(!t.keepalive_due(10));
    // rekey не наступил сразу после handshake.
    assert!(!t.rekey_due(60));
}

#[test]
fn transport_peer_timers_default_and_events() {
    let t = PeerTimers::new();
    assert_eq!(t.retransmit_count(), 0);
    assert!(t.handshake_started().is_none());
    assert!(t.last_handshake().is_none());

    let mut t = t;
    t.mark_handshake_started();
    assert!(t.handshake_started().is_some());
    t.mark_handshake_done();
    assert!(t.last_handshake().is_some());
    assert_eq!(t.retransmit_count(), 0);

    t.inc_retransmit();
    assert_eq!(t.retransmit_count(), 1);
    t.inc_retransmit();
    assert_eq!(t.retransmit_count(), 2);
    t.reset_retransmit();
    assert_eq!(t.retransmit_count(), 0);

    t.mark_keepalive();
    assert!(t.last_keepalive().is_some());
    t.mark_rekey();
    assert!(t.last_rekey().is_some());
}
