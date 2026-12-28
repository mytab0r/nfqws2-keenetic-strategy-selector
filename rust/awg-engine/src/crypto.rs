//! Криптография движка AmneziaWG: handshake Noise IKpsk2 + обфускация AWG.
//!
//! Вся криптография — через проверенные крейты (snow, x25519-dalek,
//! chacha20poly1305, blake2). Самописной криптографии нет.
//! Секретные ключи не логируются (Debug/Display маскируются через SecretString).

use std::fmt;

use blake2::{Blake2s256, Digest};
use snow::params::NoiseParams;

use crate::zeroize::SecretString;

/// Размер X25519 ключа в байтах.
pub const X25519_KEY_LEN: usize = 32;
/// Размер preshared ключа в байтах.
pub const PSK_LEN: usize = 32;
/// Размер ключа транспорта (ChaCha20-Poly1305).
pub const TRANSPORT_KEY_LEN: usize = 32;

// ========================================================================
// Параметры обфускации AWG (Jc/Jmin/Jmax/S1/S2/H1–H4)
// ========================================================================

/// Параметры обфускации AmneziaWG.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Obfuscation {
    /// Число мусорных пакетов перед реальным (0 = выключено).
    pub jc: u8,
    /// Минимальный размер мусорного пакета.
    pub jmin: u16,
    /// Максимальный размер мусорного пакета.
    pub jmax: u16,
    /// Дополнение размера для handshake initiation (тип H1).
    pub s1: u16,
    /// Дополнение размера для handshake response (тип H2).
    pub s2: u16,
    /// Магический заголовок: handshake initiation.
    pub h1: u32,
    /// Магический заголовок: handshake response.
    pub h2: u32,
    /// Магический заголовок: данные.
    pub h3: u32,
    /// Магический заголовок: данные (кешируемый peer).
    pub h4: u32,
}

/// Один обфусцированный пакет, готовый к отправке по UDP.
#[derive(Debug, Clone)]
pub struct ObfuscatedPacket {
    pub magic: u32,
    pub payload: Vec<u8>,
    pub padding: Vec<u8>,
}

impl ObfuscatedPacket {
    /// Собрать в байты для отправки: magic(4 LE) + payload + padding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.payload.len() + self.padding.len());
        out.extend_from_slice(&self.magic.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out.extend_from_slice(&self.padding);
        out
    }
}

/// Сгенерировать мусорные пакеты перед реальным пакетом.
/// Детерминистично: размер каждого = jmin (в продакшене — случайный в [jmin, jmax]).
pub fn junk_packets(obfs: &Obfuscation) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    for _ in 0..obfs.jc {
        let size = if obfs.jmax >= obfs.jmin && obfs.jmax > 0 {
            obfs.jmin as usize
        } else {
            0
        };
        packets.push(vec![0u8; size]);
    }
    packets
}

/// Обфусцировать WireGuard-пакет.
pub fn obfuscate_packet(obfs: &Obfuscation, magic: u32, payload: &[u8]) -> ObfuscatedPacket {
    let padding_len = match magic {
        m if m == obfs.h1 => obfs.s1 as usize,
        m if m == obfs.h2 => obfs.s2 as usize,
        _ => 0,
    };
    ObfuscatedPacket {
        magic,
        payload: payload.to_vec(),
        padding: vec![0u8; padding_len],
    }
}

/// Разобфусцировать входящий пакет.
pub fn deobfuscate_packet(obfs: &Obfuscation, data: &[u8]) -> Result<(u32, Vec<u8>), String> {
    if data.len() < 4 {
        return Err("пакет короче магического заголовка".to_string());
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let valid = [obfs.h1, obfs.h2, obfs.h3, obfs.h4];
    if !valid.contains(&magic) {
        return Err(format!("неизвестный магический заголовок {magic}"));
    }
    let padding_len = match magic {
        m if m == obfs.h1 => obfs.s1 as usize,
        m if m == obfs.h2 => obfs.s2 as usize,
        _ => 0,
    };
    let payload_end = data.len().saturating_sub(padding_len);
    let payload = data[4..payload_end].to_vec();
    Ok((magic, payload))
}

// ========================================================================
// Handshake Noise IKpsk2 (через snow)
// ========================================================================

/// Параметры Noise для AmneziaWG: IKpsk2 + 25519 + ChaChaPoly + BLAKE2s.
const NOISE_PROTO: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";

/// Сторона инициатора handshake.
pub struct Initiator {
    state: snow::HandshakeState,
}

impl Initiator {
    /// Создать инициатора.
    /// `local_static` — статический приватный ключ инициатора (интерфейсный ключ AWG).
    /// `remote_static` — статический публичный ключ respondeра.
    /// `psk` — preshared ключ (IKpsk2, позиция 2).
    pub fn new(
        local_static: &[u8; X25519_KEY_LEN],
        remote_static: &[u8; X25519_KEY_LEN],
        psk: &[u8; PSK_LEN],
    ) -> Result<Self, String> {
        let params: NoiseParams = NOISE_PROTO
            .parse()
            .map_err(|e| format!("неверные параметры Noise: {e}"))?;
        let mut builder = snow::Builder::new(params);
        builder = builder
            .local_private_key(local_static)
            .map_err(|e| format!("local_private_key: {e}"))?;
        builder = builder
            .remote_public_key(remote_static)
            .map_err(|e| format!("remote_public_key: {e}"))?;
        builder = builder.psk(2, psk).map_err(|e| format!("psk(2): {e}"))?;
        let state = builder
            .build_initiator()
            .map_err(|e| format!("build_initiator: {e}"))?;
        Ok(Self { state })
    }

    /// Написать сообщение инициирования (первое сообщение handshake).
    pub fn write_initiation(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, String> {
        self.state
            .write_message(payload, out)
            .map_err(|e| format!("write_message: {e}"))
    }

    /// Прочитать ответ от respondeра.
    pub fn read_response(&mut self, message: &[u8], payload: &mut [u8]) -> Result<usize, String> {
        self.state
            .read_message(message, payload)
            .map_err(|e| format!("read_message: {e}"))
    }

    /// Перейти в транспортный режим (шифрование данных ChaCha20-Poly1305).
    pub fn into_transport(self) -> Result<snow::TransportState, String> {
        self.state
            .into_transport_mode()
            .map_err(|e| format!("into_transport_mode: {e}"))
    }
}

/// Сторона respondeра handshake.
pub struct Responder {
    state: snow::HandshakeState,
}

impl Responder {
    /// Создать respondeра.
    /// `local_static` — статический приватный ключ respondeра.
    /// `remote_static` — статический публичный ключ инициатора (из сообщения инициирования).
    /// `psk` — preshared ключ (IKpsk2, позиция 2).
    pub fn new(
        local_static: &[u8; X25519_KEY_LEN],
        remote_static: &[u8; X25519_KEY_LEN],
        psk: &[u8; PSK_LEN],
    ) -> Result<Self, String> {
        let params: NoiseParams = NOISE_PROTO
            .parse()
            .map_err(|e| format!("неверные параметры Noise: {e}"))?;
        let mut builder = snow::Builder::new(params);
        builder = builder
            .local_private_key(local_static)
            .map_err(|e| format!("local_private_key: {e}"))?;
        builder = builder
            .remote_public_key(remote_static)
            .map_err(|e| format!("remote_public_key: {e}"))?;
        builder = builder.psk(2, psk).map_err(|e| format!("psk(2): {e}"))?;
        let state = builder
            .build_responder()
            .map_err(|e| format!("build_responder: {e}"))?;
        Ok(Self { state })
    }

    /// Прочитать сообщение инициирования от инициатора.
    pub fn read_initiation(&mut self, message: &[u8], payload: &mut [u8]) -> Result<usize, String> {
        self.state
            .read_message(message, payload)
            .map_err(|e| format!("read_message: {e}"))
    }

    /// Написать сообщение ответа (второе сообщение handshake).
    pub fn write_response(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, String> {
        self.state
            .write_message(payload, out)
            .map_err(|e| format!("write_message: {e}"))
    }

    /// Перейти в транспортный режим.
    pub fn into_transport(self) -> Result<snow::TransportState, String> {
        self.state
            .into_transport_mode()
            .map_err(|e| format!("into_transport_mode: {e}"))
    }
}

/// Ключи транспортного режима (обёртка с маской в Debug).
#[derive(Clone)]
pub struct TransportKeys {
    pub tx_key: SecretString,
    pub rx_key: SecretString,
}

impl fmt::Debug for TransportKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportKeys")
            .field("tx_key_len", &self.tx_key.expose_secret().len())
            .field("rx_key_len", &self.rx_key.expose_secret().len())
            .finish()
    }
}

impl TransportKeys {
    pub fn from_transport(tx: snow::TransportState, rx: snow::TransportState) -> Self {
        // snow::TransportState не раскрывает ключи напрямую; здесь оставляем
        // заготовку для интеграции с задачей 2.2.2 (транспорт).
        let _ = tx;
        let _ = rx;
        Self {
            tx_key: SecretString::new([0u8; TRANSPORT_KEY_LEN]),
            rx_key: SecretString::new([0u8; TRANSPORT_KEY_LEN]),
        }
    }
}

// ========================================================================
// KDF: BLAKE2s-хеш для ключевого вывода (вспомогательно, без самописной крипто)
// ========================================================================

/// BLAKE2s-хеш входных байт (32 байта на выходе).
pub fn blake2s_hash(input: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(input);
    hasher.finalize().into()
}

/// Секретная обёртка над BLAKE2s-хешем (не попадает в логи).
#[derive(Clone)]
pub struct HashedSecret(SecretString);

impl HashedSecret {
    pub fn hash(input: &[u8]) -> Self {
        Self(SecretString::new(blake2s_hash(input)))
    }

    pub fn bytes(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl fmt::Debug for HashedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashedSecret")
            .field("len", &self.0.expose_secret().len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfuscation_default_is_disabled() {
        let o = Obfuscation::default();
        assert_eq!(o.jc, 0);
        assert_eq!(o.h1, 0);
        assert_eq!(o.h2, 0);
        assert_eq!(o.h3, 0);
        assert_eq!(o.h4, 0);
    }

    #[test]
    fn junk_packets_count_and_size() {
        let obfs = Obfuscation {
            jc: 3,
            jmin: 16,
            jmax: 64,
            ..Default::default()
        };
        let pkts = junk_packets(&obfs);
        assert_eq!(pkts.len(), 3);
        for p in &pkts {
            assert_eq!(p.len(), 16);
        }
    }

    #[test]
    fn junk_packets_disabled_when_jc_zero() {
        let obfs = Obfuscation::default();
        assert!(junk_packets(&obfs).is_empty());
    }

    #[test]
    fn obfuscate_packet_adds_magic_and_padding() {
        let obfs = Obfuscation {
            h1: 0xDEADBEEF,
            s1: 8,
            ..Default::default()
        };
        let pkt = obfuscate_packet(&obfs, obfs.h1, b"hello");
        let bytes = pkt.to_bytes();
        assert_eq!(&bytes[0..4], &obfs.h1.to_le_bytes());
        assert_eq!(&bytes[4..9], b"hello");
        assert_eq!(&bytes[9..], &[0u8; 8]);
    }

    #[test]
    fn deobfuscate_packet_round_trip() {
        let obfs = Obfuscation {
            h1: 0xDEADBEEF,
            h2: 0xCAFEBABE,
            s1: 4,
            s2: 0,
            ..Default::default()
        };
        let pkt = obfuscate_packet(&obfs, obfs.h1, b"payload-data");
        let bytes = pkt.to_bytes();
        let (magic, payload) = deobfuscate_packet(&obfs, &bytes).unwrap();
        assert_eq!(magic, obfs.h1);
        assert_eq!(payload, b"payload-data");
    }

    #[test]
    fn deobfuscate_packet_rejects_bad_magic() {
        let obfs = Obfuscation::default();
        let bad = [0xFFu8; 8];
        assert!(deobfuscate_packet(&obfs, &bad).is_err());
    }

    #[test]
    fn deobfuscate_packet_too_short() {
        let obfs = Obfuscation::default();
        assert!(deobfuscate_packet(&obfs, &[1u8; 3]).is_err());
    }

    #[test]
    fn blake2s_hash_is_deterministic() {
        let h1 = blake2s_hash(b"test-input");
        let h2 = blake2s_hash(b"test-input");
        assert_eq!(h1, h2);
        assert_ne!(h1, blake2s_hash(b"other-input"));
    }

    #[test]
    fn hashed_secret_debug_masks() {
        let s = HashedSecret::hash(b"secret");
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("secret"));
        assert_eq!(s.bytes().len(), 32);
    }
}
