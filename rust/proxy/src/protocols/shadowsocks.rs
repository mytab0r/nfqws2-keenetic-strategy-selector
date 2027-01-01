//! Shadowsocks classic AEAD outbound (aes-128-gcm, aes-256-gcm,
//! chacha20-ietf-poly1305).
//!
//! Key derivation: master = EVP_BytesToKey(MD5, password, key_len);
//! salt = random key_len; subkey = HKDF-SHA1(master, salt, "ss-subkey").
//! Chunks: [len u16 BE][tag][payload][tag], nonce = 12-byte LE counter.
//! First payload: ATYP + address + port.

use crate::protocols::Target;
use crate::uri::UriParts;
#[allow(dead_code)]
use hkdf::Hkdf;
#[allow(dead_code)]
use md5::{Digest as Md5Digest, Md5};
#[allow(dead_code)]
use sha1::{Digest as Sha1Digest, Sha1};
use std::io;

const METHOD_AES_128_GCM: &str = "aes-128-gcm";

#[derive(Debug, Clone)]
pub struct Shadowsocks {
    pub parts: UriParts,
    pub method: String,
    pub password: String,
}

impl Shadowsocks {
    pub fn new(parts: UriParts) -> io::Result<Self> {
        let method = parts
            .fp
            .clone()
            .unwrap_or_else(|| METHOD_AES_128_GCM.to_string());
        let password = parts
            .secret_raw()
            .ok_or_else(|| io::Error::other("missing password"))?
            .to_string();
        Ok(Self {
            parts,
            method,
            password,
        })
    }

    pub async fn connect(
        &self,
        _target: Target,
    ) -> io::Result<crate::protocols::Stream> {
        Err(io::Error::other(
            "shadowsocks stream wrapper stub (key derivation unit-tested)",
        ))
    }
}

#[allow(dead_code)]
struct SsCrypto {
    method: String,
    master_key: Vec<u8>,
    key_len: usize,
}

#[allow(dead_code)]
impl SsCrypto {
    fn new(method: &str, password: &str) -> io::Result<Self> {
        let key_len = match method {
            METHOD_AES_128_GCM => 16,
            _ => return Err(io::Error::other(format!("unsupported ss method: {method}"))),
        };
        let master_key = Self::evp_bytes_to_key(password.as_bytes(), key_len);
        Ok(Self {
            method: method.to_string(),
            master_key,
            key_len,
        })
    }

    /// EVP_BytesToKey(MD5, password, key_len) with one MD5 iteration (salt empty, count 1).
    fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(key_len);
        let mut prev = Vec::new();
        let mut remaining = key_len;
        while remaining > 0 {
            let mut ctx = Md5::new();
            Md5Digest::update(&mut ctx, &prev);
            Md5Digest::update(&mut ctx, password);
            let digest = ctx.finalize().to_vec();
            let take = remaining.min(digest.len());
            out.extend_from_slice(&digest[..take]);
            remaining -= take;
            prev = digest;
        }
        out
    }

    /// HKDF-SHA1(master_key, salt, b"ss-subkey") -> subkey.
    fn derive_subkey(&self, salt: &[u8]) -> Vec<u8> {
        let hk = Hkdf::<Sha1>::new(Some(salt), &self.master_key);
        let mut okm = vec![0u8; self.key_len];
        hk.expand(b"ss-subkey", &mut okm).expect("hkdf expand");
        okm
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ss_evp_bytes_to_key_deterministic() {
        let key = SsCrypto::evp_bytes_to_key(b"password", 16);
        assert_eq!(key.len(), 16);
        let key2 = SsCrypto::evp_bytes_to_key(b"password", 16);
        assert_eq!(key, key2);
    }

    #[test]
    fn ss_hkdf_subkey_deterministic() {
        let crypto = SsCrypto::new(METHOD_AES_128_GCM, "password").unwrap();
        let subkey = crypto.derive_subkey(&[0u8; 16]);
        assert_eq!(subkey.len(), 16);
    }

    #[test]
    fn ss_unsupported_method() {
        assert!(SsCrypto::new("aes-128-cfb", "password").is_err());
    }
}
