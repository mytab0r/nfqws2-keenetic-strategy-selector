//! Секретные строки в памяти: приватные ключи и preshared-ключи AWG.
//!
//! Значение хранится в памяти в открытом виде (движку нужно передать его
//! по UAPI-сокету), но `Debug`/`Display` выдают маску `***`, поэтому ключ
//! не попадает в отладочные логи и stderr. При `drop` буфер затирается
//! нулями.

use std::fmt;

/// Секретная строка (приватный ключ, preshared key).
#[derive(Clone, Eq, PartialEq)]
pub struct SecretString {
    inner: Vec<u8>,
}

impl SecretString {
    pub fn new<S: AsRef<[u8]>>(s: S) -> Self {
        Self {
            inner: s.as_ref().to_vec(),
        }
    }

    /// Раскрыть значение — только для передачи по протоколу (UAPI-сокет),
    /// никогда не для логирования.
    pub fn expose_secret(&self) -> &[u8] {
        &self.inner
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.inner).unwrap_or("")
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

#[allow(clippy::derivable_impls)] // drop-семантика — не тривиальный Default
impl Default for SecretString {
    fn default() -> Self {
        Self { inner: Vec::new() }
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        for b in &mut self.inner {
            // write_volatile блокирует мёртвое-стор elimination компилятором
            unsafe {
                std::ptr::write_volatile(b as *mut u8, 0);
            }
        }
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretString")
            .field("len", &self.inner.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_display_masks() {
        let s = SecretString::new("super-secret-key");
        assert_eq!(format!("{s}"), "***");
        assert_eq!(
            format!("{s:?}"),
            format!("SecretString {{ len: {}, .. }}", s.inner.len())
        );
    }

    #[test]
    fn secret_string_debug_does_not_leak_value() {
        let s = SecretString::new("do-not-log-me");
        let debug = format!("{s:?}");
        assert!(
            !debug.contains("do-not-log-me"),
            "ключ не должен попадать в Debug: {debug}"
        );
    }

    #[test]
    fn secret_string_expose_secret_returns_value() {
        let s = SecretString::new("key-bytes");
        assert_eq!(s.expose_secret(), b"key-bytes");
        assert_eq!(s.as_str(), "key-bytes");
        assert!(!s.is_empty());
    }

    #[test]
    fn secret_string_empty() {
        let s: SecretString = Default::default();
        assert!(s.is_empty());
        assert_eq!(format!("{s:?}"), "SecretString { len: 0, .. }");
    }

    #[test]
    fn secret_string_eq_ignores_drop_state() {
        let a = SecretString::new("same");
        let b = SecretString::new("same");
        assert_eq!(a, b);
    }
}
