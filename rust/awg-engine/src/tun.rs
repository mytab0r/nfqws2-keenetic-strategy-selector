//! TUN-устройство для userspace-движка AmneziaWG.
//!
//! Создаёт `/dev/net/tun` через `ioctl(TUNSETIFF)` и возвращает имя
//! интерфейса. Полный транспорт (handshake/шифрование) — в задаче 2.2.x;
//! здесь только создание устройства и чтение/запись пакетов.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};

use libc::{c_int, c_ulong, ioctl, IFNAMSIZ, IFF_NO_PI, IFF_TUN, TUNSETIFF};

/// Открытое TUN-устройство.
pub struct TunDevice {
    fd: File,
    name: String,
}

impl TunDevice {
    /// Создать TUN-устройство с заданным именем (или пустым — тогда ядро
    /// назначит `tunN`).
    pub fn create(name: Option<&str>) -> io::Result<Self> {
        let fd = File::open("/dev/net/tun")?;
        let mut ifr = [0u8; IFNAMSIZ + 2]; // name[16] + flags(short)
        if let Some(n) = name {
            let bytes = n.as_bytes();
            if bytes.len() >= IFNAMSIZ {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUN interface name too long",
                ));
            }
            ifr[..bytes.len()].copy_from_slice(bytes);
        }
        let flags: c_int = (IFF_TUN | IFF_NO_PI) as c_int;
        ifr[IFNAMSIZ..IFNAMSIZ + 2].copy_from_slice(&flags.to_le_bytes());
        unsafe {
            let rc = ioctl(fd.as_raw_fd(), TUNSETIFF as c_ulong, ifr.as_ptr());
            if rc == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        let name = c_str_to_string(&ifr[..IFNAMSIZ]);
        Ok(Self { fd, name })
    }

    /// Имя интерфейса, которое присвоило ядро.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Read for TunDevice {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.fd.read(buf)
    }
}

impl Write for TunDevice {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.fd.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.fd.flush()
    }
}

fn c_str_to_string(bytes: &[u8]) -> String {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..len]).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_str_to_string_truncates_at_nul() {
        let b = [b'a', b'b', 0, b'c'];
        assert_eq!(c_str_to_string(&b), "ab");
    }

    #[test]
    fn c_str_to_string_no_nul_returns_all() {
        let b = &b"ab"[..];
        assert_eq!(c_str_to_string(b), "ab");
    }
}
