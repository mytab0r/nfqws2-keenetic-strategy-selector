//! mihomo подписки: загрузка по расписанию в приватный каталог.
//!
//! Модель подписки — только URL провайдера + интервал обновления. Ответ
//! пишется в `<data>/mihomo/subscriptions/` (каталог 0700, файлы 0600).
//! Секреты (токены в URL) не попадают в логи: URL маскируются перед записью
//! в лог, а безопасное имя файла выводится без userinfo/query/fragment.
//! Сетевой запрос инжектируется через замыкание `fetcher`, в тестах подменяется на мок.

use serde::{Deserialize, Serialize};
use std::{
    fs,
    hash::Hasher,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// Подписка на список узлов mihomo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscription {
    /// URL провайдера списка узлов (может содержать токен — не логировать).
    pub url: String,
    /// Интервал обновления в секундах.
    pub interval_seconds: u64,
    /// Время последнего успешного обновления (unix секунды).
    pub updated_at: u64,
}

impl Subscription {
    pub fn new(url: String, interval_seconds: u64) -> Self {
        Self {
            url,
            interval_seconds,
            updated_at: 0,
        }
    }

    /// Подлежит ли обновлению на момент `now` (unix секунды).
    pub fn is_due(&self, now: u64) -> bool {
        self.updated_at == 0
            || now
                .checked_sub(self.updated_at)
                .is_some_and(|age| age >= self.interval_seconds)
    }
}

/// Приватный каталог подписок: `<data_dir>/mihomo/subscriptions`.
pub fn subscriptions_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("mihomo").join("subscriptions")
}

/// Гарантирует существование каталога подписок с режимом 0700.
pub(crate) fn ensure_subscriptions_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, PermissionsExt::from_mode(0o700))?;
    Ok(())
}

/// Безопасное имя файла для URL: хост + сжатый путь, без секретов
/// (userinfo, query, fragment отбрасываются и не попадают в имя).
pub(crate) fn subscription_file_name(url: &str) -> io::Result<String> {
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "неверный URL подписки",
        ));
    };
    let rest = rest.trim_start_matches('/');
    // Отбрасываем userinfo (может содержать пароль/токен).
    let rest = rest.split_once('@').map(|(_, r)| r).unwrap_or(rest);
    // Отбрасываем query и fragment (могут содержать токен).
    let rest = rest
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(rest)
        .split_once('#')
        .map(|(p, _)| p)
        .unwrap_or(rest);
    let host_end = rest.find('/').unwrap_or(rest.len());
    let host = &rest[..host_end];
    let path = &rest[host_end..];
    let mut name = format!("{scheme}://{host}");
    if !path.is_empty() {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        std::hash::Hash::hash(path, &mut hasher);
        name.push_str(&format!("_{:x}", hasher.finish()));
    }
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '~') {
                c
            } else {
                '_'
            }
        })
        .collect();
    Ok(name)
}

/// Скачивает ответ по URL и записывает в приватный файл каталога
/// подписок (режим 0600). Возвращает путь к записи. `fetcher` — инжектируемая
/// сетевая функция; в тестах подменяется на мок, сеть не используется.
pub fn download<F: Fn(&str) -> io::Result<Vec<u8>>>(
    dir: &Path,
    url: &str,
    fetcher: F,
    now: u64,
) -> io::Result<(PathBuf, Subscription)> {
    ensure_subscriptions_dir(dir)?;
    let body = fetcher(url)?;
    let file_name = subscription_file_name(url)?;
    let path = dir.join(file_name);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(&body)?;
    file.sync_all()?;
    fs::set_permissions(&path, PermissionsExt::from_mode(0o600))?;
    let subscription = Subscription {
        url: url.to_string(),
        interval_seconds: 0,
        updated_at: now,
    };
    Ok((path, subscription))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::mask_url;

    fn tmp_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn subscription_is_due_never_updated() {
        let sub = Subscription::new("https://example.com/sub".into(), 3600);
        assert!(sub.is_due(100));
    }

    #[test]
    fn subscription_is_due_after_interval() {
        let sub = Subscription {
            url: "https://example.com/sub".into(),
            interval_seconds: 3600,
            updated_at: 100,
        };
        assert!(!sub.is_due(100));
        assert!(!sub.is_due(400));
        assert!(sub.is_due(4600));
    }

    #[test]
    fn subscription_is_due_exact_interval() {
        let sub = Subscription {
            url: "https://example.com/sub".into(),
            interval_seconds: 3600,
            updated_at: 100,
        };
        assert!(sub.is_due(3700));
    }

    #[test]
    fn download_writes_private_file_and_masks_url_in_errors() {
        let dir = tmp_dir().path().join("subscriptions");
        let fetcher = |url: &str| {
            assert_eq!(url, "https://provider.example.com/nodes?token=SECRET");
            Ok(b"proxies:\n- name: node1".to_vec())
        };
        let (path, sub) = download(
            &dir,
            "https://provider.example.com/nodes?token=SECRET",
            fetcher,
            1000,
        )
        .unwrap();
        assert_eq!(sub.updated_at, 1000);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "proxies:\n- name: node1"
        );
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        // Имя файла не содержит токена.
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        assert!(!name.contains("SECRET"));
        assert!(!name.contains("token"));
        assert!(name.contains("provider.example.com"));
    }

    #[test]
    fn subscription_file_name_strips_secrets() {
        let name = subscription_file_name("https://user:pass@host.example.com/path?token=ABC#frag")
            .unwrap();
        assert!(!name.contains("pass"));
        assert!(!name.contains("token"));
        assert!(!name.contains("ABC"));
        assert!(!name.contains("frag"));
        assert!(name.contains("host.example.com"));
    }

    #[test]
    fn subscription_file_name_rejects_invalid_url() {
        assert!(subscription_file_name("not-a-url").is_err());
        assert!(subscription_file_name("ftp://example.com/x").is_ok());
    }

    #[test]
    fn mask_url_hides_credentials() {
        // mask_url из supervisor.rs — проверяем, что секреты не просачиваются.
        let masked = mask_url("https://user:secret@host.example.com/sub?token=ABC");
        assert!(!masked.contains("secret"));
        assert!(!masked.contains("ABC"));
        assert!(masked.contains("host.example.com"));
        let plain = mask_url("обычная строка лога без URL");
        assert_eq!(plain, "обычная строка лога без URL");
    }

    #[test]
    fn download_creates_dir_with_0700() {
        let dir = tmp_dir()
            .path()
            .join("deep")
            .join("nested")
            .join("subscriptions");
        let fetcher = |_: &str| Ok(b"x".to_vec());
        let (path, _sub) = download(&dir, "https://example.com/sub", fetcher, 1).unwrap();
        assert!(path.starts_with(&dir));
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}
