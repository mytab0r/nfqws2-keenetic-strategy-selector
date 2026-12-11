//! Single source of truth for repository and feed constants.
//!
//! Часть значений нужна только сборке `compact`, поэтому без неё они выглядят
//! неиспользуемыми; держим их здесь, чтобы адрес фида и имена пакетов не
//! разъезжались по коду.
#![allow(dead_code)]
//! All code and shell scripts must reference these values instead of hardcoding.

/// Our repository (not upstream).
pub const REPO: &str = "mytab0r/nfqws2-keenetic-strategy-selector";

/// Base URL for the gh-pages feed root (no trailing slash).
pub const FEED_BASE_URL: &str =
    "https://raw.githubusercontent.com/mytab0r/nfqws2-keenetic-strategy-selector/gh-pages";

/// Feed paths for update channels.
pub const FEED_STABLE_PATH: &str = "stable/mipsel-3.4_kn";
pub const FEED_DEV_PATH: &str = "dev/mipsel-3.4_kn";

/// Current version from build-time env.
pub const VERSION: &str = match option_env!("N2S_BUILD_VERSION") {
    Some(v) => v,
    None => "dev",
};

/// Channel key in settings.json
pub const SETTINGS_CHANNEL_KEY: &str = "update_channel";

/// Valid update channels
pub const UPDATE_CHANNELS: &[&str] = &["stable", "dev"];

/// Default update channel
pub const DEFAULT_UPDATE_CHANNEL: &str = "stable";

/// Update marker file for resumable installs
pub const UPDATE_MARKER_FILE: &str = "update-marker.json";

/// Compact package base name
pub const COMPACT_BASE_PKG: &str = "nfqws2-strategy-compact";

/// Module packages
pub const MODULE_PACKAGES: &[&str] = &[
    "nfqws2-strategy-runs",
    "nfqws2-strategy-blockcheck",
    "nfqws2-strategy-strategies",
    "nfqws2-strategy-geo",
    "nfqws2-strategy-trace",
    "nfqws2-strategy-tgws",
];

/// Architecture for Keenetic
pub const KEENETIC_ARCH: &str = "mipsel-3.4_kn";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constants() {
        assert_eq!(REPO, "mytab0r/nfqws2-keenetic-strategy-selector");
        assert_eq!(
            FEED_BASE_URL,
            "https://raw.githubusercontent.com/mytab0r/nfqws2-keenetic-strategy-selector/gh-pages"
        );
        assert_eq!(FEED_STABLE_PATH, "stable/mipsel-3.4_kn");
        assert_eq!(FEED_DEV_PATH, "dev/mipsel-3.4_kn");
        assert_eq!(DEFAULT_UPDATE_CHANNEL, "stable");
        assert!(UPDATE_CHANNELS.contains(&DEFAULT_UPDATE_CHANNEL));
    }
}
