//! Реестр модулей панели: единственный источник истины об именах/пакетах/путях.

/// Тип модуля: внешний бинарный демон или опциональный пакет.
#[allow(dead_code)] // потребители (детект, установка) — задачи 1.2+
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleKind {
    Binary,
    Package,
}

/// Дескриптор модуля.
#[allow(dead_code)] // потребители (детект, установка) — задачи 1.2+
#[derive(Debug, Clone)]
pub struct Module {
    pub id: &'static str,
    pub title: &'static str,
    pub kind: ModuleKind,
    pub binary: Option<&'static str>,
    pub paths: &'static [&'static str],
    pub version_args: Option<&'static [&'static str]>,
    pub version_parser: Option<fn(&str) -> Option<String>>,
    pub feed_package: Option<&'static str>,
    pub release_asset: Option<&'static str>,
    pub build_resource: Option<&'static str>,
    pub daemon: Option<&'static str>,
}

pub fn parse_mihomo_version(output: &str) -> Option<String> {
    nfqws2_mihomo::Version::parse_from_output(output).map(|v| v.version)
}

const TRUSTED_PATHS: &[&str] = &[
    "/opt/bin",
    "/opt/sbin",
    "/opt/usr/bin",
    "/usr/bin",
    "/usr/sbin",
];

/// Начальный реестр. Инварианты — в [`registry_is_valid`].
pub static REGISTRY: &[Module] = &[
    Module {
        id: "mihomo",
        title: "Mihomo",
        kind: ModuleKind::Binary,
        binary: Some("mihomo"),
        paths: TRUSTED_PATHS,
        version_args: Some(&["-v"]),
        version_parser: Some(parse_mihomo_version),
        feed_package: Some("nfqws2-strategy-mihomo"),
        release_asset: None,
        build_resource: None,
        daemon: Some("mihomo"),
    },
    Module {
        id: "n2s-awg-engine",
        title: "Движок AmneziaWG (n2s-awg-engine)",
        kind: ModuleKind::Binary,
        binary: Some("n2s-awg-engine"),
        paths: TRUSTED_PATHS,
        // У бинаря нет `--version` (`rust/awg-engine/src/main.rs`): версия
        // берётся из пакета фида, иначе state=unknown + sha256 файла.
        version_args: None,
        version_parser: None,
        feed_package: Some("nfqws2-strategy-awg-engine"),
        release_asset: Some("awg-engine-linux-{arch}.tar.gz"),
        build_resource: Some("n2s-awg-engine"),
        daemon: None,
    },
    Module {
        id: "awgtun-cli",
        title: "awgtun-cli",
        kind: ModuleKind::Binary,
        binary: Some("awgtun-cli"),
        paths: TRUSTED_PATHS,
        version_args: None,
        version_parser: None,
        feed_package: Some("nfqws2-strategy-awgtun"),
        release_asset: None,
        build_resource: None,
        daemon: None,
    },
    // Опциональные пакеты фида: детект по `modules/<id>/nfqws2-<id>`.
    Module {
        id: "trace",
        title: "Трассировка (trace)",
        kind: ModuleKind::Package,
        binary: None,
        paths: &[],
        version_args: None,
        version_parser: None,
        feed_package: Some("nfqws2-strategy-trace"),
        release_asset: None,
        build_resource: None,
        daemon: None,
    },
    Module {
        id: "tgws",
        title: "TG WS (tgws)",
        kind: ModuleKind::Package,
        binary: None,
        paths: &[],
        version_args: None,
        version_parser: None,
        feed_package: Some("nfqws2-strategy-tgws"),
        release_asset: None,
        build_resource: None,
        daemon: None,
    },
    Module {
        id: "geo",
        title: "Geo (geo)",
        kind: ModuleKind::Package,
        binary: None,
        paths: &[],
        version_args: None,
        version_parser: None,
        feed_package: Some("nfqws2-strategy-geo"),
        release_asset: None,
        build_resource: None,
        daemon: None,
    },
];

/// Проверяет инварианты реестра: уникальные `id`, у `Binary` есть `binary` и
/// источник установки, `feed_package` только `nfqws2-strategy-*`, пути без `..`
/// и только из `/opt/` или `/usr/`.
#[allow(dead_code)] // потребитель — детект (1.2) и тесты
pub fn registry_is_valid() -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for m in REGISTRY {
        if !seen.insert(m.id) {
            return Err(format!("дублируется id `{}`", m.id));
        }
        if m.kind == ModuleKind::Binary && m.binary.is_none() {
            return Err(format!("`{}`: у Binary нет binary", m.id));
        }
        if m.feed_package.is_none() && m.release_asset.is_none() && m.build_resource.is_none() {
            return Err(format!("`{}`: нет источника установки", m.id));
        }
        if let Some(pkg) = m.feed_package {
            if !pkg.starts_with("nfqws2-strategy-") || pkg.contains(char::is_whitespace) {
                return Err(format!("`{}`: недопустимый feed_package `{pkg}`", m.id));
            }
        }
        for p in m.paths {
            if p.contains("..") || !(p.starts_with("/opt/") || p.starts_with("/usr/")) {
                return Err(format!("`{}`: путь `{p}` вне whitelist", m.id));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_valid_accepts_initial_registry() {
        assert_eq!(registry_is_valid(), Ok(()));
    }

    #[test]
    fn registry_contains_mihomo() {
        let m = REGISTRY.iter().find(|m| m.id == "mihomo").expect("mihomo");
        assert_eq!(m.kind, ModuleKind::Binary);
        assert_eq!(m.binary, Some("mihomo"));
        assert_eq!(m.feed_package, Some("nfqws2-strategy-mihomo"));
    }

    #[test]
    fn registry_contains_engine_modules() {
        let engine = REGISTRY
            .iter()
            .find(|m| m.id == "n2s-awg-engine")
            .expect("n2s-awg-engine");
        assert_eq!(engine.kind, ModuleKind::Binary);
        assert_eq!(engine.binary, Some("n2s-awg-engine"));
        assert_eq!(engine.feed_package, Some("nfqws2-strategy-awg-engine"));
        assert_eq!(engine.build_resource, Some("n2s-awg-engine"));
        assert!(engine.version_args.is_none());
        let awgtun = REGISTRY
            .iter()
            .find(|m| m.id == "awgtun-cli")
            .expect("awgtun-cli");
        assert_eq!(awgtun.binary, Some("awgtun-cli"));
        assert_eq!(awgtun.feed_package, Some("nfqws2-strategy-awgtun"));
        assert!(awgtun.version_args.is_none());
    }

    #[test]
    fn package_module_registry_contains_optional_packages() {
        for (id, pkg) in [
            ("trace", "nfqws2-strategy-trace"),
            ("tgws", "nfqws2-strategy-tgws"),
            ("geo", "nfqws2-strategy-geo"),
        ] {
            let m = REGISTRY
                .iter()
                .find(|m| m.id == id)
                .unwrap_or_else(|| panic!("{id}"));
            assert_eq!(m.kind, ModuleKind::Package);
            assert_eq!(m.binary, None);
            assert_eq!(m.feed_package, Some(pkg));
        }
    }

    #[test]
    fn mihomo_version_parser_parses_v_output() {
        let parser = REGISTRY[0].version_parser.expect("parser");
        assert_eq!(
            parser("Mihomo Meta v1.19.36 linux mipsle with go1.24\n").as_deref(),
            Some("1.19.36")
        );
        assert_eq!(parser("garbage"), None);
    }
}
