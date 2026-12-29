use crate::http::Shared;
use axum::extract::State;
use axum::{
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;

#[derive(Debug, Serialize, Deserialize)]
pub struct PreflightCheck {
    pub id: String,
    pub title: String,
    pub ok: bool,
    pub detail: String,
    pub install: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PreflightResponse {
    pub ok: bool,
    pub checks: Vec<PreflightCheck>,
}

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/system/preflight", get(get_preflight))
        .route("/api/system/preflight/install", post(install_missing))
}

async fn get_preflight(State(state): State<Shared>) -> Json<PreflightResponse> {
    let mut checks = Vec::new();

    // Check /dev/net/tun
    let tun_ok = state.router_root.join("dev/net/tun").exists();
    checks.push(PreflightCheck {
        id: "tun".to_string(),
        title: "TUN устройство".to_string(),
        ok: tun_ok,
        detail: if tun_ok {
            "/dev/net/tun доступен".to_string()
        } else {
            "/dev/net/tun не найден — модуль tun не загружен".to_string()
        },
        install: None,
    });

    // Check iptables
    let iptables_ok = find_in_path("iptables");
    checks.push(PreflightCheck {
        id: "iptables".to_string(),
        title: "iptables".to_string(),
        ok: iptables_ok,
        detail: if iptables_ok {
            "iptables найден в PATH".to_string()
        } else {
            "iptables не найден в PATH".to_string()
        },
        install: None,
    });

    // Check ip6tables
    let ip6tables_ok = find_in_path("ip6tables");
    checks.push(PreflightCheck {
        id: "ip6tables".to_string(),
        title: "ip6tables".to_string(),
        ok: ip6tables_ok,
        detail: if ip6tables_ok {
            "ip6tables найден в PATH".to_string()
        } else {
            "ip6tables не найден в PATH".to_string()
        },
        install: None,
    });

    // Check ipset
    let ipset_ok = find_in_path("ipset");
    checks.push(PreflightCheck {
        id: "ipset".to_string(),
        title: "ipset".to_string(),
        ok: ipset_ok,
        detail: if ipset_ok {
            "ipset найден в PATH".to_string()
        } else {
            "ipset не найден в PATH".to_string()
        },
        install: None,
    });

    // Check ndmc (only on Keenetic - not OpenWrt)
    let platform = nfqws2_config::Resolver::new_at(&state.router_root).platform();
    let is_openwrt = platform == nfqws2_config::Platform::OpenWrt;
    if !is_openwrt {
        let ndmc_ok = find_in_path("ndmc");
        checks.push(PreflightCheck {
            id: "ndmc".to_string(),
            title: "ndmc".to_string(),
            ok: ndmc_ok,
            detail: if ndmc_ok {
                "ndmc найден в PATH".to_string()
            } else {
                "ndmc не найден в PATH".to_string()
            },
            install: None,
        });
    }

    // DNS server and nfqws2 are required for the panel's core features.
    let dns_ok = state
        .router_root
        .join(if is_openwrt {
            "etc/init.d/dnsmasq"
        } else {
            "opt/etc/init.d/S56dnsmasq"
        })
        .exists()
        || find_in_path("dnsmasq");
    checks.push(PreflightCheck {
        id: "dns-server".to_string(),
        title: "DNS-сервер".to_string(),
        ok: dns_ok,
        detail: if dns_ok {
            "dnsmasq найден".to_string()
        } else {
            "dnsmasq не найден".to_string()
        },
        install: if dns_ok {
            None
        } else {
            Some("dnsmasq".to_string())
        },
    });
    let nfqws2_bin = state.router_root.join(if is_openwrt {
        "usr/bin/nfqws2"
    } else {
        "opt/usr/bin/nfqws2"
    });
    let nfqws2_ok = nfqws2_bin.is_file() || find_in_path("nfqws2");
    checks.push(PreflightCheck {
        id: "nfqws2".to_string(),
        title: "nfqws2".to_string(),
        ok: nfqws2_ok,
        detail: if nfqws2_ok {
            "nfqws2 найден".to_string()
        } else {
            "nfqws2 не найден".to_string()
        },
        install: if nfqws2_ok {
            None
        } else {
            Some("nfqws2".to_string())
        },
    });

    // Check AWG engine. Same source as tunnel start (`select_engine` through
    // `Runtime::engine`), so preflight and launch never disagree on the choice.
    let engine = state.awg_runtime.engine();
    let selected = engine["engine"].as_str().unwrap_or("none");
    let reason = engine["reason"].as_str().unwrap_or("причина неизвестна");
    let awg_ok = matches!(selected, "native-firmware" | "rust-userspace" | "kernel");
    checks.push(PreflightCheck {
        id: "awg-engine".to_string(),
        title: "AmneziaWG движок".to_string(),
        ok: awg_ok,
        detail: match selected {
            "native-firmware" => {
                "выбран нативный путь прошивки; собственный движок не запущен".to_string()
            }
            "rust-userspace" => "выбран встроенный Rust-движок n2s-awg-engine".to_string(),
            "kernel" => "выбран kmod-amneziawg (ядро)".to_string(),
            _ => format!(
                "ошибка выбора движка: {reason}; нужен kmod-amneziawg или встроенный Rust-движок"
            ),
        },
        install: if awg_ok {
            None
        } else {
            Some("awg-engine".to_string())
        },
    });

    // Dump tools are family-specific: `wg` on Keenetic firmware (`nwg*`),
    // `awg` on OpenWrt (`awg*`).
    let wg_ok = find_in_path("wg");
    let awg_ok = find_in_path("awg");
    let (wg_needed_ok, awg_needed_ok) = dump_tools_ok(is_openwrt, wg_ok, awg_ok);
    checks.push(PreflightCheck {
        id: "wg".to_string(),
        title: "Инструмент wg".to_string(),
        ok: wg_needed_ok,
        detail: if wg_ok {
            "wg найден в PATH".to_string()
        } else {
            "инструмент wg не найден".to_string()
        },
        install: None,
    });
    checks.push(PreflightCheck {
        id: "awg".to_string(),
        title: "Инструмент awg".to_string(),
        ok: awg_needed_ok,
        detail: if awg_ok {
            "awg найден в PATH".to_string()
        } else {
            "инструмент awg не найден (пакет amneziawg-tools)".to_string()
        },
        install: if awg_ok {
            None
        } else {
            Some(
                "пакет amneziawg-tools из сборки awg-openwrt под версию OpenWrt \
                 (в официальном фиде его нет)"
                    .to_string(),
            )
        },
    });

    let all_ok = checks.iter().all(|c| c.ok);
    Json(PreflightResponse { ok: all_ok, checks })
}

/// package for a preflight check, restricted to what this endpoint may install
fn package_for(id: &str) -> Option<&'static str> {
    match id {
        "dns-server" => Some("dnsmasq"),
        "nfqws2" => Some("nfqws2"),
        _ => None,
    }
}

async fn install_missing(
    State(_state): State<Shared>,
    Json(req): Json<serde_json::Value>,
) -> Json<serde_json::Value> {
    let only = req["id"].as_str().filter(|id| !id.is_empty());
    let ids: Vec<&str> = match only {
        Some(id) => vec![id],
        None => vec!["dns-server", "nfqws2"],
    };
    let mut installed = Vec::new();
    let mut errors = Vec::new();
    for id in ids {
        let Some(pkg) = package_for(id) else {
            errors.push(format!("{id}: установка не поддерживается"));
            continue;
        };
        let Ok((manager, apk)) = crate::packages::find_manager(true) else {
            errors.push(format!("{pkg}: пакетный менеджер не найден"));
            continue;
        };
        let _ = crate::packages::command(&manager, &["update"]).await;
        let args: Vec<&str> = if apk {
            vec!["add", pkg]
        } else {
            vec!["install", pkg]
        };
        match crate::packages::command(&manager, &args).await {
            Ok((true, _)) => installed.push(pkg.to_string()),
            Ok((false, output)) => errors.push(format!("{pkg}: {output}")),
            Err(error) => errors.push(format!("{pkg}: {error}")),
        }
    }
    Json(serde_json::json!({
        "ok": errors.is_empty(),
        "installed": installed,
        "errors": errors,
    }))
}

fn find_in_path(cmd: &str) -> bool {
    find_in(std::env::var_os("PATH").as_deref(), cmd)
}

/// Each dump tool is needed only on its interface family: `wg` on Keenetic
/// firmware (`nwg*`), `awg` on OpenWrt (`awg*`).
fn dump_tools_ok(is_openwrt: bool, wg_ok: bool, awg_ok: bool) -> (bool, bool) {
    (wg_ok || is_openwrt, awg_ok || !is_openwrt)
}

fn find_in(path: Option<&OsStr>, cmd: &str) -> bool {
    path.and_then(|paths| {
        std::env::split_paths(paths)
            .find(|p| {
                let full = p.join(cmd);
                full.metadata().map(|m| m.is_file()).unwrap_or(false)
            })
            .map(|_| ())
    })
    .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    #[test]
    fn preflight_hermetic_path_lookup() {
        let dir = tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir(&bin_dir).unwrap();

        // Create fake iptables executable
        let iptables = bin_dir.join("iptables");
        fs::write(&iptables, "#!/bin/sh\necho fake").unwrap();
        let mut perms = fs::metadata(&iptables).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&iptables, perms).unwrap();

        // Test with custom PATH via injectable function
        assert!(find_in(Some(bin_dir.as_os_str()), "iptables"));
        assert!(!find_in(Some(bin_dir.as_os_str()), "ip6tables"));
        assert!(!find_in(Some(bin_dir.as_os_str()), "ipset"));
        assert!(!find_in(Some(bin_dir.as_os_str()), "ndmc"));
    }

    #[test]
    fn dump_tools_are_required_only_on_their_family() {
        // OpenWrt: `awg` is needed; `wg` is not used for `nwg*` there.
        assert_eq!(dump_tools_ok(true, true, false), (true, false));
        // Keenetic (Entware): `wg` is needed; `awg` is not used for `awg*` there.
        assert_eq!(dump_tools_ok(false, false, true), (false, true));
        // Present tools still satisfy their family.
        assert_eq!(dump_tools_ok(true, false, true), (true, true));
        assert_eq!(dump_tools_ok(false, true, false), (true, true));
    }

    #[test]
    fn only_known_packages_are_installable() {
        assert_eq!(package_for("dns-server"), Some("dnsmasq"));
        assert_eq!(package_for("nfqws2"), Some("nfqws2"));
        assert_eq!(package_for("awg-engine"), None);
    }

    /// Отсутствие артефакта `n2s-awg-engine` в preflight — явная ошибка выбора
    /// движка, а не старое сообщение про `amneziawg-go`. Runner — подставной
    /// (`AppState::open` подставляет `TestRedirectRunner`).
    #[tokio::test]
    async fn preflight_engine_absence_reports_selection_error() {
        use axum::{
            body::{to_bytes, Body},
            http::{Request, StatusCode},
        };
        use tower::ServiceExt;

        let dir = tempdir().unwrap();
        let cfg = nfqws2_config::Config {
            data_dir: dir.path().join("data").display().to_string(),
            ..nfqws2_config::Config::from_resolver(&nfqws2_config::Resolver::new_at(dir.path()))
        };
        let app = crate::http::router(crate::http::AppState::open(cfg, dir.path(), true).unwrap());
        let response = app
            .oneshot(
                Request::get("/api/system/preflight")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let check = json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["id"] == "awg-engine")
            .expect("awg-engine check");
        assert_eq!(check["ok"], false, "{check}");
        let detail = check["detail"].as_str().unwrap();
        assert!(detail.contains("ошибка выбора движка"), "{detail}");
        assert!(
            detail.contains("нужен kmod-amneziawg или встроенный Rust-движок"),
            "{detail}"
        );
    }

    #[test]
    fn preflight_missing_tun_on_temp_root() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();

        let tun_path = root.join("dev/net/tun");
        assert!(!tun_path.exists());
    }
}
