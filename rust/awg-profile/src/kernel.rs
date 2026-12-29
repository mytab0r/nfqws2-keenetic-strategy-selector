//! Kernel `kmod-amneziawg` mode: selection, capability probe and diagnostics.
//!
//! The kernel is preferred when loaded. Compatibility is probed by applying the
//! profile, never by comparing a version: a rejected profile means the kernel
//! does not implement the required AWG parameters and userspace must be used.

use nfqws2_router_command::{Diagnostic, Runner};
use std::{
    io,
    path::Path,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Mode {
    Kernel,
    Userspace,
}

/// Kernel mode when `kmod-amneziawg` is loaded, userspace otherwise.
pub(crate) fn mode(root: &Path) -> Mode {
    if root.join("sys/module/amneziawg").exists() {
        Mode::Kernel
    } else {
        Mode::Userspace
    }
}

/// Apply the profile INI to a kernel device. `Ok(false)` means this kernel path
/// cannot apply the profile — the kernel lacks a parameter (`EINVAL`/
/// `EOPNOTSUPP`) or the `awg` tool does not recognize an extension — so
/// userspace is required. Any other refusal is an explicit error carrying the
/// tool's diagnostic; a missing `awg` names its package.
pub(crate) fn apply(
    run: &dyn Runner,
    iface: &str,
    conf: &str,
    budget: Duration,
) -> io::Result<bool> {
    let deadline = Instant::now() + budget;
    match run.run_input_diagnostic(
        "awg",
        &["setconf", iface, "/dev/stdin"],
        conf.as_bytes(),
        deadline,
    ) {
        Ok(Diagnostic { success: true, .. }) => verify_parameters(run, iface, conf, deadline),
        Ok(Diagnostic {
            success: false,
            stderr,
            ..
        }) if unsupported(&stderr) => Ok(false),
        Ok(Diagnostic { stderr, .. }) => Err(io::Error::other(format!(
            "ядро отклонило профиль AWG: {}",
            refusal_reason(&stderr)
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(io::Error::other(
            "инструмент awg не найден (пакет amneziawg-tools)",
        )),
        Err(error) => Err(error),
    }
}

/// Probe whether the loaded kmod-amneziawg implements this profile: `awg setconf`
/// accepted (rc=0) → supported; EINVAL/EOPNOTSUPP → unsupported → userspace.
/// Any other refusal is an explicit error carrying the tool's diagnostic.
/// Covered by unit tests in `runtime::tests`; launch falls back via `kernel::apply`.
#[allow(
    dead_code,
    reason = "public API covered by unit tests; launch-path wiring in 3.2.2"
)]
pub(crate) fn profile_supported(
    run: &dyn Runner,
    iface: &str,
    conf: &str,
    deadline: Instant,
) -> io::Result<bool> {
    match run.run_input_diagnostic(
        "awg",
        &["setconf", iface, "/dev/stdin"],
        conf.as_bytes(),
        deadline,
    ) {
        Ok(Diagnostic { success: true, .. }) => Ok(true),
        Ok(Diagnostic { stderr, .. }) if unsupported(&stderr) => Ok(false),
        Ok(Diagnostic { stderr, .. }) => Err(io::Error::other(format!(
            "ядро отклонило профиль AWG: {}",
            refusal_reason(&stderr)
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(io::Error::other(
            "инструмент awg не найден (пакет amneziawg-tools)",
        )),
        Err(error) => Err(error),
    }
}

const AWG_PARAMETERS: [&str; 16] = [
    "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4",
    "I5",
];

fn awg_parameters(conf: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut interface = false;
    for line in conf.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            interface = line.eq_ignore_ascii_case("[Interface]");
            continue;
        }
        if !interface {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if AWG_PARAMETERS.contains(&key) {
            out.push((key.to_owned(), value.trim().to_owned()));
        }
    }
    out
}

fn parameter_signature(conf: &str) -> String {
    let mut params = awg_parameters(conf);
    params.sort();
    params
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(";")
}

/// Ключ кэша capability-пробы: платформа, версия ядра/модуля, набор параметров.
pub(crate) fn probe_key(root: &Path, native: &serde_json::Value, conf: &str) -> String {
    let platform = format!("{:?}", nfqws2_config::platform(root));
    let release = native["kernel_release"].as_str().unwrap_or_default();
    let vermagic = native["module_vermagic"].as_str().unwrap_or_default();
    let loaded = native["amneziawg_loaded"].as_bool().unwrap_or(false);
    let sysfs =
        std::fs::read_to_string(root.join("sys/module/amneziawg/version")).unwrap_or_default();
    format!(
        "{platform}|{release}|{vermagic}|{loaded}|{}|{}",
        sysfs.trim(),
        parameter_signature(conf)
    )
}

/// Прочитать назад параметры AWG после успешного `setconf`. Если ядро или
/// `awg` молча проигнорировали параметр, путь прошивки не поддерживает профиль.
fn verify_parameters(
    run: &dyn Runner,
    iface: &str,
    conf: &str,
    deadline: Instant,
) -> io::Result<bool> {
    let passed = awg_parameters(conf);
    if passed.is_empty() {
        return Ok(true);
    }
    match run.run("awg", &["showconf", iface], deadline) {
        Ok(output) => {
            let readback = awg_parameters(&output);
            Ok(passed.iter().all(|(key, value)| {
                readback
                    .iter()
                    .any(|(seen, got)| seen == key && got == value)
            }))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(io::Error::other(
            "инструмент awg не найден (пакет amneziawg-tools)",
        )),
        Err(_) => Ok(false),
    }
}

/// A rejection that means this kernel path cannot carry the profile, so the
/// userspace engine must take over. The `awg` tool rejects extensions it does
/// not implement while parsing the INI, before the kernel sees them
/// (`Line unrecognized`), and the kernel reports the same class as `EINVAL`.
fn unsupported(stderr: &str) -> bool {
    let text = stderr.to_ascii_lowercase();
    [
        "einval",
        "eopnotsupp",
        "invalid argument",
        "operation not supported",
        "line unrecognized",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

/// A short classified reason: raw stderr may echo configuration lines and keys.
fn refusal_reason(stderr: &str) -> &'static str {
    let text = stderr.to_ascii_lowercase();
    if text.contains("no such device") {
        "интерфейс не найден"
    } else if text.contains("permission denied") || text.contains("operation not permitted") {
        "нет прав"
    } else if text.contains("no such file") {
        "файл не найден"
    } else if text.contains("timed out") || text.contains("timeout") {
        "таймаут инструмента"
    } else {
        "инструмент вернул ошибку"
    }
}

/// Kernel module version for diagnostics only:
/// sysfs → `modinfo -F version` → package version → `unknown`.
pub(crate) fn version(root: &Path, run: &dyn Runner) -> String {
    let installed = |value: &str| {
        let value = value.trim();
        (!value.is_empty()).then(|| value.to_owned())
    };
    if let Ok(value) = std::fs::read_to_string(root.join("sys/module/amneziawg/version")) {
        if let Some(value) = installed(&value) {
            return value;
        }
    }
    // `modinfo -F version` exits nonzero and prints nothing when the module has
    // no version field; that is "unknown", not an error.
    if let Ok(value) = run.run(
        "modinfo",
        &["-F", "version", "amneziawg"],
        Instant::now() + Duration::from_secs(2),
    ) {
        if let Some(value) = installed(&value) {
            return value;
        }
    }
    if let Ok(output) = run.run(
        "opkg",
        &["status", "kmod-amneziawg"],
        Instant::now() + Duration::from_secs(2),
    ) {
        if let Some(value) = output
            .lines()
            .find_map(|line| line.trim().strip_prefix("Version:").and_then(installed))
        {
            return value;
        }
    }
    if let Ok(output) = run.run(
        "apk",
        &["info", "-v", "kmod-amneziawg"],
        Instant::now() + Duration::from_secs(2),
    ) {
        if let Some(value) = output
            .lines()
            .find_map(|line| line.trim().strip_prefix("kmod-amneziawg-"))
        {
            return value.to_owned();
        }
    }
    "unknown".into()
}

/// Verified output of `amneziawg.ko`'s `.modinfo` vermagic entry. Accepts both
/// `vermagic=4.9-ndm-5 SMP ...` and the bare `4.9-ndm-5 SMP ...` string.
fn parse_vermagic(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(data);
    for chunk in text.split(['\0', '\n']) {
        let chunk = chunk.trim();
        if let Some(value) = chunk.strip_prefix("vermagic=") {
            if let Some(token) = value.split_whitespace().next() {
                return Some(token.to_string());
            }
        }
        let mut parts = chunk.split_whitespace();
        let Some(first) = parts.next() else { continue };
        let version_like = first.starts_with(|c: char| c.is_ascii_digit()) && first.contains('.');
        let modinfo_like = first.contains("ndm")
            || parts.next().is_some()
            || chunk.contains("SMP")
            || chunk.contains("mod_unload");
        if version_like && modinfo_like {
            return Some(first.to_string());
        }
    }
    None
}

/// Predicate used by both `native_awg` and `select_engine` for NativeFirmware
/// eligibility: Keenetic (ndm) kernel, xt_WGOBFS loaded, and amneziawg either
/// loaded or present as a module matching this kernel release.
pub(crate) fn native_firmware_eligible(native: &serde_json::Value) -> bool {
    native
        .get("usable")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Whether the native (kernel) AmneziaWG path is usable on this host.
pub(crate) fn native_usable(root: &Path) -> bool {
    native_firmware_eligible(&native_awg(root))
}

const AWG_MODULE_CANDIDATES: [&str; 4] = [
    "opt/etc/awg-manager/modules/amneziawg.ko",
    "opt/lib/modules/amneziawg.ko",
    "lib/modules/amneziawg.ko",
    "usr/lib/amneziawg/amneziawg.ko",
];

/// Read-only, filesystem-only report of the native (kernel) AmneziaWG path.
/// Every negative result names the exact missing piece, including a module
/// built for another kernel release.
pub fn native_awg(root: &Path) -> serde_json::Value {
    use serde_json::json;
    let kernel = std::fs::read_to_string(root.join("proc/version")).unwrap_or_default();
    let kernel = kernel.trim().to_string();
    let modules = std::fs::read_to_string(root.join("proc/modules")).unwrap_or_default();
    let loaded = |name: &str| {
        modules
            .lines()
            .any(|line| line.split_whitespace().next() == Some(name))
    };
    let detected = kernel.contains("ndm");
    let wireguard = loaded("wireguard") || root.join("sys/module/wireguard").exists();
    let obfs_module = loaded("xt_WGOBFS");
    let amneziawg_loaded = root.join("sys/module/amneziawg").exists();
    let kernel_release = std::fs::read_to_string(root.join("proc/sys/kernel/osrelease"))
        .unwrap_or_default()
        .trim()
        .to_string();

    let mut module_path: Option<String> = None;
    let mut module_vermagic: Option<String> = None;
    for candidate in AWG_MODULE_CANDIDATES {
        if let Ok(bytes) = std::fs::read(root.join(candidate)) {
            module_path = Some(candidate.to_string());
            module_vermagic = parse_vermagic(&bytes);
            break;
        }
    }
    let module_matches = module_path.is_some()
        && !kernel_release.is_empty()
        && module_vermagic.as_deref() == Some(kernel_release.as_str());

    let usable = detected && wireguard && obfs_module && (amneziawg_loaded || module_matches);
    let reason = if !detected {
        "нативный AmneziaWG не обнаружен".to_string()
    } else if usable {
        if amneziawg_loaded {
            format!(
                "нативный AmneziaWG доступен: wireguard+xt_WGOBFS, модуль amneziawg загружен (ядро {kernel_release})"
            )
        } else {
            format!(
                "нативный AmneziaWG доступен: wireguard+xt_WGOBFS, amneziawg.ko подходит ядру {kernel_release}"
            )
        }
    } else {
        let mut missing = Vec::new();
        if !wireguard {
            missing.push("wireguard не загружен".to_string());
        }
        if !obfs_module {
            missing.push("xt_WGOBFS не загружен".to_string());
        }
        if !amneziawg_loaded && !module_matches {
            match (&module_path, &module_vermagic) {
                (Some(_), Some(vermagic)) if kernel_release.is_empty() => {
                    missing.push(format!(
                        "amneziawg.ko vermagic {vermagic}, версия ядра не определена"
                    ));
                }
                (Some(_), Some(vermagic)) => {
                    missing.push(format!(
                        "amneziawg.ko vermagic {vermagic} != kernel {kernel_release}"
                    ));
                }
                (Some(path), None) => {
                    missing.push(format!(
                        "amneziawg.ko найден ({path}), vermagic не распознан"
                    ));
                }
                _ => missing.push("amneziawg.ko не найден".to_string()),
            }
        }
        missing.join("; ")
    };

    json!({
        "detected": detected,
        "kernel": kernel,
        "obfs_module": obfs_module,
        "usable": usable,
        "reason": reason,
        "wireguard": wireguard,
        "amneziawg_loaded": amneziawg_loaded,
        "kernel_release": kernel_release,
        "module_path": module_path,
        "module_vermagic": module_vermagic,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, sync::Mutex};

    struct Mock {
        run: Mutex<VecDeque<(&'static str, io::Result<String>)>>,
        input: Mutex<VecDeque<io::Result<Diagnostic>>>,
    }

    impl Mock {
        fn run(replies: Vec<(&'static str, io::Result<String>)>) -> Self {
            Self {
                run: Mutex::new(replies.into()),
                input: Mutex::new(VecDeque::new()),
            }
        }

        fn input(reply: io::Result<Diagnostic>) -> Self {
            Self {
                run: Mutex::new(VecDeque::new()),
                input: Mutex::new(VecDeque::from([reply])),
            }
        }
    }

    impl Runner for Mock {
        fn run(&self, program: &str, _: &[&str], _: Instant) -> io::Result<String> {
            let (expected, reply) = self.run.lock().unwrap().pop_front().unwrap();
            assert_eq!(program, expected);
            reply
        }

        fn run_input_diagnostic(
            &self,
            program: &str,
            _: &[&str],
            _: &[u8],
            _: Instant,
        ) -> io::Result<Diagnostic> {
            assert_eq!(program, "awg");
            self.input.lock().unwrap().pop_front().unwrap()
        }
    }

    #[test]
    fn kernel_module_selects_kernel_mode() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(mode(root.path()), Mode::Userspace);
        std::fs::create_dir_all(root.path().join("sys/module/amneziawg")).unwrap();
        assert_eq!(mode(root.path()), Mode::Kernel);
    }

    #[test]
    fn kernel_version_falls_back_to_package() {
        let root = tempfile::tempdir().unwrap();
        let run = Mock::run(vec![
            ("modinfo", Err(io::Error::from(io::ErrorKind::NotFound))),
            ("opkg", Ok("Version: 6.6.144.3.1.20260906-r1\n".into())),
        ]);
        assert_eq!(version(root.path(), &run), "6.6.144.3.1.20260906-r1");

        // A sysfs version wins over every command.
        std::fs::create_dir_all(root.path().join("sys/module/amneziawg")).unwrap();
        std::fs::write(root.path().join("sys/module/amneziawg/version"), "3.1.0\n").unwrap();
        assert_eq!(version(root.path(), &Mock::run(vec![])), "3.1.0");
    }

    fn rejection(stderr: &str) -> Mock {
        Mock::input(Ok(Diagnostic {
            stdout: String::new(),
            stderr: stderr.into(),
            success: false,
        }))
    }

    /// A parameter the kernel or its tool does not implement switches to
    /// userspace; stderr is classified, not silently swallowed.
    #[test]
    fn kernel_unsupported_profile_switches_to_userspace() {
        for stderr in [
            "Unable to modify interface: Invalid argument",
            "Unable to modify interface: Operation not supported",
            "Line unrecognized: `I1=100-200'\nConfiguration parsing error",
            "Line unrecognized: `HeaderProtectionKey=AAAA'\nConfiguration parsing error",
        ] {
            let run = rejection(stderr);
            assert!(
                !apply(
                    &run,
                    "awg3",
                    "[Interface]\nPrivateKey = secret\n",
                    Duration::from_secs(1)
                )
                .unwrap(),
                "{stderr}"
            );
        }
    }

    /// Any other refusal is an explicit error with a short classified reason;
    /// raw stderr (which can echo configuration lines and keys) never leaks.
    #[test]
    fn kernel_other_refusal_reports_classified_reason_without_stderr() {
        let run = rejection("Unable to modify interface: No such device");
        let message = apply(&run, "awg3", "[Interface]\n", Duration::from_secs(1))
            .unwrap_err()
            .to_string();
        assert!(message.contains("интерфейс не найден"), "{message}");

        let run =
            rejection("Unable to modify interface: Not supported\nHeaderProtectionKey=SECRET");
        let message = apply(&run, "awg3", "[Interface]\n", Duration::from_secs(1))
            .unwrap_err()
            .to_string();
        assert!(message.contains("инструмент вернул ошибку"), "{message}");
        assert!(!message.contains("SECRET"), "{message}");
        assert!(!message.contains("Not supported"), "{message}");
    }

    #[test]
    fn kernel_version_reads_modinfo_and_apk() {
        let root = tempfile::tempdir().unwrap();
        let run = Mock::run(vec![("modinfo", Ok("3.1.20260906\n".into()))]);
        assert_eq!(version(root.path(), &run), "3.1.20260906");

        let run = Mock::run(vec![
            ("modinfo", Err(io::Error::from(io::ErrorKind::NotFound))),
            ("opkg", Err(io::Error::from(io::ErrorKind::NotFound))),
            ("apk", Ok("kmod-amneziawg-6.6.144.3.1.20260906-r1\n".into())),
        ]);
        assert_eq!(version(root.path(), &run), "6.6.144.3.1.20260906-r1");
    }

    #[test]
    fn kernel_missing_tool_names_its_package() {
        let missing = Mock::input(Err(io::Error::from(io::ErrorKind::NotFound)));
        let message = apply(&missing, "awg3", "[Interface]\n", Duration::from_secs(1))
            .unwrap_err()
            .to_string();
        assert!(message.contains("amneziawg-tools"), "{message}");
    }

    fn success_with_readback(reply: io::Result<String>) -> Mock {
        Mock {
            run: Mutex::new(VecDeque::from([("awg", reply)])),
            input: Mutex::new(VecDeque::from([Ok(Diagnostic {
                stdout: String::new(),
                stderr: String::new(),
                success: true,
            })])),
        }
    }

    #[test]
    fn kernel_readback_probe_accepts_matching_parameters() {
        let conf = "[Interface]\nPrivateKey = secret\nJc = 5\nI1 = <b 0x1234>\n[Peer]\n";
        let run = success_with_readback(Ok(
            "[Interface]\nPrivateKey = secret\nJc = 5\nI1 = <b 0x1234>\n".into(),
        ));
        assert!(apply(&run, "awg3", conf, Duration::from_secs(1)).unwrap());
    }

    #[test]
    fn kernel_readback_probe_rejects_missing_or_rejected_parameters() {
        let conf = "[Interface]\nPrivateKey = secret\nJc = 5\nI1 = <b 0x1234>\n[Peer]\n";
        let missing =
            success_with_readback(Ok("[Interface]\nPrivateKey = secret\nJc = 5\n".into()));
        assert!(!apply(&missing, "awg3", conf, Duration::from_secs(1)).unwrap());
        let rejected = success_with_readback(Err(io::Error::other("Invalid argument")));
        assert!(!apply(&rejected, "awg3", conf, Duration::from_secs(1)).unwrap());
    }
}
