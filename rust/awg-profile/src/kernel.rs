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
        Ok(Diagnostic { success: true, .. }) => Ok(true),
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
}
