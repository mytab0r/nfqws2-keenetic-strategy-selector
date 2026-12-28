//! Пункт 2.5.1 change `rust-awg-engine`:
//! наличие бинарника `n2s-awg-engine` в ресурсах сборки отражается в
//! статусе движка preflight (`engine == "rust-userspace"`, `installed`).
//! Тест не существует на базе → красный прогон (no test target named).
//! С фиксом — зелёный.
//!
//! Mock `Runner` не вызывается: движок выбирается по наличию файла,
//! а не по запуску чего-либо (как и missing_artifact.rs).

use nfqws2_awg_profile::runtime::Runtime;

#[test]
fn preflight_engine_present_reports_rust_userspace() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("sys/class/net/awg3")).unwrap();
    std::fs::write(dir.path().join("n2s-awg-engine"), b"\x7fELF fake engine").unwrap();
    let rt = Runtime::new(dir.path(), dir.path().join("n2s-awg-engine"));
    let status = rt.engine();
    assert_eq!(status["engine"], "rust-userspace", "{status}");
    assert_eq!(status["installed"], true, "{status}");
}

#[test]
fn preflight_engine_absent_reports_none() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("sys/class/net/awg3")).unwrap();
    let rt = Runtime::new(dir.path(), dir.path().join("n2s-awg-engine"));
    let status = rt.engine();
    assert_eq!(status["engine"], "none", "{status}");
    assert_eq!(status["installed"], false, "{status}");
}
