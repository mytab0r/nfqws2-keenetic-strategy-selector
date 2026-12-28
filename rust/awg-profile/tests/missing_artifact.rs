//! Интеграционный тест пункта 2.3.2 change `rust-awg-engine`:
//! отсутствие бинарника `n2s-awg-engine` даёт явную ошибку со ссылкой на
//! сборку под архитектуру, Runner не вызывается.
//!
//! Не существует на базе f02f96a → rc=101 (цель не найдена), с фиксом — 0.
//! См. урок L-044 в agents/memory/lessons.md.

use nfqws2_router_command::{Diagnostic, Runner};
use nfqws2_store::Store;
use std::{
    fs, io,
    sync::{Arc, Mutex},
    time::Instant,
};

#[allow(clippy::type_complexity)]
type Calls = Arc<Mutex<Vec<(String, Vec<String>)>>>;

#[allow(clippy::type_complexity)]
struct FailMock {
    calls: Calls,
}

impl FailMock {
    fn new() -> (Self, Calls) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                calls: calls.clone(),
            },
            calls,
        )
    }
}

impl Runner for FailMock {
    fn run(&self, program: &str, args: &[&str], _: Instant) -> io::Result<String> {
        self.calls.lock().unwrap().push((
            program.to_owned(),
            args.iter().map(|s| (*s).to_owned()).collect(),
        ));
        Err(io::Error::new(io::ErrorKind::NotFound, program))
    }

    fn run_input_diagnostic(
        &self,
        _program: &str,
        _args: &[&str],
        _stdin: &[u8],
        _deadline: Instant,
    ) -> io::Result<Diagnostic> {
        unreachable!("runner must not be called for missing artifact")
    }
}

fn kernel_root() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("proc/sys/kernel")).unwrap();
    fs::write(
        dir.path().join("proc/version"),
        "Linux version 6.6.144 (openwrt@builder) #1 SMP\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("proc/modules"),
        "xt_other 12345 0 - Live 0x00000000\n",
    )
    .unwrap();
    dir
}

fn spec(iface: &str) -> nfqws2_awg_profile::client::Spec {
    const OWN: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    nfqws2_awg_profile::client::Spec {
        id: "profile1".into(),
        iface: iface.into(),
        conf: format!(
            "[Interface]\nPrivateKey = {OWN}\nAddress = 10.9.0.2/24\nDNS = 1.1.1.1\nMTU = 1420\nListenPort = 51820\n[Peer]\nPublicKey = {OWN}\nEndpoint = 192.0.2.10:443\nAllowedIPs = 0.0.0.0/0\n"
        ),
        endpoint: "192.0.2.10:443".into(),
        outer: None,
        permanent: false,
        warp_probe: false,
    }
}

#[test]
fn missing_artifact_reports_build_for_architecture() {
    let root = kernel_root();
    let runtime =
        nfqws2_awg_profile::runtime::Runtime::new(root.path(), root.path().join("engine"));
    let spec = spec("awg3");
    let db = Store::open(root.path().join("data")).unwrap();
    let (mock, calls) = FailMock::new();
    let error = nfqws2_awg_profile::client::linux::start_router(
        &runtime,
        spec,
        &[],
        false,
        false,
        None,
        Box::new(mock),
        &db,
    )
    .err()
    .expect("expected engine-unavailable error");
    let message = error.to_string();
    let arch = std::env::consts::ARCH;
    assert!(message.contains("движок недоступен"), "{message}");
    assert!(
        message.contains("артефакт n2s-awg-engine отсутствует"),
        "{message}"
    );
    assert!(message.contains(arch), "{message}");
    assert!(calls.lock().unwrap().is_empty(), "{calls:?}");
}

type TempDir = tempfile::TempDir;
