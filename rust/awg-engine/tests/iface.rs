//! Пункт 2.4.1 change `rust-awg-engine`:
//! перед созданием `awgN` проверять `/sys/class/net` (фикстура), занятость
//! сокета и маркер владельца. Чужой/занятый интерфейс → явная ошибка, без
//! удаления и без перепривязки; `nwg*` движок не трогает никогда.

use n2s_awg_engine::iface_check::check_interface;
use nfqws2_router_command::Runner;
use std::{
    fs,
    io,
    sync::{Arc, Mutex},
    time::Instant,
};

type Calls = Arc<Mutex<Vec<(String, Vec<String>)>>>;

struct CheckMock {
    calls: Calls,
    ok: bool,
    text: String,
}

impl CheckMock {
    fn new(ok: bool, text: String) -> (Self, Calls) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                calls: calls.clone(),
                ok,
                text,
            },
            calls,
        )
    }
}

impl Runner for CheckMock {
    fn run(&self, program: &str, args: &[&str], _: Instant) -> io::Result<String> {
        self.calls
            .lock()
            .unwrap()
            .push((program.to_owned(), args.iter().map(|s| (*s).to_owned()).collect()));
        if self.ok {
            Ok(self.text.clone())
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                self.text.clone(),
            ))
        }
    }

    fn run_input_diagnostic(
        &self,
        _program: &str,
        _args: &[&str],
        _stdin: &[u8],
        _deadline: Instant,
    ) -> io::Result<nfqws2_router_command::Diagnostic> {
        unreachable!("check_interface must not call run_input_diagnostic")
    }
}

fn sys_root(iface: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("sys/class/net").join(iface)).unwrap();
    fs::create_dir_all(dir.path().join("var/run/amneziawg")).unwrap();
    dir
}

#[test]
fn engine_refuses_foreign_interface() {
    // Интерфейс уже есть в /sys/class/net — ошибка, даже не спрашиваем Runner.
    let root = sys_root("awg9");
    let (mock, calls) = CheckMock::new(true, String::new());
    let error = check_interface(root.path(), "awg9", &mock).unwrap_err();
    assert!(
        error.to_string().contains("уже существует"),
        "{error}"
    );
    assert!(calls.lock().unwrap().is_empty(), "{calls:?}");
}

#[test]
fn engine_skips_occupied_name() {
    // sysfs свободен, но `ip link show` удался — сокет занят.
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("var/run/amneziawg")).unwrap();
    let (mock, calls) = CheckMock::new(
        true,
        "9: awg9: <BROADCAST> mtu 1500 qdisc noop\n".into(),
    );
    let error = check_interface(dir.path(), "awg9", &mock).unwrap_err();
    assert!(error.to_string().contains("занят другим процессом"), "{error}");
    let rendered = calls.lock().unwrap();
    assert_eq!(rendered.len(), 1);
    assert_eq!(rendered[0].0, "ip");
    assert_eq!(rendered[0].1, ["link", "show", "awg9"]);
}

#[test]
fn nwg_interface_never_checked() {
    // nwg* — интерфейс прошивки, движок его не трогает даже при существующем
    // sysfs и Runner не вызывается.
    let root = sys_root("nwg9");
    let (_mock, calls) = CheckMock::new(false, "boom".into());
    check_interface(root.path(), "nwg9", &_mock).unwrap();
    assert!(calls.lock().unwrap().is_empty(), "{calls:?}");
}

#[test]
fn free_interface_passes_check() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("var/run/amneziawg")).unwrap();
    let (mock, calls) = CheckMock::new(false, "no such interface".into());
    check_interface(dir.path(), "awg3", &mock).unwrap();
    let rendered = calls.lock().unwrap();
    assert_eq!(rendered.len(), 1);
    assert_eq!(rendered[0].1, ["link", "show", "awg3"]);
}
