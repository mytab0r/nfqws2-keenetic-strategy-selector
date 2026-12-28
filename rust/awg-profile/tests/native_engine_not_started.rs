//! Симметричный тест пункта 2.4.2 change `rust-awg-engine`:
//! в режиме `NativeFirmware` userspace-движок не запускается —
//! `runner` не вызывается, набор выполненных команд пуст.
//!
//! Тест не существует на базе (пункт ещё не был реализован) → красный прогон
//! падает с "no test target named". С фиксом — зелёный.

use nfqws2_awg_profile::runtime::{run_userspace_engine, EngineChoice};
use nfqws2_router_command::Runner;
use std::{io, sync::Mutex};
use std::time::{Duration, Instant};

struct Recorded(Mutex<Vec<(String, Vec<String>)>>);

impl Runner for Recorded {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        _: Instant,
    ) -> io::Result<String> {
        self.0.lock().unwrap().push((
            program.to_owned(),
            args.iter().map(|s| (*s).to_owned()).collect(),
        ));
        Ok(String::new())
    }
}

#[test]
fn native_firmware_does_not_start_engine() {
    let recorded = Recorded(Mutex::new(Vec::new()));
    let deadline = Instant::now() + Duration::from_secs(1);
    let ran = run_userspace_engine(
        &EngineChoice::NativeFirmware,
        &recorded,
        "n2s-awg-engine",
        &["-f", "awg3"],
        deadline,
    )
    .unwrap();
    assert_eq!(ran, None);
    assert!(
        recorded.0.lock().unwrap().is_empty(),
        "runner must not be called for NativeFirmware"
    );
}
