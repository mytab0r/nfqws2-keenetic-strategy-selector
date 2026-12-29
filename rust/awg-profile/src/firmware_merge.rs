//! Транзакция `ndmc` для экспорта профиля в прошивку (change 3.4.2).
//!
//! Выполняет шаги `ndmc -c <cmd>` последовательно, снимает дифф
//! `show running-config` до/после и откатывает уже применённые шаги в
//! обратном порядке при первой же ошибке.

use nfqws2_router_command::Runner;
use std::{collections::HashSet, io, time::Instant};

/// Один шаг транзакции: команда и её откат (выполняется в обратном порядке).
#[derive(Debug, Clone)]
pub struct Step {
    pub forward: &'static str,
    pub rollback: &'static str,
}

/// Результат успешной транзакции.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub applied: Vec<&'static str>,
    pub diff: String,
}

/// Выполнить шаги транзакции `ndmc`.
///
/// При ошибке на шаге `k` откатываются уже применённые шаги `0..k` в
/// обратном порядке (их `rollback`-команды) и возвращается ошибка шага `k`.
pub fn transact(run: &dyn Runner, steps: &[Step], deadline: Instant) -> io::Result<Transaction> {
    let before = running_config(run, deadline)?;
    let mut applied: Vec<&'static str> = Vec::with_capacity(steps.len());
    let mut rollbacks: Vec<&'static str> = Vec::with_capacity(steps.len());
    for step in steps {
        match run.run("ndmc", &["-c", step.forward], deadline) {
            Ok(_) => {
                applied.push(step.forward);
                rollbacks.push(step.rollback);
            }
            Err(error) => {
                for rolled in rollbacks.iter().rev() {
                    let _ = run.run("ndmc", &["-c", rolled], deadline);
                }
                return Err(error);
            }
        }
    }
    let after = running_config(run, deadline)?;
    Ok(Transaction {
        applied,
        diff: diff_text(&before, &after),
    })
}

fn running_config(run: &dyn Runner, deadline: Instant) -> io::Result<String> {
    run.run("ndmc", &["-c", "show running-config"], deadline)
}

/// Построчный дифф: строки, которые есть в `after`, но нет в `before`,
/// в порядке `after` (добавленные). Порядок `before` не важен для диффа
/// конфига — достаточно множества текущих строк.
fn diff_text(before: &str, after: &str) -> String {
    let before: HashSet<&str> = before.lines().collect();
    let mut added: Vec<String> = Vec::new();
    for line in after.lines() {
        if !before.contains(line) {
            added.push(format!("+ {line}"));
        }
    }
    added.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;

    #[derive(Clone, Debug)]
    struct Call {
        program: String,
        args: Vec<String>,
    }

    struct MockRunner {
        responses: Mutex<Vec<(String, Vec<String>, Result<String, ()>)>>,
        calls: Mutex<Vec<Call>>,
    }

    impl MockRunner {
        fn new() -> Self {
            Self {
                responses: Mutex::new(Vec::new()),
                calls: Mutex::new(Vec::new()),
            }
        }
        fn push(&self, program: &str, args: &[&str], response: Result<&str, ()>) {
            self.responses.lock().unwrap().push((
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect(),
                response.map(str::to_owned).map_err(|()| ()),
            ));
        }
    }

    impl Runner for MockRunner {
        fn run(&self, program: &str, args: &[&str], _: Instant) -> io::Result<String> {
            self.calls.lock().unwrap().push(Call {
                program: program.to_owned(),
                args: args.iter().map(|a| (*a).to_owned()).collect(),
            });
            let key = (
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>(),
            );
            let mut responses = self.responses.lock().unwrap();
            if let Some(pos) = responses.iter().position(|(p, a, _)| {
                p.as_str() == key.0.as_str() && a.as_slice() == key.1.as_slice()
            }) {
                let (_, _, response) = responses.remove(pos);
                match response {
                    Ok(output) => Ok(output),
                    Err(()) => Err(io::Error::new(io::ErrorKind::Other, "ndmc rejected")),
                }
            } else {
                Ok(String::new())
            }
        }
    }

    impl MockRunner {
        fn calls(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }
    }

    const BEFORE: &str = "interface GigabitEthernet0\n    description WAN\n!\n";
    const AFTER: &str = "interface GigabitEthernet0\n    description WAN\n\
        interface Wireguard0\n    wireguard private-key KEY\n!\n";

    #[test]
    fn transact_applies_all_steps_and_returns_diff() {
        let run = MockRunner::new();
        run.push("ndmc", &["-c", "show running-config"], Ok(BEFORE));
        run.push("ndmc", &["-c", "interface Wireguard0 create"], Ok(""));
        run.push("ndmc", &["-c", "interface Wireguard0 peer KEY"], Ok(""));
        run.push("ndmc", &["-c", "show running-config"], Ok(AFTER));

        let steps = [
            Step {
                forward: "interface Wireguard0 create",
                rollback: "no interface Wireguard0",
            },
            Step {
                forward: "interface Wireguard0 peer KEY",
                rollback: "no interface Wireguard0 peer KEY",
            },
        ];
        let tx = transact(&run, &steps, Instant::now() + Duration::from_secs(5)).unwrap();
        assert_eq!(
            tx.applied,
            vec![
                "interface Wireguard0 create",
                "interface Wireguard0 peer KEY"
            ]
        );
        assert!(tx.diff.contains("+ interface Wireguard0"));
        assert!(tx.diff.contains("+     wireguard private-key KEY"));

        let calls = run.calls();
        assert_eq!(calls[0].args, ["-c", "show running-config"]);
        assert_eq!(calls[1].args, ["-c", "interface Wireguard0 create"]);
        assert_eq!(calls[2].args, ["-c", "interface Wireguard0 peer KEY"]);
        assert_eq!(calls[3].args, ["-c", "show running-config"]);
    }

    #[test]
    fn transact_rolls_back_applied_steps_on_error() {
        let run = MockRunner::new();
        run.push("ndmc", &["-c", "show running-config"], Ok(BEFORE));
        run.push("ndmc", &["-c", "interface Wireguard0 create"], Ok(""));
        run.push("ndmc", &["-c", "interface Wireguard0 peer KEY"], Err(()));
        run.push("ndmc", &["-c", "no interface Wireguard0"], Ok(""));
        run.push("ndmc", &["-c", "show running-config"], Ok(BEFORE));

        let steps = [
            Step {
                forward: "interface Wireguard0 create",
                rollback: "no interface Wireguard0",
            },
            Step {
                forward: "interface Wireguard0 peer KEY",
                rollback: "no interface Wireguard0 peer KEY",
            },
        ];
        let err = transact(&run, &steps, Instant::now() + Duration::from_secs(5)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);

        let calls = run.calls();
        // apply create, apply peer (fails), rollback create — в любом порядке вызовов
        assert!(calls
            .iter()
            .any(|c| c.args == ["-c", "interface Wireguard0 create"]));
        assert!(calls
            .iter()
            .any(|c| c.args == ["-c", "interface Wireguard0 peer KEY"]));
        assert!(calls
            .iter()
            .any(|c| c.args == ["-c", "no interface Wireguard0"]));
        // rollback 2 (peer) не должен вызываться, так как шаг 2 не применялся
        assert!(!calls
            .iter()
            .any(|c| c.args == ["-c", "no interface Wireguard0 peer KEY"]));
    }

    #[test]
    fn diff_excludes_unchanged_lines() {
        let before = "interface Wireguard0\n    wireguard private-key KEY\n!\n";
        let after = before;
        let diff = diff_text(before, after);
        assert!(diff.is_empty());
    }
}
