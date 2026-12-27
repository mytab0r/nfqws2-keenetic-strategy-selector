use std::io::Write;
use std::process::ExitCode;

#[derive(Debug)]
#[allow(dead_code)]
enum Args {
    Config { config: String },
    Socket { socket: String },
    Iface { iface: String },
}

#[derive(Debug)]
enum RunOutcome {
    Args(Args),
    Help,
}

#[allow(clippy::never_loop)]
fn run(args: impl Iterator<Item = String>) -> Result<RunOutcome, String> {
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(RunOutcome::Help),
            "-f" | "--config" => {
                let config = args
                    .next()
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                return Ok(RunOutcome::Args(Args::Config { config }));
            }
            "--socket" => {
                let socket = args
                    .next()
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                return Ok(RunOutcome::Args(Args::Socket { socket }));
            }
            other if !other.starts_with('-') => {
                return Ok(RunOutcome::Args(Args::Iface {
                    iface: other.to_string(),
                }));
            }
            _ => return Err(format!("unknown option {arg}")),
        }
    }
    Err("usage: n2s-awg-engine [-f CONFIG | --config CONFIG] [--socket PATH] <IFACE>".to_string())
}

fn print_help() {
    println!(
        "Usage: n2s-awg-engine [-f CONFIG | --config CONFIG] [--socket PATH] <IFACE>\n\
         \n\
         Options:\n\
         -f, --config CONFIG   путь к конфигурационному файлу движка\n\
         --socket PATH         путь к UAPI-сокету (изолированный каталог движка)\n\
         <IFACE>               имя интерфейса AmneziaWG\n\
         --help, -h            эта справка"
    );
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1)) {
        Ok(RunOutcome::Help) => {
            print_help();
            ExitCode::SUCCESS
        }
        Ok(RunOutcome::Args(_args)) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_returns_help_outcome() {
        let result = run(["--help"].into_iter().map(|s| s.to_string()));
        assert!(
            matches!(result, Ok(RunOutcome::Help)),
            "--help should return Help outcome"
        );
    }

    #[test]
    fn config_flag_captures_value() {
        let result = run(["-f", "test-config.json"]
            .into_iter()
            .map(|s| s.to_string()));
        match result.unwrap() {
            RunOutcome::Args(Args::Config { ref config }) => assert_eq!(config, "test-config.json"),
            other => panic!("expected Config, got {other:?}"),
        }
    }

    #[test]
    fn config_long_flag_captures_value() {
        let result = run(["--config", "test-config.json"]
            .into_iter()
            .map(|s| s.to_string()));
        match result.unwrap() {
            RunOutcome::Args(Args::Config { ref config }) => assert_eq!(config, "test-config.json"),
            other => panic!("expected Config, got {other:?}"),
        }
    }

    #[test]
    fn socket_flag_captures_value() {
        let result = run(["--socket", "/tmp/engine.sock"]
            .into_iter()
            .map(|s| s.to_string()));
        match result.unwrap() {
            RunOutcome::Args(Args::Socket { ref socket }) => assert_eq!(socket, "/tmp/engine.sock"),
            other => panic!("expected Socket, got {other:?}"),
        }
    }

    #[test]
    fn unknown_flag_errors() {
        assert!(run(["--unknown"].into_iter().map(|s| s.to_string()),).is_err());
    }

    #[test]
    fn interface_positional_arg() {
        let result = run(["test-interface"].into_iter().map(|s| s.to_string()));
        match result.unwrap() {
            RunOutcome::Args(Args::Iface { ref iface }) => assert_eq!(iface, "test-interface"),
            other => panic!("expected Iface, got {other:?}"),
        }
    }

    #[test]
    fn combined_flags_and_positional() {
        // run() returns on first recognised flag/arg, so -f wins over positional
        let result = run(["-f", "cfg.json", "--socket", "/tmp/s.sock", "awg0"]
            .into_iter()
            .map(|s| s.to_string()));
        match result.unwrap() {
            RunOutcome::Args(Args::Config { ref config }) => assert_eq!(config, "cfg.json"),
            other => panic!("expected Config, got {other:?}"),
        }
    }

    #[test]
    fn missing_value_for_flag_errors() {
        assert!(run(["-f"].into_iter().map(|s| s.to_string()),).is_err());
    }
}
