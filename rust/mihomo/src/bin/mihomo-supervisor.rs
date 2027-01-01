//! Foreground mihomo supervisor CLI.

use nfqws2_mihomo::{run_supervisor, Binary, SupervisorConfig};
use std::{env, error::Error, path::PathBuf, process::ExitCode};

const USAGE: &str = "\
mihomo-supervisor — foreground mihomo process supervisor

USAGE:
    mihomo-supervisor --data-dir <dir> [options]

OPTIONS:
    --data-dir <dir>       panel data dir; mihomo files live in <dir>/mihomo/
    --binary <path>        mihomo binary (default: discover mihomo/mihomo-rs)
    --config <path>        config file (default: <data-dir>/mihomo/config.yaml)
    --log <path>           log file (default: <data-dir>/mihomo/mihomo.log)
    --max-log-bytes <n>    rotate log above this size (default: 1048576)
    --max-restarts <n>     stop after n restarts (default: unlimited)
    -h, --help             show this help
";

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mihomo-supervisor: {e}");
            ExitCode::from(1)
        }
    }
}

fn real_main() -> Result<(), Box<dyn Error>> {
    let mut data_dir: Option<PathBuf> = None;
    let mut binary: Option<PathBuf> = None;
    let mut config: Option<PathBuf> = None;
    let mut log: Option<PathBuf> = None;
    let mut max_log_bytes: Option<u64> = None;
    let mut max_restarts: Option<u32> = None;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| -> Result<String, String> {
            args.next()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(());
            }
            "--data-dir" => data_dir = Some(PathBuf::from(value("--data-dir")?)),
            "--binary" => binary = Some(PathBuf::from(value("--binary")?)),
            "--config" => config = Some(PathBuf::from(value("--config")?)),
            "--log" => log = Some(PathBuf::from(value("--log")?)),
            "--max-log-bytes" => {
                max_log_bytes = Some(value("--max-log-bytes")?.parse()?);
            }
            "--max-restarts" => {
                let raw = value("--max-restarts")?;
                max_restarts = Some(
                    raw.parse()
                        .map_err(|_| format!("invalid --max-restarts: {raw}"))?,
                );
            }
            other => return Err(format!("unknown argument: {other}\n\n{USAGE}").into()),
        }
    }

    let data_dir = data_dir.ok_or("--data-dir is required")?;
    let binary = match binary {
        Some(path) => path,
        None => Binary::discover().map_err(|e| e.to_string())?.path,
    };
    let dir = data_dir.join("mihomo");
    let mut cfg = SupervisorConfig::for_data_dir(binary, &data_dir);
    cfg.config = config.unwrap_or(dir.join("config.yaml"));
    cfg.log_path = log.unwrap_or(dir.join("mihomo.log"));
    if let Some(n) = max_log_bytes {
        cfg.max_log_bytes = n;
    }
    cfg.max_restarts = max_restarts;
    run_supervisor(&cfg)?;
    Ok(())
}
