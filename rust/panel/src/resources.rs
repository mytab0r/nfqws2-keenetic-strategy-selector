//! Адаптивный бюджет ресурсов панели по железу роутера.
//!
//! Панель должна оставаться отзывчивой на 256 МБ ОЗУ: при слабом железе
//! фоновые задачи получают меньше потоков и длиннее паузы, при сильном —
//! больше. При высокой нагрузке число потоков сжимается до одного.

use std::{fs, path::Path};

/// Консервативные значения, если `/proc` недоступен или пуст.
pub const DEFAULT_RAM_MB: u64 = 256;
pub const DEFAULT_CPUS: usize = 1;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hardware {
    pub ram_mb: u64,
    pub avail_mb: Option<u64>,
    pub cpus: usize,
    pub load: f64,
}

impl Hardware {
    pub fn budget(&self) -> Budget {
        budget(self.ram_mb, self.cpus, self.load)
    }

    pub fn describe(&self, budget: &Budget) -> String {
        let avail = self
            .avail_mb
            .map_or_else(|| "?".to_string(), |v| v.to_string());
        format!(
            "threads={} pause_ms={} queue={} ram_mb={} avail_mb={} cpus={} load={:.2}",
            budget.threads,
            budget.pause_ms,
            budget.queue,
            budget.ram_mb,
            avail,
            budget.cpus,
            budget.load
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize)]
pub struct Budget {
    pub threads: usize,
    pub pause_ms: u64,
    pub queue: usize,
    pub ram_mb: u64,
    pub cpus: usize,
    pub load: f64,
}

/// Чистая функция бюджета: только от четырёх чисел, без чтения `/proc`.
pub fn budget(ram_mb: u64, cpus: usize, load: f64) -> Budget {
    let cpus = cpus.max(1);
    let load = if load.is_finite() && load > 0.0 {
        load
    } else {
        0.0
    };
    let (threads, pause_ms): (usize, u64) = match ram_mb {
        0..=128 => (1, 500),
        129..=256 => (2, 300),
        257..=512 => (4, 150),
        _ => (8, 50),
    };
    let mut threads = threads.min(cpus);
    let mut pause_ms = pause_ms;
    if load > 1.5 * cpus as f64 {
        threads = 1;
        pause_ms = pause_ms.saturating_mul(4);
    }
    Budget {
        threads,
        pause_ms,
        queue: threads * 16,
        ram_mb,
        cpus,
        load,
    }
}

pub fn detect() -> Hardware {
    detect_at(Path::new("/proc"))
}

pub fn detect_at(proc_root: &Path) -> Hardware {
    let meminfo = fs::read_to_string(proc_root.join("meminfo")).unwrap_or_default();
    let cpuinfo = fs::read_to_string(proc_root.join("cpuinfo")).unwrap_or_default();
    let loadavg = fs::read_to_string(proc_root.join("loadavg")).unwrap_or_default();
    Hardware {
        ram_mb: mem_total_mb(&meminfo).unwrap_or(DEFAULT_RAM_MB),
        avail_mb: mem_available_mb(&meminfo),
        cpus: cpu_count(&cpuinfo).unwrap_or(DEFAULT_CPUS),
        load: load_average(&loadavg).unwrap_or(0.0),
    }
}

fn proc_kb(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix(key)?;
        let value = rest.split_ascii_whitespace().next()?.parse::<u64>().ok()?;
        (value > 0).then_some(value)
    })
}

fn mem_total_mb(meminfo: &str) -> Option<u64> {
    proc_kb(meminfo, "MemTotal:")
        .map(|kb| kb.div_ceil(1024))
        .filter(|mb| *mb > 0)
}

fn mem_available_mb(meminfo: &str) -> Option<u64> {
    proc_kb(meminfo, "MemAvailable:").map(|kb| kb / 1024)
}

fn cpu_count(cpuinfo: &str) -> Option<usize> {
    let count = cpuinfo
        .lines()
        .filter(|line| {
            line.split_once(':')
                .is_some_and(|(key, _)| key.trim() == "processor")
        })
        .count();
    (count > 0).then_some(count)
}

fn load_average(loadavg: &str) -> Option<f64> {
    loadavg
        .split_ascii_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_memory_caps_threads_to_single() {
        let b = budget(128, 1, 0.1);
        assert_eq!((b.threads, b.pause_ms, b.queue), (1, 500, 16));
    }

    #[test]
    fn two_hundred_fifty_six_mb_scales_with_cpus() {
        assert_eq!(budget(256, 1, 0.1).threads, 1);
        assert_eq!(budget(256, 2, 0.1).threads, 2);
    }

    #[test]
    fn boundary_between_buckets() {
        assert_eq!(budget(128, 4, 0.0).threads, 1);
        assert_eq!(budget(129, 4, 0.0).threads, 2);
        assert_eq!(budget(256, 4, 0.0).threads, 2);
        assert_eq!(budget(257, 4, 0.0).threads, 4);
        assert_eq!(budget(512, 4, 0.0).threads, 4);
        assert_eq!(budget(513, 4, 0.0).threads, 4);
    }

    #[test]
    fn one_gigabyte_four_cpus_gets_four_to_eight_threads() {
        let b = budget(1024, 4, 0.0);
        assert!((4..=8).contains(&b.threads), "{}", b.threads);
        assert_eq!(b.threads, 4);
        assert!(budget(2048, 8, 0.0).threads > b.threads);
        assert!(b.pause_ms < budget(256, 4, 0.0).pause_ms);
    }

    #[test]
    fn high_load_squeezes_to_one_thread() {
        let b = budget(1024, 4, 6.1);
        assert!(b.load > 1.5 * b.cpus as f64);
        assert!(b.threads <= 1, "{}", b.threads);
        assert_eq!(b.threads, 1);
        assert!(b.pause_ms > budget(1024, 4, 0.0).pause_ms);
        // Exactly 1.5x is not yet "высокая": сохраняем обычный бюджет.
        assert_eq!(budget(1024, 4, 6.0).threads, 4);
    }

    #[test]
    fn parses_proc_files() {
        let mem = "MemTotal:        262144 kB\nMemFree: 100 kB\nMemAvailable:   131072 kB\n";
        assert_eq!(mem_total_mb(mem), Some(256));
        assert_eq!(mem_available_mb(mem), Some(128));
        let cpu = "processor\t: 0\nmodel name\t: x\nprocessor\t: 1\n";
        assert_eq!(cpu_count(cpu), Some(2));
        assert_eq!(load_average("2.50 1.00 0.50 1/100 12345\n"), Some(2.5));
        assert_eq!(mem_total_mb("MemTotal: 0 kB\n"), None);
        assert_eq!(cpu_count(""), None);
        assert_eq!(load_average("garbage"), None);
    }

    #[test]
    fn detect_at_falls_back_to_conservative_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let hw = detect_at(dir.path());
        assert_eq!(hw.ram_mb, DEFAULT_RAM_MB);
        assert_eq!(hw.cpus, DEFAULT_CPUS);
        assert_eq!(hw.load, 0.0);
        assert_eq!(hw.avail_mb, None);

        fs::write(
            dir.path().join("meminfo"),
            "MemTotal: 262144 kB\nMemAvailable: 65536 kB\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("cpuinfo"),
            "processor\t: 0\nprocessor\t: 1\n",
        )
        .unwrap();
        fs::write(dir.path().join("loadavg"), "4.00 2.00 1.00 1/10 1\n").unwrap();
        let hw = detect_at(dir.path());
        assert_eq!(hw.ram_mb, 256);
        assert_eq!(hw.avail_mb, Some(64));
        assert_eq!(hw.cpus, 2);
        assert_eq!(hw.load, 4.0);
        assert_eq!(hw.budget().threads, 1);
        assert!(hw.describe(&hw.budget()).contains("threads=1"));
    }
}
