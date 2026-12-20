//! The standard Prometheus process metrics, read from `/proc/self` (Linux; elsewhere
//! nothing is recorded). Names and units are the ones every Prometheus client library
//! uses, so existing dashboards keep working. They go through the same `metrics` the
//! rest of the crate records to, so they reach the recorder `install` set.

use metrics::{Unit, describe_gauge, gauge};

/// Clock ticks per second in `/proc/<pid>/stat`: `USER_HZ`, which is 100 on every
/// Linux architecture Rust targets.
const CLOCK_TICKS: f64 = 100.0;

/// What one scrape reads; a field stays `None` where `/proc` did not say.
#[derive(Debug, Default, PartialEq)]
struct Sample {
    cpu_seconds: Option<f64>,
    resident_bytes: Option<f64>,
    virtual_bytes: Option<f64>,
    open_fds: Option<f64>,
    max_fds: Option<f64>,
    start_time_seconds: Option<f64>,
    threads: Option<f64>,
}

/// Describe the process gauges (call from `install`).
pub(super) fn describe() {
    describe_gauge!(
        "process_cpu_seconds_total",
        Unit::Seconds,
        "Total user and system CPU time spent in seconds."
    );
    describe_gauge!(
        "process_resident_memory_bytes",
        Unit::Bytes,
        "Resident memory size in bytes."
    );
    describe_gauge!(
        "process_virtual_memory_bytes",
        Unit::Bytes,
        "Virtual memory size in bytes."
    );
    describe_gauge!("process_open_fds", "Number of open file descriptors.");
    describe_gauge!(
        "process_max_fds",
        "Maximum number of open file descriptors."
    );
    describe_gauge!(
        "process_start_time_seconds",
        Unit::Seconds,
        "Start time of the process since the Unix epoch in seconds."
    );
    describe_gauge!("process_threads", "Number of OS threads in the process.");
}

/// Read `/proc/self` into the gauges. A no-op where there is no `/proc`.
pub(super) fn collect() {
    let s = read();
    for (name, value) in [
        ("process_cpu_seconds_total", s.cpu_seconds),
        ("process_resident_memory_bytes", s.resident_bytes),
        ("process_virtual_memory_bytes", s.virtual_bytes),
        ("process_open_fds", s.open_fds),
        ("process_max_fds", s.max_fds),
        ("process_start_time_seconds", s.start_time_seconds),
        ("process_threads", s.threads),
    ] {
        if let Some(v) = value {
            gauge!(name).set(v);
        }
    }
}

#[expect(clippy::cast_precision_loss, reason = "gauges are f64")]
fn read() -> Sample {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let mut s = Sample::default();
    if let Some(stat) = read("/proc/self/stat").as_deref().and_then(parse_stat) {
        s.cpu_seconds = Some((stat.utime + stat.stime) as f64 / CLOCK_TICKS);
        s.start_time_seconds = read("/proc/stat")
            .as_deref()
            .and_then(parse_boot_time)
            .map(|boot| boot as f64 + stat.start_ticks as f64 / CLOCK_TICKS);
    }
    if let Some(status) = read("/proc/self/status") {
        s.resident_bytes = status_kib(&status, "VmRSS:");
        s.virtual_bytes = status_kib(&status, "VmSize:");
        s.threads = status_field(&status, "Threads:").map(|n| n as f64);
    }
    s.open_fds = std::fs::read_dir("/proc/self/fd")
        .ok()
        .map(|d| d.count().saturating_sub(1) as f64); // the directory's own descriptor
    s.max_fds = read("/proc/self/limits").as_deref().and_then(parse_max_fds);
    s
}

#[derive(Debug, PartialEq)]
struct Stat {
    utime: u64,
    stime: u64,
    start_ticks: u64,
}

/// Fields 14, 15 and 22 of `/proc/<pid>/stat`. The command (field 2) is in parentheses
/// and may hold spaces and parentheses, so count from the last `)`.
fn parse_stat(stat: &str) -> Option<Stat> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // `rest` starts at field 3 (the state), so field n is index n - 3.
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let at = |n: usize| fields.get(n - 3)?.parse().ok();
    Some(Stat {
        utime: at(14)?,
        stime: at(15)?,
        start_ticks: at(22)?,
    })
}

fn parse_boot_time(proc_stat: &str) -> Option<u64> {
    proc_stat
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()
}

fn status_field(status: &str, key: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

#[expect(clippy::cast_precision_loss, reason = "gauges are f64")]
fn status_kib(status: &str, key: &str) -> Option<f64> {
    status_field(status, key).map(|kib| (kib * 1024) as f64)
}

/// The soft limit of `Max open files`; `unlimited` is no number, so no gauge.
#[expect(clippy::cast_precision_loss, reason = "gauges are f64")]
fn parse_max_fds(limits: &str) -> Option<f64> {
    let rest = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))?;
    rest.split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()
        .map(|n| n as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_is_counted_from_the_last_parenthesis() {
        let stat = "42 (my (odd) app) S 1 42 42 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 7 0 12345 1000 200 18446744073709551615";
        assert_eq!(
            parse_stat(stat),
            Some(Stat {
                utime: 250,
                stime: 50,
                start_ticks: 12345
            })
        );
        assert_eq!(parse_stat("garbage"), None);
    }

    #[test]
    fn status_limits_and_boot_time_parse() {
        let status = "Name:\tapp\nVmSize:\t  2048 kB\nVmRSS:\t   512 kB\nThreads:\t9\n";
        assert_eq!(status_kib(status, "VmRSS:"), Some(524_288.0));
        assert_eq!(status_kib(status, "VmSize:"), Some(2_097_152.0));
        assert_eq!(status_field(status, "Threads:"), Some(9));
        assert_eq!(status_kib(status, "VmSwap:"), None);
        let limits = "Limit  Soft Limit  Hard Limit  Units\nMax open files            1024                 4096                 files\n";
        assert_eq!(parse_max_fds(limits), Some(1024.0));
        assert_eq!(
            parse_max_fds("Max open files  unlimited  unlimited  files\n"),
            None
        );
        assert_eq!(
            parse_boot_time("cpu 1 2\nbtime 1700000000\n"),
            Some(1_700_000_000)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_reads_back_as_plausible() {
        let s = read();
        assert!(s.cpu_seconds.is_some_and(|v| v >= 0.0), "{s:?}");
        assert!(s.resident_bytes.is_some_and(|v| v > 0.0), "{s:?}");
        assert!(s.virtual_bytes.is_some_and(|v| v > 0.0), "{s:?}");
        assert!(s.open_fds.is_some_and(|v| v >= 3.0), "{s:?}");
        assert!(s.max_fds.is_some_and(|v| v > 0.0), "{s:?}");
        assert!(s.threads.is_some_and(|v| v >= 1.0), "{s:?}");
        assert!(s.start_time_seconds.is_some_and(|v| v > 1.6e9), "{s:?}");
    }
}
