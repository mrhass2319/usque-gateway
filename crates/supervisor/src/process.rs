use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessResourceUsage {
    pub available: bool,
    pub cpu_percent: Option<f64>,
    pub memory_rss_bytes: Option<u64>,
    pub process_uptime_seconds: Option<u64>,
    pub threads: Option<u64>,
    pub open_file_descriptors: Option<usize>,
}

impl ProcessResourceUsage {
    fn unavailable() -> Self {
        Self {
            available: false,
            cpu_percent: None,
            memory_rss_bytes: None,
            process_uptime_seconds: None,
            threads: None,
            open_file_descriptors: None,
        }
    }
}

#[derive(Debug)]
pub struct ProcessMonitor {
    #[cfg(target_os = "linux")]
    previous: Option<ProcessSample>,
    #[cfg(target_os = "linux")]
    clock_ticks: u64,
}

impl Default for ProcessMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessMonitor {
    pub fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            previous: None,
            #[cfg(target_os = "linux")]
            clock_ticks: clock_ticks(),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn sample(&mut self) -> ProcessResourceUsage {
        let current = match ProcessSample::read() {
            Ok(sample) => sample,
            Err(_) => return ProcessResourceUsage::unavailable(),
        };
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        let cpu_percent = cpu_percent(self.previous.as_ref(), &current, cpus, self.clock_ticks);
        let usage = ProcessResourceUsage {
            available: true,
            cpu_percent: Some(cpu_percent),
            memory_rss_bytes: Some(current.memory_rss_bytes),
            process_uptime_seconds: Some(current.process_uptime_seconds),
            threads: Some(current.threads),
            open_file_descriptors: Some(current.open_file_descriptors),
        };
        self.previous = Some(current);
        usage
    }

    #[cfg(not(target_os = "linux"))]
    pub fn sample(&mut self) -> ProcessResourceUsage {
        ProcessResourceUsage::unavailable()
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct ProcessSample {
    process_ticks: u64,
    total_ticks: u64,
    process_uptime_seconds: u64,
    memory_rss_bytes: u64,
    threads: u64,
    open_file_descriptors: usize,
}

#[cfg(target_os = "linux")]
impl ProcessSample {
    fn read() -> Result<Self, std::io::Error> {
        let stat = std::fs::read_to_string("/proc/self/stat")?;
        let process = parse_process_stat(&stat)?;
        let total_ticks = parse_total_ticks(&std::fs::read_to_string("/proc/stat")?)?;
        let system_uptime = std::fs::read_to_string("/proc/uptime")?
            .split_whitespace()
            .next()
            .and_then(|value| value.parse::<f64>().ok())
            .unwrap_or(0.0);
        let process_uptime =
            (system_uptime - process.start_time as f64 / clock_ticks() as f64).max(0.0);
        let memory_rss_bytes = parse_rss(&std::fs::read_to_string("/proc/self/status")?)?;
        let open_file_descriptors = std::fs::read_dir("/proc/self/fd")?.count();
        Ok(Self {
            process_ticks: process.user_ticks.saturating_add(process.system_ticks),
            total_ticks,
            process_uptime_seconds: process_uptime as u64,
            memory_rss_bytes,
            threads: process.threads,
            open_file_descriptors,
        })
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct ProcessStat {
    user_ticks: u64,
    system_ticks: u64,
    threads: u64,
    start_time: u64,
}

#[cfg(target_os = "linux")]
fn parse_process_stat(stat: &str) -> Result<ProcessStat, std::io::Error> {
    let fields = stat
        .rsplit_once(") ")
        .map(|(_, fields)| fields.split_whitespace().collect::<Vec<_>>())
        .ok_or_else(|| invalid_data("invalid process stat"))?;
    let number = |index: usize| -> Result<u64, std::io::Error> {
        fields
            .get(index)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| invalid_data("invalid process stat field"))
    };
    Ok(ProcessStat {
        user_ticks: number(11)?,
        system_ticks: number(12)?,
        threads: number(17)?,
        start_time: number(19)?,
    })
}

#[cfg(target_os = "linux")]
fn parse_total_ticks(stat: &str) -> Result<u64, std::io::Error> {
    let line = stat
        .lines()
        .next()
        .ok_or_else(|| invalid_data("empty system stat"))?;
    let values = line
        .strip_prefix("cpu ")
        .ok_or_else(|| invalid_data("invalid system stat"))?
        .split_whitespace()
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid_data("invalid CPU tick counter"))?;
    Ok(values.into_iter().sum())
}

#[cfg(target_os = "linux")]
fn parse_rss(status: &str) -> Result<u64, std::io::Error> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse::<u64>().ok())
        .map(|kilobytes| kilobytes.saturating_mul(1024))
        .ok_or_else(|| invalid_data("missing resident memory"))
}

#[cfg(target_os = "linux")]
fn invalid_data(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

#[cfg(target_os = "linux")]
fn clock_ticks() -> u64 {
    std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|ticks| *ticks > 0)
        .unwrap_or(100)
}

#[cfg(target_os = "linux")]
fn cpu_percent(
    previous: Option<&ProcessSample>,
    current: &ProcessSample,
    cpus: usize,
    clock_ticks: u64,
) -> f64 {
    if let Some(previous) = previous {
        let process_delta = current.process_ticks.saturating_sub(previous.process_ticks);
        let total_delta = current.total_ticks.saturating_sub(previous.total_ticks);
        if total_delta > 0 {
            return process_delta as f64 * cpus as f64 * 100.0 / total_delta as f64;
        }
    }
    if current.process_uptime_seconds == 0 {
        0.0
    } else {
        current.process_ticks as f64 * 100.0
            / clock_ticks as f64
            / current.process_uptime_seconds as f64
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn parses_process_stat_when_command_contains_spaces() {
        let stat =
            "42 (usque gateway) S 1 2 3 4 5 6 7 8 9 10 125 25 0 0 20 0 8 0 1000 500 0 0".to_owned();
        let process = parse_process_stat(&stat).expect("process stat");
        assert_eq!(process.user_ticks, 125);
        assert_eq!(process.system_ticks, 25);
        assert_eq!(process.threads, 8);
        assert_eq!(process.start_time, 1000);
    }

    #[test]
    fn calculates_interval_cpu_across_host_cpus() {
        let previous = ProcessSample {
            process_ticks: 100,
            total_ticks: 1_000,
            process_uptime_seconds: 10,
            memory_rss_bytes: 1,
            threads: 1,
            open_file_descriptors: 1,
        };
        let current = ProcessSample {
            process_ticks: 150,
            total_ticks: 1_400,
            process_uptime_seconds: 12,
            memory_rss_bytes: 1,
            threads: 1,
            open_file_descriptors: 1,
        };
        assert_eq!(cpu_percent(Some(&previous), &current, 4, 100), 50.0);
    }

    #[test]
    fn reads_live_process_resources() {
        let mut monitor = ProcessMonitor::new();
        let usage = monitor.sample();
        assert!(usage.available);
        assert!(usage.memory_rss_bytes.is_some_and(|bytes| bytes > 0));
        assert!(usage.threads.is_some_and(|threads| threads > 0));
        assert!(
            usage
                .open_file_descriptors
                .is_some_and(|descriptors| descriptors > 0)
        );
        assert!(usage.process_uptime_seconds.is_some());
        assert!(usage.cpu_percent.is_some_and(|percent| percent.is_finite()));
    }
}
