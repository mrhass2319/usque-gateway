use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

use serde::Serialize;
use tokio::{fs, process::Command};

#[derive(Debug, Clone, Default, Serialize)]
pub struct HostSnapshot {
    pub cpu_pct: Option<f64>,
    pub cpu_pct_by_app: Vec<AppMetric>,
    pub ram_used_pct: Option<f64>,
    pub ram_used_pct_by_app: Vec<AppMetric>,
    pub ram_available_kb: Option<u64>,
    pub disk_usage_pct: Option<f64>,
    pub disk_read_bps: Option<u64>,
    pub disk_write_bps: Option<u64>,
    pub interfaces: Vec<InterfaceInfo>,
    pub warp_metal: Option<String>,
    pub warp_colo: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppMetric {
    pub name: String,
    pub cpu_pct: Option<f64>,
    pub ram_used_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub connection_type: String,
    pub network_sent_bps: Option<u64>,
    pub network_rcvd_bps: Option<u64>,
    pub device_ipv4: Option<IpInfo>,
    pub device_ipv6: Option<IpInfo>,
    pub gateway_ipv4: Option<IpInfo>,
    pub isp_ipv4: Option<IpInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpInfo {
    pub address: String,
    pub netmask: Option<String>,
}

#[derive(Default)]
pub struct HostTelemetryCollector {
    previous: Option<Previous>,
}

struct Previous {
    at: Instant,
    cpu_total: u64,
    cpu_idle: u64,
    processes: HashMap<u32, u64>,
    disk_read: u64,
    disk_write: u64,
    network_sent: u64,
    network_received: u64,
}

impl HostTelemetryCollector {
    pub async fn sample(&mut self) -> HostSnapshot {
        let at = Instant::now();
        let previous = self.previous.replace(Previous {
            at,
            cpu_total: 0,
            cpu_idle: 0,
            processes: HashMap::new(),
            disk_read: 0,
            disk_write: 0,
            network_sent: 0,
            network_received: 0,
        });
        let (cpu_total, cpu_idle, processes) = cpu_metrics().await;
        let (ram_total_kb, ram_available_kb) = memory_metrics().await;
        let (disk_read, disk_write) = disk_metrics().await;
        let (name, gateway) = default_interface().await;
        let (network_sent, network_received) = network_metrics(&name).await;
        let elapsed = previous
            .as_ref()
            .map(|previous| at.duration_since(previous.at))
            .unwrap_or(Duration::ZERO);
        let mut snapshot = HostSnapshot {
            cpu_pct: previous.as_ref().and_then(|previous| {
                let total = cpu_total.checked_sub(previous.cpu_total)?;
                let idle = cpu_idle.checked_sub(previous.cpu_idle)?;
                (total > 0).then(|| (total - idle) as f64 / total as f64)
            }),
            ram_used_pct: (ram_total_kb > 0)
                .then(|| (ram_total_kb - ram_available_kb) as f64 / ram_total_kb as f64),
            ram_available_kb: Some(ram_available_kb),
            disk_usage_pct: disk_usage().await,
            disk_read_bps: previous
                .as_ref()
                .and_then(|previous| rate(disk_read, previous.disk_read, elapsed)),
            disk_write_bps: previous
                .as_ref()
                .and_then(|previous| rate(disk_write, previous.disk_write, elapsed)),
            interfaces: Vec::new(),
            warp_metal: None,
            warp_colo: None,
            ..Default::default()
        };
        if let Some(previous) = &previous {
            snapshot.cpu_pct_by_app = process_app_metrics(
                &processes,
                &previous.processes,
                ram_total_kb,
                cpu_total - previous.cpu_total,
                true,
            );
            snapshot.ram_used_pct_by_app = process_app_metrics(
                &processes,
                &previous.processes,
                ram_total_kb,
                cpu_total - previous.cpu_total,
                false,
            );
        }
        if !name.is_empty() {
            snapshot.interfaces.push(InterfaceInfo {
                name: name.clone(),
                connection_type: "ethernet".to_owned(),
                network_sent_bps: previous
                    .as_ref()
                    .and_then(|previous| rate(network_sent, previous.network_sent, elapsed)),
                network_rcvd_bps: previous.as_ref().and_then(|previous| {
                    rate(network_received, previous.network_received, elapsed)
                }),
                device_ipv4: address_info(&name, false).await,
                device_ipv6: address_info(&name, true).await,
                gateway_ipv4: gateway.map(|address| IpInfo {
                    address: address.to_string(),
                    netmask: None,
                }),
                isp_ipv4: public_trace().await.map(|(address, _, _)| IpInfo {
                    address,
                    netmask: None,
                }),
            });
        }
        if let Some((_, metal, colo)) = public_trace().await {
            snapshot.warp_metal = Some(metal);
            snapshot.warp_colo = Some(colo);
        }
        if let Some(previous) = self.previous.as_mut() {
            previous.cpu_total = cpu_total;
            previous.cpu_idle = cpu_idle;
            previous.processes = processes;
            previous.disk_read = disk_read;
            previous.disk_write = disk_write;
            previous.network_sent = network_sent;
            previous.network_received = network_received;
        }
        snapshot
    }
}

fn rate(current: u64, previous: u64, elapsed: Duration) -> Option<u64> {
    let seconds = elapsed.as_secs_f64();
    if seconds <= 0.0 {
        return None;
    }
    Some((current.checked_sub(previous)? as f64 / seconds) as u64)
}

async fn cpu_metrics() -> (u64, u64, HashMap<u32, u64>) {
    let mut total = 0;
    let mut idle = 0;
    if let Ok(data) = fs::read_to_string("/proc/stat").await {
        if let Some(line) = data.lines().next() {
            let values = line
                .split_whitespace()
                .skip(1)
                .filter_map(|value| value.parse::<u64>().ok())
                .collect::<Vec<_>>();
            total = values.iter().sum();
            idle = values.get(3).copied().unwrap_or(0) + values.get(4).copied().unwrap_or(0);
        }
    }
    let mut processes = HashMap::new();
    let mut entries = match fs::read_dir("/proc").await {
        Ok(entries) => entries,
        Err(_) => return (total, idle, processes),
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let Some(pid) = entry.file_name().to_string_lossy().parse::<u32>().ok() else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")).await else {
            continue;
        };
        let Some(end) = stat.rfind(')') else {
            continue;
        };
        let fields = stat[end + 1..].split_whitespace().collect::<Vec<_>>();
        let utime = fields
            .get(11)
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let stime = fields
            .get(12)
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        processes.insert(pid, utime + stime);
    }
    (total, idle, processes)
}

fn process_app_metrics(
    current: &HashMap<u32, u64>,
    previous: &HashMap<u32, u64>,
    ram_total_kb: u64,
    total_cpu: u64,
    cpu: bool,
) -> Vec<AppMetric> {
    let mut metrics = Vec::new();
    for (pid, current_time) in current {
        let elapsed = current_time
            .checked_sub(*previous.get(pid).unwrap_or(&0))
            .unwrap_or(0);
        let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .unwrap_or_else(|_| format!("pid-{pid}"))
            .trim()
            .to_owned();
        let rss_kb = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|status| {
                status
                    .lines()
                    .find(|line| line.starts_with("VmRSS:"))?
                    .split_whitespace()
                    .nth(1)?
                    .parse::<u64>()
                    .ok()
            })
            .unwrap_or(0);
        metrics.push(AppMetric {
            name,
            cpu_pct: (cpu && total_cpu > 0).then_some(elapsed as f64 / total_cpu as f64),
            ram_used_pct: (!cpu && ram_total_kb > 0).then_some(rss_kb as f64 / ram_total_kb as f64),
        });
    }
    if cpu {
        metrics.sort_by(|a, b| {
            b.cpu_pct
                .unwrap_or(0.0)
                .total_cmp(&a.cpu_pct.unwrap_or(0.0))
        });
        metrics.retain(|metric| metric.cpu_pct.is_some_and(|value| value > 0.0));
    } else {
        metrics.sort_by(|a, b| {
            b.ram_used_pct
                .unwrap_or(0.0)
                .total_cmp(&a.ram_used_pct.unwrap_or(0.0))
        });
        metrics.retain(|metric| metric.ram_used_pct.is_some_and(|value| value > 0.0));
    }
    metrics.truncate(5);
    metrics
}

async fn memory_metrics() -> (u64, u64) {
    let mut total = 0;
    let mut available = 0;
    if let Ok(data) = fs::read_to_string("/proc/meminfo").await {
        for line in data.lines() {
            if line.starts_with("MemTotal:") {
                total = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(0);
            }
            if line.starts_with("MemAvailable:") {
                available = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(0);
            }
        }
    }
    (total, available)
}

async fn disk_usage() -> Option<f64> {
    let output = Command::new("df").args(["-k", "/"]).output().await.ok()?;
    let line = String::from_utf8_lossy(&output.stdout)
        .lines()
        .last()?
        .to_owned();
    let fields = line.split_whitespace().collect::<Vec<_>>();
    let total = fields.get(1)?.parse::<u64>().ok()?;
    let used = fields.get(2)?.parse::<u64>().ok()?;
    (total > 0).then_some(used as f64 / total as f64)
}

async fn disk_metrics() -> (u64, u64) {
    let mut read = 0;
    let mut write = 0;
    if let Ok(data) = fs::read_to_string("/proc/diskstats").await {
        for line in data.lines() {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            read += fields
                .get(5)
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0)
                * 512;
            write += fields
                .get(9)
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0)
                * 512;
        }
    }
    (read, write)
}

async fn default_interface() -> (String, Option<IpAddr>) {
    let output = match Command::new("ip")
        .args(["route", "show", "default"])
        .output()
        .await
    {
        Ok(output) => output,
        Err(_) => return (String::new(), None),
    };
    let line = String::from_utf8_lossy(&output.stdout);
    let fields = line.split_whitespace().collect::<Vec<_>>();
    let name = fields
        .windows(2)
        .find(|window| window[0] == "dev")
        .and_then(|window| window.get(1))
        .map(|value| value.to_string())
        .unwrap_or_default();
    let gateway = fields
        .windows(2)
        .find(|window| window[0] == "via")
        .and_then(|window| window.get(1))
        .and_then(|value| value.parse().ok());
    (name, gateway)
}

async fn address_info(name: &str, ipv6: bool) -> Option<IpInfo> {
    let output = Command::new("ip")
        .args([
            "-o",
            if ipv6 { "-6" } else { "-4" },
            "addr",
            "show",
            "dev",
            name,
        ])
        .output()
        .await
        .ok()?;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let family = if ipv6 { "inet6" } else { "inet" };
        let Some(index) = fields.iter().position(|field| *field == family) else {
            continue;
        };
        let address = fields.get(index + 1)?;
        let (ip, prefix) = address.split_once('/')?;
        if ipv6 && ip.starts_with("fe80:") {
            continue;
        }
        return Some(IpInfo {
            address: ip.to_owned(),
            netmask: Some(prefix.to_owned()),
        });
    }
    None
}

async fn network_metrics(name: &str) -> (u64, u64) {
    if name.is_empty() {
        return (0, 0);
    }
    let sent = fs::read_to_string(format!("/sys/class/net/{name}/statistics/tx_bytes"))
        .await
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0);
    let received = fs::read_to_string(format!("/sys/class/net/{name}/statistics/rx_bytes"))
        .await
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0);
    (sent, received)
}

async fn public_trace() -> Option<(String, String, String)> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .ok()?;
    let response = client
        .get("https://1.1.1.1/cdn-cgi/trace")
        .send()
        .await
        .ok()?;
    let body = response.text().await.ok()?;
    let values = body
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect::<HashMap<_, _>>();
    Some((
        values.get("ip")?.to_string(),
        values.get("metal")?.to_string(),
        values.get("colo")?.to_string(),
    ))
}
