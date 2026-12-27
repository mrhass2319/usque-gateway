use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    process::Command,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use ipnet::IpNet;
use tokio::{
    sync::{Mutex as AsyncMutex, mpsc},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{FlowEvent, FlowMetadata, Protocol, TargetAddress, config::GatewayConfig};
use usque_gateway_firewall::PolicyEngine;

const INTERFACE: &str = "usque-mi0";
const GATEWAY_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
const GATEWAY_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));
const MAX_FLOWS: usize = 4096;
const MAX_PACKET: usize = 65_535;
const RETURN_QUEUE: usize = 1_024;

#[derive(Clone)]
pub struct MeshIngressHandle {
    device: Arc<tun_rs::AsyncDevice>,
    local_networks: Vec<IpNet>,
    decisions: Arc<Mutex<HashMap<MeshFlowKey, bool>>>,
    flows: Arc<Mutex<HashMap<MeshFlowKey, Arc<MeshFlowStats>>>>,
    outbound: Arc<AsyncMutex<mpsc::Receiver<Vec<u8>>>>,
    _routes: Arc<MeshRoutes>,
    _expiry: Arc<JoinHandle<()>>,
    _reader: Arc<JoinHandle<()>>,
}

#[derive(Clone)]
pub struct MeshIngressContext {
    handle: MeshIngressHandle,
    policy: Arc<PolicyEngine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MeshFlowKey {
    protocol: u8,
    source: SocketAddr,
    destination: SocketAddr,
}

struct MeshFlowStats {
    metadata: RwLock<FlowMetadata>,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    packets_sent: AtomicU64,
    packets_received: AtomicU64,
    first_seen: u64,
    last_seen: AtomicU64,
}

impl MeshFlowStats {
    fn new(key: &MeshFlowKey) -> Self {
        let now = unix_seconds();
        Self {
            metadata: RwLock::new(FlowMetadata::new(
                Protocol::from(key.protocol),
                "mesh-ingress",
                key.source,
                TargetAddress::Ip(key.destination),
            )),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            packets_sent: AtomicU64::new(0),
            packets_received: AtomicU64::new(0),
            first_seen: now,
            last_seen: AtomicU64::new(now),
        }
    }

    fn metadata(&self) -> Option<FlowMetadata> {
        self.metadata.read().ok()?.clone().into()
    }

    fn outgoing(&self, bytes: usize) {
        self.bytes_sent.fetch_add(bytes as u64, Ordering::Relaxed);
        self.packets_sent.fetch_add(1, Ordering::Relaxed);
        self.last_seen.store(unix_seconds(), Ordering::Relaxed);
    }

    fn incoming(&self, bytes: usize) {
        self.bytes_received
            .fetch_add(bytes as u64, Ordering::Relaxed);
        self.packets_received.fetch_add(1, Ordering::Relaxed);
        self.last_seen.store(unix_seconds(), Ordering::Relaxed);
    }

    fn close(&self) -> Option<FlowEvent> {
        let metadata = self.metadata()?;
        let mut event = FlowEvent::decision(&metadata, "closed", "flow");
        event.bytes_sent = self.bytes_sent.load(Ordering::Relaxed);
        event.bytes_received = self.bytes_received.load(Ordering::Relaxed);
        event.packets_sent = self.packets_sent.load(Ordering::Relaxed);
        event.packets_received = self.packets_received.load(Ordering::Relaxed);
        event.started_at = Some(self.first_seen.to_string());
        event.ended_at = Some(unix_seconds().to_string());
        event.state = Some("expired".to_owned());
        Some(event)
    }
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct MeshRoutes {
    installed: Vec<(bool, String, u32)>,
    nat_installed: bool,
    legacy_nat: Vec<(String, String)>,
}

impl MeshRoutes {
    fn new(
        return_gateway: Option<IpAddr>,
        nat_mode: bool,
        local_networks: &[IpNet],
    ) -> Result<Self, anyhow::Error> {
        let source_v4 = Command::new("ip")
            .args(["route", "get", "172.16.0.1"])
            .output()
            .ok()
            .and_then(|output| {
                let fields = String::from_utf8_lossy(&output.stdout);
                fields
                    .split_whitespace()
                    .skip_while(|field| *field != "src")
                    .nth(1)
                    .map(str::to_owned)
            });
        let physical_interface = || -> Result<String, anyhow::Error> {
            let output = Command::new("ip")
                .args(["route", "show", "default"])
                .output()?;
            let fields = String::from_utf8_lossy(&output.stdout);
            fields
                .split_whitespace()
                .skip_while(|field| *field != "dev")
                .nth(1)
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("no default network interface found"))
        };
        let physical_interface = physical_interface()?;
        let mut guard = Self {
            installed: Vec::new(),
            nat_installed: false,
            legacy_nat: Vec::new(),
        };
        for (ipv6, network) in [
            (false, "172.16.0.0/12"),
            (false, "100.96.0.0/12"),
            (true, "2606:4700:cf1::/48"),
        ] {
            for table in [0, 100] {
                let mut command = Command::new("ip");
                if ipv6 {
                    command.arg("-6");
                }
                command.args(["route", "replace", network]);
                if !ipv6 && let Some(gateway) = return_gateway {
                    command.args(["via", &gateway.to_string(), "dev", &physical_interface]);
                } else {
                    command.args(["dev", INTERFACE]);
                }
                if !ipv6 && let Some(source) = &source_v4 {
                    command.args(["src", source]);
                }
                if table != 0 {
                    command.args(["table", &table.to_string()]);
                }
                let status = command.status()?;
                if !status.success() {
                    anyhow::bail!("failed to install Mesh return route {network} in table {table}");
                }
                guard.installed.push((ipv6, network.to_owned(), table));
            }
        }
        if nat_mode {
            let nft_result = (|| -> Result<(), anyhow::Error> {
                let _ = Command::new("nft")
                    .args(["delete", "table", "ip", "usque_mesh_nat"])
                    .output();
                if !Command::new("nft")
                    .args(["add", "table", "ip", "usque_mesh_nat"])
                    .status()?
                    .success()
                {
                    anyhow::bail!("failed to create Mesh NAT table");
                }
                guard.nat_installed = true;
                if !Command::new("nft")
                    .args([
                        "add",
                        "chain",
                        "ip",
                        "usque_mesh_nat",
                        "postrouting",
                        "{ type nat hook postrouting priority srcnat; policy accept; }",
                    ])
                    .status()?
                    .success()
                {
                    anyhow::bail!("failed to create Mesh NAT postrouting chain");
                }
                for source in ["172.16.0.0/12", "100.96.0.0/12"] {
                    for network in local_networks {
                        let IpNet::V4(network) = network else {
                            continue;
                        };
                        if !Command::new("nft")
                            .args([
                                "add",
                                "rule",
                                "ip",
                                "usque_mesh_nat",
                                "postrouting",
                                "iifname",
                                INTERFACE,
                                "oifname",
                                &physical_interface,
                                "ip",
                                "saddr",
                                source,
                                "ip",
                                "daddr",
                                &network.to_string(),
                                "masquerade",
                            ])
                            .status()?
                            .success()
                        {
                            anyhow::bail!("failed to install Mesh ingress SNAT for {network}");
                        }
                    }
                }
                Ok(())
            })();
            if let Err(error) = nft_result {
                tracing::warn!(%error, "nftables Mesh NAT unavailable; using legacy iptables fallback");
                let _ = Command::new("nft")
                    .args(["delete", "table", "ip", "usque_mesh_nat"])
                    .status();
                guard.nat_installed = false;
                guard.legacy_nat = install_legacy_mesh_nat(&physical_interface, local_networks)?;
            }
        }
        Ok(guard)
    }
}

fn install_legacy_mesh_nat(
    physical_interface: &str,
    local_networks: &[IpNet],
) -> Result<Vec<(String, String)>, anyhow::Error> {
    let mut installed: Vec<(String, String)> = Vec::new();
    for source in ["172.16.0.0/12", "100.96.0.0/12"] {
        for network in local_networks {
            let IpNet::V4(network) = network else {
                continue;
            };
            let network = network.to_string();
            let status = Command::new("iptables-legacy")
                .args([
                    "-t",
                    "nat",
                    "-A",
                    "POSTROUTING",
                    "-o",
                    physical_interface,
                    "-s",
                    source,
                    "-d",
                    &network,
                    "-j",
                    "MASQUERADE",
                ])
                .status()?;
            if !status.success() {
                for (installed_source, installed_network) in installed.drain(..).rev() {
                    let _ = Command::new("iptables-legacy")
                        .args([
                            "-t",
                            "nat",
                            "-D",
                            "POSTROUTING",
                            "-o",
                            physical_interface,
                            "-s",
                            &installed_source,
                            "-d",
                            &installed_network,
                            "-j",
                            "MASQUERADE",
                        ])
                        .status();
                }
                anyhow::bail!("failed to install Mesh ingress SNAT for {network}");
            }
            installed.push((source.to_owned(), network));
        }
    }
    Ok(installed)
}

impl Drop for MeshRoutes {
    fn drop(&mut self) {
        if self.nat_installed {
            let _ = Command::new("nft")
                .args(["delete", "table", "ip", "usque_mesh_nat"])
                .status();
        }
        for (source, network) in self.legacy_nat.drain(..).rev() {
            let physical_interface = Command::new("ip")
                .args(["route", "show", "default"])
                .output()
                .ok()
                .and_then(|output| {
                    let fields = String::from_utf8_lossy(&output.stdout);
                    fields
                        .split_whitespace()
                        .skip_while(|field| *field != "dev")
                        .nth(1)
                        .map(str::to_owned)
                });
            if let Some(interface) = physical_interface {
                let _ = Command::new("iptables-legacy")
                    .args([
                        "-t",
                        "nat",
                        "-D",
                        "POSTROUTING",
                        "-o",
                        &interface,
                        "-s",
                        &source,
                        "-d",
                        &network,
                        "-j",
                        "MASQUERADE",
                    ])
                    .status();
            }
        }
        for (ipv6, network, table) in self.installed.drain(..).rev() {
            let mut command = Command::new("ip");
            if ipv6 {
                command.arg("-6");
            }
            command.args(["route", "del", &network, "dev", INTERFACE]);
            if table != 0 {
                command.args(["table", &table.to_string()]);
            }
            let _ = command.status();
        }
    }
}

async fn read_loop(
    device: Arc<tun_rs::AsyncDevice>,
    sender: mpsc::Sender<Vec<u8>>,
    cancellation: CancellationToken,
) {
    let mut buffer = vec![0_u8; MAX_PACKET];
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            received = device.recv(&mut buffer) => {
                match received {
                    Ok(count) => {
                        if let Some((protocol, source, destination)) = parse_flow(&buffer[..count]) {
                            tracing::debug!(protocol, %source, %destination, bytes = count, header = ?&buffer[..count.min(64)], "Mesh return packet");
                        }
                        if sender.send(buffer[..count].to_vec()).await.is_err() { break; }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Mesh ingress TUN reader stopped");
                        break;
                    }
                }
            }
        }
    }
}

impl MeshIngressHandle {
    pub fn new(
        config: &GatewayConfig,
        return_gateway: Option<IpAddr>,
        nat_mode: bool,
        cancellation: CancellationToken,
    ) -> Result<Self, anyhow::Error> {
        let device = Arc::new(
            tun_rs::DeviceBuilder::new()
                .name(INTERFACE)
                .mtu(config.mtu as u16)
                .ipv4(GATEWAY_V4, 32, None)
                .ipv6(GATEWAY_V6, 128)
                .build_async()?,
        );
        let routes = MeshRoutes::new(return_gateway, nat_mode, &config.local_networks)?;
        let (sender, receiver) = mpsc::channel(RETURN_QUEUE);
        let reader = tokio::spawn(read_loop(Arc::clone(&device), sender, cancellation));
        Ok(Self {
            device,
            local_networks: config.local_networks.clone(),
            decisions: Arc::new(Mutex::new(HashMap::new())),
            flows: Arc::new(Mutex::new(HashMap::new())),
            outbound: Arc::new(AsyncMutex::new(receiver)),
            _routes: Arc::new(routes),
            _expiry: Arc::new(tokio::spawn(async {})),
            _reader: Arc::new(reader),
        })
    }

    pub async fn shutdown(self) {
        self._expiry.abort();
        match Arc::try_unwrap(self._reader) {
            Ok(reader) => {
                if tokio::time::timeout(std::time::Duration::from_secs(5), reader)
                    .await
                    .is_err()
                {
                    tracing::warn!("timed out waiting for Mesh ingress reader to stop");
                }
            }
            Err(_) => tracing::warn!("Mesh ingress reader is shared during shutdown"),
        }
    }

    pub fn context(mut self, policy: Arc<PolicyEngine>) -> MeshIngressContext {
        self._expiry = Arc::new(tokio::spawn(expire_loop(
            self.flows.clone(),
            policy.clone(),
        )));
        MeshIngressContext {
            handle: self,
            policy,
        }
    }

    async fn forward(&self, packet: &[u8], policy: &PolicyEngine) -> Result<bool, anyhow::Error> {
        let Some((number, source, destination)) = parse_flow(packet) else {
            return Ok(false);
        };
        if !self
            .local_networks
            .iter()
            .any(|network| network.contains(&destination.ip()))
        {
            return Ok(false);
        }
        let key = MeshFlowKey {
            protocol: number,
            source,
            destination,
        };
        let stats = self
            .flows
            .lock()
            .ok()
            .and_then(|mut flows| {
                if flows.len() >= MAX_FLOWS {
                    flows.clear();
                }
                Some(
                    flows
                        .entry(key.clone())
                        .or_insert_with(|| Arc::new(MeshFlowStats::new(&key)))
                        .clone(),
                )
            })
            .ok_or_else(|| anyhow::anyhow!("mesh flow table lock"))?;
        let allowed = if let Some(allowed) = self.decisions.lock().ok().and_then(|mut decisions| {
            if decisions.len() >= MAX_FLOWS {
                decisions.clear();
            }
            decisions.get(&key).copied()
        }) {
            allowed
        } else {
            let flow = stats
                .metadata()
                .ok_or_else(|| anyhow::anyhow!("mesh flow metadata lock"))?;
            let decision = policy.evaluate_mesh_ingress(&flow).await;
            if let Ok(mut decisions) = self.decisions.lock() {
                decisions.insert(key, decision.allowed);
            }
            decision.allowed
        };
        if allowed {
            stats.outgoing(packet.len());
            self.device.send(packet).await?;
        }
        Ok(true)
    }
}

impl MeshIngressContext {
    pub async fn forward(&self, packet: &[u8]) -> Result<bool, anyhow::Error> {
        self.handle.forward(packet, &self.policy).await
    }

    pub async fn shutdown(self) {
        self.handle.shutdown().await
    }

    pub async fn receive(&self) -> Option<Vec<u8>> {
        let packet = self.handle.outbound.lock().await.recv().await?;
        if let Some((protocol, source, destination)) = parse_flow(&packet) {
            let key = MeshFlowKey {
                protocol,
                source: destination,
                destination: source,
            };
            if let Some(stats) = self
                .handle
                .flows
                .lock()
                .ok()
                .and_then(|flows| flows.get(&key).cloned())
            {
                stats.incoming(packet.len());
            }
        }
        Some(packet)
    }

    pub fn resource_usage(&self) -> BTreeMap<String, u64> {
        let cached_flows = self
            .handle
            .decisions
            .lock()
            .map(|decisions| decisions.len() as u64)
            .unwrap_or(0);
        BTreeMap::from([("cached_flows".to_owned(), cached_flows)])
    }

    pub fn health(&self) -> Result<(), String> {
        if self.handle._reader.is_finished() {
            Err("Mesh ingress reader stopped unexpectedly".to_owned())
        } else {
            Ok(())
        }
    }
}

async fn expire_loop(
    flows: Arc<Mutex<HashMap<MeshFlowKey, Arc<MeshFlowStats>>>>,
    policy: Arc<PolicyEngine>,
) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        interval.tick().await;
        let cutoff = unix_seconds().saturating_sub(30);
        let events = flows
            .lock()
            .map(|mut flows| {
                let expired = flows
                    .keys()
                    .filter(|key| {
                        flows
                            .get(*key)
                            .is_some_and(|stats| stats.last_seen.load(Ordering::Relaxed) < cutoff)
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                expired
                    .into_iter()
                    .filter_map(|key| flows.remove(&key).and_then(|stats| stats.close()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for event in events {
            policy.log().emit(event);
        }
    }
}

fn parse_flow(packet: &[u8]) -> Option<(u8, SocketAddr, SocketAddr)> {
    let (protocol, source, destination, transport_offset) = match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20
                || usize::from(packet[0] & 15) * 4 != 20
                || u16::from_be_bytes([packet[6], packet[7]]) & 0xbfff != 0
            {
                return None;
            }
            (
                packet[9],
                IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?),
                IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?),
                20,
            )
        }
        6 => {
            if packet.len() < 40 || !matches!(packet[6], 6 | 17) {
                return None;
            }
            (
                packet[6],
                IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?),
                IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?),
                40,
            )
        }
        _ => return None,
    };
    let minimum = if protocol == 6 { 20 } else { 8 };
    if packet.len() < transport_offset + minimum {
        return None;
    }
    let source_port = u16::from_be_bytes([packet[transport_offset], packet[transport_offset + 1]]);
    let destination_port =
        u16::from_be_bytes([packet[transport_offset + 2], packet[transport_offset + 3]]);
    Some((
        protocol,
        SocketAddr::new(source, source_port),
        SocketAddr::new(destination, destination_port),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tcp_mesh_flow() {
        let mut packet = vec![0_u8; 40];
        packet[0] = 0x45;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[100, 96, 0, 4]);
        packet[16..20].copy_from_slice(&[192, 168, 50, 10]);
        packet[20..22].copy_from_slice(&51000_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        let (protocol, source, destination) = parse_flow(&packet).expect("flow");
        assert_eq!(protocol, 6);
        assert_eq!(source, "100.96.0.4:51000".parse().expect("source"));
        assert_eq!(
            destination,
            "192.168.50.10:443".parse().expect("destination")
        );
    }

    #[test]
    fn rejects_fragmented_packets() {
        let mut packet = vec![0_u8; 40];
        packet[0] = 0x45;
        packet[6] = 0x20;
        assert!(parse_flow(&packet).is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn shutdown_releases_the_tun_for_immediate_restart() {
        if std::env::var("USQUE_TEST_TUN").as_deref() != Ok("1") {
            return;
        }
        let dummy = "usque-dummy0";
        assert!(
            Command::new("ip")
                .args(["link", "add", dummy, "type", "dummy"])
                .status()
                .expect("create dummy")
                .success()
        );
        assert!(
            Command::new("ip")
                .args(["link", "set", dummy, "up"])
                .status()
                .expect("up dummy")
                .success()
        );
        assert!(
            Command::new("ip")
                .args(["route", "replace", "default", "dev", dummy])
                .status()
                .expect("dummy route")
                .success()
        );
        let config = GatewayConfig {
            enabled: true,
            tun_name: "usque-test0".to_owned(),
            interfaces: vec!["eth0".to_owned()],
            mtu: 1280,
            local_networks: vec!["192.168.50.0/24".parse().expect("LAN")],
            allowed_networks: vec!["192.168.50.0/24".parse().expect("allowed LAN")],
            bypass_ips: Vec::new(),
            preserve_source: true,
            inter_lan_nat: false,
            nftables_table: "usque_test".to_owned(),
            captive_portal_enabled: false,
            captive_portal: None,
            captive_redirect_port: None,
        };
        let cancellation = CancellationToken::new();
        let first = MeshIngressHandle::new(&config, None, false, cancellation.clone())
            .expect("first Mesh TUN");
        cancellation.cancel();
        first.shutdown().await;
        let cancellation = CancellationToken::new();
        let second = MeshIngressHandle::new(&config, None, false, cancellation.clone())
            .expect("immediate restart Mesh TUN");
        cancellation.cancel();
        second.shutdown().await;
    }

    #[test]
    fn mesh_stats_track_upload_download_and_expiry() {
        let key = MeshFlowKey {
            protocol: 17,
            source: SocketAddr::from(([172, 16, 10, 1], 50000)),
            destination: SocketAddr::from(([192, 168, 50, 10], 53)),
        };
        let stats = MeshFlowStats::new(&key);
        stats.outgoing(100);
        stats.incoming(60);
        let event = stats.close().expect("close Mesh flow");
        assert_eq!(event.bytes_sent, 100);
        assert_eq!(event.bytes_received, 60);
        assert_eq!(event.packets_sent, 1);
        assert_eq!(event.packets_received, 1);
        assert_eq!(event.state.as_deref(), Some("expired"));
        assert!(event.started_at.is_some());
        assert!(event.ended_at.is_some());
    }
}
