use tokio_util::sync::CancellationToken;
use usque_gateway_core::config::GatewayConfig;
use usque_gateway_supervisor::RuntimeContext;

#[cfg(not(target_os = "linux"))]
pub struct GatewayServer;
#[cfg(not(target_os = "linux"))]
impl GatewayServer {
    pub async fn start(
        _config: &GatewayConfig,
        _runtime: RuntimeContext,
        _cancellation: CancellationToken,
    ) -> Result<Self, anyhow::Error> {
        anyhow::bail!("transparent gateway mode requires Linux")
    }
    pub async fn shutdown(self) {}
    pub fn active_flows(&self) -> u64 {
        0
    }
    pub fn health(&self) -> Result<(), String> {
        Err("transparent gateway mode requires Linux".to_owned())
    }
}

#[cfg(target_os = "linux")]
pub struct GatewayServer {
    cancellation: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
    flows: std::sync::Arc<std::sync::Mutex<linux::FlowTable>>,
    _routes: linux::RouteGuard,
}

#[cfg(target_os = "linux")]
impl GatewayServer {
    pub async fn start(
        config: &GatewayConfig,
        runtime: RuntimeContext,
        cancellation: CancellationToken,
    ) -> Result<Self, anyhow::Error> {
        let (task, routes, flows) = linux::start(config, runtime, cancellation.clone()).await?;
        Ok(Self {
            cancellation,
            task: Some(task),
            flows,
            _routes: routes,
        })
    }

    pub async fn shutdown(mut self) {
        self.cancellation.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    pub fn health(&self) -> Result<(), String> {
        if self
            .task
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
        {
            Err("transparent gateway task stopped unexpectedly".to_owned())
        } else {
            Ok(())
        }
    }

    pub fn active_flows(&self) -> u64 {
        linux::active_flows(&self.flows)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        collections::HashMap,
        fs,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        process::Command,
        sync::{
            Arc, Mutex, RwLock,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
    };

    use bytes::BytesMut;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        task::{JoinHandle, JoinSet},
    };
    use tokio_util::sync::CancellationToken;
    use ts_netstack_smoltcp::{
        CreateSocket, Netstack, WakingPipe, WakingPipeDev, WakingPipeSender,
        netcore::{Config as StackConfig, HasChannel, NetstackControl},
        netsock::{TcpListener as StackTcpListener, UdpSocket as StackUdpSocket},
    };
    use usque_gateway_core::{
        FlowEvent, FlowMetadata, Protocol, TargetAddress,
        config::{GatewayConfig, QuicAction},
    };
    use usque_gateway_identity::MitmPacketDirection;
    use usque_gateway_proxy::{GatewayRouter, MitmDatagramFlow, MitmPacketFlow, MitmProfileHandle};
    use usque_gateway_supervisor::RuntimeContext;

    const GATEWAY_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
    const GATEWAY_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
    const MAX_PACKET: usize = 65_535;
    const MAX_FLOWS: usize = 4096;
    const MAX_NEIGHBORS: usize = 4096;
    const FLOW_TEARDOWN_GRACE: std::time::Duration = std::time::Duration::from_millis(100);

    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct FlowKey {
        protocol: u8,
        client: SocketAddr,
        remote: SocketAddr,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct ReverseKey {
        protocol: u8,
        gateway: SocketAddr,
    }
    #[derive(Clone)]
    struct Mapping {
        id: u64,
        gateway: SocketAddr,
        cancel: CancellationToken,
        stats: Arc<FlowStats>,
        profile: Option<MitmProfileHandle>,
        packet_capture: Option<Arc<MitmPacketFlow>>,
        classification_timeout: std::time::Duration,
    }

    struct FlowStats {
        metadata: RwLock<FlowMetadata>,
        bytes_sent: AtomicU64,
        bytes_received: AtomicU64,
        packets_sent: AtomicU64,
        packets_received: AtomicU64,
        first_seen: u64,
        last_seen: AtomicU64,
    }

    impl FlowStats {
        fn new(
            flow: &FlowKey,
            source_interface: Option<&str>,
            mac: Option<&Arc<MacCache>>,
            local_networks: &[ipnet::IpNet],
        ) -> Self {
            let now = unix_seconds();
            let mut metadata = flow_metadata(flow, Protocol::from(flow.protocol), source_interface);
            if let Some(mac) = mac {
                metadata.source_mac = source_interface
                    .and_then(|interface| mac.lookup_on(interface, flow.client.ip()));
                if let Some(destination) = mac.destination(flow.remote.ip(), local_networks) {
                    metadata.destination_interface = Some(destination.interface);
                    metadata.destination_mac = Some(destination.mac);
                }
                metadata.mac_label = Some(if metadata.source_mac.is_some() {
                    "direct L2 source; next-hop destination".to_owned()
                } else {
                    "routed or unknown source; next-hop destination".to_owned()
                });
            }
            Self {
                metadata: RwLock::new(metadata),
                bytes_sent: AtomicU64::new(0),
                bytes_received: AtomicU64::new(0),
                packets_sent: AtomicU64::new(0),
                packets_received: AtomicU64::new(0),
                first_seen: now,
                last_seen: AtomicU64::new(now),
            }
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

        fn close(&self, state: &str) -> Option<FlowEvent> {
            let metadata = self.metadata.read().ok()?.clone();
            let mut event = FlowEvent::decision(&metadata, "closed", "flow");
            event.bytes_sent = self.bytes_sent.load(Ordering::Relaxed);
            event.bytes_received = self.bytes_received.load(Ordering::Relaxed);
            event.packets_sent = self.packets_sent.load(Ordering::Relaxed);
            event.packets_received = self.packets_received.load(Ordering::Relaxed);
            event.started_at = Some(self.first_seen.to_string());
            event.ended_at = Some(unix_seconds().to_string());
            event.state = Some(state.to_owned());
            Some(event)
        }
    }

    fn unix_seconds() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Neighbor {
        interface: String,
        ip: IpAddr,
        mac: String,
    }

    type NeighborEntries = HashMap<IpAddr, Vec<Neighbor>>;
    type DefaultGateway = Option<(IpAddr, String)>;

    #[derive(Default)]
    struct MacCache {
        entries: RwLock<HashMap<IpAddr, Vec<Neighbor>>>,
        gateway: RwLock<Option<(IpAddr, String)>>,
        refreshing: AtomicBool,
    }

    impl MacCache {
        fn new() -> Arc<Self> {
            let cache = Arc::new(Self::default());
            cache.refresh();
            cache
        }

        fn refresh(&self) {
            let arp = fs::read_to_string("/proc/net/arp").unwrap_or_default();
            let ndp = Command::new("ip")
                .args(["-6", "neigh", "show"])
                .output()
                .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
                .unwrap_or_default();
            let routes = Command::new("ip")
                .args(["route", "show", "default"])
                .output()
                .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
                .unwrap_or_default();
            let (entries, gateway) = parse_neighbor_snapshot(&arp, &ndp, &routes);
            *self
                .entries
                .write()
                .unwrap_or_else(|error| error.into_inner()) = entries;
            *self
                .gateway
                .write()
                .unwrap_or_else(|error| error.into_inner()) = gateway;
        }

        fn refresh_async(self: &Arc<Self>) {
            if self.refreshing.swap(true, Ordering::AcqRel) {
                return;
            }
            let cache = Arc::clone(self);
            drop(tokio::task::spawn_blocking(move || {
                cache.refresh();
                cache.refreshing.store(false, Ordering::Release);
            }));
        }

        fn attribution(&self, ip: IpAddr) -> Option<Neighbor> {
            let entries = self.entries.read().ok()?;
            let candidates = entries.get(&ip)?;
            (candidates.len() == 1).then(|| candidates[0].clone())
        }

        fn lookup_on(&self, interface: &str, ip: IpAddr) -> Option<String> {
            let neighbor = self.attribution(ip)?;
            (neighbor.interface == interface).then_some(neighbor.mac)
        }

        fn destination(&self, ip: IpAddr, local_networks: &[ipnet::IpNet]) -> Option<Neighbor> {
            if local_networks.iter().any(|network| network.contains(&ip)) {
                return self.attribution(ip);
            }
            let (gateway, interface) = self.gateway.read().ok()?.clone()?;
            let neighbor = self.attribution(gateway)?;
            (neighbor.interface == interface).then_some(neighbor)
        }
    }

    fn parse_neighbor_snapshot(
        arp: &str,
        ndp: &str,
        routes: &str,
    ) -> (NeighborEntries, DefaultGateway) {
        let mut entries: NeighborEntries = HashMap::new();
        for line in arp.lines().skip(1) {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 6 || fields[2] != "0x2" {
                continue;
            }
            if let (Ok(ip), Some(mac)) = (fields[0].parse(), canonical_mac(fields[3])) {
                insert_neighbor(
                    &mut entries,
                    Neighbor {
                        interface: fields[5].to_owned(),
                        ip,
                        mac,
                    },
                );
            }
        }
        for line in ndp.lines() {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            let Some(raw_ip) = fields.first() else {
                continue;
            };
            let Some(interface) = field_value(&fields, "dev") else {
                continue;
            };
            let Some(mac) = field_value(&fields, "lladdr").and_then(canonical_mac) else {
                continue;
            };
            if let Ok(ip) = raw_ip.parse() {
                insert_neighbor(
                    &mut entries,
                    Neighbor {
                        interface: interface.to_owned(),
                        ip,
                        mac,
                    },
                );
            }
        }
        let mut gateways = Vec::new();
        for line in routes.lines() {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            let (Some(via), Some(interface)) =
                (field_value(&fields, "via"), field_value(&fields, "dev"))
            else {
                continue;
            };
            if let Ok(ip) = via.parse() {
                let gateway = (ip, interface.to_owned());
                if !gateways.contains(&gateway) {
                    gateways.push(gateway);
                }
            }
        }
        let gateway = (gateways.len() == 1).then(|| gateways[0].clone());
        (entries, gateway)
    }

    fn field_value<'a>(fields: &'a [&str], name: &str) -> Option<&'a str> {
        fields
            .iter()
            .position(|field| *field == name)
            .and_then(|index| fields.get(index + 1).copied())
    }

    fn canonical_mac(value: &str) -> Option<String> {
        value
            .parse::<usque_gateway_core::config::MacAddress>()
            .ok()
            .map(|address| address.to_string())
    }

    fn insert_neighbor(entries: &mut HashMap<IpAddr, Vec<Neighbor>>, neighbor: Neighbor) {
        let total = entries.values().map(Vec::len).sum::<usize>();
        if total >= MAX_NEIGHBORS
            && !entries
                .get(&neighbor.ip)
                .is_some_and(|entries| entries.contains(&neighbor))
        {
            return;
        }
        let candidates = entries.entry(neighbor.ip).or_default();
        if !candidates.contains(&neighbor) {
            candidates.push(neighbor);
        }
    }

    #[derive(Default)]
    pub(super) struct FlowTable {
        forward: HashMap<FlowKey, Mapping>,
        reverse: HashMap<ReverseKey, FlowKey>,
        observed: HashMap<FlowKey, Arc<FlowStats>>,
        mac: Option<Arc<MacCache>>,
        local_networks: Vec<ipnet::IpNet>,
        ports: HashMap<(u8, bool, u16), u64>,
        next_port: u16,
        next_id: u64,
    }

    impl FlowTable {
        fn reserve(
            &mut self,
            flow: FlowKey,
            parent: &CancellationToken,
            router: &GatewayRouter,
            source_interface: Option<&str>,
            classification_timeout: std::time::Duration,
        ) -> anyhow::Result<Option<Mapping>> {
            if self.forward.len() >= MAX_FLOWS {
                return Ok(None);
            }
            if self.next_port < 49_152 {
                self.next_port = 49_152;
            }
            let mut port = None;
            for _ in 49_152..=65_534 {
                let candidate = self.next_port;
                self.next_port = if candidate == 65_534 {
                    49_152
                } else {
                    candidate + 1
                };
                let key = (flow.protocol, flow.client.is_ipv6(), candidate);
                if !self.ports.contains_key(&key) {
                    port = Some(candidate);
                    break;
                }
            }
            let Some(port) = port else {
                return Ok(None);
            };
            self.next_id = self.next_id.wrapping_add(1).max(1);
            let id = self.next_id;
            let gateway = SocketAddr::new(gateway_ip(flow.client.is_ipv6()), port);
            let stats = Arc::new(FlowStats::new(
                &flow,
                source_interface,
                self.mac.as_ref(),
                &self.local_networks,
            ));
            let profile = {
                let metadata = stats
                    .metadata
                    .read()
                    .unwrap_or_else(|error| error.into_inner());
                router.mitm_for_transparent(flow.client.ip(), metadata.source_mac.as_deref())?
            };
            let packet_capture = profile.as_ref().and_then(|profile| {
                let capture = profile.capture_config();
                let retention = profile.retention_policy();
                if !capture.enabled
                    || !capture.packets
                    || retention.max_age_seconds == 0
                    || retention.max_packets == 0
                {
                    return None;
                }
                let metadata = stats
                    .metadata
                    .read()
                    .unwrap_or_else(|error| error.into_inner())
                    .clone();
                match profile.packet_flow(&metadata) {
                    Ok(capture) => Some(Arc::new(capture)),
                    Err(error) => {
                        tracing::debug!(%error, "transparent packet capture was not started");
                        None
                    }
                }
            });
            let mapping = Mapping {
                id,
                gateway,
                cancel: parent.child_token(),
                stats,
                profile,
                packet_capture,
                classification_timeout,
            };
            self.ports
                .insert((flow.protocol, flow.client.is_ipv6(), port), id);
            self.reverse.insert(
                ReverseKey {
                    protocol: flow.protocol,
                    gateway,
                },
                flow.clone(),
            );
            self.forward.insert(flow, mapping.clone());
            Ok(Some(mapping))
        }

        fn reverse(
            &self,
            packet: &NatPacket,
        ) -> Option<(FlowKey, Arc<FlowStats>, Option<Arc<MitmPacketFlow>>)> {
            let flow = self
                .reverse
                .get(&ReverseKey {
                    protocol: packet.protocol,
                    gateway: SocketAddr::new(packet.source, packet.source_port),
                })?
                .clone();
            let mapping = self.forward.get(&flow)?;
            Some((
                flow,
                Arc::clone(&mapping.stats),
                mapping.packet_capture.clone(),
            ))
        }

        fn observe(&mut self, flow: FlowKey, bytes: usize) -> Option<FlowEvent> {
            let evicted = if self.observed.len() >= MAX_FLOWS {
                self.observed
                    .iter()
                    .min_by_key(|(_, stats)| stats.last_seen.load(Ordering::Relaxed))
                    .map(|(key, _)| key.clone())
                    .and_then(|key| self.observed.remove(&key))
                    .and_then(|stats| stats.close("evicted"))
            } else {
                None
            };
            let source_interface = self
                .mac
                .as_ref()
                .and_then(|mac| mac.attribution(flow.client.ip()))
                .map(|neighbor| neighbor.interface);
            let stats = self
                .observed
                .entry(flow.clone())
                .or_insert_with(|| {
                    Arc::new(FlowStats::new(
                        &flow,
                        source_interface.as_deref(),
                        self.mac.as_ref(),
                        &self.local_networks,
                    ))
                })
                .clone();
            stats.outgoing(bytes);
            evicted
        }

        fn expire_observations(&mut self) -> Vec<FlowEvent> {
            let cutoff = unix_seconds().saturating_sub(30);
            let expired = self
                .observed
                .keys()
                .filter(|key| {
                    self.observed
                        .get(*key)
                        .is_some_and(|stats| stats.last_seen.load(Ordering::Relaxed) < cutoff)
                })
                .cloned()
                .collect::<Vec<_>>();
            expired
                .into_iter()
                .filter_map(|key| {
                    self.observed
                        .remove(&key)
                        .and_then(|stats| stats.close("expired"))
                })
                .collect()
        }

        fn remove(&mut self, flow: &FlowKey, id: u64) {
            let Some(mapping) = self.forward.get(flow) else {
                return;
            };
            if mapping.id != id {
                return;
            }
            let mapping = mapping.clone();
            self.forward.remove(flow);
            self.reverse.remove(&ReverseKey {
                protocol: flow.protocol,
                gateway: mapping.gateway,
            });
            self.ports
                .remove(&(flow.protocol, flow.client.is_ipv6(), mapping.gateway.port()));
            mapping.cancel.cancel();
        }
    }

    pub(super) async fn start(
        config: &GatewayConfig,
        runtime: RuntimeContext,
        cancellation: CancellationToken,
    ) -> Result<(JoinHandle<()>, RouteGuard, Arc<Mutex<FlowTable>>), anyhow::Error> {
        let device = gateway_device(config)?;
        let routes = RouteGuard::install(config)?;
        let (task, flows) = start_device(config, runtime, cancellation, device).await?;
        Ok((task, routes, flows))
    }

    fn gateway_device(config: &GatewayConfig) -> Result<Arc<tun_rs::AsyncDevice>, anyhow::Error> {
        Ok(Arc::new(
            tun_rs::DeviceBuilder::new()
                .name(&config.tun_name)
                .mtu(config.mtu as u16)
                .ipv4(GATEWAY_V4, 32, None)
                .ipv6(GATEWAY_V6, 128)
                .build_async()?,
        ))
    }

    #[cfg(test)]
    pub(super) async fn start_without_routes(
        config: &GatewayConfig,
        runtime: RuntimeContext,
        cancellation: CancellationToken,
    ) -> Result<(JoinHandle<()>, Arc<Mutex<FlowTable>>), anyhow::Error> {
        start_device(config, runtime, cancellation, gateway_device(config)?).await
    }

    async fn start_device(
        config: &GatewayConfig,
        runtime: RuntimeContext,
        cancellation: CancellationToken,
        device: Arc<tun_rs::AsyncDevice>,
    ) -> Result<(JoinHandle<()>, Arc<Mutex<FlowTable>>), anyhow::Error> {
        let (stack_pipe, external) = WakingPipe::bounded(1024);
        let device_stack = WakingPipeDev {
            pipe: stack_pipe,
            mtu: config.mtu,
            medium: ts_netstack_smoltcp::smoltcp::phy::Medium::Ip,
        };
        let stack = Netstack::new(
            device_stack,
            StackConfig {
                command_channel_capacity: Some(256),
                mtu: config.mtu,
                tcp_buffer_size: 256 * 1024,
                udp_buffer_size: 64 * 1024,
                ..StackConfig::default()
            },
        );
        let channel = stack.command_channel();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _ = stack.spawn_tokio().await;
        });
        channel.set_ips([GATEWAY_V4, GATEWAY_V6]).await?;
        let flows = Arc::new(Mutex::new(FlowTable {
            mac: Some(MacCache::new()),
            local_networks: config.local_networks.clone(),
            ..FlowTable::default()
        }));
        let magic_enabled = runtime.mitm_magic_enabled();
        let initially_enabled = magic_enabled.load(Ordering::Acquire);
        let magic_v4 = if initially_enabled {
            Some(bind_magic_listener(GATEWAY_V4).await?)
        } else {
            None
        };
        let magic_v6 = if initially_enabled {
            Some(bind_magic_listener(GATEWAY_V6).await?)
        } else {
            None
        };
        let magic_cancellation = cancellation.child_token();
        let magic_connections = Arc::new(AtomicU64::new(0));
        let mut magic_tasks = JoinSet::new();
        for (address, listener) in [(GATEWAY_V4, magic_v4), (GATEWAY_V6, magic_v6)] {
            magic_tasks.spawn(run_magic_listener(
                address,
                listener,
                runtime.clone(),
                Arc::clone(&flows),
                Arc::clone(&magic_connections),
                magic_cancellation.clone(),
            ));
        }
        let task_flows = Arc::clone(&flows);
        let config = config.clone();
        let task = tokio::spawn(async move {
            let mut external = external;
            let mut read_buffer = vec![0_u8; MAX_PACKET];
            let mut expiry = tokio::time::interval(std::time::Duration::from_secs(5));
            let mut mac_refresh = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tokio::select! {
                    _ = cancellation.cancelled() => break,
                    _ = mac_refresh.tick() => {
                        if let Some(mac) = task_flows.lock().ok().and_then(|flows| flows.mac.clone()) {
                            mac.refresh_async();
                        }
                    }
                    _ = expiry.tick() => {
                        let events = task_flows.lock().map(|mut flows| flows.expire_observations()).unwrap_or_default();
                        let router = runtime.router();
                        for event in events {
                            router.policy().log().emit(event);
                        }
                    }
                    received = device.recv(&mut read_buffer) => {
                        let Ok(length) = received else { break; };
                        let packet = BytesMut::from(&read_buffer[..length]);
                        route_outgoing(packet, &config, &runtime, &channel, &external.tx, &task_flows, &mut tasks, &cancellation).await;
                    }
                    packet = external.rx.recv_async() => {
                        let Some(packet) = packet else { break; };
                        let mut packet = BytesMut::from(packet.as_ref());
                        if route_incoming(&task_flows, &mut packet) {
                            let _ = device.send(&packet).await;
                        }
                    }
                    completed = tasks.join_next(), if !tasks.is_empty() => { let _ = completed; }
                    completed = magic_tasks.join_next(), if !magic_tasks.is_empty() => {
                        if !cancellation.is_cancelled() {
                            tracing::error!(?completed, "transparent mitm.it listener stopped unexpectedly");
                            break;
                        }
                    }
                }
            }
            magic_cancellation.cancel();
            while magic_tasks.join_next().await.is_some() {}
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        });
        Ok((task, flows))
    }

    async fn bind_magic_listener(
        address: IpAddr,
    ) -> Result<tokio::net::TcpListener, anyhow::Error> {
        let address = SocketAddr::new(address, 80);
        tokio::net::TcpListener::bind(address)
            .await
            .map_err(|error| {
                anyhow::anyhow!("could not bind transparent mitm.it listener {address}: {error}")
            })
    }

    struct MagicConnectionGuard(Arc<AtomicU64>);

    impl Drop for MagicConnectionGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    async fn run_magic_listener(
        address: IpAddr,
        mut listener: Option<tokio::net::TcpListener>,
        runtime: RuntimeContext,
        flows: Arc<Mutex<FlowTable>>,
        connections: Arc<AtomicU64>,
        cancellation: CancellationToken,
    ) {
        let enabled = runtime.mitm_magic_enabled();
        let mut refresh = tokio::time::interval(std::time::Duration::from_secs(1));
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                _ = cancellation.cancelled() => break,
                _ = refresh.tick() => {
                    if !enabled.load(Ordering::Acquire) {
                        listener = None;
                        clients.abort_all();
                    } else if listener.is_none() {
                        match bind_magic_listener(address).await {
                            Ok(bound) => listener = Some(bound),
                            Err(error) => tracing::warn!(%error, "transparent mitm.it listener bind failed"),
                        }
                    }
                }
                accepted = async {
                    match listener.as_ref() {
                        Some(listener) => listener.accept().await,
                        None => std::future::pending().await,
                    }
                }, if listener.is_some() => {
                    let (stream, peer) = match accepted {
                        Ok(accepted) => accepted,
                        Err(error) => {
                            tracing::warn!(%address, %error, "transparent mitm.it accept failed");
                            continue;
                        }
                    };
                    let config = runtime.shared_config().read().await.clone();
                    if !config.mitigation.enabled
                        || !config.mitigation.transparent.enabled
                        || !config.mitigation.trust_service_enabled
                        || !magic_client_allowed(&config.gateway, peer.ip())
                    {
                        continue;
                    }
                    let source_mac = flows
                        .lock()
                        .ok()
                        .and_then(|flows| {
                            flows
                                .mac
                                .as_ref()
                                .and_then(|mac| mac.attribution(peer.ip()))
                        })
                        .map(|neighbor| neighbor.mac);
                    let profile = match runtime
                        .router()
                        .mitm_for_transparent(peer.ip(), source_mac.as_deref())
                    {
                        Ok(Some(profile)) if profile.is_running() => profile,
                        Ok(_) => continue,
                        Err(error) => {
                            tracing::debug!(%peer, %error, "transparent mitm.it profile selection failed");
                            continue;
                        }
                    };
                    let limit = config.mitigation.resources.max_concurrent_flows as u64;
                    if connections
                        .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |active| {
                            (active < limit).then_some(active + 1)
                        })
                        .is_err()
                    {
                        continue;
                    }
                    let connections = Arc::clone(&connections);
                    let cancellation = cancellation.clone();
                    let header_timeout = std::time::Duration::from_secs(
                        config.mitigation.timeouts.handshake_timeout_seconds.max(1),
                    );
                    clients.spawn(async move {
                        let _permit = MagicConnectionGuard(connections);
                        let _ = stream.set_nodelay(true);
                        let result = tokio::select! {
                            _ = cancellation.cancelled() => Ok(()),
                            result = usque_gateway_proxy::serve_magic_connection(
                                profile,
                                stream,
                                header_timeout,
                            ) => result,
                        };
                        if let Err(error) = result {
                            tracing::debug!(%peer, %error, "transparent mitm.it connection closed");
                        }
                    });
                }
                completed = clients.join_next(), if !clients.is_empty() => { let _ = completed; }
            }
        }
        clients.abort_all();
        while clients.join_next().await.is_some() {}
    }

    fn magic_client_allowed(config: &GatewayConfig, client: IpAddr) -> bool {
        config
            .local_networks
            .iter()
            .any(|network| network.contains(&client))
            && config
                .allowed_networks
                .iter()
                .any(|network| network.contains(&client))
    }

    pub(super) fn active_flows(flows: &Arc<Mutex<FlowTable>>) -> u64 {
        flows
            .lock()
            .map(|flows| flows.forward.len() as u64)
            .unwrap_or(0)
    }

    #[allow(clippy::too_many_arguments)]
    async fn route_outgoing(
        mut packet: BytesMut,
        config: &GatewayConfig,
        runtime: &RuntimeContext,
        channel: &ts_netstack_smoltcp::netcore::Channel,
        incoming: &WakingPipeSender,
        flows: &Arc<Mutex<FlowTable>>,
        tasks: &mut JoinSet<()>,
        cancellation: &CancellationToken,
    ) {
        let Some(parsed) = NatPacket::parse(&packet) else {
            return;
        };
        if !config
            .local_networks
            .iter()
            .any(|network| network.contains(&parsed.source))
            || !config
                .allowed_networks
                .iter()
                .any(|network| network.contains(&parsed.source))
        {
            return;
        }
        let source_interface = flows
            .lock()
            .ok()
            .and_then(|flows| {
                flows
                    .mac
                    .as_ref()
                    .and_then(|mac| mac.attribution(parsed.source))
            })
            .map(|neighbor| neighbor.interface);
        let flow = FlowKey {
            protocol: parsed.protocol,
            client: SocketAddr::new(parsed.source, parsed.source_port),
            remote: SocketAddr::new(parsed.destination, parsed.destination_port),
        };
        let router = runtime.router();
        if !matches!(flow.protocol, 6 | 17) {
            let event = flows
                .lock()
                .ok()
                .and_then(|mut flows| flows.observe(flow, packet.len()));
            if let Some(event) = event {
                router.policy().log().emit(event);
            }
            return;
        }
        let existing = flows
            .lock()
            .ok()
            .and_then(|flows| flows.forward.get(&flow).cloned());
        let mapping = if let Some(mapping) = existing {
            mapping
        } else {
            let mitigation = runtime.shared_config().read().await.mitigation.clone();
            if flow.protocol == 17
                && flow.remote.port() == 443
                && mitigation.transparent.enabled
                && matches!(mitigation.transparent.quic_action, QuicAction::Block)
            {
                return;
            }
            let mapping = {
                let mut flows = match flows.lock() {
                    Ok(flows) => flows,
                    Err(_) => return,
                };
                match flows.reserve(
                    flow.clone(),
                    cancellation,
                    &router,
                    source_interface.as_deref(),
                    std::time::Duration::from_secs(
                        mitigation.timeouts.handshake_timeout_seconds.max(1),
                    ),
                ) {
                    Ok(Some(mapping)) => mapping,
                    Ok(None) => return,
                    Err(error) => {
                        tracing::debug!(%error, "transparent MITM profile selection failed");
                        return;
                    }
                }
            };
            let setup = match parsed.protocol {
                6 => channel
                    .tcp_listen(mapping.gateway)
                    .await
                    .map(FlowSocket::Tcp),
                17 => channel.udp_bind(mapping.gateway).await.map(FlowSocket::Udp),
                _ => return,
            };
            match setup {
                Ok(socket) => {
                    spawn_flow(flow.clone(), mapping.clone(), socket, router, flows, tasks)
                }
                Err(error) => {
                    if let Ok(mut flows) = flows.lock() {
                        flows.remove(&flow, mapping.id);
                    }
                    tracing::debug!(%error, "could not initialize gateway flow");
                    return;
                }
            }
            mapping
        };
        mapping.stats.outgoing(packet.len());
        if let Some(capture) = mapping.packet_capture.as_ref() {
            capture_packet(capture, MitmPacketDirection::Outbound, &packet);
        }
        if rewrite_destination(&mut packet, &parsed, mapping.gateway) {
            incoming.send_async(&packet).await;
        }
    }

    enum FlowSocket {
        Tcp(StackTcpListener),
        Udp(StackUdpSocket),
    }

    fn spawn_flow(
        flow: FlowKey,
        mapping: Mapping,
        socket: FlowSocket,
        router: GatewayRouter,
        flows: &Arc<Mutex<FlowTable>>,
        tasks: &mut JoinSet<()>,
    ) {
        let flows = Arc::clone(flows);
        tasks.spawn(async move {
            let flow_router = router.clone();
            let stats = Arc::clone(&mapping.stats);
            let profile = mapping.profile.clone();
            let result = match socket {
                FlowSocket::Tcp(listener) => {
                    run_tcp(
                        listener,
                        flow.clone(),
                        flow_router,
                        stats,
                        profile,
                        mapping.classification_timeout,
                    )
                    .await
                }
                FlowSocket::Udp(socket) => {
                    run_udp(
                        socket,
                        flow.clone(),
                        flow_router,
                        mapping.cancel.clone(),
                        stats,
                        profile,
                    )
                    .await
                }
            };
            if let Err(error) = result {
                tracing::debug!(%error, "gateway flow ended");
            }
            tokio::time::sleep(FLOW_TEARDOWN_GRACE).await;
            if let Ok(mut table) = flows.lock() {
                table.remove(&flow, mapping.id);
            }
            if let Some(event) = mapping.stats.close("closed") {
                router.policy().log().emit(event);
            }
        });
    }

    async fn run_tcp(
        listener: StackTcpListener,
        flow: FlowKey,
        router: GatewayRouter,
        stats: Arc<FlowStats>,
        profile: Option<MitmProfileHandle>,
        classification_timeout: std::time::Duration,
    ) -> Result<(), anyhow::Error> {
        let mut local = listener.accept().await?;
        if local.remote_addr() != flow.client {
            anyhow::bail!("gateway flow peer mismatch");
        }
        let metadata = stats
            .metadata
            .read()
            .map_err(|_| io_other("flow metadata lock"))?
            .clone();
        if let Some(profile) = profile {
            if !profile.is_running() {
                anyhow::bail!("selected MITM profile is stopped");
            }
            if flow.remote.port() == 22 {
                let upstream = router.connect(&metadata).await.map_err(io_other)?;
                let client = Box::new(local) as usque_gateway_proxy::BoxStream;
                return profile
                    .serve_raw(client, upstream, metadata, Vec::new(), router)
                    .await;
            }
            let (prefix, classified, timed_out) =
                read_initial_payload(&mut local, &metadata, classification_timeout).await?;
            if timed_out {
                if prefix.is_empty() && server_first_passthrough_allowed(flow.remote.port()) {
                    let upstream = router.connect(&classified).await.map_err(io_other)?;
                    let client = Box::new(local) as usque_gateway_proxy::BoxStream;
                    return profile
                        .serve_raw(client, upstream, classified, prefix, router)
                        .await;
                }
                anyhow::bail!("transparent initial-payload classification timed out");
            }
            update_classification(&stats, &metadata, &classified)?;
            if serve_magic_http(&mut local, &profile, &prefix).await? {
                return Ok(());
            }
            let intercept = if let Some(request) = parse_http_head(&prefix) {
                profile.should_intercept_http(
                    &classified,
                    usque_gateway_core::config::MitmProtocol::Http1,
                    &request.method,
                    &request.path,
                )
            } else {
                profile.should_intercept(&classified)
            };
            if intercept {
                let client = Box::new(local) as usque_gateway_proxy::BoxStream;
                if parse_http_head(&prefix).is_some() {
                    return profile
                        .serve_plain_http(client, classified, prefix, router)
                        .await;
                }
                return profile
                    .serve_connect(client, classified, prefix, router)
                    .await;
            }
            let mut remote = router.connect(&classified).await.map_err(io_other)?;
            remote.write_all(&prefix).await?;
            relay_tcp(&mut local, &mut remote).await
        } else {
            let mut remote = router.connect(&metadata).await.map_err(io_other)?;
            if flow.remote.port() != 22 && should_inspect(flow.remote.port()) {
                match read_initial_payload(&mut local, &metadata, classification_timeout).await {
                    Ok((prefix, classified, _)) => {
                        update_classification(&stats, &metadata, &classified)?;
                        remote.write_all(&prefix).await?;
                    }
                    Err(error) => return Err(error),
                }
            }
            relay_tcp(&mut local, &mut remote).await
        }
    }

    async fn relay_tcp<L, R>(local: &mut L, remote: &mut R) -> Result<(), anyhow::Error>
    where
        L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        tokio::io::copy_bidirectional_with_sizes(local, remote, 128 * 1024, 128 * 1024).await?;
        Ok(())
    }

    async fn read_initial_payload<S>(
        stream: &mut S,
        metadata: &FlowMetadata,
        timeout: std::time::Duration,
    ) -> Result<(Vec<u8>, FlowMetadata, bool), anyhow::Error>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        let mut payload = Vec::new();
        let mut classified = metadata.clone();
        let timed_out = match tokio::time::timeout(timeout, async {
            while payload.len() < 16 * 1024 {
                let mut chunk = [0_u8; 2048];
                let remaining = 16 * 1024 - payload.len();
                let read_limit = remaining.min(chunk.len());
                let count = stream.read(&mut chunk[..read_limit]).await?;
                if count == 0 {
                    break;
                }
                payload.extend_from_slice(&chunk[..count]);
                classified = classified_metadata(metadata, &payload);
                let classified_complete =
                    usque_gateway_core::classification::inspect_initial_payload(
                        &mut classified,
                        &payload,
                    );
                if classified_complete
                    && (!looks_like_http(&payload) || http_head_complete(&payload))
                {
                    break;
                }
            }
            Ok::<(), std::io::Error>(())
        })
        .await
        {
            Ok(result) => {
                result?;
                false
            }
            Err(_) => true,
        };
        let classified = classified_metadata(metadata, &payload);
        Ok((payload, classified, timed_out))
    }

    fn classified_metadata(metadata: &FlowMetadata, payload: &[u8]) -> FlowMetadata {
        let mut classified = metadata.clone();
        let original_target = metadata.target.clone();
        usque_gateway_core::classification::inspect_initial_payload(&mut classified, payload);
        if classified.target != original_target {
            if let Some(host) = classified.target.domain().map(str::to_owned) {
                classified.tls_sni = Some(host);
            }
            classified.target = original_target;
        }
        classified
    }

    fn update_classification(
        stats: &FlowStats,
        original: &FlowMetadata,
        classified: &FlowMetadata,
    ) -> Result<(), anyhow::Error> {
        if classified.application != original.application || classified.tls_sni != original.tls_sni
        {
            *stats
                .metadata
                .write()
                .map_err(|_| io_other("flow metadata lock"))? = classified.clone();
        }
        Ok(())
    }

    fn looks_like_http(prefix: &[u8]) -> bool {
        [
            "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "TRACE ",
        ]
        .iter()
        .any(|method| prefix.starts_with(method.as_bytes()))
    }

    fn http_head_complete(prefix: &[u8]) -> bool {
        prefix.windows(4).any(|window| window == b"\r\n\r\n")
    }

    struct HttpHead {
        method: String,
        path: String,
        host: String,
    }

    fn parse_http_head(prefix: &[u8]) -> Option<HttpHead> {
        let end = prefix.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
        let text = std::str::from_utf8(&prefix[..end]).ok()?;
        let mut lines = text.split("\r\n");
        let mut request = lines.next()?.split_whitespace();
        let method = request.next()?.to_owned();
        let target = request.next()?;
        let version = request.next()?;
        if request.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
            return None;
        }
        let mut host = None;
        for line in lines {
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("host") {
                if host.is_some() {
                    return None;
                }
                host = Some(value.trim().to_owned());
            }
        }
        let host = host?;
        let path = if target.starts_with('/') {
            target.to_owned()
        } else {
            let authority_and_path = target.strip_prefix("http://")?;
            let (authority, path) = authority_and_path
                .split_once('/')
                .map(|(authority, path)| (authority, format!("/{path}")))
                .unwrap_or_else(|| (authority_and_path, "/".to_owned()));
            if !authority.eq_ignore_ascii_case(&host) {
                return None;
            }
            path
        };
        Some(HttpHead { method, path, host })
    }

    async fn serve_magic_http<S>(
        stream: &mut S,
        profile: &MitmProfileHandle,
        prefix: &[u8],
    ) -> Result<bool, anyhow::Error>
    where
        S: tokio::io::AsyncWrite + Unpin,
    {
        let Some(request) = parse_http_head(prefix) else {
            return Ok(false);
        };
        if !is_magic_host(&request.host) {
            return Ok(false);
        }
        if !matches!(request.method.as_str(), "GET" | "HEAD") {
            stream
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(true);
        }
        let response = profile.trust_response(&request.path, false)?;
        if let Some(response) = response {
            let mut headers = format!(
                "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
                response.status,
                response.content_type,
                response.body.len(),
            );
            if let Some(filename) = response.filename {
                headers.push_str(&format!(
                    "Content-Disposition: attachment; filename=\"{filename}\"\r\n"
                ));
            }
            headers.push_str("\r\n");
            stream.write_all(headers.as_bytes()).await?;
            if request.method != "HEAD" {
                stream.write_all(&response.body).await?;
            }
        } else {
            stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
        }
        stream.shutdown().await?;
        Ok(true)
    }

    fn is_magic_host(host: &str) -> bool {
        let host = host.strip_suffix(":80").unwrap_or(host);
        host.trim_end_matches('.').eq_ignore_ascii_case("mitm.it")
    }

    fn should_inspect(port: u16) -> bool {
        matches!(port, 22 | 80 | 443 | 853 | 6881..=6999)
    }

    fn server_first_passthrough_allowed(port: u16) -> bool {
        port == 22 || !should_inspect(port)
    }

    async fn run_udp(
        local: StackUdpSocket,
        flow: FlowKey,
        router: GatewayRouter,
        cancellation: CancellationToken,
        stats: Arc<FlowStats>,
        profile: Option<MitmProfileHandle>,
    ) -> Result<(), anyhow::Error> {
        let original = stats
            .metadata
            .read()
            .map_err(|_| io_other("flow metadata lock"))?
            .clone();
        let trust_enabled = profile
            .as_ref()
            .and_then(|profile| profile.trust_response("/", true).ok().flatten())
            .is_some();
        let first = loop {
            tokio::select! {
                _ = cancellation.cancelled() => return Ok(()),
                received = tokio::time::timeout(std::time::Duration::from_secs(300), local.recv_from_bytes()) => {
                    let Ok(received) = received else { return Ok(()); };
                    let (source, payload) = received?;
                    if source != flow.client {
                        continue;
                    }
                    if flow.remote.port() == 53 && trust_enabled
                        && let Some(response) = magic_dns_response(&payload)
                    {
                        local.send_to(flow.client, &response).await?;
                        continue;
                    }
                    break payload;
                }
            }
        };
        let metadata = classified_metadata(&original, &first);
        update_classification(&stats, &original, &metadata)?;
        let datagram = match profile.as_ref() {
            Some(profile) if profile.should_intercept(&metadata) => {
                Some(Arc::new(profile.datagram_flow(&metadata)?))
            }
            _ => None,
        };
        let (_, egress, remote) = router
            .bind_udp(&metadata, &TargetAddress::Ip(flow.remote))
            .await
            .map_err(io_other)?;
        let egress = Arc::new(egress);
        let quic_passthrough = flow.remote.port() == 443;
        if let Some(forwarded) = apply_datagram(datagram.as_ref(), true, &first, quic_passthrough) {
            egress.send(remote, &forwarded).await?;
        }
        loop {
            tokio::select! {
                _ = cancellation.cancelled() => return Ok(()),
                received = tokio::time::timeout(std::time::Duration::from_secs(300), local.recv_from_bytes()) => {
                    let Ok(received) = received else { return Ok(()); };
                    let (source, payload) = received?;
                    if source != flow.client {
                        continue;
                    }
                    if flow.remote.port() == 53 && trust_enabled
                        && let Some(response) = magic_dns_response(&payload)
                    {
                        local.send_to(flow.client, &response).await?;
                        continue;
                    }
                    let Some(forwarded) = apply_datagram(datagram.as_ref(), true, &payload, quic_passthrough) else {
                        continue;
                    };
                    egress.send(remote, &forwarded).await?;
                }
                response = egress.receive() => {
                    let (source, payload) = response?;
                    if source != remote {
                        continue;
                    }
                    let Some(forwarded) = apply_datagram(datagram.as_ref(), false, &payload, quic_passthrough) else {
                        continue;
                    };
                    local.send_to(flow.client, &forwarded).await?;
                }
            }
        }
    }

    fn apply_datagram(
        datagram: Option<&Arc<MitmDatagramFlow>>,
        outbound: bool,
        payload: &[u8],
        passthrough: bool,
    ) -> Option<Vec<u8>> {
        if passthrough {
            return Some(payload.to_vec());
        }
        match datagram {
            Some(datagram) if outbound => datagram.outbound(payload),
            Some(datagram) => datagram.inbound(payload),
            None => Some(payload.to_vec()),
        }
    }

    fn magic_dns_response(query: &[u8]) -> Option<Vec<u8>> {
        if query.len() < 12 || query[2] & 0x80 != 0 || (query[2] >> 3) & 0x0f != 0 {
            return None;
        }
        if u16::from_be_bytes([query[4], query[5]]) != 1 {
            return None;
        }
        let mut offset = 12;
        let mut labels = Vec::new();
        loop {
            let length = usize::from(*query.get(offset)?);
            offset += 1;
            if length == 0 {
                break;
            }
            if length > 63 || offset + length > query.len() || labels.len() >= 8 {
                return None;
            }
            labels.push(
                String::from_utf8_lossy(query.get(offset..offset + length)?).to_ascii_lowercase(),
            );
            offset += length;
        }
        if labels != ["mitm", "it"] || offset + 4 > query.len() {
            return None;
        }
        let query_type = u16::from_be_bytes([query[offset], query[offset + 1]]);
        let query_class = u16::from_be_bytes([query[offset + 2], query[offset + 3]]);
        if query_class != 1 || !matches!(query_type, 1 | 28) {
            return None;
        }
        offset += 4;
        let address = match query_type {
            1 => GATEWAY_V4,
            28 => GATEWAY_V6,
            _ => return None,
        };
        let mut response = Vec::with_capacity(offset + 16);
        response.extend_from_slice(&query[..2]);
        response.extend_from_slice(&0x8180_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&query[12..offset]);
        response.extend_from_slice(&0xc00c_u16.to_be_bytes());
        response.extend_from_slice(&query_type.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&0_u32.to_be_bytes());
        match address {
            IpAddr::V4(address) => {
                response.extend_from_slice(&4_u16.to_be_bytes());
                response.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                response.extend_from_slice(&16_u16.to_be_bytes());
                response.extend_from_slice(&address.octets());
            }
        }
        Some(response)
    }

    fn flow_metadata(
        flow: &FlowKey,
        protocol: Protocol,
        source_interface: Option<&str>,
    ) -> FlowMetadata {
        let mut metadata =
            FlowMetadata::new(protocol, "tun", flow.client, TargetAddress::Ip(flow.remote));
        metadata.original_source = flow.client.ip();
        metadata.source_interface = source_interface.map(str::to_owned);
        metadata
    }

    fn io_other(error: impl std::fmt::Display) -> std::io::Error {
        std::io::Error::other(error.to_string())
    }

    fn capture_packet(capture: &MitmPacketFlow, direction: MitmPacketDirection, packet: &[u8]) {
        capture.record(direction, packet);
    }

    fn route_incoming(flows: &Arc<Mutex<FlowTable>>, packet: &mut BytesMut) -> bool {
        let Some(parsed) = NatPacket::parse(packet) else {
            return false;
        };
        let Some((flow, stats, capture)) =
            flows.lock().ok().and_then(|flows| flows.reverse(&parsed))
        else {
            return false;
        };
        stats.incoming(packet.len());
        if !rewrite_source(packet, &parsed, flow.remote) {
            return false;
        }
        if let Some(capture) = capture {
            capture_packet(&capture, MitmPacketDirection::Incoming, packet);
        }
        true
    }

    fn gateway_ip(ipv6: bool) -> IpAddr {
        if ipv6 { GATEWAY_V6 } else { GATEWAY_V4 }
    }

    pub(super) struct RouteGuard {
        name: String,
        interfaces: Vec<String>,
        networks: Vec<ipnet::IpNet>,
        bypass_ips: Vec<ipnet::IpNet>,
        forwarding: Vec<(String, String)>,
        config: GatewayConfig,
    }
    impl RouteGuard {
        fn install(config: &GatewayConfig) -> Result<Self, anyhow::Error> {
            let forwarding = [
                "/proc/sys/net/ipv4/ip_forward",
                "/proc/sys/net/ipv6/conf/all/forwarding",
            ]
            .into_iter()
            .filter_map(|path| {
                fs::read_to_string(path)
                    .ok()
                    .map(|value| (path.to_owned(), value.trim().to_owned()))
            })
            .collect::<Vec<_>>();
            run("sysctl", &["-w", "net.ipv4.ip_forward=1"])?;
            run("sysctl", &["-w", "net.ipv6.conf.all.forwarding=1"])?;
            run(
                "ip",
                &[
                    "route",
                    "replace",
                    "default",
                    "dev",
                    &config.tun_name,
                    "table",
                    "100",
                ],
            )?;
            run(
                "ip",
                &[
                    "-6",
                    "route",
                    "replace",
                    "default",
                    "dev",
                    &config.tun_name,
                    "table",
                    "100",
                ],
            )?;
            for network in &config.local_networks {
                policy_rule("add", "to", &network.to_string(), "main", 100)?;
            }
            for network in &config.bypass_ips {
                policy_rule("add", "to", &network.to_string(), "main", 150)?;
            }
            let _ = run(
                "ip",
                &[
                    "rule", "del", "fwmark", "0x55", "table", "main", "priority", "175",
                ],
            );
            let _ = run(
                "ip",
                &[
                    "-6", "rule", "del", "fwmark", "0x55", "table", "main", "priority", "175",
                ],
            );
            run(
                "ip",
                &[
                    "rule", "add", "fwmark", "0x55", "table", "main", "priority", "175",
                ],
            )?;
            run(
                "ip",
                &[
                    "-6", "rule", "add", "fwmark", "0x55", "table", "main", "priority", "175",
                ],
            )?;
            let interfaces = config.effective_interfaces();
            tracing::info!(?interfaces, "installing transparent gateway interfaces");
            for interface in &interfaces {
                for network in &config.local_networks {
                    interface_policy_rule("add", interface, &network.to_string(), "100", 200)?;
                }
            }
            install_firewall(config)?;
            Ok(Self {
                name: config.tun_name.clone(),
                interfaces,
                networks: config.local_networks.clone(),
                bypass_ips: config.bypass_ips.clone(),
                forwarding,
                config: config.clone(),
            })
        }
    }
    impl Drop for RouteGuard {
        fn drop(&mut self) {
            cleanup_iptables_firewall(&self.config);
            for interface in &self.interfaces {
                for network in &self.networks {
                    let _ =
                        interface_policy_rule("del", interface, &network.to_string(), "100", 200);
                }
            }
            for network in &self.bypass_ips {
                let _ = policy_rule("del", "to", &network.to_string(), "main", 150);
            }
            for network in &self.networks {
                let _ = policy_rule("del", "to", &network.to_string(), "main", 100);
            }
            let _ = run(
                "ip",
                &[
                    "rule", "del", "fwmark", "0x55", "table", "main", "priority", "175",
                ],
            );
            let _ = run(
                "ip",
                &[
                    "-6", "rule", "del", "fwmark", "0x55", "table", "main", "priority", "175",
                ],
            );
            let _ = run(
                "ip",
                &["route", "del", "default", "dev", &self.name, "table", "100"],
            );
            let _ = run(
                "ip",
                &[
                    "-6", "route", "del", "default", "dev", &self.name, "table", "100",
                ],
            );
            for (path, value) in &self.forwarding {
                let _ = fs::write(path, format!("{value}\n"));
            }
        }
    }

    fn policy_rule(
        action: &str,
        selector: &str,
        network: &str,
        table: &str,
        priority: u16,
    ) -> Result<(), anyhow::Error> {
        if action == "add" {
            let _ = policy_rule("del", selector, network, table, priority);
        }
        let priority = priority.to_string();
        let table = table.to_owned();
        let mut owned = Vec::new();
        if network.contains(':') {
            owned.push("-6".to_owned());
        }
        owned.extend([
            "rule".to_owned(),
            action.to_owned(),
            selector.to_owned(),
            network.to_owned(),
            "table".to_owned(),
            table,
            "priority".to_owned(),
            priority,
        ]);
        run("ip", &owned.iter().map(String::as_str).collect::<Vec<_>>())
    }

    fn interface_policy_rule(
        action: &str,
        interface: &str,
        network: &str,
        table: &str,
        priority: u16,
    ) -> Result<(), anyhow::Error> {
        if action == "add" {
            let _ = interface_policy_rule("del", interface, network, table, priority);
        }
        let priority = priority.to_string();
        let table = table.to_owned();
        let mut owned = Vec::new();
        if network.contains(':') {
            owned.push("-6".to_owned());
        }
        owned.extend([
            "rule".to_owned(),
            action.to_owned(),
            "iif".to_owned(),
            interface.to_owned(),
            "from".to_owned(),
            network.to_owned(),
            "table".to_owned(),
            table,
            "priority".to_owned(),
            priority,
        ]);
        run("ip", &owned.iter().map(String::as_str).collect::<Vec<_>>())
    }

    fn run(command: &str, arguments: &[&str]) -> Result<(), anyhow::Error> {
        let output = Command::new(command).args(arguments).output()?;
        if !output.status.success() {
            anyhow::bail!(
                "{command} {} failed: {}",
                arguments.join(" "),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(())
    }

    fn install_nftables_firewall(config: &GatewayConfig) -> Result<(), anyhow::Error> {
        let v4 = config
            .allowed_networks
            .iter()
            .filter(|network| network.addr().is_ipv4())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let v6 = config
            .allowed_networks
            .iter()
            .filter(|network| network.addr().is_ipv6())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let lan_v4 = config
            .local_networks
            .iter()
            .filter(|network| network.addr().is_ipv4())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let lan_v6 = config
            .local_networks
            .iter()
            .filter(|network| network.addr().is_ipv6())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let _ = run("nft", &["delete", "table", "inet", &config.nftables_table]);
        run("nft", &["add", "table", "inet", &config.nftables_table])?;
        let mut rules = format!("table inet {0} {{\n", config.nftables_table);
        if !v4.is_empty() {
            rules.push_str(&format!(
                "set local_v4 {{ type ipv4_addr; flags interval; elements = {{ {v4} }} }}\n"
            ));
        }
        if !v6.is_empty() {
            rules.push_str(&format!(
                "set local_v6 {{ type ipv6_addr; flags interval; elements = {{ {v6} }} }}\n"
            ));
        }
        if !lan_v4.is_empty() {
            rules.push_str(&format!(
                "set lan_v4 {{ type ipv4_addr; flags interval; elements = {{ {lan_v4} }} }}\n"
            ));
        }
        if !lan_v6.is_empty() {
            rules.push_str(&format!(
                "set lan_v6 {{ type ipv6_addr; flags interval; elements = {{ {lan_v6} }} }}\n"
            ));
        }
        rules.push_str(
            "chain input { type filter hook input priority filter + 10; policy accept;\n",
        );
        if !v4.is_empty() {
            rules.push_str(&format!(
                "iifname {:?} ip saddr != @local_v4 counter drop\n",
                config.tun_name
            ));
        }
        if !v6.is_empty() {
            rules.push_str(&format!(
                "iifname {:?} ip6 saddr != @local_v6 counter drop\n",
                config.tun_name
            ));
        }
        rules.push_str("}\nchain forward { type filter hook forward priority filter; policy drop;\nct state established,related counter accept\n");
        if config.captive_portal_enabled {
            let portal_id = config
                .captive_portal
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("captive portal assignment missing"))?;
            let set_v4 = usque_gateway_proxy::portal_firewall_set_name(portal_id, false);
            let set_v6 = usque_gateway_proxy::portal_firewall_set_name(portal_id, true);
            for interface in config.effective_interfaces() {
                if !v4.is_empty() {
                    rules.push_str(&format!(
                        "iifname {:?} ip saddr @{set_v4} accept\n",
                        interface
                    ));
                    rules.push_str(&format!("iifname {:?} ip saddr @local_v4 udp dport 53 accept\niifname {:?} ip saddr @local_v4 tcp dport 53 accept\niifname {:?} ip saddr @local_v4 counter drop\n", interface, interface, interface));
                }
                if !v6.is_empty() {
                    rules.push_str(&format!(
                        "iifname {:?} ip6 saddr @{set_v6} accept\n",
                        interface
                    ));
                    rules.push_str(&format!("iifname {:?} ip6 saddr @local_v6 udp dport 53 accept\niifname {:?} ip6 saddr @local_v6 tcp dport 53 accept\niifname {:?} ip6 saddr @local_v6 counter drop\n", interface, interface, interface));
                }
            }
        }
        for interface in config.effective_interfaces() {
            if !v4.is_empty() {
                rules.push_str(&format!(
                    "iifname {:?} oifname {:?} ip saddr @local_v4 counter accept\n",
                    interface, config.tun_name
                ));
            }
            if !v6.is_empty() {
                rules.push_str(&format!(
                    "iifname {:?} oifname {:?} ip6 saddr @local_v6 counter accept\n",
                    interface, config.tun_name
                ));
            }
        }
        if !v4.is_empty() {
            rules.push_str("oifname \"usque-mi0\" ip saddr @local_v4 counter accept\n");
        }
        if !v6.is_empty() {
            rules.push_str("oifname \"usque-mi0\" ip6 saddr @local_v6 counter accept\n");
        }
        rules.push_str("iifname \"usque-mi0\" counter accept\n");
        for interface in config.effective_interfaces() {
            if !v4.is_empty() {
                rules.push_str(&format!(
                    "iifname {:?} oifname {:?} ip saddr @local_v4 counter accept\n",
                    config.tun_name, interface
                ));
            }
            if !v6.is_empty() {
                rules.push_str(&format!(
                    "iifname {:?} oifname {:?} ip6 saddr @local_v6 counter accept\n",
                    config.tun_name, interface
                ));
            }
        }
        for source in config.effective_interfaces() {
            for destination in config.effective_interfaces() {
                if source == destination {
                    continue;
                }
                if !v4.is_empty() && !lan_v4.is_empty() {
                    rules.push_str(&format!("iifname {:?} oifname {:?} ip saddr @local_v4 ip daddr @lan_v4 counter accept\n", source, destination));
                }
                if !v6.is_empty() && !lan_v6.is_empty() {
                    rules.push_str(&format!("iifname {:?} oifname {:?} ip6 saddr @local_v6 ip6 daddr @lan_v6 counter accept\n", source, destination));
                }
            }
        }
        rules.push_str(&format!(
            "iifname {:?} counter log prefix \"usque-reject \" drop\n}}\n",
            config.tun_name
        ));
        if config.captive_portal_enabled {
            let portal_id = config
                .captive_portal
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("captive portal assignment missing"))?;
            let redirect_port = config
                .captive_redirect_port
                .ok_or_else(|| anyhow::anyhow!("captive portal HTTP delivery port missing"))?;
            let set_v4 = usque_gateway_proxy::portal_firewall_set_name(portal_id, false);
            let set_v6 = usque_gateway_proxy::portal_firewall_set_name(portal_id, true);
            rules.push_str(&format!("set {set_v4} {{ type ipv4_addr; flags timeout; }}\nset {set_v6} {{ type ipv6_addr; flags timeout; }}\nchain captive_portal {{ type nat hook prerouting priority dstnat; policy accept;\n"));
            for interface in config.effective_interfaces() {
                if !v4.is_empty() {
                    rules.push_str(&format!(
                        "iifname {:?} ip saddr @{set_v4} accept\n",
                        interface
                    ));
                    rules.push_str(&format!(
                        "iifname {:?} ip saddr @local_v4 tcp dport 80 redirect to :{}\n",
                        interface, redirect_port
                    ));
                }
                if !v6.is_empty() {
                    rules.push_str(&format!(
                        "iifname {:?} ip6 saddr @{set_v6} accept\n",
                        interface
                    ));
                    rules.push_str(&format!(
                        "iifname {:?} ip6 saddr @local_v6 tcp dport 80 redirect to :{}\n",
                        interface, redirect_port
                    ));
                }
            }
            rules.push_str("}\n");
        }
        if config.inter_lan_nat {
            rules.push_str(
                "chain inter_lan_nat { type nat hook postrouting priority srcnat; policy accept;\n",
            );
            for source in config.effective_interfaces() {
                for destination in config.effective_interfaces() {
                    if source == destination {
                        continue;
                    }
                    if !v4.is_empty() && !lan_v4.is_empty() {
                        rules.push_str(&format!("iifname {:?} oifname {:?} ip saddr @local_v4 ip daddr @lan_v4 masquerade\n", source, destination));
                    }
                    if !v6.is_empty() && !lan_v6.is_empty() {
                        rules.push_str(&format!("iifname {:?} oifname {:?} ip6 saddr @local_v6 ip6 daddr @lan_v6 masquerade\n", source, destination));
                    }
                }
            }
            rules.push_str("}\n");
        }
        rules.push_str(&format!("chain output {{ type filter hook output priority filter + 10; policy accept; oifname {:?} counter accept; oifname \"usque-mi0\" counter accept; }}\n}}\n", config.tun_name));
        let path = "/run/usque-gateway.nft";
        fs::write(path, rules)?;
        run("nft", &["-f", path])
    }

    fn install_firewall(config: &GatewayConfig) -> Result<(), anyhow::Error> {
        if let Err(error) = install_nftables_firewall(config) {
            tracing::warn!(%error, "nftables unavailable; using legacy iptables fallback");
            install_iptables_firewall(config)?;
        }
        Ok(())
    }

    fn install_iptables_firewall(config: &GatewayConfig) -> Result<(), anyhow::Error> {
        cleanup_iptables_firewall(config);
        for ipv6 in [false, true] {
            let allowed = config
                .allowed_networks
                .iter()
                .filter(|network| network.addr().is_ipv6() == ipv6)
                .collect::<Vec<_>>();
            let lan = config
                .local_networks
                .iter()
                .filter(|network| network.addr().is_ipv6() == ipv6)
                .collect::<Vec<_>>();
            if allowed.is_empty() {
                continue;
            }
            for (table, chain, hook) in [
                ("filter", "usque_gw_forward", "FORWARD"),
                ("filter", "usque_gw_input", "INPUT"),
                ("filter", "usque_gw_output", "OUTPUT"),
                ("nat", "usque_gw_nat", "POSTROUTING"),
                ("nat", "usque_gw_portal", "PREROUTING"),
            ] {
                legacy_chain(ipv6, table, chain, hook, true)?;
            }
            iptables_rule(
                ipv6,
                "filter",
                &[
                    "-A",
                    "usque_gw_forward",
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "ESTABLISHED,RELATED",
                    "-j",
                    "ACCEPT",
                ],
            )?;
            if config.captive_portal_enabled {
                let portal_id = config
                    .captive_portal
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("captive portal assignment missing"))?;
                let redirect_port = config
                    .captive_redirect_port
                    .ok_or_else(|| anyhow::anyhow!("captive portal HTTP delivery port missing"))?
                    .to_string();
                let set = usque_gateway_proxy::portal_firewall_set_name(portal_id, ipv6);
                create_portal_ipset(ipv6, &set)?;
                for interface in config.effective_interfaces() {
                    iptables_rule(
                        ipv6,
                        "filter",
                        &[
                            "-A",
                            "usque_gw_forward",
                            "-i",
                            &interface,
                            "-m",
                            "set",
                            "--match-set",
                            &set,
                            "src",
                            "-j",
                            "ACCEPT",
                        ],
                    )?;
                    iptables_rule(
                        ipv6,
                        "nat",
                        &[
                            "-A",
                            "usque_gw_portal",
                            "-i",
                            &interface,
                            "-m",
                            "set",
                            "--match-set",
                            &set,
                            "src",
                            "-j",
                            "ACCEPT",
                        ],
                    )?;
                    for network in &allowed {
                        let network = network.to_string();
                        for protocol in ["udp", "tcp"] {
                            iptables_rule(
                                ipv6,
                                "filter",
                                &[
                                    "-A",
                                    "usque_gw_forward",
                                    "-i",
                                    &interface,
                                    "-s",
                                    &network,
                                    "-p",
                                    protocol,
                                    "--dport",
                                    "53",
                                    "-j",
                                    "ACCEPT",
                                ],
                            )?;
                        }
                        iptables_rule(
                            ipv6,
                            "nat",
                            &[
                                "-A",
                                "usque_gw_portal",
                                "-i",
                                &interface,
                                "-s",
                                &network,
                                "-p",
                                "tcp",
                                "--dport",
                                "80",
                                "-j",
                                "REDIRECT",
                                "--to-ports",
                                &redirect_port,
                            ],
                        )?;
                        iptables_rule(
                            ipv6,
                            "filter",
                            &[
                                "-A",
                                "usque_gw_forward",
                                "-i",
                                &interface,
                                "-s",
                                &network,
                                "-j",
                                "DROP",
                            ],
                        )?;
                    }
                }
            }
            for network in &allowed {
                let network = network.to_string();
                for interface in config.effective_interfaces() {
                    for (input, output) in [
                        (interface.as_str(), config.tun_name.as_str()),
                        (config.tun_name.as_str(), interface.as_str()),
                    ] {
                        iptables_rule(
                            ipv6,
                            "filter",
                            &[
                                "-A",
                                "usque_gw_forward",
                                "-i",
                                input,
                                "-o",
                                output,
                                "-s",
                                &network,
                                "-j",
                                "ACCEPT",
                            ],
                        )?;
                    }
                }
                iptables_rule(
                    ipv6,
                    "filter",
                    &[
                        "-A",
                        "usque_gw_forward",
                        "-o",
                        "usque-mi0",
                        "-s",
                        &network,
                        "-j",
                        "ACCEPT",
                    ],
                )?;
                iptables_rule(
                    ipv6,
                    "filter",
                    &[
                        "-A",
                        "usque_gw_input",
                        "-i",
                        &config.tun_name,
                        "-s",
                        &network,
                        "-j",
                        "ACCEPT",
                    ],
                )?;
                if config.inter_lan_nat {
                    for source in config.effective_interfaces() {
                        for destination in config.effective_interfaces() {
                            if source == destination {
                                continue;
                            }
                            for lan_network in &lan {
                                let lan_network = lan_network.to_string();
                                iptables_rule(
                                    ipv6,
                                    "filter",
                                    &[
                                        "-A",
                                        "usque_gw_forward",
                                        "-i",
                                        &source,
                                        "-o",
                                        &destination,
                                        "-s",
                                        &network,
                                        "-d",
                                        &lan_network,
                                        "-j",
                                        "ACCEPT",
                                    ],
                                )?;
                                iptables_rule(
                                    ipv6,
                                    "nat",
                                    &[
                                        "-A",
                                        "usque_gw_nat",
                                        "-o",
                                        &destination,
                                        "-s",
                                        &network,
                                        "-d",
                                        &lan_network,
                                        "-j",
                                        "MASQUERADE",
                                    ],
                                )?;
                            }
                        }
                    }
                }
            }
            iptables_rule(
                ipv6,
                "filter",
                &["-A", "usque_gw_forward", "-i", "usque-mi0", "-j", "ACCEPT"],
            )?;
            iptables_rule(
                ipv6,
                "filter",
                &[
                    "-A",
                    "usque_gw_forward",
                    "-i",
                    &config.tun_name,
                    "-j",
                    "LOG",
                    "--log-prefix",
                    "usque-reject ",
                ],
            )?;
            iptables_rule(ipv6, "filter", &["-A", "usque_gw_forward", "-j", "DROP"])?;
            iptables_rule(
                ipv6,
                "filter",
                &["-A", "usque_gw_input", "-i", &config.tun_name, "-j", "DROP"],
            )?;
        }
        Ok(())
    }

    fn cleanup_iptables_firewall(config: &GatewayConfig) {
        let _ = config;
        for ipv6 in [false, true] {
            for (table, chain, hook) in [
                ("filter", "usque_gw_forward", "FORWARD"),
                ("filter", "usque_gw_input", "INPUT"),
                ("filter", "usque_gw_output", "OUTPUT"),
                ("nat", "usque_gw_nat", "POSTROUTING"),
                ("nat", "usque_gw_portal", "PREROUTING"),
            ] {
                let _ = legacy_chain(ipv6, table, chain, hook, false);
            }
        }
    }

    fn legacy_chain(
        ipv6: bool,
        table: &str,
        chain: &str,
        hook: &str,
        create: bool,
    ) -> Result<(), anyhow::Error> {
        let _ = iptables(ipv6, table, &["-D", hook, "-j", chain]);
        let _ = iptables(ipv6, table, &["-F", chain]);
        let _ = iptables(ipv6, table, &["-X", chain]);
        if create {
            iptables(ipv6, table, &["-N", chain])?;
            iptables(ipv6, table, &["-A", hook, "-j", chain])?;
        }
        Ok(())
    }

    fn create_portal_ipset(ipv6: bool, set: &str) -> Result<(), anyhow::Error> {
        run(
            "ipset",
            &[
                "create",
                set,
                "hash:ip",
                "family",
                if ipv6 { "inet6" } else { "inet" },
                "timeout",
                "0",
                "-exist",
            ],
        )
    }

    fn iptables_rule(ipv6: bool, table: &str, arguments: &[&str]) -> Result<(), anyhow::Error> {
        iptables(ipv6, table, arguments)
    }

    fn iptables(ipv6: bool, table: &str, arguments: &[&str]) -> Result<(), anyhow::Error> {
        let command = if ipv6 {
            "ip6tables-legacy"
        } else {
            "iptables-legacy"
        };
        let mut owned = vec!["-t".to_owned(), table.to_owned()];
        owned.extend(arguments.iter().map(|argument| argument.to_string()));
        run(
            command,
            &owned.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    }

    #[derive(Clone, Copy, Debug)]
    struct NatPacket {
        version: u8,
        protocol: u8,
        source: IpAddr,
        destination: IpAddr,
        source_port: u16,
        destination_port: u16,
        transport_offset: usize,
        checksum_offset: usize,
        checksum_optional: bool,
    }
    impl NatPacket {
        fn parse(packet: &[u8]) -> Option<Self> {
            let (version, protocol, source, destination, transport_offset) =
                match packet.first()? >> 4 {
                    4 => parse_ipv4(packet)?,
                    6 => parse_ipv6(packet)?,
                    _ => return None,
                };
            let (checksum_offset, checksum_optional, minimum) = match protocol {
                6 => (transport_offset.checked_add(16)?, false, 20),
                17 => (transport_offset.checked_add(6)?, version == 4, 8),
                _ => (0, true, 0),
            };
            if packet.len() < transport_offset.checked_add(minimum)? {
                return None;
            }
            let (source_port, destination_port) = if matches!(protocol, 6 | 17) {
                (
                    read_u16(packet, transport_offset)?,
                    read_u16(packet, transport_offset + 2)?,
                )
            } else {
                (0, 0)
            };
            Some(Self {
                version,
                protocol,
                source,
                destination,
                source_port,
                destination_port,
                transport_offset,
                checksum_offset,
                checksum_optional,
            })
        }
    }
    fn parse_ipv4(packet: &[u8]) -> Option<(u8, u8, IpAddr, IpAddr, usize)> {
        if packet.len() < 20
            || usize::from(packet[0] & 15) * 4 != 20
            || read_u16(packet, 6)? & 0xbfff != 0
        {
            return None;
        }
        Some((
            4,
            packet[9],
            IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?),
            IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?),
            20,
        ))
    }
    fn parse_ipv6(packet: &[u8]) -> Option<(u8, u8, IpAddr, IpAddr, usize)> {
        if packet.len() < 40 {
            return None;
        }
        Some((
            6,
            packet[6],
            IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?),
            IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?),
            40,
        ))
    }
    fn rewrite_destination(packet: &mut [u8], parsed: &NatPacket, gateway: SocketAddr) -> bool {
        rewrite_endpoint(
            packet,
            parsed,
            parsed.destination,
            gateway.ip(),
            parsed.destination_port,
            gateway.port(),
            false,
        )
    }
    fn rewrite_source(packet: &mut [u8], parsed: &NatPacket, remote: SocketAddr) -> bool {
        rewrite_endpoint(
            packet,
            parsed,
            parsed.source,
            remote.ip(),
            parsed.source_port,
            remote.port(),
            true,
        )
    }
    fn rewrite_endpoint(
        packet: &mut [u8],
        parsed: &NatPacket,
        old_ip: IpAddr,
        new_ip: IpAddr,
        old_port: u16,
        new_port: u16,
        source: bool,
    ) -> bool {
        if old_ip.is_ipv4() != new_ip.is_ipv4() {
            return false;
        }
        let (address_offset, address_length) = match (parsed.version, source) {
            (4, true) => (12, 4),
            (4, false) => (16, 4),
            (6, true) => (8, 16),
            (6, false) => (24, 16),
            _ => return false,
        };
        let port_offset = parsed.transport_offset + if source { 0 } else { 2 };
        if packet
            .get(address_offset..address_offset + address_length)
            .is_none()
            || packet.get(port_offset..port_offset + 2).is_none()
            || packet
                .get(parsed.checksum_offset..parsed.checksum_offset + 2)
                .is_none()
        {
            return false;
        }
        let (old_bytes, old_length) = ip_bytes(old_ip);
        let (new_bytes, new_length) = ip_bytes(new_ip);
        let transport = read_u16(packet, parsed.checksum_offset).unwrap_or_default();
        let has_transport = !(parsed.checksum_optional && transport == 0);
        let mut updated_transport = transport;
        let mut updated_ipv4 =
            (parsed.version == 4).then(|| read_u16(packet, 10).unwrap_or_default());
        for (old, new) in old_bytes[..old_length]
            .chunks_exact(2)
            .zip(new_bytes[..new_length].chunks_exact(2))
        {
            let old = u16::from_be_bytes([old[0], old[1]]);
            let new = u16::from_be_bytes([new[0], new[1]]);
            if has_transport {
                updated_transport = update_checksum(updated_transport, old, new);
            }
            if let Some(checksum) = updated_ipv4.as_mut() {
                *checksum = update_checksum(*checksum, old, new);
            }
        }
        if has_transport {
            updated_transport = update_checksum(updated_transport, old_port, new_port);
            if parsed.protocol == 17 && updated_transport == 0 {
                updated_transport = u16::MAX;
            }
            write_u16(packet, parsed.checksum_offset, updated_transport);
        }
        if let Some(checksum) = updated_ipv4 {
            write_u16(packet, 10, checksum);
        }
        packet[address_offset..address_offset + address_length]
            .copy_from_slice(&new_bytes[..new_length]);
        write_u16(packet, port_offset, new_port);
        true
    }
    fn ip_bytes(ip: IpAddr) -> ([u8; 16], usize) {
        let mut bytes = [0_u8; 16];
        match ip {
            IpAddr::V4(ip) => {
                bytes[..4].copy_from_slice(&ip.octets());
                (bytes, 4)
            }
            IpAddr::V6(ip) => {
                bytes.copy_from_slice(&ip.octets());
                (bytes, 16)
            }
        }
    }
    fn update_checksum(checksum: u16, old: u16, new: u16) -> u16 {
        let mut sum = u32::from(!checksum) + u32::from(!old) + u32::from(new);
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
    fn read_u16(packet: &[u8], offset: usize) -> Option<u16> {
        Some(u16::from_be_bytes([
            *packet.get(offset)?,
            *packet.get(offset + 1)?,
        ]))
    }
    fn write_u16(packet: &mut [u8], offset: usize, value: u16) {
        if let Some(bytes) = packet.get_mut(offset..offset + 2) {
            bytes.copy_from_slice(&value.to_be_bytes());
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn nat_restores_original_destination() {
            let mut packet = vec![0_u8; 40];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&40_u16.to_be_bytes());
            packet[9] = 6;
            packet[12..16].copy_from_slice(&[192, 168, 1, 5]);
            packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
            packet[20..22].copy_from_slice(&50000_u16.to_be_bytes());
            packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
            let parsed = NatPacket::parse(&packet).expect("packet");
            assert!(rewrite_destination(
                &mut packet,
                &parsed,
                SocketAddr::from((GATEWAY_V4, 51000))
            ));
            let mapped = NatPacket::parse(&packet).expect("mapped");
            assert_eq!(mapped.destination, GATEWAY_V4);
            assert_eq!(mapped.destination_port, 51000);
            assert!(rewrite_source(
                &mut packet,
                &mapped,
                SocketAddr::from(([1, 1, 1, 1], 443))
            ));
            assert_eq!(&packet[12..16], &[1, 1, 1, 1]);
        }

        #[tokio::test]
        async fn fragmented_http_classification_preserves_prefix_and_original_destination() {
            let (mut writer, mut reader) = tokio::io::duplex(4096);
            let writer_task = tokio::spawn(async move {
                for fragment in [
                    &b"GET /status HTTP/1.1\r\nHo"[..],
                    &b"st: example.com\r\n"[..],
                    &b"\r\nexact-body"[..],
                ] {
                    writer.write_all(fragment).await.expect("write fragment");
                    tokio::task::yield_now().await;
                }
                writer.shutdown().await.expect("finish request");
            });
            let destination = SocketAddr::from(([192, 0, 2, 10], 80));
            let metadata = FlowMetadata::new(
                Protocol::Tcp,
                "tun",
                SocketAddr::from(([192, 168, 50, 10], 50000)),
                TargetAddress::Ip(destination),
            );
            let (prefix, classified, timed_out) =
                read_initial_payload(&mut reader, &metadata, std::time::Duration::from_secs(1))
                    .await
                    .expect("classify fragmented HTTP");
            assert!(!timed_out);
            writer_task.await.expect("writer task");
            assert_eq!(
                prefix,
                b"GET /status HTTP/1.1\r\nHost: example.com\r\n\r\nexact-body"
            );
            assert_eq!(classified.target, TargetAddress::Ip(destination));
            assert_eq!(classified.tls_sni.as_deref(), Some("example.com"));
            let request = parse_http_head(&prefix).expect("HTTP head");
            assert_eq!(request.path, "/status");
        }

        #[test]
        fn http_parser_rejects_ambiguous_authority_and_duplicate_hosts() {
            assert!(
                parse_http_head(b"GET http://example.com/ HTTP/1.1\r\nHost: other.example\r\n\r\n")
                    .is_none()
            );
            assert!(
                parse_http_head(b"GET / HTTP/1.1\r\nHost: mitm.it\r\nHost: example.com\r\n\r\n")
                    .is_none()
            );
            let magic = parse_http_head(b"GET /cert/pem HTTP/1.1\r\nHost: mitm.it.\r\n\r\n")
                .expect("magic request");
            assert!(is_magic_host(&magic.host));
        }

        #[test]
        fn magic_dns_answers_only_exact_a_and_aaaa_queries() {
            fn query(name: &[u8], query_type: u16) -> Vec<u8> {
                let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
                query.extend_from_slice(name);
                query.extend_from_slice(&query_type.to_be_bytes());
                query.extend_from_slice(&1_u16.to_be_bytes());
                query
            }
            let name = b"\x04mitm\x02it\0";
            let ipv4 = magic_dns_response(&query(name, 1)).expect("magic A response");
            assert_eq!(&ipv4[..2], &[0x12, 0x34]);
            assert_eq!(&ipv4[6..8], &[0, 1]);
            assert!(ipv4.ends_with(&[198, 18, 0, 1]));
            let ipv6 = magic_dns_response(&query(name, 28)).expect("magic AAAA response");
            assert!(
                ipv6.ends_with(
                    &GATEWAY_V6
                        .to_string()
                        .parse::<Ipv6Addr>()
                        .expect("IPv6")
                        .octets()
                )
            );
            assert!(magic_dns_response(&query(b"\x04mitm\x02it\x07example\0", 1)).is_none());
            assert!(magic_dns_response(&query(name, 16)).is_none());
            let mut response_query = query(name, 1);
            response_query[2] |= 0x80;
            assert!(magic_dns_response(&response_query).is_none());
        }

        #[test]
        fn neighbor_attribution_is_interface_scoped_and_rejects_ambiguity() {
            let arp = "IP address HW type Flags HW address Mask Device\n\
                       192.168.50.10 0x1 0x2 02:00:00:00:00:10 * eth0\n\
                       192.168.50.10 0x1 0x2 02:00:00:00:00:10 * eth1\n\
                       192.168.50.11 0x1 0x2 02:00:00:00:00:11 * eth0\n";
            let ndp = "fd00::10 dev eth0 lladdr 02:00:00:00:00:20 REACHABLE\n";
            let routes = "default via 192.168.50.1 dev eth0\n";
            let (entries, gateway) = parse_neighbor_snapshot(arp, ndp, routes);
            let cache = MacCache::default();
            *cache.entries.write().expect("entries") = entries;
            *cache.gateway.write().expect("gateway") = gateway;

            assert!(
                cache
                    .attribution("192.168.50.10".parse().expect("IP"))
                    .is_none()
            );
            let source = cache
                .attribution("192.168.50.11".parse().expect("IP"))
                .expect("unambiguous source");
            assert_eq!(source.interface, "eth0");
            assert_eq!(source.ip, "192.168.50.11".parse::<IpAddr>().expect("IP"));
            assert!(
                cache
                    .lookup_on("eth1", "192.168.50.11".parse().expect("IP"))
                    .is_none()
            );
            assert!(
                cache
                    .lookup_on("eth0", "192.168.50.11".parse().expect("IP"))
                    .is_some()
            );
            let destination = cache
                .attribution("fd00::10".parse().expect("IPv6"))
                .expect("NDP source");
            assert_eq!(destination.interface, "eth0");
            assert_eq!(destination.mac, "02:00:00:00:00:20");

            let (_, ambiguous) = parse_neighbor_snapshot(
                arp,
                ndp,
                "default via 192.168.50.1 dev eth0\ndefault via 192.168.51.1 dev eth1\n",
            );
            assert!(ambiguous.is_none());
        }

        #[test]
        fn attribution_transitions_do_not_split_established_mapping() {
            let flow = FlowKey {
                protocol: 6,
                client: SocketAddr::from(([192, 168, 50, 10], 50000)),
                remote: SocketAddr::from(([192, 0, 2, 10], 443)),
            };
            let mut table = FlowTable::default();
            let gateway = SocketAddr::from((GATEWAY_V4, 51000));
            let mapping = Mapping {
                id: 7,
                gateway,
                cancel: CancellationToken::new(),
                stats: Arc::new(FlowStats::new(&flow, None, None, &[])),
                profile: None,
                packet_capture: None,
                classification_timeout: std::time::Duration::from_secs(1),
            };
            table.forward.insert(flow.clone(), mapping);

            let _refreshed_interface = Some("eth0".to_owned());
            let established = table.forward.get(&flow).cloned().expect("mapping");
            assert_eq!(established.id, 7);
            assert_eq!(established.gateway, gateway);
            assert_eq!(table.forward.len(), 1);
            assert!(
                established
                    .stats
                    .metadata
                    .read()
                    .expect("metadata")
                    .source_interface
                    .is_none()
            );

            established
                .stats
                .metadata
                .write()
                .expect("metadata")
                .source_interface = Some("eth0".to_owned());
            let _changed_interface = Some("eth1".to_owned());
            let same = table.forward.get(&flow).cloned().expect("same mapping");
            assert_eq!(same.id, established.id);
            assert_eq!(same.gateway, established.gateway);
            assert_eq!(table.forward.len(), 1);
            assert_eq!(
                same.stats
                    .metadata
                    .read()
                    .expect("metadata")
                    .source_interface
                    .as_deref(),
                Some("eth0")
            );
        }

        #[tokio::test]
        async fn classification_uses_its_deadline_and_preserves_partial_prefix() {
            let (_writer, mut reader) = tokio::io::duplex(4096);
            let metadata = FlowMetadata::new(
                Protocol::Tcp,
                "tun",
                SocketAddr::from(([192, 168, 50, 10], 50000)),
                TargetAddress::Ip(SocketAddr::from(([192, 0, 2, 10], 22))),
            );
            let (prefix, _, timed_out) =
                read_initial_payload(&mut reader, &metadata, std::time::Duration::from_millis(20))
                    .await
                    .expect("empty classification");
            assert!(timed_out && prefix.is_empty());
            assert!(server_first_passthrough_allowed(22));
            assert!(!server_first_passthrough_allowed(443));

            let (mut writer, mut reader) = tokio::io::duplex(4096);
            writer
                .write_all(b"GET /partial")
                .await
                .expect("partial write");
            let (prefix, _, timed_out) =
                read_initial_payload(&mut reader, &metadata, std::time::Duration::from_millis(20))
                    .await
                    .expect("partial classification");
            assert!(timed_out);
            assert_eq!(prefix, b"GET /partial");
        }

        #[tokio::test]
        async fn raw_capture_uses_pre_and_post_nat_packets() {
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let directory = std::env::temp_dir().join(format!(
                "usque-daemon-capture-{}-{unique}",
                std::process::id()
            ));
            let identity = Arc::new(
                usque_gateway_identity::IdentityStore::open(&directory)
                    .expect("open capture identity store"),
            );
            let settings = usque_gateway_core::config::MitigationConfig {
                enabled: true,
                capture: usque_gateway_core::config::MitmCaptureConfig {
                    enabled: true,
                    ..Default::default()
                },
                ..Default::default()
            };
            let profile = usque_gateway_core::config::MitmProfile {
                id: "capture".to_owned(),
                name: "Capture".to_owned(),
                enabled: true,
                filters: Default::default(),
                modifications: Vec::new(),
                capture: None,
                interactive: None,
                saved_responses: Vec::new(),
                retention: None,
                resources: None,
                block_udp_443: false,
            };
            let objects = usque_gateway_core::config::NetworkObjects {
                ip_groups: Vec::new(),
                domain_groups: Vec::new(),
                port_groups: Vec::new(),
                region_groups: Vec::new(),
            };
            let handle =
                MitmProfileHandle::new(profile, &settings, &objects, Arc::clone(&identity))
                    .expect("start capture profile");
            let flow = FlowKey {
                protocol: 6,
                client: SocketAddr::from(([192, 168, 50, 10], 50000)),
                remote: SocketAddr::from(([192, 0, 2, 10], 443)),
            };
            let metadata = flow_metadata(&flow, Protocol::Tcp, None);
            let capture = handle.packet_flow(&metadata).expect("packet flow");
            let mut packet = vec![0_u8; 40];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&40_u16.to_be_bytes());
            packet[9] = 6;
            packet[12..16].copy_from_slice(&[192, 168, 50, 10]);
            packet[16..20].copy_from_slice(&[192, 0, 2, 10]);
            packet[20..22].copy_from_slice(&50000_u16.to_be_bytes());
            packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
            let original = packet.clone();
            capture_packet(&capture, MitmPacketDirection::Outbound, &packet);
            let parsed = NatPacket::parse(&packet).expect("original packet");
            assert!(rewrite_destination(
                &mut packet,
                &parsed,
                SocketAddr::from((GATEWAY_V4, 51000))
            ));
            assert_ne!(packet, original);

            let mut incoming = original.clone();
            incoming[12..16].copy_from_slice(&[198, 18, 0, 1]);
            incoming[16..20].copy_from_slice(&[192, 168, 50, 10]);
            incoming[20..22].copy_from_slice(&51000_u16.to_be_bytes());
            incoming[22..24].copy_from_slice(&50000_u16.to_be_bytes());
            let parsed = NatPacket::parse(&incoming).expect("mapped incoming packet");
            assert!(rewrite_source(&mut incoming, &parsed, flow.remote));
            capture_packet(&capture, MitmPacketDirection::Incoming, &incoming);

            let flow_id = metadata.id.to_string();
            let mut captured = (None, None);
            for _ in 0..50 {
                captured = (
                    identity.mitm_packet(&flow_id, 1).expect("read outbound"),
                    identity.mitm_packet(&flow_id, 2).expect("read incoming"),
                );
                if captured.0.is_some() && captured.1.is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let outbound = captured.0.expect("outbound capture was persisted");
            let incoming = captured.1.expect("incoming capture was persisted");
            assert_eq!(outbound.data, original);
            assert_eq!(outbound.destination, Some(flow.remote));
            assert_eq!(incoming.data[12..16], [192, 0, 2, 10]);
            assert_eq!(incoming.data[16..20], [192, 168, 50, 10]);
            drop(capture);
            handle.shutdown();
            let _ = std::fs::remove_dir_all(directory);
        }

        #[test]
        fn installs_legacy_portal_redirection_and_fail_closed_rules() {
            if std::env::var("USQUE_TEST_IPTABLES").as_deref() != Ok("1") {
                return;
            }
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
                captive_portal_enabled: true,
                captive_portal: Some("guest".to_owned()),
                captive_redirect_port: Some(8080),
            };
            struct FirewallGuard(GatewayConfig);
            impl Drop for FirewallGuard {
                fn drop(&mut self) {
                    cleanup_iptables_firewall(&self.0);
                    let set = usque_gateway_proxy::portal_firewall_set_name("guest", false);
                    let _ = run("ipset", &["destroy", &set]);
                }
            }
            let guard = FirewallGuard(config.clone());
            install_iptables_firewall(&guard.0).expect("install legacy portal firewall");
            let nat = Command::new("iptables-legacy")
                .args(["-t", "nat", "-S", "usque_gw_portal"])
                .output()
                .expect("list portal NAT");
            assert!(
                nat.status.success(),
                "{}",
                String::from_utf8_lossy(&nat.stderr)
            );
            let nat = String::from_utf8_lossy(&nat.stdout);
            assert!(nat.contains("--dport 80"));
            assert!(nat.contains("REDIRECT"));
            assert!(nat.contains("--to-ports 8080"));
            assert!(nat.contains("--match-set captive_v4_6775657374 src"));
            let filter = Command::new("iptables-legacy")
                .args(["-t", "filter", "-S", "usque_gw_forward"])
                .output()
                .expect("list portal filter");
            assert!(
                filter.status.success(),
                "{}",
                String::from_utf8_lossy(&filter.stderr)
            );
            let filter = String::from_utf8_lossy(&filter.stdout);
            assert!(filter.contains("--dport 53"));
            assert!(filter.contains("--match-set captive_v4_6775657374 src"));
            assert!(filter.contains("-s 192.168.50.0/24"), "{filter}");
            assert!(filter.contains("-j DROP"), "{filter}");
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "gateway/transparent_test.rs"]
mod transparent_test;
