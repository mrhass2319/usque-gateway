use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
    },
    time::Duration,
};

use crate::{
    MeshIngressContext,
    kernel::{KernelTunnel, is_mesh_private},
};
use serde::Serialize;
use tokio::{
    sync::{Notify, RwLock},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use ts_netstack_smoltcp::{
    CreateSocket, Netstack, WakingPipe, WakingPipeDev,
    netcore::{Config as StackConfig, HasChannel, NetstackControl},
    netsock::{TcpStream, UdpSocket},
};
use usque_gateway_core::config::{LoadBalance, MasqueConfig, TunnelConfig, TunnelKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    Connecting,
    Connected,
    Reconnecting,
    Failed,
    Disabled,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TransportStats {
    pub rtt_us: u64,
    pub min_rtt_us: u64,
    pub rtt_var_us: u64,
    pub packets_sent: u64,
    pub packets_recvd: u64,
    pub packets_lost: u64,
    pub packets_retrans: u64,
    pub bytes_sent: u64,
    pub bytes_recvd: u64,
    pub bytes_lost: u64,
    pub bytes_retrans: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TunnelStatus {
    pub id: String,
    pub profile: String,
    pub enabled: bool,
    pub state: TunnelState,
    pub latency_ms: Option<f64>,
    pub transport: TransportStats,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub flows: u64,
    pub reconnects: u64,
    pub last_error: Option<String>,
    pub assigned_addresses: Vec<IpAddr>,
    pub mesh: bool,
}

struct Tunnel {
    config: TunnelConfig,
    channel: ts_netstack_smoltcp::netcore::Channel,
    kernel: Option<KernelTunnel>,
    status: Arc<RwLock<TunnelStatus>>,
    restart: RwLock<CancellationToken>,
    runtime_enabled: AtomicBool,
    state_change: Notify,
    next_port: AtomicU16,
    flows: Arc<AtomicU64>,
}

pub enum TunnelUdpSocket {
    Stack(UdpSocket),
    Kernel(tokio::net::UdpSocket),
}

impl TunnelUdpSocket {
    pub async fn send_to(&self, target: SocketAddr, data: &[u8]) -> Result<usize, anyhow::Error> {
        match self {
            Self::Stack(socket) => {
                socket.send_to(target, data).await?;
                Ok(data.len())
            }
            Self::Kernel(socket) => Ok(socket.send_to(data, target).await?),
        }
    }

    pub async fn recv_from_bytes(&self) -> Result<(SocketAddr, bytes::Bytes), anyhow::Error> {
        match self {
            Self::Stack(socket) => Ok(socket.recv_from_bytes().await?),
            Self::Kernel(socket) => {
                let mut buffer = vec![0_u8; 65_535];
                let (count, source) = socket.recv_from(&mut buffer).await?;
                Ok((source, bytes::Bytes::from(buffer).slice(..count)))
            }
        }
    }
}

pub enum TunnelTcpStream {
    Stack(TcpStream),
    Kernel(tokio::net::TcpStream),
}

impl TunnelTcpStream {
    pub fn remote_addr(&self) -> Result<SocketAddr, anyhow::Error> {
        match self {
            Self::Stack(stream) => Ok(stream.remote_addr()),
            Self::Kernel(stream) => Ok(stream.peer_addr()?),
        }
    }
}

impl tokio::io::AsyncRead for TunnelTcpStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Stack(stream) => std::pin::Pin::new(stream).poll_read(context, buffer),
            Self::Kernel(stream) => std::pin::Pin::new(stream).poll_read(context, buffer),
        }
    }
}

impl tokio::io::AsyncWrite for TunnelTcpStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Stack(stream) => std::pin::Pin::new(stream).poll_write(context, buffer),
            Self::Kernel(stream) => std::pin::Pin::new(stream).poll_write(context, buffer),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Stack(stream) => std::pin::Pin::new(stream).poll_flush(context),
            Self::Kernel(stream) => std::pin::Pin::new(stream).poll_flush(context),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Stack(stream) => std::pin::Pin::new(stream).poll_shutdown(context),
            Self::Kernel(stream) => std::pin::Pin::new(stream).poll_shutdown(context),
        }
    }
}

impl Tunnel {
    fn local_address(
        &self,
        remote: SocketAddr,
        source: IpAddr,
    ) -> Result<SocketAddr, anyhow::Error> {
        let ip = match (&self.config.kind, remote) {
            (TunnelKind::Mesh(mesh), _)
                if is_mesh_private(remote.ip())
                    && mesh
                        .source_networks
                        .iter()
                        .any(|network| network.contains(&source))
                    && source.is_ipv4() == remote.is_ipv4() =>
            {
                source
            }
            (_, SocketAddr::V4(_))
                if self.config.assigned_ipv4.is_ipv4()
                    && !self.config.assigned_ipv4.is_unspecified() =>
            {
                self.config.assigned_ipv4
            }
            (_, SocketAddr::V6(_))
                if self.config.assigned_ipv6.is_ipv6()
                    && !self.config.assigned_ipv6.is_unspecified() =>
            {
                self.config.assigned_ipv6
            }
            _ => anyhow::bail!(
                "tunnel {} has no address for destination family",
                self.config.id
            ),
        };
        Ok(SocketAddr::new(ip, self.allocate_port()))
    }

    fn allocate_port(&self) -> u16 {
        loop {
            let port = self.next_port.fetch_add(1, Ordering::Relaxed);
            if port >= 49_152 {
                return port;
            }
        }
    }
}

pub struct TunnelPool {
    tunnels: RwLock<Vec<Arc<Tunnel>>>,
    settings: MasqueConfig,
    mesh_ingress: Option<MeshIngressContext>,
    load_balance: LoadBalance,
    cursor: AtomicU64,
    cancellation: CancellationToken,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
    identity: Arc<usque_gateway_identity::IdentityStore>,
}

impl TunnelPool {
    pub async fn start(
        config: &MasqueConfig,
        cancellation: CancellationToken,
        mesh_ingress: Option<MeshIngressContext>,
        identity: Arc<usque_gateway_identity::IdentityStore>,
    ) -> Result<Arc<Self>, anyhow::Error> {
        let pool = Arc::new(Self {
            tunnels: RwLock::new(Vec::new()),
            settings: config.clone(),
            mesh_ingress,
            load_balance: config.load_balance,
            cursor: AtomicU64::new(0),
            cancellation,
            tasks: std::sync::Mutex::new(Vec::new()),
            identity,
        });
        for tunnel in &config.tunnels {
            pool.add_tunnel(tunnel.clone()).await?;
        }
        Ok(pool)
    }

    pub async fn add_tunnel(&self, tunnel_config: TunnelConfig) -> Result<(), anyhow::Error> {
        if self
            .tunnels
            .read()
            .await
            .iter()
            .any(|tunnel| tunnel.config.id == tunnel_config.id)
        {
            anyhow::bail!("tunnel {} is already running", tunnel_config.id);
        }
        let mut tunnel_config = tunnel_config;
        tunnel_config.identity.certificate_path = self
            .identity
            .materialize(&tunnel_config.identity.certificate_path)?;
        tunnel_config.identity.private_key_path = self
            .identity
            .materialize(&tunnel_config.identity.private_key_path)?;
        let config = &self.settings;
        let cancellation = self.cancellation.clone();
        tracing::info!(tunnel = %tunnel_config.id, "creating MASQUE netstack");
        let (stack_pipe, remote_pipe) = WakingPipe::bounded(config.packet_queue_capacity);
        let stack_config = StackConfig {
            command_channel_capacity: Some(256),
            mtu: config.mtu,
            tcp_buffer_size: config.tcp_buffer_bytes,
            udp_buffer_size: config.udp_buffer_bytes,
            ..StackConfig::default()
        };
        let device = WakingPipeDev {
            pipe: stack_pipe,
            mtu: config.mtu,
            medium: ts_netstack_smoltcp::smoltcp::phy::Medium::Ip,
        };
        let stack = Netstack::new(device, stack_config);
        let channel = stack.command_channel();
        let stack_task = stack.spawn_tokio();
        tracing::info!(tunnel = %tunnel_config.id, "assigning MASQUE netstack addresses");
        channel
            .set_ips(
                [tunnel_config.assigned_ipv4, tunnel_config.assigned_ipv6]
                    .into_iter()
                    .filter(|ip| !ip.is_unspecified()),
            )
            .await?;
        tracing::info!(tunnel = %tunnel_config.id, "MASQUE netstack addresses assigned");
        let index = self.tunnels.read().await.len();
        let kernel = if matches!(tunnel_config.kind, TunnelKind::Mesh(_)) {
            Some(
                KernelTunnel::start(
                    &tunnel_config,
                    index,
                    config.mtu,
                    config.mesh_return_gateway,
                    cancellation.clone(),
                )
                .await?,
            )
        } else {
            None
        };
        let status = Arc::new(RwLock::new(TunnelStatus {
            id: tunnel_config.id.clone(),
            profile: tunnel_config.profile.clone(),
            enabled: tunnel_config.enabled,
            state: TunnelState::Connecting,
            latency_ms: None,
            transport: TransportStats::default(),
            packets_sent: 0,
            packets_received: 0,
            bytes_sent: 0,
            bytes_received: 0,
            flows: 0,
            reconnects: 0,
            last_error: None,
            assigned_addresses: vec![tunnel_config.assigned_ipv4, tunnel_config.assigned_ipv6]
                .into_iter()
                .filter(|ip| !ip.is_unspecified())
                .collect(),
            mesh: matches!(tunnel_config.kind, TunnelKind::Mesh(_)),
        }));
        let tunnel = Arc::new(Tunnel {
            config: tunnel_config.clone(),
            channel,
            kernel: kernel.clone(),
            status: Arc::clone(&status),
            restart: RwLock::new(cancellation.child_token()),
            runtime_enabled: AtomicBool::new(tunnel_config.enabled),
            state_change: Notify::new(),
            next_port: AtomicU16::new(49_152),
            flows: Arc::new(AtomicU64::new(0)),
        });
        let supervisor = TunnelSupervisor {
            tunnel: Arc::clone(&tunnel),
            pipe: remote_pipe,
            config: config.clone(),
            cancellation,
            kernel,
            mesh_ingress: if matches!(tunnel_config.kind, TunnelKind::Mesh(_)) {
                self.mesh_ingress.clone()
            } else {
                None
            },
        };
        let supervisor_task = tokio::spawn(supervisor.run());
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.push(stack_task);
            tasks.push(supervisor_task);
        }
        self.tunnels.write().await.push(tunnel);
        Ok(())
    }

    pub async fn tunnel_config(&self, id: &str) -> Result<TunnelConfig, anyhow::Error> {
        self.tunnels
            .read()
            .await
            .iter()
            .find(|tunnel| tunnel.config.id == id)
            .map(|tunnel| tunnel.config.clone())
            .ok_or_else(|| anyhow::anyhow!("unknown tunnel {id}"))
    }

    pub async fn statuses(&self) -> Vec<TunnelStatus> {
        let tunnels = self.tunnels.read().await.clone();
        let mut statuses = Vec::with_capacity(tunnels.len());
        for tunnel in tunnels {
            let mut status = tunnel.status.read().await.clone();
            status.flows = tunnel.flows.load(Ordering::Relaxed);
            status.enabled = tunnel.runtime_enabled.load(Ordering::Relaxed);
            statuses.push(status);
        }
        statuses
    }

    pub fn resource_usage(&self) -> BTreeMap<String, u64> {
        let mut metrics = BTreeMap::new();
        let Ok(tunnels) = self.tunnels.try_read() else {
            return metrics;
        };
        metrics.insert("tunnels".to_owned(), tunnels.len() as u64);
        for tunnel in tunnels.iter() {
            metrics
                .entry("flows".to_owned())
                .and_modify(|value| *value += tunnel.flows.load(Ordering::Relaxed));
            if tunnel.runtime_enabled.load(Ordering::Relaxed) {
                metrics
                    .entry("enabled_tunnels".to_owned())
                    .and_modify(|value| *value += 1);
            }
            if let Ok(status) = tunnel.status.try_read() {
                if status.state == TunnelState::Connected {
                    metrics
                        .entry("connected_tunnels".to_owned())
                        .and_modify(|value| *value += 1);
                }
                metrics
                    .entry("bytes_sent".to_owned())
                    .and_modify(|value| *value += status.bytes_sent);
                metrics
                    .entry("bytes_received".to_owned())
                    .and_modify(|value| *value += status.bytes_received);
                metrics
                    .entry("packets_sent".to_owned())
                    .and_modify(|value| *value += status.packets_sent);
                metrics
                    .entry("packets_received".to_owned())
                    .and_modify(|value| *value += status.packets_received);
            }
        }
        metrics
    }

    async fn find_tunnel(&self, id: &str) -> Result<Arc<Tunnel>, anyhow::Error> {
        self.tunnels
            .read()
            .await
            .iter()
            .find(|tunnel| tunnel.config.id == id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown tunnel {id}"))
    }

    pub async fn set_enabled(&self, id: &str, enabled: bool) -> Result<(), anyhow::Error> {
        let tunnel = self.find_tunnel(id).await?;
        tunnel.runtime_enabled.store(enabled, Ordering::Relaxed);
        let mut restart = tunnel.restart.write().await;
        restart.cancel();
        if enabled {
            *restart = self.cancellation.child_token();
        }
        drop(restart);
        tunnel.state_change.notify_waiters();
        let mut status = tunnel.status.write().await;
        status.enabled = enabled;
        if !enabled {
            status.state = TunnelState::Disabled;
            status.latency_ms = None;
        }
        Ok(())
    }

    async fn select(&self, allowed: Option<&[String]>) -> Result<Arc<Tunnel>, anyhow::Error> {
        let mut candidates = Vec::new();
        let tunnels = self.tunnels.read().await.clone();
        for tunnel in tunnels {
            if !tunnel.runtime_enabled.load(Ordering::Relaxed)
                || allowed.is_some_and(|ids| !ids.contains(&tunnel.config.id))
            {
                continue;
            }
            let status = tunnel.status.read().await;
            if status.state == TunnelState::Connected {
                candidates.push((Arc::clone(&tunnel), status.latency_ms.unwrap_or(f64::MAX)));
            }
        }
        if candidates.is_empty() {
            anyhow::bail!("no healthy MASQUE tunnel is available");
        }
        let index = match self.load_balance {
            LoadBalance::Latency => candidates
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| a.1.total_cmp(&b.1))
                .map(|(index, _)| index)
                .unwrap_or(0),
            LoadBalance::RoundRobin => {
                self.cursor.fetch_add(1, Ordering::Relaxed) as usize % candidates.len()
            }
        };
        Ok(candidates.swap_remove(index).0)
    }

    pub async fn connect_target(
        &self,
        target: &usque_gateway_core::TargetAddress,
        source: IpAddr,
        allowed: Option<&[String]>,
    ) -> Result<(String, TunnelTcpStream), anyhow::Error> {
        let tunnel = self.select(allowed).await?;
        let remote = self.resolve_on(tunnel.clone(), target).await?;
        let local = tunnel.local_address(remote, source)?;
        let stream = if let Some(kernel) = &tunnel.kernel {
            TunnelTcpStream::Kernel(
                timeout(Duration::from_secs(10), kernel.connect(local, remote)).await??,
            )
        } else {
            TunnelTcpStream::Stack(
                timeout(
                    Duration::from_secs(10),
                    tunnel.channel.tcp_connect(local, remote),
                )
                .await??,
            )
        };
        tunnel.flows.fetch_add(1, Ordering::Relaxed);
        Ok((tunnel.config.id.clone(), stream))
    }

    pub async fn bind_udp(
        &self,
        target: &usque_gateway_core::TargetAddress,
        source: IpAddr,
        allowed: Option<&[String]>,
    ) -> Result<(String, TunnelUdpSocket, SocketAddr), anyhow::Error> {
        let tunnel = self.select(allowed).await?;
        let remote = self.resolve_on(tunnel.clone(), target).await?;
        let local = tunnel.local_address(remote, source)?;
        let socket = if let Some(kernel) = &tunnel.kernel {
            TunnelUdpSocket::Kernel(
                timeout(Duration::from_secs(5), kernel.bind_udp(local, remote)).await??,
            )
        } else {
            TunnelUdpSocket::Stack(
                timeout(Duration::from_secs(5), tunnel.channel.udp_bind(local)).await??,
            )
        };
        tunnel.flows.fetch_add(1, Ordering::Relaxed);
        Ok((tunnel.config.id.clone(), socket, remote))
    }

    async fn resolve_on(
        &self,
        tunnel: Arc<Tunnel>,
        target: &usque_gateway_core::TargetAddress,
    ) -> Result<SocketAddr, anyhow::Error> {
        match target {
            usque_gateway_core::TargetAddress::Ip(address) => Ok(*address),
            usque_gateway_core::TargetAddress::Domain { host, port } => {
                let server = if tunnel.config.assigned_ipv4.is_ipv4()
                    && !tunnel.config.assigned_ipv4.is_unspecified()
                {
                    SocketAddr::new(tunnel.config.assigned_ipv4, 0)
                } else {
                    SocketAddr::new(tunnel.config.assigned_ipv6, 0)
                };
                let local = SocketAddr::new(server.ip(), tunnel.allocate_port());
                if let Some(kernel) = &tunnel.kernel {
                    crate::resolver::resolve_kernel(&tunnel.config, kernel, local, host, *port)
                        .await
                } else {
                    crate::resolver::resolve(&tunnel.config, &tunnel.channel, local, host, *port)
                        .await
                }
            }
        }
    }

    pub async fn reconnect(&self, id: &str) -> Result<(), anyhow::Error> {
        let tunnel = self.find_tunnel(id).await?;
        if !tunnel.runtime_enabled.load(Ordering::Relaxed) {
            anyhow::bail!("tunnel {id} is disabled");
        }
        let mut restart = tunnel.restart.write().await;
        restart.cancel();
        *restart = self.cancellation.child_token();
        Ok(())
    }

    pub fn health(&self) -> Result<(), String> {
        let tasks = self
            .tasks
            .lock()
            .map_err(|_| "MASQUE task registry is poisoned".to_owned())?;
        if tasks.iter().any(|task| task.is_finished()) {
            Err("one or more MASQUE tasks stopped unexpectedly".to_owned())
        } else {
            Ok(())
        }
    }

    pub async fn shutdown(&self) {
        self.cancellation.cancel();
        let tasks = self
            .tasks
            .lock()
            .map(|mut tasks| tasks.drain(..).collect::<Vec<_>>())
            .unwrap_or_default();
        for task in tasks {
            let _ = timeout(Duration::from_secs(2), task).await;
        }
    }
}

struct TunnelSupervisor {
    tunnel: Arc<Tunnel>,
    pipe: WakingPipe,
    config: MasqueConfig,
    cancellation: CancellationToken,
    kernel: Option<KernelTunnel>,
    mesh_ingress: Option<MeshIngressContext>,
}
impl TunnelSupervisor {
    async fn run(mut self) {
        let mut delay = self.config.reconnect_delay_ms;
        loop {
            let state_changed = self.tunnel.state_change.notified();
            if self.cancellation.is_cancelled() {
                break;
            }
            if !self.tunnel.runtime_enabled.load(Ordering::Relaxed) {
                self.tunnel.status.write().await.state = TunnelState::Disabled;
                tokio::select! {
                    _ = self.cancellation.cancelled() => break,
                    _ = state_changed => {}
                }
                delay = self.config.reconnect_delay_ms;
                continue;
            }
            self.tunnel.status.write().await.state = TunnelState::Connecting;
            let session_cancellation = self.tunnel.restart.read().await.clone();
            match crate::session::run(
                self.tunnel.config.clone(),
                &mut self.pipe,
                Arc::clone(&self.tunnel.status),
                session_cancellation,
                self.kernel.clone(),
                self.mesh_ingress.clone(),
            )
            .await
            {
                Ok(()) if self.cancellation.is_cancelled() => break,
                Ok(()) if !self.tunnel.runtime_enabled.load(Ordering::Relaxed) => continue,
                Ok(()) => {
                    self.tunnel.status.write().await.last_error = Some("tunnel closed".into())
                }
                Err(_) if !self.tunnel.runtime_enabled.load(Ordering::Relaxed) => continue,
                Err(error) => self.tunnel.status.write().await.last_error = Some(error.to_string()),
            }
            self.tunnel.status.write().await.state = TunnelState::Reconnecting;
            tokio::select! {
                _ = self.cancellation.cancelled() => break,
                _ = self.tunnel.state_change.notified(), if !self.tunnel.runtime_enabled.load(Ordering::Relaxed) => {}
                _ = sleep(Duration::from_millis(delay)) => {}
            }
            delay = (delay.saturating_mul(2)).min(30_000);
        }
    }
}
