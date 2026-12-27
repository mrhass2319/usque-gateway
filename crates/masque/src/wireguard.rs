use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use bytes::Bytes;
use ipnet::IpNet;
use serde::Serialize;
use tokio::{
    net::UdpSocket,
    sync::{RwLock, mpsc},
    task::JoinHandle,
    time::{MissedTickBehavior, interval, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use ts_netstack_smoltcp::{
    CreateSocket, Netstack, WakingPipe, WakingPipeDev, WakingPipeSender,
    netcore::{Config as StackConfig, HasChannel, NetstackControl},
    netsock::{TcpStream, UdpSocket as StackUdpSocket},
};
use usque_gateway_core::{
    TargetAddress,
    config::{NetworkObjects, WireGuardConfig, WireGuardPeer, WireGuardProfile},
};

const MAX_PACKET: usize = 65_535;
const QUEUE_CAPACITY: usize = 256;

#[derive(Debug, Clone, Serialize)]
pub struct WireGuardStatus {
    pub name: String,
    pub connected: bool,
    pub peers: Vec<WireGuardPeerStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireGuardPeerStatus {
    pub name: String,
    pub endpoint: SocketAddr,
    pub connected: bool,
    pub last_handshake_seconds: Option<u64>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct PeerMetrics {
    connected: AtomicBool,
    last_handshake_seconds: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    last_error: RwLock<Option<String>>,
}

struct PeerRuntime {
    config: WireGuardPeer,
    plaintext: mpsc::Sender<Bytes>,
    metrics: Arc<PeerMetrics>,
}

#[derive(Clone)]
struct ClientScope {
    networks: Vec<IpNet>,
    addresses: Vec<IpAddr>,
}
impl ClientScope {
    fn contains(&self, source: IpAddr) -> bool {
        self.addresses.contains(&source)
            || self
                .networks
                .iter()
                .any(|network| network.contains(&source))
    }
}

struct ProfileRuntime {
    config: WireGuardProfile,
    channel: ts_netstack_smoltcp::netcore::Channel,
    peers: Vec<Arc<PeerRuntime>>,
    scopes: Vec<ClientScope>,
    next_port: AtomicU16,
    flows: AtomicU64,
}

impl ProfileRuntime {
    fn ready(&self) -> bool {
        self.peers
            .iter()
            .any(|peer| peer.metrics.connected.load(Ordering::Acquire))
    }

    fn permits(&self, source: IpAddr) -> bool {
        self.scopes.iter().any(|scope| scope.contains(source))
    }

    fn local_address(&self, remote: SocketAddr) -> Result<SocketAddr, anyhow::Error> {
        let address = self.config.address.addr();
        if address.is_ipv4() != remote.is_ipv4() {
            anyhow::bail!(
                "WireGuard profile {} has no address for destination family",
                self.config.name
            );
        }
        Ok(SocketAddr::new(address, self.allocate_port()))
    }

    fn allocate_port(&self) -> u16 {
        loop {
            let port = self.next_port.fetch_add(1, Ordering::Relaxed);
            if port >= 49_152 {
                return port;
            }
        }
    }

    async fn resolve(&self, target: &TargetAddress) -> Result<SocketAddr, anyhow::Error> {
        let TargetAddress::Domain { host, port } = target else {
            let TargetAddress::Ip(address) = target else {
                anyhow::bail!("invalid target");
            };
            return Ok(*address);
        };
        let server_ip = self
            .config
            .dns
            .first()
            .copied()
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        let server = SocketAddr::new(server_ip, 53);
        let local = self.local_address(server)?;
        crate::resolver::resolve_channel(
            &self.channel,
            local,
            server,
            host,
            *port,
            server.is_ipv4(),
        )
        .await
    }
}

pub struct WireGuardPool {
    profiles: HashMap<String, Arc<ProfileRuntime>>,
    cancellation: CancellationToken,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl WireGuardPool {
    pub async fn start(
        config: &WireGuardConfig,
        objects: &NetworkObjects,
        cancellation: CancellationToken,
    ) -> Result<Arc<Self>, anyhow::Error> {
        let mut profiles = HashMap::new();
        let mut tasks = Vec::new();
        for profile in &config.profiles {
            let scopes = profile
                .clients
                .iter()
                .map(|name| {
                    let group = objects
                        .ip_groups
                        .iter()
                        .find(|group| group.name == *name)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "WireGuard profile {} references unknown client group {name}",
                                profile.name
                            )
                        })?;
                    Ok(ClientScope {
                        networks: group.networks.clone(),
                        addresses: group.addresses.clone(),
                    })
                })
                .collect::<Result<Vec<_>, anyhow::Error>>()?;
            let (stack_pipe, remote_pipe) = WakingPipe::bounded(QUEUE_CAPACITY);
            let stack_config = StackConfig {
                command_channel_capacity: Some(256),
                mtu: 1280,
                tcp_buffer_size: 256 * 1024,
                udp_buffer_size: 64 * 1024,
                ..StackConfig::default()
            };
            let device = WakingPipeDev {
                pipe: stack_pipe,
                mtu: 1280,
                medium: ts_netstack_smoltcp::smoltcp::phy::Medium::Ip,
            };
            let stack = Netstack::new(device, stack_config);
            let channel = stack.command_channel();
            tasks.push(stack.spawn_tokio());
            channel.set_ips([profile.address.addr()]).await?;
            let mut peers = Vec::new();
            let pipe_tx = remote_pipe.tx.clone();
            for peer in &profile.peers {
                let (plaintext, receiver) = mpsc::channel(QUEUE_CAPACITY);
                let metrics = Arc::new(PeerMetrics::default());
                let runtime = Arc::new(PeerRuntime {
                    config: peer.clone(),
                    plaintext,
                    metrics: Arc::clone(&metrics),
                });
                let key = profile.private_key.resolve()?;
                let private_key = decode_key(&key)?;
                let peer_cancellation = cancellation.clone();
                let sender = pipe_tx.clone();
                tasks.push(tokio::spawn(peer_supervisor(
                    peer.clone(),
                    private_key,
                    receiver,
                    sender,
                    metrics,
                    peer_cancellation,
                )));
                peers.push(runtime);
            }
            let runtime = Arc::new(ProfileRuntime {
                config: profile.clone(),
                channel,
                peers,
                scopes,
                next_port: AtomicU16::new(49_152),
                flows: AtomicU64::new(0),
            });
            let pump = packet_pump(Arc::clone(&runtime), remote_pipe, cancellation.clone());
            tasks.push(tokio::spawn(pump));
            profiles.insert(profile.name.clone(), runtime);
        }
        Ok(Arc::new(Self {
            profiles,
            cancellation,
            tasks: std::sync::Mutex::new(tasks),
        }))
    }

    fn select(
        &self,
        allowed: Option<&[String]>,
        source: IpAddr,
    ) -> Result<Arc<ProfileRuntime>, anyhow::Error> {
        let mut profiles: Vec<_> = self
            .profiles
            .values()
            .filter(|profile| allowed.is_none_or(|names| names.contains(&profile.config.name)))
            .filter(|profile| profile.permits(source) && profile.ready())
            .cloned()
            .collect();
        profiles.sort_by_key(|profile| profile.flows.load(Ordering::Relaxed));
        profiles
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("no connected WireGuard profile permits this client"))
    }

    pub async fn connect_target(
        &self,
        target: &TargetAddress,
        source: IpAddr,
        allowed: Option<&[String]>,
    ) -> Result<(String, TcpStream), anyhow::Error> {
        let profile = self.select(allowed, source)?;
        let remote = profile.resolve(target).await?;
        let local = profile.local_address(remote)?;
        let stream = timeout(
            Duration::from_secs(10),
            profile.channel.tcp_connect(local, remote),
        )
        .await??;
        profile.flows.fetch_add(1, Ordering::Relaxed);
        Ok((profile.config.name.clone(), stream))
    }

    pub async fn bind_udp(
        &self,
        target: &TargetAddress,
        source: IpAddr,
        allowed: Option<&[String]>,
    ) -> Result<(String, StackUdpSocket, SocketAddr), anyhow::Error> {
        let profile = self.select(allowed, source)?;
        let remote = profile.resolve(target).await?;
        let local = profile.local_address(remote)?;
        let socket = timeout(Duration::from_secs(5), profile.channel.udp_bind(local)).await??;
        profile.flows.fetch_add(1, Ordering::Relaxed);
        Ok((profile.config.name.clone(), socket, remote))
    }

    pub async fn statuses(&self) -> Vec<WireGuardStatus> {
        let mut statuses = Vec::new();
        for profile in self.profiles.values() {
            let mut peers = Vec::new();
            for peer in &profile.peers {
                let connected = peer.metrics.connected.load(Ordering::Acquire);
                peers.push(WireGuardPeerStatus {
                    name: peer.config.name.clone(),
                    endpoint: peer
                        .config
                        .endpoint
                        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
                    connected,
                    last_handshake_seconds: connected
                        .then(|| peer.metrics.last_handshake_seconds.load(Ordering::Relaxed)),
                    bytes_sent: peer.metrics.bytes_sent.load(Ordering::Relaxed),
                    bytes_received: peer.metrics.bytes_received.load(Ordering::Relaxed),
                    last_error: peer.metrics.last_error.read().await.clone(),
                });
            }
            statuses.push(WireGuardStatus {
                name: profile.config.name.clone(),
                connected: profile.ready(),
                peers,
            });
        }
        statuses
    }

    pub fn health(&self) -> Result<(), String> {
        let tasks = self
            .tasks
            .lock()
            .map_err(|_| "WireGuard task registry is poisoned".to_owned())?;
        if tasks.iter().any(|task| task.is_finished()) {
            Err("one or more WireGuard tasks stopped unexpectedly".to_owned())
        } else {
            Ok(())
        }
    }

    pub fn resource_usage(&self) -> BTreeMap<String, u64> {
        let mut metrics = BTreeMap::new();
        metrics.insert("profiles".to_owned(), self.profiles.len() as u64);
        for profile in self.profiles.values() {
            metrics
                .entry("flows".to_owned())
                .and_modify(|value| *value += profile.flows.load(Ordering::Relaxed));
            for peer in &profile.peers {
                metrics
                    .entry("peers".to_owned())
                    .and_modify(|value| *value += 1);
                if peer.metrics.connected.load(Ordering::Relaxed) {
                    metrics
                        .entry("connected_peers".to_owned())
                        .and_modify(|value| *value += 1);
                }
                metrics
                    .entry("bytes_sent".to_owned())
                    .and_modify(|value| *value += peer.metrics.bytes_sent.load(Ordering::Relaxed));
                metrics
                    .entry("bytes_received".to_owned())
                    .and_modify(|value| {
                        *value += peer.metrics.bytes_received.load(Ordering::Relaxed)
                    });
            }
        }
        metrics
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

async fn packet_pump(
    profile: Arc<ProfileRuntime>,
    mut pipe: WakingPipe,
    cancellation: CancellationToken,
) {
    loop {
        let packet = tokio::select! {
            _ = cancellation.cancelled() => break,
            packet = pipe.rx.recv_async() => packet,
        };
        let Some(packet) = packet else {
            break;
        };
        let Some(destination) = packet_address(&packet, false) else {
            continue;
        };
        let peer = profile.peers.iter().find(|peer| {
            peer.config
                .allowed_ips
                .iter()
                .any(|network| network.contains(&destination))
        });
        if let Some(peer) = peer
            && peer.plaintext.send(packet).await.is_err()
        {
            break;
        }
    }
}

async fn peer_supervisor(
    config: WireGuardPeer,
    private_key: [u8; 32],
    mut plaintext: mpsc::Receiver<Bytes>,
    pipe: WakingPipeSender,
    metrics: Arc<PeerMetrics>,
    cancellation: CancellationToken,
) {
    let mut public_key = match decode_key(&config.public_key) {
        Ok(key) => key,
        Err(error) => {
            *metrics.last_error.write().await = Some(error.to_string());
            return;
        }
    };
    loop {
        if cancellation.is_cancelled() {
            break;
        }
        metrics.connected.store(false, Ordering::Release);
        let preshared = match config.preshared_key.as_ref().map(|key| key.resolve()) {
            Some(Ok(key)) => match decode_key(&key) {
                Ok(key) => Some(key),
                Err(error) => {
                    *metrics.last_error.write().await = Some(error.to_string());
                    return;
                }
            },
            Some(Err(error)) => {
                *metrics.last_error.write().await = Some(error.to_string());
                return;
            }
            None => None,
        };
        match run_peer(
            &config,
            private_key,
            public_key,
            preshared,
            &mut plaintext,
            &pipe,
            &metrics,
            &cancellation,
        )
        .await
        {
            Ok(()) if cancellation.is_cancelled() => break,
            Ok(()) => {}
            Err(error) => *metrics.last_error.write().await = Some(error.to_string()),
        }
        metrics.connected.store(false, Ordering::Release);
        tokio::select! { _ = cancellation.cancelled() => break, _ = sleep(Duration::from_secs(1)) => {} }
        public_key = match decode_key(&config.public_key) {
            Ok(key) => key,
            Err(_) => return,
        };
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_peer(
    config: &WireGuardPeer,
    private_key: [u8; 32],
    public_key: [u8; 32],
    preshared: Option<[u8; 32]>,
    plaintext: &mut mpsc::Receiver<Bytes>,
    pipe: &WakingPipeSender,
    metrics: &Arc<PeerMetrics>,
    cancellation: &CancellationToken,
) -> Result<(), anyhow::Error> {
    let endpoint = config
        .endpoint
        .ok_or_else(|| anyhow::anyhow!("peer endpoint missing"))?;
    let bind = if endpoint.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let socket = UdpSocket::bind(bind).await?;
    #[cfg(target_os = "linux")]
    socket2::SockRef::from(&socket).set_mark(usque_gateway_core::GATEWAY_MARK)?;
    socket.connect(endpoint).await?;
    let tunnel = Tunn::new(
        StaticSecret::from(private_key),
        PublicKey::from(public_key),
        preshared,
        config.persistent_keepalive_seconds,
        1,
        None,
    );
    run_peer_loop(tunnel, socket, plaintext, pipe, metrics, cancellation).await
}

async fn run_peer_loop(
    mut tunnel: Tunn,
    socket: UdpSocket,
    plaintext: &mut mpsc::Receiver<Bytes>,
    pipe: &WakingPipeSender,
    metrics: &Arc<PeerMetrics>,
    cancellation: &CancellationToken,
) -> Result<(), anyhow::Error> {
    let mut buffer = vec![0_u8; MAX_PACKET + 256];
    let result = tunnel.format_handshake_initiation(&mut buffer, false);
    process_result(result, &socket, pipe, metrics).await?;
    let mut timer = interval(Duration::from_millis(100));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        let result = tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            received = socket.recv(&mut buffer[MAX_PACKET..]) => {
                let count = received?;
                metrics.bytes_received.fetch_add(count as u64, Ordering::Relaxed);
                let (output, input) = buffer.split_at_mut(MAX_PACKET);
                tunnel.decapsulate(None, &input[..count], output)
            }
            packet = plaintext.recv(), if metrics.connected.load(Ordering::Acquire) => {
                let Some(packet) = packet else { return Ok(()); };
                tunnel.encapsulate(&packet, &mut buffer)
            }
            _ = timer.tick() => tunnel.update_timers(&mut buffer),
        };
        process_result(result, &socket, pipe, metrics).await?;
        if let Some(age) = tunnel.time_since_last_handshake() {
            metrics.connected.store(true, Ordering::Release);
            metrics
                .last_handshake_seconds
                .store(age.as_secs(), Ordering::Relaxed);
            *metrics.last_error.write().await = None;
        }
    }
}

async fn process_result(
    result: TunnResult<'_>,
    socket: &UdpSocket,
    pipe: &WakingPipeSender,
    metrics: &PeerMetrics,
) -> Result<(), anyhow::Error> {
    match result {
        TunnResult::WriteToNetwork(packet) => {
            socket.send(packet).await?;
            metrics
                .bytes_sent
                .fetch_add(packet.len() as u64, Ordering::Relaxed);
        }
        TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
            pipe.send_async(packet).await
        }
        TunnResult::Err(error) => {
            return Err(anyhow::anyhow!("WireGuard protocol error: {error:?}"));
        }
        TunnResult::Done => {}
    }
    Ok(())
}

fn decode_key(value: &str) -> Result<[u8; 32], anyhow::Error> {
    let decoded = STANDARD.decode(value.trim())?;
    <[u8; 32]>::try_from(decoded)
        .map_err(|_| anyhow::anyhow!("WireGuard keys must decode to 32 bytes"))
}

fn packet_address(packet: &[u8], source: bool) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let offset = if source { 12 } else { 16 };
            Some(IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(packet.get(offset..offset + 4)?).ok()?,
            )))
        }
        6 if packet.len() >= 40 => {
            let offset = if source { 8 } else { 24 };
            Some(IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(packet.get(offset..offset + 16)?).ok()?,
            )))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_packet_destinations_are_validated() {
        assert!(decode_key(&STANDARD.encode([7_u8; 32])).is_ok());
        assert!(decode_key("short").is_err());
        let mut packet = [0_u8; 20];
        packet[0] = 0x45;
        packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
        assert_eq!(
            packet_address(&packet, false),
            Some("192.0.2.1".parse().expect("IP"))
        );
    }
}
