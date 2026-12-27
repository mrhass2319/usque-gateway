use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::{Buf, BytesMut};
use futures::future;
use http::{HeaderValue, Method, Request, StatusCode, Uri};
use quinn::{
    ClientConfig as QuinnClientConfig, Endpoint, EndpointConfig, TokioRuntime, TransportConfig,
    VarInt,
};
use socket2::{Domain, Protocol as SocketProtocol, Socket, Type};
use tokio::{
    sync::RwLock,
    time::{MissedTickBehavior, interval, timeout},
};
use tokio_util::sync::CancellationToken;
use ts_netstack_smoltcp::WakingPipe;
use usque_gateway_core::config::TunnelConfig;

use crate::{
    MeshIngressContext,
    protocol::{ConnectIpCapsule, IpDatagram, PeerNetworkState, decode_varint, encode_varint},
    tls,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CAPSULE_BUFFER: usize = 64 * 1024;

pub async fn run(
    config: TunnelConfig,
    pipe: &mut WakingPipe,
    status: Arc<RwLock<crate::TunnelStatus>>,
    cancellation: CancellationToken,
    kernel: Option<crate::kernel::KernelTunnel>,
    mesh_ingress: Option<MeshIngressContext>,
) -> Result<(), anyhow::Error> {
    let started = Instant::now();
    let socket = udp_socket(config.endpoint)?;
    let mut endpoint = Endpoint::new(
        EndpointConfig::default(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )?;
    let tls = tls::client_config(&config.identity)?;
    let mut client_config = QuinnClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    ));
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(quinn::IdleTimeout::try_from(Duration::from_secs(90))?));
    transport.keep_alive_interval(Some(Duration::from_secs(20)));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(16));
    transport.max_concurrent_uni_streams(VarInt::from_u32(16));
    transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    transport.datagram_send_buffer_size(4 * 1024 * 1024);
    client_config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client_config);

    let connection = timeout(
        CONNECT_TIMEOUT,
        endpoint.connect(config.endpoint, &config.sni)?,
    )
    .await
    .map_err(|_| anyhow::anyhow!("QUIC connection timed out"))??;
    let (mut driver, mut send_request) = h3::client::builder()
        .enable_datagram(true)
        .enable_extended_connect(true)
        .max_field_section_size(16 * 1024)
        .build::<h3_quinn::Connection, h3_quinn::OpenStreams, bytes::Bytes>(
            h3_quinn::Connection::new(connection.clone()),
        )
        .await?;
    let mut driver_task =
        tokio::spawn(async move { future::poll_fn(|cx| driver.poll_close(cx)).await });

    let mesh_reporting = matches!(config.kind, usque_gateway_core::config::TunnelKind::Mesh(_));
    let uri: Uri = format!(
        "https://{}{}",
        config.connect_authority, config.connect_path
    )
    .parse()?;
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .header(
            "user-agent",
            concat!("usque-gateway/", env!("CARGO_PKG_VERSION")),
        )
        .header("capsule-protocol", HeaderValue::from_static("?1"))
        .body(())?;
    if mesh_reporting {
        request
            .headers_mut()
            .insert("pq-enabled", HeaderValue::from_static("true"));
        request.headers_mut().insert(
            "cf-client-version",
            HeaderValue::from_static(crate::CLOUDFLARE_CLIENT_VERSION),
        );
    }
    request
        .extensions_mut()
        .insert(h3::ext::Protocol::CONNECT_IP);
    if let Some(access) = &config.identity.access {
        if let Some(client_id) = &access.client_id {
            request.headers_mut().insert(
                "cf-access-client-id",
                HeaderValue::from_str(client_id.resolve()?.as_str())?,
            );
        }
        if let Some(client_secret) = &access.client_secret {
            request.headers_mut().insert(
                "cf-access-client-secret",
                HeaderValue::from_str(client_secret.resolve()?.as_str())?,
            );
        }
    }

    let mut stream = timeout(CONNECT_TIMEOUT, send_request.send_request(request))
        .await
        .map_err(|_| anyhow::anyhow!("CONNECT-IP request timed out"))??;
    let response = timeout(CONNECT_TIMEOUT, stream.recv_response())
        .await
        .map_err(|_| anyhow::anyhow!("CONNECT-IP response timed out"))??;
    if !(StatusCode::OK..StatusCode::MULTIPLE_CHOICES).contains(&response.status()) {
        anyhow::bail!("CONNECT-IP rejected with HTTP {}", response.status());
    }
    let stream_id = stream.id().into_inner();
    if stream_id % 4 != 0 {
        anyhow::bail!("CONNECT-IP did not use a client bidirectional stream");
    }
    let quarter_stream_id = stream_id / 4;

    {
        let mut snapshot = status.write().await;
        snapshot.state = crate::TunnelState::Connected;
        snapshot.latency_ms = Some(started.elapsed().as_secs_f64() * 1000.0);
        snapshot.last_error = None;
    }
    if mesh_reporting {
        if let usque_gateway_core::config::TunnelKind::Mesh(mesh) = &config.kind {
            let advertisement = crate::protocol::encode_route_advertisement(&mesh.source_networks)?;
            stream.send_data(advertisement).await?;
        }
        if let Some(packet) = activation_packet(&config) {
            match (|| -> Result<u64, anyhow::Error> {
                let payload = IpDatagram::new(packet.into()).encode()?;
                let mut wire = BytesMut::with_capacity(8 + payload.len());
                encode_varint(quarter_stream_id, &mut wire)?;
                wire.extend_from_slice(&payload);
                connection.send_datagram(wire.freeze())?;
                Ok(payload.len() as u64)
            })() {
                Ok(byte_count) => {
                    let mut snapshot = status.write().await;
                    snapshot.packets_sent += 1;
                    snapshot.bytes_sent += byte_count;
                }
                Err(error) => tracing::warn!(%error, "Mesh activation probe failed"),
            }
        }
    }

    let mut peer_state = PeerNetworkState::default();
    let mut capsule_buffer = BytesMut::with_capacity(4096);
    let mut metrics = interval(Duration::from_secs(1));
    metrics.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut h3_metrics = interval(Duration::from_secs(15));
    h3_metrics.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut h3_task: Option<tokio::task::JoinHandle<Result<(), anyhow::Error>>> = None;
    let mut rtt_samples = RttSamples::default();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => {
                connection.close(VarInt::from_u32(0), b"gateway shutdown");
                return Ok(());
            }
            result = &mut driver_task => {
                match result {
                    Ok(error) => return Err(anyhow::anyhow!(error)),
                    Err(error) => return Err(anyhow::anyhow!(error)),
                }
            }
            packet = pipe.rx.recv_async() => {
                let packet = packet.ok_or_else(|| anyhow::anyhow!("netstack packet pipe closed"))?;
                if packet.get(16..20) == Some(&[192, 168, 50, 55]) {
                    tracing::debug!(tunnel = %config.id, header = ?&packet[..packet.len().min(64)], "MASQUE outbound diagnostic");
                }
                let payload = IpDatagram::new(packet).encode()?;
                let mut wire = BytesMut::with_capacity(8 + payload.len());
                encode_varint(quarter_stream_id, &mut wire)?;
                wire.extend_from_slice(&payload);
                let byte_count = payload.len() as u64;
                connection.send_datagram(wire.freeze())?;
                let mut snapshot = status.write().await;
                snapshot.packets_sent += 1;
                snapshot.bytes_sent += byte_count;
            }
            packet = async { mesh_ingress.as_ref().expect("Mesh ingress is present").receive().await }, if mesh_ingress.is_some() => {
                let packet = packet.ok_or_else(|| anyhow::anyhow!("Mesh ingress return channel closed"))?;
                let payload = IpDatagram::new(packet.into()).encode()?;
                let mut wire = BytesMut::with_capacity(8 + payload.len());
                encode_varint(quarter_stream_id, &mut wire)?;
                wire.extend_from_slice(&payload);
                let byte_count = payload.len() as u64;
                connection.send_datagram(wire.freeze())?;
                let mut snapshot = status.write().await;
                snapshot.packets_sent += 1;
                snapshot.bytes_sent += byte_count;
            }
            packet = async { kernel.as_ref().expect("Mesh kernel path is present").receive().await }, if kernel.is_some() => {
                let packet = packet.ok_or_else(|| anyhow::anyhow!("kernel MASQUE return channel closed"))?;
                let payload = IpDatagram::new(packet.into()).encode()?;
                let mut wire = BytesMut::with_capacity(8 + payload.len());
                encode_varint(quarter_stream_id, &mut wire)?;
                wire.extend_from_slice(&payload);
                let byte_count = payload.len() as u64;
                connection.send_datagram(wire.freeze())?;
                let mut snapshot = status.write().await;
                snapshot.packets_sent += 1;
                snapshot.bytes_sent += byte_count;
            }
            datagram = connection.read_datagram() => {
                let datagram = datagram?;
                let mut wire = datagram;
                let received_stream = decode_varint(&mut wire)?;
                if received_stream != quarter_stream_id { continue; }
                let packet = IpDatagram::decode(wire)?;
                if packet.packet.get(9) == Some(&1) || packet.packet.get(12..16) == Some(&[192, 168, 50, 55]) {
                    tracing::debug!(tunnel = %config.id, header = ?&packet.packet[..packet.packet.len().min(64)], "MASQUE inbound diagnostic");
                }
                let byte_count = packet.packet.len() as u64;
                if let Some(ingress) = &mesh_ingress
                    && ingress.forward(&packet.packet).await?
                {
                    let mut snapshot = status.write().await;
                    snapshot.packets_received += 1;
                    snapshot.bytes_received += byte_count;
                    continue;
                }
                let destination = match packet.packet.first().map(|byte| byte >> 4) {
                    Some(4) => packet.packet.get(16..20).and_then(|bytes| <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from)),
                    Some(6) => packet.packet.get(24..40).and_then(|bytes| <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from)),
                    _ => None,
                };
                if let Some(kernel) = &kernel && destination.is_some_and(crate::kernel::is_mesh_private) {
                    kernel.forward(&packet.packet).await?;
                } else {
                    pipe.tx.send_async(&packet.packet).await;
                }
                let mut snapshot = status.write().await;
                snapshot.packets_received += 1;
                snapshot.bytes_received += byte_count;
            }
            chunk = stream.recv_data() => {
                let Some(mut chunk) = chunk? else { anyhow::bail!("CONNECT-IP capsule stream ended"); };
                if chunk.remaining() == 0 { continue; }
                if capsule_buffer.len() + chunk.remaining() > MAX_CAPSULE_BUFFER { anyhow::bail!("capsule buffer limit exceeded"); }
                while chunk.has_remaining() {
                    let part = chunk.chunk();
                    capsule_buffer.extend_from_slice(part);
                    let length = part.len();
                    chunk.advance(length);
                }
                let mut buffered = capsule_buffer.split().freeze();
                while let Some(capsule) = ConnectIpCapsule::decode_if_complete(&mut buffered)? {
                    peer_state.apply(capsule);
                }
                capsule_buffer = BytesMut::from(buffered.as_ref());
            }
            result = async { h3_task.as_mut().expect("H3 task is present").await }, if h3_task.is_some() => {
                h3_task = None;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::warn!(%error, "H3 statistics upload failed"),
                    Err(error) => tracing::warn!(%error, "H3 statistics task failed"),
                }
            }
            _ = h3_metrics.tick(), if h3_task.is_none() => {
                let snapshot = connection.stats();
                let rtt_var_us = rtt_samples.variation_micros();
                let mut sender = send_request.clone();
                h3_task = Some(tokio::spawn(async move { send_h3_stats(&mut sender, snapshot, rtt_var_us).await }));
            }
            _ = metrics.tick() => {
                rtt_samples.record(connection.rtt());
                let transport = connection.stats();
                let mut snapshot = status.write().await;
                snapshot.latency_ms = Some(connection.rtt().as_secs_f64() * 1000.0);
                snapshot.transport = crate::pool::TransportStats {
                    rtt_us: transport.path.rtt.as_micros() as u64,
                    min_rtt_us: transport.path.min_rtt.as_micros() as u64,
                    rtt_var_us: rtt_samples.variation_micros(),
                    packets_sent: transport.path.sent_packets,
                    packets_recvd: transport.udp_rx.datagrams,
                    packets_lost: transport.path.lost_packets,
                    packets_retrans: transport.path.lost_packets,
                    bytes_sent: transport.udp_tx.bytes,
                    bytes_recvd: transport.udp_rx.bytes,
                    bytes_lost: transport.path.lost_bytes,
                    bytes_retrans: transport.path.lost_bytes,
                };
                if peer_state.assignments_advertised {
                    snapshot.assigned_addresses = peer_state.assigned_addresses.iter().map(|prefix| prefix.address).collect();
                }
            }
        }
    }
}

fn activation_packet(config: &TunnelConfig) -> Option<Vec<u8>> {
    if config.assigned_ipv4.is_ipv4() && !config.assigned_ipv4.is_unspecified() {
        let source = match config.assigned_ipv4 {
            std::net::IpAddr::V4(address) => address.octets(),
            _ => unreachable!(),
        };
        let mut packet = vec![0_u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[4..6].copy_from_slice(&0x55_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let header_checksum = internet_checksum(&[&packet[..20]]);
        packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
        packet[20] = 8;
        packet[22..24].copy_from_slice(&0x55_u16.to_be_bytes());
        packet[24..26].copy_from_slice(&1_u16.to_be_bytes());
        let icmp_checksum = internet_checksum(&[&packet[20..]]);
        packet[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
        Some(packet)
    } else if config.assigned_ipv6.is_ipv6() && !config.assigned_ipv6.is_unspecified() {
        let source = match config.assigned_ipv6 {
            std::net::IpAddr::V6(address) => address.octets(),
            _ => unreachable!(),
        };
        let destination =
            std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets();
        let mut packet = vec![0_u8; 48];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&8_u16.to_be_bytes());
        packet[6] = 58;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source);
        packet[24..40].copy_from_slice(&destination);
        packet[40] = 128;
        packet[42..44].copy_from_slice(&0x55_u16.to_be_bytes());
        packet[44..46].copy_from_slice(&1_u16.to_be_bytes());
        let checksum = internet_checksum(&[
            &source,
            &destination,
            &8_u32.to_be_bytes(),
            &[0, 0, 0, 58],
            &packet[40..],
        ]);
        packet[42..44].copy_from_slice(&checksum.to_be_bytes());
        Some(packet)
    } else {
        None
    }
}

fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0_u32;
    for part in parts {
        for chunk in part.chunks(2) {
            let value = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_be_bytes([chunk[0], 0])
            };
            sum = sum.wrapping_add(u32::from(value));
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Default)]
struct RttSamples {
    count: u64,
    mean: f64,
    mean_absolute_deviation: f64,
}

impl RttSamples {
    fn record(&mut self, sample: Duration) {
        self.count += 1;
        let sample = sample.as_secs_f64() * 1_000_000.0;
        self.mean += (sample - self.mean) / self.count as f64;
        let deviation = (sample - self.mean).abs();
        self.mean_absolute_deviation +=
            (deviation - self.mean_absolute_deviation) / self.count as f64;
    }

    fn variation_micros(&self) -> u64 {
        self.mean_absolute_deviation.round().max(0.0) as u64
    }
}

async fn send_h3_stats(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    stats: quinn::ConnectionStats,
    rtt_var_us: u64,
) -> Result<(), anyhow::Error> {
    let body = serde_json::to_vec(&serde_json::json!({
        "schema_version": "0",
        "stats": {
            "rtt_us": stats.path.rtt.as_micros() as u64,
            "min_rtt_us": stats.path.min_rtt.as_micros() as u64,
            "rtt_var_us": rtt_var_us,
            "packets_sent": stats.path.sent_packets,
            "packets_recvd": stats.udp_rx.datagrams,
            "packets_lost": stats.path.lost_packets,
            "packets_retrans": stats.path.lost_packets,
            "bytes_sent": stats.udp_tx.bytes,
            "bytes_recvd": stats.udp_rx.bytes,
            "bytes_lost": stats.path.lost_bytes,
            "bytes_retrans": stats.path.lost_bytes,
        }
    }))?;
    let request = Request::builder()
        .method(Method::POST)
        .uri("http://cloudflareaccess.com/h3-stats")
        .header(
            "user-agent",
            concat!("usque-gateway/", env!("CARGO_PKG_VERSION")),
        )
        .header("cf-client-version", crate::CLOUDFLARE_CLIENT_VERSION)
        .header("content-type", "application/json")
        .body(())?;
    let mut stream = timeout(CONNECT_TIMEOUT, sender.send_request(request)).await??;
    stream.send_data(bytes::Bytes::from(body)).await?;
    stream.finish().await?;
    let response = timeout(CONNECT_TIMEOUT, stream.recv_response()).await??;
    let status = response.status();
    let mut response_body = BytesMut::new();
    while let Some(mut chunk) = timeout(CONNECT_TIMEOUT, stream.recv_data()).await?? {
        if response_body.len() + chunk.remaining() > 16 * 1024 {
            anyhow::bail!("H3 statistics response exceeded 16 KiB");
        }
        let chunk = chunk.copy_to_bytes(chunk.remaining());
        response_body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        anyhow::bail!(
            "H3 statistics returned HTTP {status}: {}",
            String::from_utf8_lossy(&response_body)
        );
    }
    Ok(())
}

fn udp_socket(endpoint: std::net::SocketAddr) -> Result<std::net::UdpSocket, anyhow::Error> {
    let domain = if endpoint.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(SocketProtocol::UDP))?;
    socket.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    socket.set_mark(usque_gateway_core::GATEWAY_MARK)?;
    socket.set_recv_buffer_size(4 * 1024 * 1024)?;
    socket.set_send_buffer_size(4 * 1024 * 1024)?;
    let bind_address = if endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    socket.bind(&bind_address.parse::<std::net::SocketAddr>()?.into())?;
    Ok(socket.into())
}
