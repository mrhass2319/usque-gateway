use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::{
    io::{AsyncReadExt, BufReader},
    net::{TcpStream, UdpSocket},
    sync::Mutex,
    task::JoinSet,
    time::interval,
};
use ts_netstack_smoltcp::netsock::UdpSocket as StackUdpSocket;
use usque_gateway_core::{FlowMetadata, Protocol, TargetAddress, config::ListenerConfig};
use usque_gateway_masque::TunnelUdpSocket;

use crate::{GatewayRouter, MitmDatagramFlow, ProxyError};

const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_UDP_PAYLOAD: usize = 65_535;
const MAX_ASSOCIATIONS: usize = 256;

pub enum UdpEgress {
    Direct(Arc<UdpSocket>),
    Masque(Arc<TunnelUdpSocket>),
    WireGuard(Arc<StackUdpSocket>),
    OpenVpn(Arc<UdpSocket>),
}

impl UdpEgress {
    pub async fn send(&self, target: SocketAddr, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Direct(socket) => {
                socket.send(data).await?;
            }
            Self::Masque(socket) => {
                socket
                    .send_to(target, data)
                    .await
                    .map_err(io::Error::other)?;
            }
            Self::WireGuard(socket) => {
                socket
                    .send_to(target, data)
                    .await
                    .map_err(io::Error::other)?;
            }
            Self::OpenVpn(socket) => {
                socket.send_to(data, target).await?;
            }
        }
        Ok(())
    }

    pub async fn receive(&self) -> io::Result<(SocketAddr, Bytes)> {
        match self {
            Self::Direct(socket) => {
                let mut buffer = vec![0_u8; MAX_UDP_PAYLOAD];
                let count = socket.recv(&mut buffer).await?;
                Ok((socket.peer_addr()?, Bytes::from(buffer).slice(..count)))
            }
            Self::Masque(socket) => socket.recv_from_bytes().await.map_err(io::Error::other),
            Self::WireGuard(socket) => socket.recv_from_bytes().await.map_err(io::Error::other),
            Self::OpenVpn(socket) => {
                let mut buffer = vec![0_u8; MAX_UDP_PAYLOAD];
                let (count, source) = socket.recv_from(&mut buffer).await?;
                Ok((source, Bytes::from(buffer).slice(..count)))
            }
        }
    }
}

struct Association {
    egress: Arc<UdpEgress>,
    target: SocketAddr,
    capture: Option<Arc<MitmDatagramFlow>>,
    cancellation: tokio_util::sync::CancellationToken,
    last_seen: Instant,
}

pub async fn serve_socks5(
    mut control: BufReader<TcpStream>,
    socket: UdpSocket,
    peer: SocketAddr,
    config: &ListenerConfig,
    router: GatewayRouter,
) -> Result<(), ProxyError> {
    let socket = Arc::new(socket);
    let associations: Arc<Mutex<HashMap<TargetAddress, Association>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut receivers = JoinSet::new();
    let mut cleanup = interval(Duration::from_secs(30));
    let mut control_byte = [0_u8; 1];
    let mut receive_buffer = vec![0_u8; MAX_UDP_PAYLOAD];
    loop {
        tokio::select! {
            result = control.read(&mut control_byte) => {
                if result? == 0 { break; }
            }
            received = socket.recv_from(&mut receive_buffer) => {
                let (count, client) = match received {
                    Ok(value) => value,
                    Err(error) => {
                        tracing::debug!(%error, "SOCKS UDP receive failed");
                        continue;
                    }
                };
                if client.ip() != peer.ip() { continue; }
                let (target, payload) = match decode_datagram(&receive_buffer[..count]) {
                    Ok(value) => value,
                    Err(_) => continue,
                };
                let exists = associations.lock().await.contains_key(&target);
                if !exists {
                    if associations.lock().await.len() >= MAX_ASSOCIATIONS { continue; }
                    let flow = FlowMetadata::new(Protocol::Udp, &config.name, client, target.clone());
                    let selected = match router.mitm_for_listener(config) {
                        Ok(profile) => profile,
                        Err(error) => {
                            tracing::debug!(%error, "SOCKS UDP MITM selection rejected");
                            continue;
                        }
                    };
                    if selected.as_ref().is_some_and(|profile| {
                        profile.udp_443_blocked() && flow.target.port() == 443
                    }) {
                        continue;
                    }
                    let capture = match selected
                        .filter(|profile| profile.should_intercept(&flow))
                        .map(|profile| profile.datagram_flow(&flow).map(Arc::new))
                        .transpose()
                    {
                        Ok(capture) => capture,
                        Err(error) => {
                            tracing::debug!(%error, "SOCKS UDP capture rejected");
                            continue;
                        }
                    };
                    let (_, egress, resolved) = match router.bind_udp(&flow, &target).await {
                        Ok(value) => value,
                        Err(error) => { tracing::debug!(%error, "UDP egress rejected"); continue; }
                    };
                    let association = Association {
                        egress: Arc::new(egress),
                        target: resolved,
                        capture,
                        cancellation: tokio_util::sync::CancellationToken::new(),
                        last_seen: Instant::now(),
                    };
                    let egress = Arc::clone(&association.egress);
                    let response_capture = association.capture.clone();
                    let cancellation = association.cancellation.clone();
                    associations.lock().await.insert(target.clone(), association);
                    spawn_socks_responses(
                        &mut receivers,
                        Arc::clone(&socket),
                        egress,
                        response_capture,
                        client,
                        resolved,
                        cancellation,
                    );
                }
                let (egress, destination, capture) = {
                    let mut table = associations.lock().await;
                    let Some(association) = table.get_mut(&target) else { continue; };
                    association.last_seen = Instant::now();
                    (
                        Arc::clone(&association.egress),
                        association.target,
                        association.capture.clone(),
                    )
                };
                let payload = match &capture {
                    Some(capture) => match capture.outbound(&payload) {
                        Some(payload) => payload,
                        None => continue,
                    },
                    None => payload.to_vec(),
                };
                if let Err(error) = egress.send(destination, &payload).await {
                    tracing::debug!(%error, %destination, "SOCKS UDP send failed");
                }
            }
            _ = cleanup.tick() => {
                associations.lock().await.retain(|_, association| {
                    if association.last_seen.elapsed() < IDLE_TIMEOUT {
                        true
                    } else {
                        association.cancellation.cancel();
                        false
                    }
                });
            }
            completed = receivers.join_next(), if !receivers.is_empty() => { let _ = completed; }
        }
    }
    associations.lock().await.retain(|_, association| {
        association.cancellation.cancel();
        false
    });
    receivers.abort_all();
    while receivers.join_next().await.is_some() {}
    Ok(())
}

fn spawn_socks_responses(
    tasks: &mut JoinSet<()>,
    socket: Arc<UdpSocket>,
    egress: Arc<UdpEgress>,
    capture: Option<Arc<MitmDatagramFlow>>,
    client: SocketAddr,
    expected_source: SocketAddr,
    cancellation: tokio_util::sync::CancellationToken,
) {
    tasks.spawn(async move {
        loop {
            let received = tokio::select! {
                _ = cancellation.cancelled() => break,
                received = egress.receive() => received,
            };
            let Ok((source, payload)) = received else {
                break;
            };
            if source != expected_source {
                continue;
            }
            let payload = match &capture {
                Some(capture) => match capture.inbound(&payload) {
                    Some(payload) => payload,
                    None => continue,
                },
                None => payload.to_vec(),
            };
            let packet = encode_datagram(&TargetAddress::Ip(source), &payload);
            if socket.send_to(&packet, client).await.is_err() {
                break;
            }
        }
    });
}

fn decode_datagram(packet: &[u8]) -> io::Result<(TargetAddress, Bytes)> {
    if packet.len() < 7 || packet[..3] != [0, 0, 0] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut cursor = 3;
    let target = match packet[cursor] {
        1 => {
            cursor += 1;
            let octets: [u8; 4] = packet
                .get(cursor..cursor + 4)
                .ok_or(io::ErrorKind::UnexpectedEof)?
                .try_into()
                .map_err(|_| io::ErrorKind::UnexpectedEof)?;
            cursor += 4;
            let port = read_port(packet, &mut cursor)?;
            TargetAddress::Ip(SocketAddr::from((octets, port)))
        }
        4 => {
            cursor += 1;
            let octets: [u8; 16] = packet
                .get(cursor..cursor + 16)
                .ok_or(io::ErrorKind::UnexpectedEof)?
                .try_into()
                .map_err(|_| io::ErrorKind::UnexpectedEof)?;
            cursor += 16;
            let port = read_port(packet, &mut cursor)?;
            TargetAddress::Ip(SocketAddr::from((octets, port)))
        }
        3 => {
            cursor += 1;
            let length = *packet.get(cursor).ok_or(io::ErrorKind::UnexpectedEof)? as usize;
            cursor += 1;
            let host = std::str::from_utf8(
                packet
                    .get(cursor..cursor + length)
                    .ok_or(io::ErrorKind::UnexpectedEof)?,
            )
            .map_err(|_| io::ErrorKind::InvalidData)?
            .to_owned();
            cursor += length;
            let port = read_port(packet, &mut cursor)?;
            TargetAddress::Domain { host, port }
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    Ok((target, Bytes::copy_from_slice(&packet[cursor..])))
}

fn read_port(packet: &[u8], cursor: &mut usize) -> io::Result<u16> {
    let bytes: [u8; 2] = packet
        .get(*cursor..*cursor + 2)
        .ok_or(io::ErrorKind::UnexpectedEof)?
        .try_into()
        .map_err(|_| io::ErrorKind::UnexpectedEof)?;
    *cursor += 2;
    Ok(u16::from_be_bytes(bytes))
}

fn encode_datagram(target: &TargetAddress, payload: &[u8]) -> Bytes {
    let mut packet = BytesMut::with_capacity(16 + payload.len());
    packet.extend_from_slice(&[0, 0, 0]);
    match target {
        TargetAddress::Ip(SocketAddr::V4(address)) => {
            packet.put_u8(1);
            packet.extend_from_slice(&address.ip().octets());
            packet.put_u16(address.port());
        }
        TargetAddress::Ip(SocketAddr::V6(address)) => {
            packet.put_u8(4);
            packet.extend_from_slice(&address.ip().octets());
            packet.put_u16(address.port());
        }
        TargetAddress::Domain { host, port } => {
            packet.put_u8(3);
            packet.put_u8(host.len().min(255) as u8);
            packet.extend_from_slice(&host.as_bytes()[..host.len().min(255)]);
            packet.put_u16(*port);
        }
    }
    packet.extend_from_slice(payload);
    packet.freeze()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_udp_round_trip_and_fragment_rejection() {
        let target = TargetAddress::Domain {
            host: "example.com".into(),
            port: 53,
        };
        let encoded = encode_datagram(&target, b"query");
        let (decoded, payload) = decode_datagram(&encoded).expect("valid datagram");
        assert_eq!(decoded, target);
        assert_eq!(payload, "query");
        let mut fragmented = encoded.to_vec();
        fragmented[2] = 1;
        assert!(decode_datagram(&fragmented).is_err());
    }
}
