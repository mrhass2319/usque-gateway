use std::{
    collections::HashMap,
    net::SocketAddr,
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant},
};

use shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context,
    crypto::CipherKind,
    relay::{
        socks5::Address,
        tcprelay::proxy_stream::ProxyServerStream,
        udprelay::{options::UdpSocketControlData, proxy_socket::ProxySocket},
    },
};
use tokio::{
    io::{AsyncReadExt, BufReader},
    net::TcpStream,
    sync::Mutex,
    task::JoinSet,
    time::interval,
};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{FlowMetadata, Protocol, TargetAddress, config::ListenerConfig};

use crate::{GatewayRouter, ProxyError, relay, udp::UdpEgress};

pub async fn handle(
    stream: BufReader<TcpStream>,
    peer: SocketAddr,
    config: &ListenerConfig,
    router: GatewayRouter,
) -> Result<(), ProxyError> {
    let settings = config.shadowsocks.as_ref().ok_or(ProxyError::Protocol)?;
    let method = CipherKind::from_str(&settings.method).map_err(|_| ProxyError::Protocol)?;
    let password = settings
        .password
        .resolve()
        .map_err(|_| ProxyError::Authentication)?;
    let server = ServerConfig::new(config.address, password.as_str(), method)
        .map_err(|_| ProxyError::Protocol)?;
    let context = Context::new_shared(ServerType::Local);
    let mut stream = ProxyServerStream::from_stream(context, stream, method, server.key());
    let address = stream.handshake().await?;
    let target = address_to_target(address);
    let flow = FlowMetadata::new(Protocol::Tcp, &config.name, peer, target);
    let profile = router
        .mitm_for_listener(config)
        .map_err(|error| ProxyError::Rejected(error.to_string()))?
        .filter(|profile| profile.should_intercept(&flow));
    if let Some(profile) = profile {
        router.authorize(&flow).await?;
        let mut prefix = vec![0_u8; 4096];
        let count = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut prefix))
            .await
            .map_err(|_| ProxyError::SniffTimeout)??;
        prefix.truncate(count);
        let client = Box::new(stream) as crate::BoxStream;
        return profile
            .serve_connect(client, flow, prefix, router)
            .await
            .map_err(|error| ProxyError::Rejected(error.to_string()));
    }
    let mut upstream = router.connect(&flow).await?;
    relay(&mut stream, &mut upstream, 128 * 1024).await?;
    Ok(())
}

pub async fn serve_udp(
    config: ListenerConfig,
    router: GatewayRouter,
    cancellation: CancellationToken,
) -> Result<(), ProxyError> {
    let settings = config.shadowsocks.as_ref().ok_or(ProxyError::Protocol)?;
    let method = CipherKind::from_str(&settings.method).map_err(|_| ProxyError::Protocol)?;
    let password = settings
        .password
        .resolve()
        .map_err(|_| ProxyError::Authentication)?;
    let server = ServerConfig::new(config.address, password.as_str(), method)
        .map_err(|_| ProxyError::Protocol)?;
    let context = Context::new_shared(ServerType::Local);
    let socket = Arc::new(
        ProxySocket::bind(context, &server)
            .await
            .map_err(|error| ProxyError::Io(error.into()))?,
    );
    let associations = Arc::new(Mutex::new(HashMap::<
        (SocketAddr, TargetAddress),
        Association,
    >::new()));
    let mut receivers = JoinSet::new();
    let mut cleanup = interval(Duration::from_secs(30));
    let mut buffer = vec![0_u8; 65_536];
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            received = socket.recv_from_with_ctrl(&mut buffer) => {
                let (length, client, address, _, control) = match received {
                    Ok(value) => value,
                    Err(error) => { tracing::debug!(%error, "Shadowsocks UDP packet rejected"); continue; }
                };
                let target = address_to_target(address);
                let key = (client, target.clone());
                let control = control.unwrap_or_default();
                let exists = associations.lock().await.contains_key(&key);
                if !exists {
                    if associations.lock().await.len() >= 512 { continue; }
                    let flow = FlowMetadata::new(Protocol::Udp, &config.name, client, target.clone());
                    let selected = match router.mitm_for_listener(&config) {
                        Ok(profile) => profile,
                        Err(error) => {
                            tracing::debug!(%error, "Shadowsocks UDP MITM selection rejected");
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
                        Err(error) => { tracing::debug!(%error, "Shadowsocks UDP capture rejected"); continue; }
                    };
                    let (_, egress, resolved) = match router.bind_udp(&flow, &target).await {
                        Ok(value) => value,
                        Err(error) => { tracing::debug!(%error, "Shadowsocks UDP egress rejected"); continue; }
                    };
                    let association = Association {
                        egress: Arc::new(egress),
                        target: resolved,
                        capture,
                        cancellation: CancellationToken::new(),
                        last_seen: Instant::now(),
                    };
                    associations
                        .lock()
                        .await
                        .insert(key.clone(), association.clone());
                    spawn_responses(
                        &mut receivers,
                        Arc::clone(&socket),
                        association,
                        client,
                        control.clone(),
                    );
                }
                let (egress, destination, capture) = {
                    let mut table = associations.lock().await;
                    let Some(association) = table.get_mut(&key) else { continue; };
                    association.last_seen = Instant::now();
                    (Arc::clone(&association.egress), association.target, association.capture.clone())
                };
                let payload = match &capture {
                    Some(capture) => match capture.outbound(&buffer[..length]) { Some(payload) => payload, None => continue },
                    None => buffer[..length].to_vec(),
                };
                if let Err(error) = egress.send(destination, &payload).await {
                    tracing::debug!(%error, %destination, "Shadowsocks UDP send failed");
                }
            }
            _ = cleanup.tick() => {
                associations.lock().await.retain(|_, association| {
                    if association.last_seen.elapsed() < Duration::from_secs(300) {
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

#[derive(Clone)]
struct Association {
    egress: Arc<UdpEgress>,
    target: SocketAddr,
    capture: Option<Arc<crate::MitmDatagramFlow>>,
    cancellation: CancellationToken,
    last_seen: Instant,
}

fn spawn_responses(
    tasks: &mut JoinSet<()>,
    socket: Arc<ProxySocket<shadowsocks::net::UdpSocket>>,
    association: Association,
    client: SocketAddr,
    control: UdpSocketControlData,
) {
    let expected_source = association.target;
    let egress = association.egress;
    let capture = association.capture;
    let cancellation = association.cancellation;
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
            if socket
                .send_to_with_ctrl(client, &Address::SocketAddress(source), &control, &payload)
                .await
                .is_err()
            {
                break;
            }
        }
    });
}

fn address_to_target(address: Address) -> TargetAddress {
    match address {
        Address::SocketAddress(address) => TargetAddress::Ip(address),
        Address::DomainNameAddress(host, port) => TargetAddress::Domain { host, port },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use tokio::net::UdpSocket;
    use usque_gateway_core::{RouteAction, config::*};
    use usque_gateway_firewall::{EventLog, PolicyEngine};

    #[tokio::test]
    async fn udp_aead_and_2022_round_trip() {
        for (index, method) in ["aes-128-gcm", "2022-blake3-aes-128-gcm"]
            .into_iter()
            .enumerate()
        {
            let echo = UdpSocket::bind("127.0.0.1:0").await.expect("echo bind");
            let echo_address = echo.local_addr().expect("echo address");
            tokio::spawn(async move {
                let mut buffer = [0_u8; 32];
                let (length, peer) = echo.recv_from(&mut buffer).await.expect("echo receive");
                echo.send_to(&buffer[..length], peer)
                    .await
                    .expect("echo send");
            });
            let reservation = UdpSocket::bind("127.0.0.1:0").await.expect("reserve port");
            let address = reservation.local_addr().expect("listener address");
            drop(reservation);
            let secret_name = format!("USQUE_TEST_SS_{index}");
            let password = if index == 0 {
                "test-password".to_owned()
            } else {
                STANDARD.encode([7_u8; 16])
            };
            ingest_secret(&secret_name, &password).expect("secret");
            let listener = ListenerConfig {
                name: "ss-test".into(),
                address,
                protocols: vec![InboundProtocol::Shadowsocks],
                auth: None,
                allow_configured_users: false,
                allowed_users: Vec::new(),
                proxy_auth_enabled: None,
                local_users: Vec::new(),
                captive_portal_enabled: false,
                captive_portal: None,
                mitm_enabled: false,
                mitm_profile: None,
                shadowsocks: Some(ShadowsocksConfig {
                    method: method.into(),
                    password: SecretRef { env: secret_name },
                }),
            };
            let firewall = FirewallConfig {
                kill_switch: true,
                default_action: RouteAction::Direct,
                default_acl_action: usque_gateway_core::config::AclAction::Allow,
                mesh_ingress_default_action: usque_gateway_core::config::AclAction::Allow,
                objects: NetworkObjects {
                    ip_groups: vec![],
                    domain_groups: vec![],
                    port_groups: vec![],
                    region_groups: vec![],
                },
                rules: vec![],
                log_capacity: 16,
            };
            let policy = Arc::new(PolicyEngine::new(&firewall, EventLog::new(16)));
            let router = GatewayRouter::new(policy, None, None, None, None, Duration::from_secs(2));
            let cancellation = CancellationToken::new();
            let task = tokio::spawn(serve_udp(listener.clone(), router, cancellation.clone()));
            tokio::time::sleep(Duration::from_millis(100)).await;
            let server = ServerConfig::new(
                address,
                password,
                CipherKind::from_str(method).expect("method"),
            )
            .expect("server");
            let client = ProxySocket::connect(Context::new_shared(ServerType::Local), &server)
                .await
                .expect("client");
            client
                .send(&Address::SocketAddress(echo_address), b"ping")
                .await
                .expect("send ping");
            let mut buffer = vec![0_u8; 65_536];
            let (length, source, _) =
                tokio::time::timeout(Duration::from_secs(3), client.recv(&mut buffer))
                    .await
                    .expect("response timeout")
                    .expect("decrypt response");
            assert_eq!(&buffer[..length], b"ping");
            assert_eq!(source, Address::SocketAddress(echo_address));
            cancellation.cancel();
            let _ = task.await;
        }
    }
}
