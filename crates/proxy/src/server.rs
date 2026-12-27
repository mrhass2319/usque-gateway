use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::config::{InboundProtocol, IngressConfig, ListenerConfig};

use crate::{GatewayRouter, http, shadowsocks, socks};

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("unsupported or malformed protocol")]
    Protocol,
    #[error("authentication failed")]
    Authentication,
    #[error("request rejected: {0}")]
    Rejected(String),
    #[error("protocol detection timed out")]
    SniffTimeout,
}

pub struct IngressServer {
    tasks: JoinSet<()>,
    failed: Arc<AtomicBool>,
    listeners: usize,
    portal_listeners: usize,
    active_flows: Arc<AtomicU64>,
}

impl IngressServer {
    pub async fn start(
        config: &IngressConfig,
        gateway: &usque_gateway_core::config::GatewayConfig,
        router: GatewayRouter,
        cancellation: CancellationToken,
    ) -> Result<Self, ProxyError> {
        let mut tasks = JoinSet::new();
        let failed = Arc::new(AtomicBool::new(false));
        let active_flows = Arc::new(AtomicU64::new(0));
        for listener in &config.listeners {
            let bound = bind_listener(listener.address)?;
            let listener_config = listener.clone();
            let router = router.clone();
            let cancellation = cancellation.clone();
            let limits = config.clone();
            let tcp_router = router.clone();
            let tcp_cancellation = cancellation.clone();
            let health_cancellation = tcp_cancellation.clone();
            let task_failed = Arc::clone(&failed);
            let listener_flows = Arc::clone(&active_flows);
            tasks.spawn(async move {
                run_listener(
                    bound,
                    listener_config.clone(),
                    limits,
                    tcp_router,
                    tcp_cancellation,
                    listener_flows,
                )
                .await;
                if !health_cancellation.is_cancelled() {
                    task_failed.store(true, Ordering::Relaxed);
                }
            });
            if listener.protocols.contains(&InboundProtocol::Shadowsocks) {
                let listener_config = listener.clone();
                let router = router.clone();
                let cancellation = cancellation.clone();
                let health_cancellation = cancellation.clone();
                let task_failed = Arc::clone(&failed);
                tasks.spawn(async move {
                    if let Err(error) =
                        shadowsocks::serve_udp(listener_config, router, cancellation).await
                    {
                        tracing::error!(%error, "Shadowsocks UDP listener stopped");
                    }
                    if !health_cancellation.is_cancelled() {
                        task_failed.store(true, Ordering::Relaxed);
                    }
                });
            }
        }
        let default_portal = if gateway.captive_portal_enabled {
            gateway.captive_portal.clone()
        } else {
            None
        };
        let portal_listeners = crate::portal_delivery::start(
            config,
            router,
            cancellation,
            &mut tasks,
            failed.clone(),
            active_flows.clone(),
            default_portal,
        )
        .await?;
        Ok(Self {
            tasks,
            failed,
            listeners: config.listeners.len(),
            portal_listeners,
            active_flows,
        })
    }

    pub fn health(&self) -> Result<(), String> {
        if self.failed.load(Ordering::Relaxed) {
            Err("one or more proxy listeners stopped unexpectedly".to_owned())
        } else {
            Ok(())
        }
    }

    pub fn resource_usage(&self) -> BTreeMap<String, u64> {
        BTreeMap::from([
            ("listeners".to_owned(), self.listeners as u64),
            ("portal_listeners".to_owned(), self.portal_listeners as u64),
            (
                "active_flows".to_owned(),
                self.active_flows.load(Ordering::Relaxed),
            ),
        ])
    }

    pub async fn shutdown(&mut self) {
        while self.tasks.join_next().await.is_some() {}
    }
}

pub(crate) fn bind_listener(address: std::net::SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(
        if address.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(4096)?;
    TcpListener::from_std(socket.into())
}

async fn run_listener(
    listener: TcpListener,
    config: ListenerConfig,
    limits: IngressConfig,
    router: GatewayRouter,
    cancellation: CancellationToken,
    active_flows: Arc<AtomicU64>,
) {
    let semaphore = Arc::new(Semaphore::new(limits.max_connections));
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(value) => value,
                    Err(error) => { tracing::warn!(listener = %config.name, %error, "accept failed"); continue; }
                };
                let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => { tracing::warn!(listener = %config.name, "connection limit reached"); continue; }
                };
                let _ = stream.set_nodelay(true);
                let config = config.clone();
                let limits = limits.clone();
                let router = router.clone();
                let active_flows = Arc::clone(&active_flows);
                active_flows.fetch_add(1, Ordering::Relaxed);
                clients.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_client(stream, peer, &config, &limits, router).await {
                        tracing::debug!(listener = %config.name, %peer, %error, "ingress connection closed");
                    }
                    active_flows.fetch_sub(1, Ordering::Relaxed);
                });
            }
            completed = clients.join_next(), if !clients.is_empty() => { let _ = completed; }
        }
    }
    clients.abort_all();
    while clients.join_next().await.is_some() {}
}

async fn handle_client(
    stream: TcpStream,
    peer: std::net::SocketAddr,
    config: &ListenerConfig,
    limits: &IngressConfig,
    router: GatewayRouter,
) -> Result<(), ProxyError> {
    let mut stream = BufReader::with_capacity(16 * 1024, stream);
    let first = timeout(
        Duration::from_millis(limits.sniff_timeout_ms),
        stream.fill_buf(),
    )
    .await
    .map_err(|_| ProxyError::SniffTimeout)??;
    let byte = *first.first().ok_or(ProxyError::Protocol)?;
    let protocol = detect_protocol(byte, &config.protocols)?;
    match protocol {
        InboundProtocol::Http => http::handle(stream, peer, config, limits, router).await,
        InboundProtocol::Socks5 => socks::handle_v5(stream, peer, config, limits, router).await,
        InboundProtocol::Socks4 => socks::handle_v4(stream, peer, config, limits, router).await,
        InboundProtocol::Shadowsocks => shadowsocks::handle(stream, peer, config, router).await,
    }
}

fn detect_protocol(first: u8, enabled: &[InboundProtocol]) -> Result<InboundProtocol, ProxyError> {
    let allowed = |protocol| enabled.contains(&protocol);
    match first {
        5 if allowed(InboundProtocol::Socks5) => Ok(InboundProtocol::Socks5),
        4 if allowed(InboundProtocol::Socks4) => Ok(InboundProtocol::Socks4),
        b'A' | b'C' | b'D' | b'G' | b'H' | b'O' | b'P' | b'T' if allowed(InboundProtocol::Http) => {
            Ok(InboundProtocol::Http)
        }
        _ if allowed(InboundProtocol::Shadowsocks) => Ok(InboundProtocol::Shadowsocks),
        _ => Err(ProxyError::Protocol),
    }
}

pub async fn relay<A, B>(
    client: &mut A,
    upstream: &mut B,
    buffer_size: usize,
) -> io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional_with_sizes(client, upstream, buffer_size, buffer_size).await
}

pub async fn write_simple_error(stream: &mut (impl AsyncWriteExt + Unpin), bytes: &[u8]) {
    let _ = stream.write_all(bytes).await;
    let _ = stream.shutdown().await;
}
