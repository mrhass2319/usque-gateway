use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use usque_gateway_core::config::{CaptivePortalConfig, IngressConfig};

use crate::{GatewayRouter, ProxyError, portal, server};

pub async fn start(
    config: &IngressConfig,
    router: GatewayRouter,
    cancellation: CancellationToken,
    tasks: &mut JoinSet<()>,
    failed: Arc<AtomicBool>,
    active_requests: Arc<AtomicU64>,
    default_portal: Option<String>,
) -> Result<usize, ProxyError> {
    let mut ordered = config.clone();
    if let Some(default_portal) = default_portal
        && let Some(index) = ordered
            .captive_portals
            .iter()
            .position(|portal| portal.id == default_portal)
    {
        let portal = ordered.captive_portals.remove(index);
        ordered.captive_portals.insert(0, portal);
    }
    let config = &ordered;
    let mut listeners = 0;
    if let Some(address) = config.portal_delivery.listen {
        let listener = server::bind_listener(address)?;
        spawn_listener(
            listener,
            config.clone(),
            router.clone(),
            cancellation.clone(),
            tasks,
            failed.clone(),
            active_requests.clone(),
            None,
        );
        listeners += 1;
    }
    if let Some(address) = config.portal_delivery.tls_listen {
        let acceptor = tls_acceptor(config, &router)?;
        let listener = server::bind_listener(address)?;
        spawn_listener(
            listener,
            config.clone(),
            router.clone(),
            cancellation.clone(),
            tasks,
            failed,
            active_requests,
            Some(acceptor),
        );
        listeners += 1;
    }
    Ok(listeners)
}

fn tls_acceptor(config: &IngressConfig, router: &GatewayRouter) -> Result<TlsAcceptor, ProxyError> {
    let certificate = config
        .portal_delivery
        .certificate_path
        .as_ref()
        .ok_or(ProxyError::Protocol)?;
    let private_key = config
        .portal_delivery
        .private_key_path
        .as_ref()
        .ok_or(ProxyError::Protocol)?;
    let certificate = router
        .materialize_portal_object(certificate)
        .map_err(|error| ProxyError::Rejected(error.to_string()))?;
    let private_key = router
        .materialize_portal_object(private_key)
        .map_err(|error| ProxyError::Rejected(error.to_string()))?;
    let certificates = rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(
        certificate,
    )?))
    .collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(std::fs::File::open(
        private_key,
    )?))?
    .ok_or_else(|| {
        ProxyError::Rejected("portal TLS private key object contains no private key".to_owned())
    })?;
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .map_err(|error| ProxyError::Rejected(error.to_string()))?;
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

#[allow(clippy::too_many_arguments)]
fn spawn_listener(
    listener: TcpListener,
    config: IngressConfig,
    router: GatewayRouter,
    cancellation: CancellationToken,
    tasks: &mut JoinSet<()>,
    failed: Arc<AtomicBool>,
    active_requests: Arc<AtomicU64>,
    tls: Option<TlsAcceptor>,
) {
    let health_cancellation = cancellation.clone();
    tasks.spawn(async move {
        run_listener(listener, config, router, cancellation, active_requests, tls).await;
        if !health_cancellation.is_cancelled() {
            failed.store(true, Ordering::Relaxed);
        }
    });
}

async fn run_listener(
    listener: TcpListener,
    config: IngressConfig,
    router: GatewayRouter,
    cancellation: CancellationToken,
    active_requests: Arc<AtomicU64>,
    tls: Option<TlsAcceptor>,
) {
    let semaphore = Arc::new(Semaphore::new(config.max_connections));
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(value) => value,
                    Err(error) => {
                        tracing::warn!(%error, "captive portal delivery accept failed");
                        continue;
                    }
                };
                let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => continue,
                };
                let config = config.clone();
                let router = router.clone();
                let tls = tls.clone();
                let active_requests = Arc::clone(&active_requests);
                active_requests.fetch_add(1, Ordering::Relaxed);
                clients.spawn(async move {
                    let _permit = permit;
                    let result = timeout(Duration::from_secs(15), async move {
                        if let Some(acceptor) = tls {
                            match timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                                Ok(Ok(stream)) => serve_direct(stream, peer, &config, router, true).await,
                                Ok(Err(error)) => Err(ProxyError::Io(error)),
                                Err(_) => Err(ProxyError::SniffTimeout),
                            }
                        } else {
                            serve_direct(stream, peer, &config, router, false).await
                        }
                    }).await.unwrap_or(Err(ProxyError::SniffTimeout));
                    if let Err(error) = result {
                        tracing::debug!(%peer, %error, "captive portal delivery connection closed");
                    }
                    active_requests.fetch_sub(1, Ordering::Relaxed);
                });
            }
            completed = clients.join_next(), if !clients.is_empty() => { let _ = completed; }
        }
    }
    clients.abort_all();
    while clients.join_next().await.is_some() {}
}

pub(crate) async fn serve_direct<S>(
    stream: S,
    peer: SocketAddr,
    config: &IngressConfig,
    router: GatewayRouter,
    secure_transport: bool,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = BufReader::with_capacity(16 * 1024, stream);
    let head = crate::http::read_head(&mut stream, config.max_header_bytes).await?;
    let text = std::str::from_utf8(&head).map_err(|_| ProxyError::Protocol)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(ProxyError::Protocol)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(ProxyError::Protocol)?;
    let target = parts.next().ok_or(ProxyError::Protocol)?;
    let version = parts.next().ok_or(ProxyError::Protocol)?;
    if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(ProxyError::Protocol);
    }
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim(), value.trim()))
        .collect::<Vec<_>>();
    let Some(portal_config) = select_portal(config, target) else {
        return portal::write_response(
            &mut stream,
            "503 Service Unavailable",
            None,
            "No captive portal is enabled",
            method.eq_ignore_ascii_case("HEAD"),
        )
        .await;
    };
    if portal::request_path(target).split('?').next() == Some("/.well-known/captive-portal") {
        if !matches!(method, "GET" | "HEAD") {
            return portal::write_response(
                &mut stream,
                "405 Method Not Allowed",
                None,
                "Method not allowed",
                false,
            )
            .await;
        }
        return write_captive_api(
            &mut stream,
            portal_config,
            config,
            router,
            peer,
            method == "HEAD",
        )
        .await;
    }
    let public_url = portal::public_portal_url(&config.portal_delivery, &portal_config.id);
    let secure_upgrade = !secure_transport
        && config
            .portal_delivery
            .public_url
            .as_ref()
            .is_some_and(|url| url.scheme() == "https");
    if (secure_upgrade || portal::is_captive_probe(target)) && public_url.is_some() {
        return portal::write_response(
            &mut stream,
            "302 Found",
            public_url.as_deref(),
            "",
            method.eq_ignore_ascii_case("HEAD"),
        )
        .await;
    }
    portal::handle(
        stream,
        peer,
        portal_config,
        router,
        method,
        target,
        &headers,
    )
    .await
}

fn select_portal<'a>(config: &'a IngressConfig, target: &str) -> Option<&'a CaptivePortalConfig> {
    if let Some(id) = requested_portal(target) {
        return config
            .captive_portals
            .iter()
            .find(|portal| portal.id == id && portal.enabled);
    }
    config.captive_portals.iter().find(|portal| portal.enabled)
}

fn requested_portal(target: &str) -> Option<String> {
    let query = if target.starts_with('/') {
        target.split_once('?').map(|(_, query)| query.to_owned())
    } else {
        target
            .parse::<http::Uri>()
            .ok()
            .and_then(|uri| uri.query().map(str::to_owned))
    }?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "portal")
        .map(|(_, value)| value.into_owned())
}

async fn write_captive_api<S>(
    stream: &mut BufReader<S>,
    portal: &CaptivePortalConfig,
    config: &IngressConfig,
    router: GatewayRouter,
    peer: SocketAddr,
    head_only: bool,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let grant = router.captive_portal_grant(portal, peer.ip());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut value = serde_json::json!({
        "captive": grant.is_none(),
        "user-portal-url": portal::public_portal_url(&config.portal_delivery, &portal.id),
    });
    if let Some(grant) = grant {
        value["seconds-remaining"] = serde_json::Value::from(grant.expires_at.saturating_sub(now));
    }
    let body =
        serde_json::to_string(&value).map_err(|error| ProxyError::Rejected(error.to_string()))?;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/captive+json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    if !head_only {
        stream.write_all(body.as_bytes()).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_portal_selection_from_origin_and_absolute_targets() {
        assert_eq!(
            requested_portal("/__usque_portal/?portal=guest"),
            Some("guest".to_owned())
        );
        assert_eq!(
            requested_portal("http://portal.test/?portal=contractors"),
            Some("contractors".to_owned())
        );
        assert_eq!(requested_portal("/"), None);
    }
}
