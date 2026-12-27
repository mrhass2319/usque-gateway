use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::BytesMut;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use usque_gateway_core::{
    FlowMetadata, Protocol, TargetAddress,
    config::{IngressConfig, ListenerConfig},
};

use crate::{GatewayRouter, ProxyError, relay, server::write_simple_error};

pub async fn handle(
    mut stream: BufReader<TcpStream>,
    peer: std::net::SocketAddr,
    config: &ListenerConfig,
    limits: &IngressConfig,
    router: GatewayRouter,
) -> Result<(), ProxyError> {
    let head = tokio::time::timeout(
        Duration::from_millis(limits.sniff_timeout_ms),
        read_head(&mut stream, limits.max_header_bytes),
    )
    .await
    .map_err(|_| ProxyError::SniffTimeout)??;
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
    let headers: Vec<(&str, &str)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim(), value.trim()))
        .collect();
    if let Some(portal) = config.portal(limits) {
        let portal_request = crate::portal::is_portal_request(target);
        let portal_authorized = router.captive_portal_authorized(portal, peer.ip());
        let proxy_authenticated = if config.proxy_authentication_required() {
            match basic_credentials(&headers) {
                Ok((username, password)) => {
                    crate::auth::authenticate_async(
                        router.clone(),
                        config.clone(),
                        username,
                        password,
                    )
                    .await
                }
                Err(_) => false,
            }
        } else {
            false
        };
        if !portal_authorized
            && !proxy_authenticated
            && crate::portal::is_captive_probe(target)
            && let Some(location) =
                crate::portal::public_portal_url(&limits.portal_delivery, &portal.id)
        {
            return crate::portal::write_response(
                &mut stream,
                "302 Found",
                Some(&location),
                "",
                method.eq_ignore_ascii_case("HEAD"),
            )
            .await;
        }
        if portal_request || (!portal_authorized && !proxy_authenticated) {
            if method.eq_ignore_ascii_case("CONNECT") {
                write_simple_error(&mut stream, b"HTTP/1.1 511 Network Authentication Required\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await;
                return Err(ProxyError::Authentication);
            }
            return crate::portal::handle(stream, peer, portal, router, method, target, &headers)
                .await;
        }
    } else if config.proxy_authentication_required() {
        let authenticated = match basic_credentials(&headers) {
            Ok((username, password)) => {
                crate::auth::authenticate_async(router.clone(), config.clone(), username, password)
                    .await
            }
            Err(_) => false,
        };
        if !authenticated {
            write_simple_error(
                &mut stream,
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"usque-gateway\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
            return Err(ProxyError::Authentication);
        }
    }

    let mitm = router
        .mitm_for_listener(config)
        .map_err(|error| ProxyError::Rejected(error.to_string()))?;
    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_authority(target, 443)?;
        let flow = FlowMetadata::new(Protocol::Tcp, &config.name, peer, target);
        if let Some(profile) = mitm.filter(|profile| profile.should_intercept(&flow)) {
            if let Err(error) = router.authorize(&flow).await {
                write_simple_error(
                    &mut stream,
                    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
                return Err(ProxyError::Rejected(error.to_string()));
            }
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            stream.flush().await?;
            if stream.buffer().is_empty() {
                tokio::time::timeout(
                    Duration::from_millis(limits.sniff_timeout_ms),
                    stream.fill_buf(),
                )
                .await
                .map_err(|_| ProxyError::SniffTimeout)??;
            }
            let prefix = stream.buffer().to_vec();
            let client = Box::new(stream.into_inner()) as crate::BoxStream;
            return profile
                .serve_connect(client, flow, prefix, router)
                .await
                .map_err(|error| ProxyError::Rejected(error.to_string()));
        }
        match router.connect(&flow).await {
            Ok(mut upstream) => {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                let (sent, received) =
                    relay(&mut stream, &mut upstream, limits.io_buffer_bytes).await?;
                log_completion(&router, &flow, sent, received);
                Ok(())
            }
            Err(error) => {
                write_simple_error(
                    &mut stream,
                    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
                Err(ProxyError::Rejected(error.to_string()))
            }
        }
    } else {
        crate::mitm::http1::validate_request_head(&head).map_err(|_| ProxyError::Protocol)?;
        let (authority, path) = parse_forward_uri(target, &headers)?;
        let target_address = parse_authority(&authority, 80)?;
        let flow = FlowMetadata::new(Protocol::Tcp, &config.name, peer, target_address);
        if crate::mitm::trust::is_magic_host(&flow.target.host()) {
            if !matches!(method, "GET" | "HEAD") {
                write_simple_error(&mut stream, b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await;
                return Ok(());
            }
            let response = mitm
                .as_ref()
                .and_then(|profile| profile.trust_response(&path, false).ok().flatten());
            let Some(response) = response else {
                write_simple_error(
                    &mut stream,
                    b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
                return Ok(());
            };
            return write_trust_response(&mut stream, &response, method == "HEAD").await;
        }
        let forwarded = rebuild_request(method, &path, version, &headers);
        if let Some(profile) = mitm.filter(|profile| {
            profile.should_intercept_http(
                &flow,
                usque_gateway_core::config::MitmProtocol::Http1,
                method,
                &path,
            )
        }) {
            let mut prefix = forwarded;
            prefix.extend_from_slice(stream.buffer());
            let client = Box::new(stream.into_inner()) as crate::BoxStream;
            return profile
                .serve_plain_http(client, flow, prefix, router)
                .await
                .map_err(|error| ProxyError::Rejected(error.to_string()));
        }
        let mut upstream = router.connect(&flow).await?;
        upstream.write_all(&forwarded).await?;
        let (sent, received) = relay(&mut stream, &mut upstream, limits.io_buffer_bytes).await?;
        log_completion(&router, &flow, sent, received);
        Ok(())
    }
}

async fn write_trust_response(
    stream: &mut BufReader<TcpStream>,
    response: &crate::TrustResponse,
    head: bool,
) -> Result<(), ProxyError> {
    let mut head_bytes = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        response.status,
        http::StatusCode::from_u16(response.status)
            .ok()
            .and_then(|status| status.canonical_reason())
            .unwrap_or("OK"),
        response.content_type,
        response.content_length,
    );
    if let Some(filename) = response.filename {
        head_bytes.push_str(&format!(
            "Content-Disposition: attachment; filename=\"{filename}\"\r\n"
        ));
    }
    head_bytes.push_str("\r\n");
    stream.write_all(head_bytes.as_bytes()).await?;
    if !head {
        stream.write_all(&response.body).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

fn log_completion(router: &GatewayRouter, flow: &FlowMetadata, sent: u64, received: u64) {
    let mut event = usque_gateway_core::FlowEvent::decision(flow, "closed", "flow");
    event.bytes_sent = sent;
    event.bytes_received = received;
    router.policy().log().emit(event);
}

pub(crate) async fn read_head<S>(
    stream: &mut BufReader<S>,
    limit: usize,
) -> Result<BytesMut, ProxyError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut head = BytesMut::with_capacity(4096);
    loop {
        let available = stream.fill_buf().await?;
        if available.is_empty() {
            return Err(ProxyError::Protocol);
        }
        if let Some(position) = available
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let length = position + 4;
            if head.len() + length > limit {
                return Err(ProxyError::Protocol);
            }
            head.extend_from_slice(&available[..length]);
            stream.consume(length);
            return Ok(head);
        }
        if head.len() + available.len() > limit {
            return Err(ProxyError::Protocol);
        }
        let length = available.len();
        head.extend_from_slice(available);
        stream.consume(length);
    }
}

fn basic_credentials(headers: &[(&str, &str)]) -> Result<(String, String), ProxyError> {
    let supplied = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, value)| *value)
        .ok_or(ProxyError::Authentication)?;
    let encoded = supplied
        .strip_prefix("Basic ")
        .ok_or(ProxyError::Authentication)?;
    let decoded = STANDARD
        .decode(encoded)
        .map_err(|_| ProxyError::Authentication)?;
    let decoded = String::from_utf8(decoded).map_err(|_| ProxyError::Authentication)?;
    let (username, password) = decoded.split_once(':').ok_or(ProxyError::Authentication)?;
    Ok((username.to_owned(), password.to_owned()))
}

fn parse_authority(authority: &str, default_port: u16) -> Result<TargetAddress, ProxyError> {
    let authority = authority
        .parse::<http::uri::Authority>()
        .map_err(|_| ProxyError::Protocol)?;
    let port = authority.port_u16().unwrap_or(default_port);
    let host = authority.host();
    if let Ok(ip) = host.parse() {
        Ok(TargetAddress::Ip(std::net::SocketAddr::new(ip, port)))
    } else {
        if host.is_empty()
            || host.len() > 253
            || host.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            return Err(ProxyError::Protocol);
        }
        Ok(TargetAddress::Domain {
            host: host.to_owned(),
            port,
        })
    }
}

fn parse_forward_uri(
    target: &str,
    headers: &[(&str, &str)],
) -> Result<(String, String), ProxyError> {
    let hosts = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| *value)
        .collect::<Vec<_>>();
    if hosts.len() > 1 {
        return Err(ProxyError::Protocol);
    }
    if target.starts_with('/') {
        let host = hosts.first().ok_or(ProxyError::Protocol)?;
        return Ok(((*host).to_owned(), target.to_owned()));
    }
    let uri = target
        .parse::<http::Uri>()
        .map_err(|_| ProxyError::Protocol)?;
    if uri.scheme_str() != Some("http") {
        return Err(ProxyError::Protocol);
    }
    let authority = uri.authority().ok_or(ProxyError::Protocol)?.to_string();
    if let Some(host) = hosts.first() {
        let uri_target = parse_authority(&authority, 80)?;
        let host_target = parse_authority(host, 80)?;
        if uri_target.port() != host_target.port()
            || !uri_target.host().eq_ignore_ascii_case(&host_target.host())
        {
            return Err(ProxyError::Protocol);
        }
    }
    let path = uri
        .path_and_query()
        .map_or("/", |value| value.as_str())
        .to_owned();
    Ok((authority, path))
}

fn rebuild_request(method: &str, path: &str, version: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    let mut output = Vec::with_capacity(4096);
    output.extend_from_slice(format!("{method} {path} {version}\r\n").as_bytes());
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        output.extend_from_slice(name.as_bytes());
        output.extend_from_slice(b": ");
        output.extend_from_slice(value.as_bytes());
        output.extend_from_slice(b"\r\n");
    }
    output.extend_from_slice(b"\r\n");
    output
}

impl From<std::str::Utf8Error> for ProxyError {
    fn from(_: std::str::Utf8Error) -> Self {
        Self::Protocol
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};
    use tokio::{io::AsyncReadExt, net::TcpListener};
    use usque_gateway_core::{
        RouteAction,
        config::{FirewallConfig, InboundProtocol, IngressConfig, ListenerConfig, NetworkObjects},
    };
    use usque_gateway_firewall::{EventLog, PolicyEngine};

    use super::*;

    #[test]
    fn rejects_ambiguous_forward_authorities() {
        assert!(parse_forward_uri("http://example.com/", &[("Host", "other.example")]).is_err());
        assert!(parse_forward_uri("/", &[("Host", "a"), ("Host", "b")]).is_err());
        assert_eq!(
            parse_forward_uri("http://example.com/", &[("Host", "example.com")])
                .expect("matching authority"),
            ("example.com".to_owned(), "/".to_owned())
        );
    }

    #[tokio::test]
    async fn challenges_unauthenticated_proxy_clients() {
        let listener_config = ListenerConfig {
            name: "proxy-test".to_owned(),
            address: "127.0.0.1:0".parse().expect("address"),
            protocols: vec![InboundProtocol::Http],
            auth: None,
            allow_configured_users: true,
            allowed_users: vec!["proxy".to_owned()],
            proxy_auth_enabled: Some(false),
            local_users: Vec::new(),
            captive_portal_enabled: false,
            captive_portal: None,
            mitm_enabled: false,
            mitm_profile: None,
            shadowsocks: None,
        };
        let ingress = IngressConfig {
            listeners: vec![listener_config.clone()],
            captive_portals: Vec::new(),
            portal_delivery: Default::default(),
            sniff_timeout_ms: 5_000,
            max_header_bytes: 32_768,
            max_connections: 16,
            io_buffer_bytes: 16_384,
            connect_timeout_seconds: 1,
        };
        let firewall = FirewallConfig {
            kill_switch: true,
            default_action: RouteAction::Direct,
            default_acl_action: usque_gateway_core::config::AclAction::Allow,
            mesh_ingress_default_action: usque_gateway_core::config::AclAction::Allow,
            objects: NetworkObjects {
                ip_groups: Vec::new(),
                domain_groups: Vec::new(),
                port_groups: Vec::new(),
                region_groups: Vec::new(),
            },
            rules: Vec::new(),
            log_capacity: 16,
        };
        let policy = Arc::new(PolicyEngine::new(&firewall, EventLog::new(16)));
        let router = GatewayRouter::new(policy, None, None, None, None, Duration::from_secs(1));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let address = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept client");
            let result = handle(
                BufReader::new(stream),
                peer,
                &listener_config,
                &ingress,
                router,
            )
            .await;
            assert!(matches!(result, Err(ProxyError::Authentication)));
        });

        let mut client = TcpStream::connect(address).await.expect("connect client");
        client
            .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .expect("write request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read response");
        server.await.expect("server task");
        let response = String::from_utf8(response).expect("response text");
        assert!(response.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"));
        assert!(response.contains("Proxy-Authenticate: Basic realm=\"usque-gateway\"\r\n"));
    }

    #[tokio::test]
    async fn rejects_a_stalled_http_header_after_the_deadline() {
        let listener_config = ListenerConfig {
            name: "timeout-test".to_owned(),
            address: "127.0.0.1:0".parse().expect("address"),
            protocols: vec![InboundProtocol::Http],
            auth: None,
            allow_configured_users: false,
            allowed_users: Vec::new(),
            proxy_auth_enabled: Some(false),
            local_users: Vec::new(),
            captive_portal_enabled: false,
            captive_portal: None,
            mitm_enabled: false,
            mitm_profile: None,
            shadowsocks: None,
        };
        let ingress = IngressConfig {
            listeners: vec![listener_config.clone()],
            captive_portals: Vec::new(),
            portal_delivery: Default::default(),
            sniff_timeout_ms: 50,
            max_header_bytes: 32_768,
            max_connections: 16,
            io_buffer_bytes: 16_384,
            connect_timeout_seconds: 1,
        };
        let firewall = FirewallConfig {
            kill_switch: true,
            default_action: RouteAction::Direct,
            default_acl_action: usque_gateway_core::config::AclAction::Allow,
            mesh_ingress_default_action: usque_gateway_core::config::AclAction::Allow,
            objects: NetworkObjects {
                ip_groups: Vec::new(),
                domain_groups: Vec::new(),
                port_groups: Vec::new(),
                region_groups: Vec::new(),
            },
            rules: Vec::new(),
            log_capacity: 16,
        };
        let policy = Arc::new(PolicyEngine::new(&firewall, EventLog::new(16)));
        let router = GatewayRouter::new(policy, None, None, None, None, Duration::from_secs(1));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let address = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept client");
            let result = handle(
                BufReader::new(stream),
                peer,
                &listener_config,
                &ingress,
                router,
            )
            .await;
            assert!(matches!(result, Err(ProxyError::SniffTimeout)));
        });
        let mut client = TcpStream::connect(address).await.expect("connect client");
        client.write_all(b"G").await.expect("write partial header");
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("timeout deadline")
            .expect("server task");
    }

    #[tokio::test]
    async fn trust_head_preserves_get_content_length() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let address = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept client");
            let mut stream = BufReader::new(stream);
            let response = crate::TrustResponse {
                status: 200,
                content_type: "application/x-pem-file",
                filename: Some("mitmproxy-ca-cert.pem"),
                content_length: 2048,
                body: Vec::new(),
            };
            write_trust_response(&mut stream, &response, true)
                .await
                .expect("write HEAD response");
        });
        let mut client = TcpStream::connect(address).await.expect("connect client");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read response");
        server.await.expect("server task");
        let response = String::from_utf8(response).expect("response text");
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.contains("Content-Length: 2048\r\n"));
        assert!(
            response.contains(
                "Content-Disposition: attachment; filename=\"mitmproxy-ca-cert.pem\"\r\n"
            )
        );
        assert!(response.ends_with("\r\n\r\n"));
    }
}
