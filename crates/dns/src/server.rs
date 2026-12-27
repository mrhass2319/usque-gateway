use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::{BufMut, Bytes, BytesMut};
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Mutex,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream as ClientTlsStream};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{
    FlowEvent, FlowMetadata, Protocol, TargetAddress,
    config::{DnsAction, DnsConfig, DnsRule, DnsUpstream, FirewallConfig},
};

const DNS_CLASS_IN: u16 = 1;

#[derive(Debug)]
struct QueryInfo {
    id: u16,
    domain: String,
    query_type: u16,
    question_end: usize,
}

#[derive(Clone)]
struct CompiledDnsRule {
    id: String,
    domains: Vec<String>,
    action: DnsAction,
    redirect_to: Option<IpAddr>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct DnsStatsSnapshot {
    pub queries: u64,
    pub forwarded: u64,
    pub rejected: u64,
    pub redirected: u64,
    pub upstream_errors: u64,
}

#[derive(Default)]
struct DnsStats {
    queries: AtomicU64,
    forwarded: AtomicU64,
    rejected: AtomicU64,
    redirected: AtomicU64,
    upstream_errors: AtomicU64,
}

#[derive(Clone)]
pub struct MagicMitmDns {
    pub gateway_v4: IpAddr,
    pub gateway_v6: IpAddr,
    pub enabled: Arc<AtomicBool>,
}

#[derive(Clone)]
pub struct DnsForwarder {
    config: Arc<DnsConfig>,
    rules: Arc<Vec<CompiledDnsRule>>,
    upstreams: Arc<Vec<Upstream>>,
    cursor: Arc<AtomicUsize>,
    stats: Arc<DnsStats>,
    events: Arc<usque_gateway_firewall::EventLog>,
    magic: Option<MagicMitmDns>,
}

enum Upstream {
    Doh {
        client: reqwest::Client,
        url: url::Url,
    },
    Dot(Box<Mutex<DotClient>>),
}

struct DotClient {
    server_name: String,
    address: SocketAddr,
    connector: TlsConnector,
    connection: Option<ClientTlsStream<TcpStream>>,
}

impl DnsForwarder {
    pub fn new(
        config: &DnsConfig,
        firewall: &FirewallConfig,
        events: Arc<usque_gateway_firewall::EventLog>,
        magic: Option<MagicMitmDns>,
    ) -> Result<Self, anyhow::Error> {
        let groups: HashMap<_, _> = firewall
            .objects
            .domain_groups
            .iter()
            .map(|group| (group.name.as_str(), group))
            .collect();
        let mut rules = Vec::new();
        for DnsRule {
            id,
            domain_group,
            action,
            redirect_to,
        } in &config.rules
        {
            let group = groups.get(domain_group.as_str()).ok_or_else(|| {
                anyhow::anyhow!("DNS rule {id} references unknown domain group {domain_group}")
            })?;
            rules.push(CompiledDnsRule {
                id: id.clone(),
                domains: group
                    .domains
                    .iter()
                    .map(|domain| domain.trim_end_matches('.').to_ascii_lowercase())
                    .collect(),
                action: *action,
                redirect_to: *redirect_to,
            });
        }
        let mut upstreams = Vec::new();
        for upstream in &config.upstreams {
            match upstream {
                DnsUpstream::Doh { url } => {
                    let client = reqwest::Client::builder()
                        .https_only(true)
                        .redirect(reqwest::redirect::Policy::none())
                        .timeout(Duration::from_secs(config.timeout_seconds))
                        .user_agent("usque-gateway-dns/0.1")
                        .build()?;
                    upstreams.push(Upstream::Doh {
                        client,
                        url: url.clone(),
                    });
                }
                DnsUpstream::Dot {
                    server_name,
                    address,
                } => {
                    let roots = RootCertStore {
                        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
                    };
                    let mut tls = ClientConfig::builder()
                        .with_root_certificates(roots)
                        .with_no_client_auth();
                    tls.alpn_protocols = vec![b"dot".to_vec()];
                    upstreams.push(Upstream::Dot(Box::new(Mutex::new(DotClient {
                        server_name: server_name.clone(),
                        address: *address,
                        connector: TlsConnector::from(Arc::new(tls)),
                        connection: None,
                    }))));
                }
            }
        }
        Ok(Self {
            config: Arc::new(config.clone()),
            rules: Arc::new(rules),
            upstreams: Arc::new(upstreams),
            cursor: Arc::new(AtomicUsize::new(0)),
            stats: Arc::new(DnsStats::default()),
            events,
            magic,
        })
    }

    pub fn stats(&self) -> DnsStatsSnapshot {
        DnsStatsSnapshot {
            queries: self.stats.queries.load(Ordering::Relaxed),
            forwarded: self.stats.forwarded.load(Ordering::Relaxed),
            rejected: self.stats.rejected.load(Ordering::Relaxed),
            redirected: self.stats.redirected.load(Ordering::Relaxed),
            upstream_errors: self.stats.upstream_errors.load(Ordering::Relaxed),
        }
    }

    pub fn resource_usage(&self) -> BTreeMap<String, u64> {
        let stats = self.stats();
        BTreeMap::from([
            ("queries".to_owned(), stats.queries),
            ("forwarded".to_owned(), stats.forwarded),
            ("rejected".to_owned(), stats.rejected),
            ("redirected".to_owned(), stats.redirected),
            ("upstream_errors".to_owned(), stats.upstream_errors),
        ])
    }

    pub async fn query(&self, message: Bytes, client: SocketAddr) -> Result<Bytes, anyhow::Error> {
        if message.len() > self.config.max_message_bytes {
            anyhow::bail!("DNS message exceeds configured limit");
        }
        let info = parse_query(&message)?;
        self.stats.queries.fetch_add(1, Ordering::Relaxed);
        let flow = FlowMetadata::new(
            Protocol::Dns,
            "dns",
            client,
            TargetAddress::Domain {
                host: info.domain.clone(),
                port: 53,
            },
        );
        if let Some(response) = magic_response(&message, &info, self.magic.clone()) {
            self.stats.redirected.fetch_add(1, Ordering::Relaxed);
            self.emit(&flow, "dns_redirect", "mitm.it");
            return Ok(response);
        }
        if let Some(rule) = self
            .rules
            .iter()
            .find(|rule| domain_matches(&rule.domains, &info.domain))
        {
            match rule.action {
                DnsAction::Reject => {
                    self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                    self.emit(&flow, "dns_reject", &rule.id);
                    return refused(&message, &info);
                }
                DnsAction::Redirect => {
                    self.stats.redirected.fetch_add(1, Ordering::Relaxed);
                    self.emit(&flow, "dns_redirect", &rule.id);
                    return redirect(&message, &info, rule.redirect_to);
                }
                DnsAction::Forward => {}
            }
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % self.upstreams.len();
        let mut last_error = None;
        for offset in 0..self.upstreams.len() {
            let upstream = &self.upstreams[(start + offset) % self.upstreams.len()];
            let result = match upstream {
                Upstream::Doh { client, url } => self.doh(client, url, &message).await,
                Upstream::Dot(client) => self.dot(client, &message).await,
            };
            match result {
                Ok(response) => {
                    validate_response(&response, info.id)?;
                    self.stats.forwarded.fetch_add(1, Ordering::Relaxed);
                    self.emit(&flow, "dns_forward", "upstream");
                    return Ok(response);
                }
                Err(error) => {
                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no DNS upstream configured")))
    }

    async fn doh(
        &self,
        client: &reqwest::Client,
        url: &url::Url,
        message: &[u8],
    ) -> Result<Bytes, anyhow::Error> {
        let mut response = client
            .post(url.clone())
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(message.to_vec())
            .send()
            .await?;
        if !response.status().is_success() {
            anyhow::bail!("DoH upstream returned {}", response.status());
        }
        if response
            .content_length()
            .is_some_and(|length| length as usize > self.config.max_message_bytes)
        {
            anyhow::bail!("DoH response too large");
        }
        let mut output = BytesMut::new();
        while let Some(chunk) = response.chunk().await? {
            if output.len() + chunk.len() > self.config.max_message_bytes {
                anyhow::bail!("DoH response too large");
            }
            output.extend_from_slice(&chunk);
        }
        Ok(output.freeze())
    }

    async fn dot(&self, client: &Mutex<DotClient>, message: &[u8]) -> Result<Bytes, anyhow::Error> {
        let mut client = client.lock().await;
        for attempt in 0..2 {
            if client.connection.is_none() {
                client.connect().await?;
            }
            let connection = client
                .connection
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("DoT connection missing"))?;
            match timeout(
                Duration::from_secs(2),
                write_tcp_message(connection, message),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    client.connection = None;
                    if attempt == 1 {
                        return Err(error.into());
                    } else {
                        continue;
                    }
                }
                Err(_) => {
                    client.connection = None;
                    if attempt == 1 {
                        anyhow::bail!("DoT write timed out");
                    } else {
                        continue;
                    }
                }
            }
            match timeout(
                Duration::from_secs(2),
                read_tcp_message(connection, self.config.max_message_bytes),
            )
            .await
            {
                Ok(Ok(response)) => return Ok(response),
                Ok(Err(error)) => {
                    client.connection = None;
                    if attempt == 1 {
                        return Err(error.into());
                    }
                }
                Err(_) => {
                    client.connection = None;
                    if attempt == 1 {
                        anyhow::bail!("DoT read timed out");
                    }
                }
            }
        }
        anyhow::bail!("DoT query failed")
    }

    pub fn max_message_bytes(&self) -> usize {
        self.config.max_message_bytes
    }

    fn emit(&self, flow: &FlowMetadata, action: &str, rule: &str) {
        self.events.emit(FlowEvent::decision(flow, action, rule));
    }
}

impl DotClient {
    async fn connect(&mut self) -> Result<(), anyhow::Error> {
        let tcp = TcpStream::connect(self.address).await?;
        tcp.set_nodelay(true)?;
        let name = ServerName::try_from(self.server_name.clone())?;
        self.connection = Some(self.connector.connect(name, tcp).await?);
        Ok(())
    }
}

pub struct DnsServer {
    tasks: JoinSet<()>,
    failed: Arc<AtomicBool>,
    forwarder: DnsForwarder,
}

impl DnsServer {
    pub async fn start(
        config: &DnsConfig,
        firewall: &FirewallConfig,
        events: Arc<usque_gateway_firewall::EventLog>,
        identity: Arc<usque_gateway_identity::IdentityStore>,
        magic: Option<MagicMitmDns>,
        cancellation: CancellationToken,
    ) -> Result<(Self, DnsForwarder), anyhow::Error> {
        let config = materialize_dns(config, &identity)?;
        let forwarder = DnsForwarder::new(&config, firewall, events, magic)?;
        let mut tasks = JoinSet::new();
        let failed = Arc::new(AtomicBool::new(false));
        for address in &config.udp_listen {
            let socket = UdpSocket::bind(address).await?;
            let forwarder = forwarder.clone();
            let cancellation = cancellation.clone();
            let health_cancellation = cancellation.clone();
            let task_failed = Arc::clone(&failed);
            tasks.spawn(async move {
                let result = serve_udp(socket, forwarder, cancellation).await;
                listener_stopped(result, "DNS UDP", health_cancellation, task_failed);
            });
        }
        for address in &config.tcp_listen {
            let listener = TcpListener::bind(address).await?;
            let forwarder = forwarder.clone();
            let cancellation = cancellation.clone();
            let health_cancellation = cancellation.clone();
            let task_failed = Arc::clone(&failed);
            tasks.spawn(async move {
                let result = serve_tcp(listener, forwarder, None, cancellation).await;
                listener_stopped(result, "DNS TCP", health_cancellation, task_failed);
            });
        }
        if let Some(dot) = &config.dot_listen {
            let listener = TcpListener::bind(dot.address).await?;
            let certificates = rustls_pemfile::certs(&mut std::io::BufReader::new(
                std::fs::File::open(&dot.certificate_path)?,
            ))
            .collect::<Result<Vec<_>, _>>()?;
            let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(
                std::fs::File::open(&dot.private_key_path)?,
            ))?
            .ok_or_else(|| anyhow::anyhow!("DoT private key missing"))?;
            let tls = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certificates, key)?;
            let forwarder = forwarder.clone();
            let cancellation = cancellation.clone();
            let health_cancellation = cancellation.clone();
            let task_failed = Arc::clone(&failed);
            tasks.spawn(async move {
                let result = serve_tcp(
                    listener,
                    forwarder,
                    Some(TlsAcceptor::from(Arc::new(tls))),
                    cancellation,
                )
                .await;
                listener_stopped(result, "DoT", health_cancellation, task_failed);
            });
        }
        if let Some(doh) = &config.doh_listen {
            let forwarder = forwarder.clone();
            let cancellation = cancellation.clone();
            let health_cancellation = cancellation.clone();
            let task_failed = Arc::clone(&failed);
            let config = doh.clone();
            tasks.spawn(async move {
                let result = crate::doh::serve(config, forwarder, cancellation).await;
                listener_stopped(result, "DoH", health_cancellation, task_failed);
            });
        }
        Ok((
            Self {
                tasks,
                failed,
                forwarder: forwarder.clone(),
            },
            forwarder,
        ))
    }

    pub fn resource_usage(&self) -> BTreeMap<String, u64> {
        self.forwarder.resource_usage()
    }

    pub fn health(&self) -> Result<(), String> {
        if self.failed.load(Ordering::Relaxed) {
            Err("one or more DNS listeners stopped unexpectedly".to_owned())
        } else {
            Ok(())
        }
    }

    pub async fn shutdown(&mut self) {
        while self.tasks.join_next().await.is_some() {}
    }
}

fn materialize_dns(
    config: &DnsConfig,
    identity: &usque_gateway_identity::IdentityStore,
) -> Result<DnsConfig, anyhow::Error> {
    let mut config = config.clone();
    for listener in [&mut config.dot_listen, &mut config.doh_listen]
        .into_iter()
        .flatten()
    {
        listener.certificate_path = identity.materialize(&listener.certificate_path)?;
        listener.private_key_path = identity.materialize(&listener.private_key_path)?;
    }
    Ok(config)
}

fn listener_stopped(
    result: Result<(), anyhow::Error>,
    listener: &str,
    cancellation: CancellationToken,
    failed: Arc<AtomicBool>,
) {
    if let Err(error) = result {
        tracing::error!(%error, %listener, "DNS listener stopped");
    }
    if !cancellation.is_cancelled() {
        failed.store(true, Ordering::Relaxed);
    }
}

async fn serve_udp(
    socket: UdpSocket,
    forwarder: DnsForwarder,
    cancellation: CancellationToken,
) -> Result<(), anyhow::Error> {
    let socket = Arc::new(socket);
    let mut buffer = vec![0_u8; forwarder.config.max_message_bytes];
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            result = socket.recv_from(&mut buffer) => {
                let (length, client) = result?;
                let query = Bytes::copy_from_slice(&buffer[..length]);
                let forwarder = forwarder.clone();
                let socket = Arc::clone(&socket);
                tasks.spawn(async move {
                    match forwarder.query(query, client).await {
                        Ok(response) => { let _ = socket.send_to(&response, client).await; }
                        Err(error) => tracing::debug!(%client, %error, "DNS query failed"),
                    }
                });
            }
            completed = tasks.join_next(), if !tasks.is_empty() => { let _ = completed; }
        }
    }
    tasks.abort_all();
    Ok(())
}

async fn serve_tcp(
    listener: TcpListener,
    forwarder: DnsForwarder,
    tls: Option<TlsAcceptor>,
    cancellation: CancellationToken,
) -> Result<(), anyhow::Error> {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            accepted = listener.accept() => {
                let (stream, client) = accepted?;
                stream.set_nodelay(true)?;
                let forwarder = forwarder.clone();
                let tls = tls.clone();
                clients.spawn(async move {
                    let result = if let Some(acceptor) = tls {
                        match acceptor.accept(stream).await {
                            Ok(stream) => serve_tcp_stream(stream, forwarder, client).await,
                            Err(error) => Err(error.into()),
                        }
                    } else { serve_tcp_stream(stream, forwarder, client).await };
                    if let Err(error) = result { tracing::debug!(%client, %error, "DNS TCP client closed"); }
                });
            }
            completed = clients.join_next(), if !clients.is_empty() => { let _ = completed; }
        }
    }
    clients.abort_all();
    Ok(())
}

async fn serve_tcp_stream<S>(
    mut stream: S,
    forwarder: DnsForwarder,
    client: SocketAddr,
) -> Result<(), anyhow::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let query = match read_tcp_message(&mut stream, forwarder.config.max_message_bytes).await {
            Ok(query) => query,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let response = forwarder.query(query, client).await?;
        write_tcp_message(&mut stream, &response).await?;
    }
}

async fn read_tcp_message(
    stream: &mut (impl AsyncRead + Unpin),
    limit: usize,
) -> std::io::Result<Bytes> {
    let length = stream.read_u16().await? as usize;
    if length == 0 || length > limit {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut message = vec![0_u8; length];
    stream.read_exact(&mut message).await?;
    Ok(Bytes::from(message))
}

async fn write_tcp_message(
    stream: &mut (impl AsyncWrite + Unpin),
    message: &[u8],
) -> std::io::Result<()> {
    let length = u16::try_from(message.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    stream.write_u16(length).await?;
    stream.write_all(message).await?;
    stream.flush().await
}

fn parse_query(message: &[u8]) -> Result<QueryInfo, anyhow::Error> {
    if message.len() < 17
        || u16::from_be_bytes([message[2], message[3]]) & 0x8000 != 0
        || message[2] & 0x78 != 0
        || u16::from_be_bytes([message[4], message[5]]) != 1
    {
        anyhow::bail!("unsupported DNS query");
    }
    let mut offset = 12;
    let mut domain = String::new();
    loop {
        let length = *message
            .get(offset)
            .ok_or_else(|| anyhow::anyhow!("truncated DNS name"))? as usize;
        offset += 1;
        if length == 0 {
            break;
        }
        if length > 63 || length & 0xc0 != 0 || offset + length > message.len() {
            anyhow::bail!("invalid DNS label");
        }
        if !domain.is_empty() {
            domain.push('.');
        }
        let label = std::str::from_utf8(&message[offset..offset + length])?;
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            anyhow::bail!("invalid DNS label characters");
        }
        domain.push_str(label);
        offset += length;
        if domain.len() > 253 {
            anyhow::bail!("DNS name too long");
        }
    }
    let query_type = u16::from_be_bytes(
        message
            .get(offset..offset + 2)
            .ok_or_else(|| anyhow::anyhow!("missing QTYPE"))?
            .try_into()?,
    );
    let class = u16::from_be_bytes(
        message
            .get(offset + 2..offset + 4)
            .ok_or_else(|| anyhow::anyhow!("missing QCLASS"))?
            .try_into()?,
    );
    if class != DNS_CLASS_IN {
        anyhow::bail!("only IN DNS queries are supported");
    }
    Ok(QueryInfo {
        id: u16::from_be_bytes([message[0], message[1]]),
        domain: domain.to_ascii_lowercase(),
        query_type,
        question_end: offset + 4,
    })
}

fn validate_response(message: &[u8], id: u16) -> Result<(), anyhow::Error> {
    if message.len() < 12
        || u16::from_be_bytes([message[0], message[1]]) != id
        || message[2] & 0x80 == 0
    {
        anyhow::bail!("invalid DNS upstream response");
    }
    Ok(())
}

fn magic_response(query: &[u8], info: &QueryInfo, magic: Option<MagicMitmDns>) -> Option<Bytes> {
    if info.domain != "mitm.it" {
        return None;
    }
    let magic = magic?;
    if !magic.enabled.load(Ordering::Relaxed) {
        return None;
    }
    let address = match info.query_type {
        1 => magic.gateway_v4,
        28 => magic.gateway_v6,
        _ => return None,
    };
    redirect(query, info, Some(address)).ok()
}

fn refused(query: &[u8], info: &QueryInfo) -> Result<Bytes, anyhow::Error> {
    let mut response = BytesMut::with_capacity(info.question_end);
    response.extend_from_slice(&query[..info.question_end]);
    response[2] = 0x81;
    response[3] = 0x85;
    response[6..12].fill(0);
    Ok(response.freeze())
}

fn redirect(
    query: &[u8],
    info: &QueryInfo,
    address: Option<IpAddr>,
) -> Result<Bytes, anyhow::Error> {
    let address = address.ok_or_else(|| anyhow::anyhow!("redirect DNS rule has no redirect_to"))?;
    let mut response = BytesMut::with_capacity(info.question_end + 16);
    response.extend_from_slice(&query[..info.question_end]);
    response[2] = 0x81;
    response[3] = 0x80;
    response[6..8].copy_from_slice(&1_u16.to_be_bytes());
    response[8..12].fill(0);
    match (info.query_type, address) {
        (1, IpAddr::V4(address)) => {
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.put_u16(1);
            response.put_u16(1);
            response.put_u32(60);
            response.put_u16(4);
            response.extend_from_slice(&address.octets());
        }
        (28, IpAddr::V6(address)) => {
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.put_u16(28);
            response.put_u16(1);
            response.put_u32(60);
            response.put_u16(16);
            response.extend_from_slice(&address.octets());
        }
        _ => {
            response[6..8].fill(0);
        }
    }
    Ok(response.freeze())
}

fn domain_matches(patterns: &[String], domain: &str) -> bool {
    patterns.iter().any(|pattern| {
        let pattern = pattern.strip_prefix("*.").unwrap_or(pattern);
        domain == pattern
            || domain
                .strip_suffix(pattern)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, query_type: u16) -> Bytes {
        let mut message = BytesMut::new();
        message.extend_from_slice(&[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            message.put_u8(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.put_u8(0);
        message.put_u16(query_type);
        message.put_u16(1);
        message.freeze()
    }

    #[test]
    fn parses_and_refuses_without_losing_question() {
        let query = query("www.example.com", 1);
        let info = parse_query(&query).expect("query");
        assert_eq!(info.domain, "www.example.com");
        let response = refused(&query, &info).expect("refused");
        assert_eq!(&response[..2], &query[..2]);
        assert_eq!(
            &response[4..info.question_end],
            &query[4..info.question_end]
        );
        assert_eq!(response[3] & 0x0f, 5);
    }

    #[test]
    fn magic_mitm_it_synthesizes_only_enabled_a_and_aaaa() {
        let magic = Some(MagicMitmDns {
            gateway_v4: "198.18.0.1".parse().expect("IPv4"),
            gateway_v6: "fd00::1".parse().expect("IPv6"),
            enabled: Arc::new(AtomicBool::new(true)),
        });
        let ipv4 = query("mitm.it", 1);
        let info = parse_query(&ipv4).expect("A query");
        let response = magic_response(&ipv4, &info, magic.clone()).expect("magic A");
        assert_eq!(&response[..2], &[0x12, 0x34]);
        assert!(response.ends_with(&[198, 18, 0, 1]));

        let ipv6 = query("mitm.it", 28);
        let info = parse_query(&ipv6).expect("AAAA query");
        let response = magic_response(&ipv6, &info, magic.clone()).expect("magic AAAA");
        assert!(response.ends_with(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));

        let other = query("mitm.it.example.com", 1);
        let info = parse_query(&other).expect("other query");
        assert!(magic_response(&other, &info, magic.clone()).is_none());
        let mx = query("mitm.it", 15);
        let info = parse_query(&mx).expect("MX query");
        assert!(magic_response(&mx, &info, magic.clone()).is_none());
        assert!(magic_response(&ipv4, &parse_query(&ipv4).expect("A query"), None).is_none());
        let enabled = magic.as_ref().expect("magic").enabled.clone();
        enabled.store(false, Ordering::Relaxed);
        assert!(magic_response(&ipv4, &parse_query(&ipv4).expect("A query"), magic).is_none());
    }

    #[tokio::test]
    async fn magic_query_precedes_reject_rules_and_upstreams() {
        let firewall = FirewallConfig {
            kill_switch: false,
            default_action: usque_gateway_core::config::RouteAction::Direct,
            default_acl_action: usque_gateway_core::config::AclAction::Allow,
            mesh_ingress_default_action: usque_gateway_core::config::AclAction::Reject,
            objects: usque_gateway_core::config::NetworkObjects {
                ip_groups: Vec::new(),
                domain_groups: vec![usque_gateway_core::config::DomainGroup {
                    name: "magic".to_owned(),
                    domains: vec!["mitm.it".to_owned()],
                }],
                port_groups: Vec::new(),
                region_groups: Vec::new(),
            },
            rules: Vec::new(),
            log_capacity: 16,
        };
        let config = DnsConfig {
            enabled: true,
            udp_listen: Vec::new(),
            tcp_listen: Vec::new(),
            dot_listen: None,
            doh_listen: None,
            upstreams: Vec::new(),
            timeout_seconds: 1,
            max_message_bytes: 4096,
            default_action: DnsAction::Forward,
            rules: vec![DnsRule {
                id: "reject-magic".to_owned(),
                domain_group: "magic".to_owned(),
                action: DnsAction::Reject,
                redirect_to: None,
            }],
        };
        let forwarder = DnsForwarder::new(
            &config,
            &firewall,
            usque_gateway_firewall::EventLog::new(16),
            Some(MagicMitmDns {
                gateway_v4: "198.18.0.1".parse().expect("IPv4"),
                gateway_v6: "fd00::1".parse().expect("IPv6"),
                enabled: Arc::new(AtomicBool::new(true)),
            }),
        )
        .expect("forwarder");
        let response = forwarder
            .query(
                query("mitm.it", 1),
                "192.168.50.10:5353".parse().expect("client"),
            )
            .await
            .expect("magic response before reject");
        assert!(response.ends_with(&[198, 18, 0, 1]));
        let stats = forwarder.stats();
        assert_eq!(stats.forwarded, 0);
        assert_eq!(stats.rejected, 0);
        assert_eq!(stats.redirected, 1);
    }

    #[test]
    fn redirect_synthesizes_matching_family_only() {
        let query = query("example.com", 1);
        let info = parse_query(&query).expect("query");
        let response =
            redirect(&query, &info, Some("192.0.2.10".parse().expect("IP"))).expect("redirect");
        assert_eq!(&response[response.len() - 4..], &[192, 0, 2, 10]);
    }
}
