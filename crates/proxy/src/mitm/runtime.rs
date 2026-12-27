use std::{
    collections::{HashMap, VecDeque},
    fs, io,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex, OnceLock, RwLock as StdRwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use anyhow::{Context as _, anyhow, bail};
use bytes::Bytes;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex, OnceCell, Semaphore, broadcast, oneshot},
    task::JoinHandle,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{
    FlowMetadata,
    config::{
        InterceptTimeoutAction, MitigationConfig, MitmCaptureConfig, MitmInterceptConfig,
        MitmMatchCriteria, MitmModificationRule, MitmProfile, MitmProtocol, MitmResourceConfig,
        MitmRetentionConfig, MitmScheme, NetworkObjects, SavedResponseMatcher, TrafficDirection,
        TransparentMitmSelector,
    },
};
use usque_gateway_identity::{
    IdentityStore, MITM_CA_ALGORITHM, MitmDirection, MitmFlowRecord, MitmHeader, MitmSavedResponse,
};
use zeroize::Zeroizing;

use super::{FlowRecorder, capture::now};
use crate::{BoxStream, mitm_ca::MitmCa};

#[derive(Debug, Default)]
pub(crate) struct MitmResourceCounters {
    pub(crate) active_flows: AtomicU64,
    pub(crate) active_intercepts: AtomicU64,
    pub(crate) capture_queued: AtomicU64,
    pub(crate) capture_queued_bytes: AtomicU64,
    pub(crate) capture_dropped: AtomicU64,
    pub(crate) storage_errors: AtomicU64,
    pub(crate) certificates_generated: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitmProfileState {
    Disabled,
    Stopped,
    Running,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitmProfileStatus {
    pub profile_id: String,
    pub service_id: String,
    pub state: MitmProfileState,
    pub restart_count: u64,
    pub last_error: Option<String>,
    pub active_flows: u64,
    pub active_intercepts: u64,
    pub capture_queued: u64,
    pub capture_queued_bytes: u64,
    pub capture_dropped: u64,
    pub storage_errors: u64,
    pub certificates_generated: u64,
    pub cached_certificates: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingIntercept {
    pub token: String,
    pub flow_id: String,
    pub sequence: u64,
    pub direction: MitmDirection,
    pub method: Option<String>,
    pub url: Option<String>,
    pub status: Option<u16>,
    pub headers: Vec<MitmHeader>,
    pub body: Vec<u8>,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct InterceptEdit {
    pub method: Option<String>,
    pub url: Option<String>,
    pub status: Option<u16>,
    pub headers: Option<Vec<MitmHeader>>,
    pub body: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InterceptAction {
    Continue,
    Drop,
    Edit { edit: InterceptEdit },
    SavedResponse { saved_response_id: String },
}

struct PendingEntry {
    pending: PendingIntercept,
    resume: Option<oneshot::Sender<InterceptAction>>,
    bytes: usize,
}

#[derive(Default)]
struct InterceptCoordinator {
    entries: StdMutex<HashMap<String, PendingEntry>>,
    bytes: AtomicU64,
}

impl InterceptCoordinator {
    fn list(&self) -> Vec<PendingIntercept> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values()
            .map(|entry| entry.pending.clone())
            .collect::<Vec<_>>();
        entries.sort_by(|left, right| left.expires_at.cmp(&right.expires_at));
        entries
    }

    fn resume(&self, token: &str, action: InterceptAction) -> anyhow::Result<()> {
        let mut entry = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(token)
            .ok_or_else(|| anyhow!("intercept token is unknown or already consumed"))?;
        self.bytes.fetch_sub(entry.bytes as u64, Ordering::Relaxed);
        entry
            .resume
            .take()
            .ok_or_else(|| anyhow!("intercept has already been resumed"))?
            .send(action)
            .map_err(|_| anyhow!("intercepted flow is no longer active"))
    }

    fn cancel_all(&self) {
        let entries = std::mem::take(
            &mut *self
                .entries
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        );
        self.bytes.store(0, Ordering::Relaxed);
        for (_, mut entry) in entries {
            if let Some(resume) = entry.resume.take() {
                let _ = resume.send(InterceptAction::Drop);
            }
        }
    }

    fn insert(
        &self,
        resources: &MitmResourceConfig,
        counters: &MitmResourceCounters,
        pending: PendingIntercept,
    ) -> Option<(String, oneshot::Receiver<InterceptAction>)> {
        let body_bytes = pending.body.len()
            + pending
                .headers
                .iter()
                .map(|header| header.name.len() + header.value.len())
                .sum::<usize>();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if entries.len() >= resources.max_pending_intercepts
            || self.bytes.load(Ordering::Relaxed) + body_bytes as u64
                > resources.max_pending_intercept_bytes as u64
        {
            return None;
        }
        let token = pending.token.clone();
        let (sender, receiver) = oneshot::channel();
        self.bytes.fetch_add(body_bytes as u64, Ordering::Relaxed);
        counters.active_intercepts.fetch_add(1, Ordering::Relaxed);
        entries.insert(
            token.clone(),
            PendingEntry {
                pending,
                resume: Some(sender),
                bytes: body_bytes,
            },
        );
        Some((token, receiver))
    }

    async fn wait(
        &self,
        config: &MitmInterceptConfig,
        resources: &MitmResourceConfig,
        counters: &MitmResourceCounters,
        pending: PendingIntercept,
    ) -> InterceptAction {
        let Some((token, receiver)) = self.insert(resources, counters, pending) else {
            return InterceptAction::Drop;
        };
        let guard = InterceptGuard {
            coordinator: self,
            counters,
            token,
        };
        let timeout = Duration::from_secs(config.timeout_seconds.unwrap_or(60).max(1));
        let action = match tokio::time::timeout(timeout, receiver).await {
            Ok(Ok(action)) => action,
            _ => match config.timeout_action {
                InterceptTimeoutAction::Continue => InterceptAction::Continue,
                InterceptTimeoutAction::Drop => InterceptAction::Drop,
            },
        };
        drop(guard);
        action
    }
}

struct InterceptGuard<'a> {
    coordinator: &'a InterceptCoordinator,
    counters: &'a MitmResourceCounters,
    token: String,
}

impl Drop for InterceptGuard<'_> {
    fn drop(&mut self) {
        let mut entries = self
            .coordinator
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = entries.remove(&self.token) {
            self.coordinator
                .bytes
                .fetch_sub(entry.bytes as u64, Ordering::Relaxed);
        }
        self.counters
            .active_intercepts
            .fetch_sub(1, Ordering::Relaxed);
    }
}

struct CachedLeaf {
    config: Arc<rustls::ServerConfig>,
}

struct CertificateCell {
    created: Instant,
    value: Arc<OnceCell<Arc<CachedLeaf>>>,
}

#[derive(Default)]
struct CertificateCache {
    entries: HashMap<String, CertificateCell>,
    order: VecDeque<String>,
}

struct ProfileInner {
    profile: Arc<MitmProfile>,
    objects: Arc<NetworkObjects>,
    capture_config: MitmCaptureConfig,
    retention: MitmRetentionConfig,
    resources: MitmResourceConfig,
    timeouts: super::runtime::Timeouts,
    identity: Arc<IdentityStore>,
    ca: Arc<MitmCa>,
    ca_generation: u64,
    trust_enabled: bool,
    upstream_tls: Arc<ClientConfig>,
    certificates: Mutex<CertificateCache>,
    certificate_limit: Arc<Semaphore>,
    flows: Arc<Semaphore>,
    sessions: StdMutex<HashMap<uuid::Uuid, Arc<FlowSession>>>,
    streams: Arc<Semaphore>,
    capture: super::capture::CaptureQueue,
    counters: Arc<MitmResourceCounters>,
    intercepts: InterceptCoordinator,
    cancellation: CancellationToken,
    writer: StdMutex<Option<JoinHandle<()>>>,
    running: AtomicBool,
}

impl Drop for ProfileInner {
    fn drop(&mut self) {
        self.cancellation.cancel();
        if let Ok(writer) = self.writer.lock()
            && let Some(writer) = writer.as_ref()
        {
            writer.abort();
        }
    }
}

struct FlowSession {
    _permit: tokio::sync::OwnedSemaphorePermit,
    recorder: Arc<FlowRecorder>,
}

pub(crate) struct FlowLease {
    handle: MitmProfileHandle,
    id: uuid::Uuid,
    session: Arc<FlowSession>,
}

impl Drop for FlowLease {
    fn drop(&mut self) {
        let mut sessions = self
            .handle
            .inner
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let final_lease = Arc::strong_count(&self.session) == 2;
        if final_lease
            && sessions
                .get(&self.id)
                .is_some_and(|session| Arc::ptr_eq(session, &self.session))
        {
            sessions.remove(&self.id);
            self.handle
                .inner
                .counters
                .active_flows
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[derive(Clone)]
pub struct MitmProfileHandle {
    inner: Arc<ProfileInner>,
}

impl std::fmt::Debug for MitmProfileHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MitmProfileHandle")
            .field("profile_id", &self.inner.profile.id)
            .field("ca_generation", &self.inner.ca_generation)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Timeouts {
    pub(crate) handshake: Duration,
    pub(crate) body: Duration,
    pub(crate) intercept: Duration,
}

impl MitmProfileHandle {
    pub fn new(
        profile: MitmProfile,
        settings: &MitigationConfig,
        objects: &NetworkObjects,
        identity: Arc<IdentityStore>,
    ) -> anyhow::Result<Self> {
        if !profile.enabled {
            bail!("disabled MITM profiles cannot be started");
        }
        let (ca, ca_generation) = load_ca(settings, &identity)?;
        let upstream_tls = Arc::new(upstream_tls(settings, &identity)?);
        let capture_config = profile
            .capture
            .clone()
            .unwrap_or_else(|| settings.capture.clone());
        let retention = profile
            .retention
            .clone()
            .unwrap_or_else(|| settings.retention.clone());
        let resources = profile
            .resources
            .clone()
            .unwrap_or_else(|| settings.resources.clone());
        let counters = Arc::new(MitmResourceCounters::default());
        let cancellation = CancellationToken::new();
        let (capture, writer) = super::capture::CaptureQueue::new(
            capture_config.clone(),
            super::capture::CaptureRetention::new(&settings.retention, &retention, &capture_config),
            Arc::clone(&identity),
            resources.event_queue_capacity,
            resources.capture_queue_capacity,
            Arc::clone(&counters),
            cancellation.clone(),
        );
        let timeouts = Timeouts {
            handshake: Duration::from_secs(settings.timeouts.handshake_timeout_seconds),
            body: Duration::from_secs(settings.timeouts.body_timeout_seconds),
            intercept: Duration::from_secs(settings.timeouts.intercept_timeout_seconds),
        };
        Ok(Self {
            inner: Arc::new(ProfileInner {
                profile: Arc::new(profile),
                objects: Arc::new(objects.clone()),
                capture_config,
                retention,
                flows: Arc::new(Semaphore::new(resources.max_concurrent_flows)),
                sessions: StdMutex::new(HashMap::new()),
                streams: Arc::new(Semaphore::new(resources.max_concurrent_streams)),
                certificate_limit: Arc::new(Semaphore::new(
                    resources.certificate_generation_concurrency,
                )),
                resources,
                timeouts,
                identity,
                ca: Arc::new(ca),
                ca_generation,
                trust_enabled: settings.trust_service_enabled,
                upstream_tls,
                certificates: Mutex::new(CertificateCache::default()),
                capture,
                counters,
                intercepts: InterceptCoordinator::default(),
                cancellation,
                writer: StdMutex::new(Some(writer)),
                running: AtomicBool::new(true),
            }),
        })
    }

    pub fn profile_id(&self) -> &str {
        &self.inner.profile.id
    }

    pub fn service_id(&self) -> String {
        format!("mitm-profile:{}", self.inner.profile.id)
    }

    pub fn ca_generation(&self) -> u64 {
        self.inner.ca_generation
    }

    pub fn ca_fingerprint_sha256(&self) -> String {
        self.inner.ca.fingerprint_hex()
    }

    pub fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::Relaxed) && !self.inner.cancellation.is_cancelled()
    }

    pub fn active_flows(&self) -> u64 {
        self.inner.counters.active_flows.load(Ordering::Relaxed)
    }

    pub fn status(&self) -> MitmProfileStatus {
        MitmProfileStatus {
            profile_id: self.inner.profile.id.clone(),
            service_id: self.service_id(),
            state: if self.is_running() {
                MitmProfileState::Running
            } else {
                MitmProfileState::Stopped
            },
            restart_count: 0,
            last_error: None,
            active_flows: self.inner.counters.active_flows.load(Ordering::Relaxed),
            active_intercepts: self
                .inner
                .counters
                .active_intercepts
                .load(Ordering::Relaxed),
            capture_queued: self.inner.counters.capture_queued.load(Ordering::Relaxed),
            capture_queued_bytes: self
                .inner
                .counters
                .capture_queued_bytes
                .load(Ordering::Relaxed),
            capture_dropped: self.inner.counters.capture_dropped.load(Ordering::Relaxed),
            storage_errors: self.inner.counters.storage_errors.load(Ordering::Relaxed),
            certificates_generated: self
                .inner
                .counters
                .certificates_generated
                .load(Ordering::Relaxed),
            cached_certificates: self
                .inner
                .certificates
                .try_lock()
                .map(|cache| cache.entries.len())
                .unwrap_or(0),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<MitmFlowRecord> {
        self.inner.capture.subscribe()
    }

    pub fn pending_intercepts(&self) -> Vec<PendingIntercept> {
        self.inner.intercepts.list()
    }

    pub fn resume_intercept(&self, token: &str, action: InterceptAction) -> anyhow::Result<()> {
        self.inner.intercepts.resume(token, action)
    }

    pub fn shutdown(&self) {
        if self.inner.running.swap(false, Ordering::SeqCst) {
            self.inner.cancellation.cancel();
            self.inner.intercepts.cancel_all();
        }
    }

    pub fn should_intercept(&self, flow: &FlowMetadata) -> bool {
        self.matches_flow(flow, None)
    }

    pub fn should_intercept_http(
        &self,
        flow: &FlowMetadata,
        protocol: MitmProtocol,
        method: &str,
        path: &str,
    ) -> bool {
        self.matches_http(flow, protocol, method, path)
    }

    pub fn trust_response(
        &self,
        path: &str,
        head: bool,
    ) -> anyhow::Result<Option<super::TrustResponse>> {
        if !self.inner.trust_enabled || !self.is_running() {
            return Ok(None);
        }
        super::trust::trust_response(&self.inner.ca, path, head)
    }

    pub async fn serve_connect(
        &self,
        client: BoxStream,
        flow: FlowMetadata,
        prefix: Vec<u8>,
        router: crate::GatewayRouter,
    ) -> anyhow::Result<()> {
        super::engine::serve_connect(self.clone(), client, flow, prefix, router).await
    }

    pub async fn serve_plain_http(
        &self,
        client: BoxStream,
        flow: FlowMetadata,
        prefix: Vec<u8>,
        router: crate::GatewayRouter,
    ) -> anyhow::Result<()> {
        super::http1::serve(
            self.clone(),
            client,
            flow,
            prefix,
            MitmScheme::Http,
            router,
            None,
        )
        .await
    }

    pub async fn serve_raw(
        &self,
        client: BoxStream,
        upstream: BoxStream,
        flow: FlowMetadata,
        prefix: Vec<u8>,
        router: crate::GatewayRouter,
    ) -> anyhow::Result<()> {
        router
            .authorize(&flow)
            .await
            .map_err(|error| anyhow!(error))?;
        super::engine::serve_raw_authorized(self.clone(), client, upstream, flow, prefix, "tcp")
            .await
    }

    pub(crate) fn matches_flow(&self, flow: &FlowMetadata, protocol: Option<MitmProtocol>) -> bool {
        criteria_matches(
            &self.inner.profile.filters.include,
            flow,
            protocol,
            None,
            None,
            &self.inner.objects,
            true,
        ) && !criteria_matches(
            &self.inner.profile.filters.exclude,
            flow,
            protocol,
            None,
            None,
            &self.inner.objects,
            false,
        )
    }

    pub(crate) fn matches_http(
        &self,
        flow: &FlowMetadata,
        protocol: MitmProtocol,
        method: &str,
        path: &str,
    ) -> bool {
        criteria_matches(
            &self.inner.profile.filters.include,
            flow,
            Some(protocol),
            Some(method),
            Some(path),
            &self.inner.objects,
            true,
        ) && !criteria_matches(
            &self.inner.profile.filters.exclude,
            flow,
            Some(protocol),
            Some(method),
            Some(path),
            &self.inner.objects,
            false,
        )
    }

    pub(crate) fn rules(&self, direction: TrafficDirection) -> Vec<MitmModificationRule> {
        self.inner
            .profile
            .modifications
            .iter()
            .filter(|rule| {
                rule.enabled
                    && matches!(
                        (&rule.direction, direction),
                        (TrafficDirection::Both, _)
                            | (TrafficDirection::Request, TrafficDirection::Request)
                            | (TrafficDirection::Response, TrafficDirection::Response)
                    )
            })
            .cloned()
            .collect()
    }

    pub(crate) fn cancellation(&self) -> CancellationToken {
        self.inner.cancellation.clone()
    }

    pub(crate) fn max_concurrent_streams(&self) -> usize {
        self.inner.resources.max_concurrent_streams
    }

    pub fn capture_config(&self) -> &MitmCaptureConfig {
        &self.inner.capture_config
    }

    pub fn retention_policy(&self) -> usque_gateway_identity::MitmRetentionPolicy {
        super::capture::retention_policy(&self.inner.retention)
    }

    pub(crate) fn timeouts(&self) -> Timeouts {
        self.inner.timeouts
    }

    pub(crate) async fn acquire_stream(&self) -> anyhow::Result<tokio::sync::OwnedSemaphorePermit> {
        if !self.is_running() {
            bail!("MITM profile service is stopped");
        }
        Arc::clone(&self.inner.streams)
            .try_acquire_owned()
            .map_err(|_| anyhow!("MITM profile stream limit reached"))
    }

    pub(crate) fn start_flow(
        &self,
        flow: &FlowMetadata,
        protocol: &str,
    ) -> anyhow::Result<(FlowLease, Arc<FlowRecorder>)> {
        if !self.is_running() {
            bail!("MITM profile service is stopped");
        }
        let mut sessions = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(session) = sessions.get(&flow.id).cloned() {
            let recorder = Arc::clone(&session.recorder);
            let lease = FlowLease {
                handle: self.clone(),
                id: flow.id,
                session,
            };
            return Ok((lease, recorder));
        }
        let permit = Arc::clone(&self.inner.flows)
            .try_acquire_owned()
            .map_err(|_| anyhow!("MITM profile flow limit reached"))?;
        let mut record = MitmFlowRecord::new(flow.id.to_string(), self.profile_id(), now());
        record.service_id = self.service_id();
        record.listener_id = Some(flow.ingress.clone());
        record.source = Some(flow.client);
        record.original_destination = flow
            .target
            .ip()
            .map(|ip| SocketAddr::new(ip, flow.target.port()));
        record.destination_host = Some(flow.target.host());
        record.source_mac = flow.source_mac.clone();
        record.destination_mac = flow.destination_mac.clone();
        record.application = flow.application.clone();
        record.sni = flow.tls_sni.clone();
        record.host = flow
            .tls_sni
            .clone()
            .or_else(|| flow.target.domain().map(str::to_owned));
        record.protocol = protocol.to_owned();
        let recorder = FlowRecorder::new(self.inner.capture.clone(), record);
        let session = Arc::new(FlowSession {
            _permit: permit,
            recorder: Arc::clone(&recorder),
        });
        sessions.insert(flow.id, Arc::clone(&session));
        self.inner
            .counters
            .active_flows
            .fetch_add(1, Ordering::Relaxed);
        let lease = FlowLease {
            handle: self.clone(),
            id: flow.id,
            session,
        };
        Ok((lease, recorder))
    }

    pub(crate) fn finish_flow(&self) {}

    async fn certificate_for(&self, host: &str) -> anyhow::Result<Arc<rustls::ServerConfig>> {
        let host = super::tls::canonical_host(host)?;
        let ttl = Duration::from_secs(self.inner.resources.certificate_cache_ttl_seconds);
        let cell = {
            let mut cache = self.inner.certificates.lock().await;
            if let Some(existing) = cache.entries.get(&host) {
                if existing.created.elapsed() < ttl {
                    Arc::clone(&existing.value)
                } else {
                    cache.entries.remove(&host);
                    cache.order.retain(|entry| entry != &host);
                    self.new_certificate_cell(&mut cache, host.clone())
                }
            } else {
                self.new_certificate_cell(&mut cache, host.clone())
            }
        };
        let result = cell
            .get_or_try_init(|| async {
                let _permit = Arc::clone(&self.inner.certificate_limit)
                    .acquire_owned()
                    .await
                    .map_err(|_| anyhow!("certificate generator stopped"))?;
                let ca = Arc::clone(&self.inner.ca);
                let issue_host = host.clone();
                let leaf = tokio::task::spawn_blocking(move || ca.issue_leaf(&issue_host))
                    .await
                    .context("leaf generation task failed")??;
                let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(leaf.private_key_pkcs8().to_vec()),
                );
                let mut config = rustls::ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![CertificateDer::from(leaf.certificate_der().to_vec())],
                        key,
                    )?;
                config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                self.inner
                    .counters
                    .certificates_generated
                    .fetch_add(1, Ordering::Relaxed);
                Ok::<_, anyhow::Error>(Arc::new(CachedLeaf {
                    config: Arc::new(config),
                }))
            })
            .await?;
        Ok(Arc::clone(&result.config))
    }

    fn new_certificate_cell(
        &self,
        cache: &mut CertificateCache,
        host: String,
    ) -> Arc<OnceCell<Arc<CachedLeaf>>> {
        while cache.entries.len() >= self.inner.resources.certificate_cache_capacity {
            let Some(oldest) = cache.order.pop_front() else {
                break;
            };
            cache.entries.remove(&oldest);
        }
        let cell = Arc::new(OnceCell::new());
        cache.entries.insert(
            host.clone(),
            CertificateCell {
                created: Instant::now(),
                value: Arc::clone(&cell),
            },
        );
        cache.order.push_back(host);
        cell
    }

    pub(crate) async fn tls_acceptor(
        &self,
        host: &str,
    ) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
        let config = self.certificate_for(host).await?;
        Ok(tokio_rustls::TlsAcceptor::from(config))
    }

    pub(crate) async fn connect_tls(
        &self,
        stream: BoxStream,
        host: &str,
    ) -> anyhow::Result<tokio_rustls::client::TlsStream<BoxStream>> {
        self.connect_tls_with_alpn(stream, host, self.inner.upstream_tls.alpn_protocols.clone())
            .await
    }

    pub(crate) async fn connect_tls_with_alpn(
        &self,
        stream: BoxStream,
        host: &str,
        alpn: Vec<Vec<u8>>,
    ) -> anyhow::Result<tokio_rustls::client::TlsStream<BoxStream>> {
        let name = ServerName::try_from(super::tls::canonical_host(host)?)
            .map_err(|_| anyhow!("invalid upstream TLS hostname"))?;
        let mut config = (*self.inner.upstream_tls).clone();
        config.alpn_protocols = alpn;
        tokio::time::timeout(
            self.inner.timeouts.handshake,
            TlsConnector::from(Arc::new(config)).connect(name, stream),
        )
        .await
        .map_err(|_| anyhow!("upstream TLS handshake timed out"))?
        .context("upstream TLS certificate or handshake verification failed")
    }

    pub(crate) async fn intercept(
        &self,
        config: &MitmInterceptConfig,
        pending: PendingIntercept,
    ) -> InterceptAction {
        let mut config = config.clone();
        if config.timeout_seconds.is_none() {
            config.timeout_seconds = Some(self.inner.timeouts.intercept.as_secs());
        }
        self.inner
            .intercepts
            .wait(
                &config,
                &self.inner.resources,
                &self.inner.counters,
                pending,
            )
            .await
    }

    pub(crate) fn interactive(&self) -> Option<&MitmInterceptConfig> {
        self.inner
            .profile
            .interactive
            .as_ref()
            .filter(|config| config.enabled)
    }

    pub(crate) async fn saved_response_requires_body(&self) -> anyhow::Result<bool> {
        if self
            .inner
            .profile
            .saved_responses
            .iter()
            .any(|rule| rule.enabled && rule.matcher.body.is_some())
        {
            return Ok(true);
        }
        let identity = Arc::clone(&self.inner.identity);
        let rules = self.inner.profile.saved_responses.clone();
        tokio::task::spawn_blocking(move || {
            for rule in rules {
                if !rule.enabled {
                    continue;
                }
                if identity
                    .mitm_saved_response(&rule.saved_response_id)?
                    .is_some_and(|response| response.matcher.request_body_sha256.is_some())
                {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
        .context("saved-response body-requirement check failed")?
    }

    pub(crate) async fn saved_response(
        &self,
        request: &HttpRequestContext,
    ) -> anyhow::Result<Option<(MitmSavedResponse, bool)>> {
        if self.inner.profile.saved_responses.is_empty() {
            return Ok(None);
        }
        let identity = Arc::clone(&self.inner.identity);
        let profile = Arc::clone(&self.inner.profile);
        let objects = Arc::clone(&self.inner.objects);
        let request = request.clone();
        tokio::task::spawn_blocking(move || {
            for rule in &profile.saved_responses {
                if !rule.enabled {
                    continue;
                }
                let Some(response) = identity.mitm_saved_response(&rule.saved_response_id)? else {
                    continue;
                };
                if response.profile_id != profile.id {
                    continue;
                }
                if saved_response_matches(&response, &rule.matcher, &request, &objects) {
                    return Ok(Some((response, rule.apply_response_modifications)));
                }
            }
            Ok(None)
        })
        .await
        .context("saved-response lookup task failed")?
    }

    pub(crate) async fn saved_response_by_id(
        &self,
        saved_response_id: &str,
    ) -> anyhow::Result<Option<MitmSavedResponse>> {
        let identity = Arc::clone(&self.inner.identity);
        let profile_id = self.profile_id().to_owned();
        let saved_response_id = saved_response_id.to_owned();
        tokio::task::spawn_blocking(move || {
            Ok(identity
                .mitm_saved_response(&saved_response_id)?
                .filter(|response| response.profile_id == profile_id))
        })
        .await
        .context("saved-response lookup task failed")?
    }

    pub fn udp_443_blocked(&self) -> bool {
        self.inner.profile.block_udp_443
    }

    pub fn datagram_flow(&self, flow: &FlowMetadata) -> anyhow::Result<MitmDatagramFlow> {
        if self.inner.profile.block_udp_443 && flow.target.port() == 443 {
            bail!("UDP/443 is blocked by the selected MITM profile");
        }
        if !self.matches_flow(flow, Some(MitmProtocol::Udp)) {
            bail!("UDP flow does not match the selected MITM profile");
        }
        let (permit, recorder) = self.start_flow(flow, "udp")?;
        Ok(MitmDatagramFlow {
            handle: self.clone(),
            _permit: permit,
            recorder,
            read_only: flow.target.port() == 443,
        })
    }

    pub fn packet_flow(&self, flow: &FlowMetadata) -> anyhow::Result<MitmPacketFlow> {
        if self.inner.profile.block_udp_443 && flow.target.port() == 443 {
            bail!("UDP/443 is blocked by the selected MITM profile");
        }
        let (permit, recorder) = self.start_flow(
            flow,
            match flow.protocol {
                usque_gateway_core::Protocol::Udp => "udp",
                _ => "tcp",
            },
        )?;
        Ok(MitmPacketFlow {
            _permit: permit,
            recorder,
            flow: flow.clone(),
        })
    }
}

pub struct MitmPacketFlow {
    _permit: FlowLease,
    recorder: Arc<FlowRecorder>,
    flow: FlowMetadata,
}

impl MitmPacketFlow {
    pub fn record(&self, direction: usque_gateway_identity::MitmPacketDirection, packet: &[u8]) {
        let destination = self
            .flow
            .target
            .ip()
            .map(|ip| SocketAddr::new(ip, self.flow.target.port()));
        let (source, destination) = match direction {
            usque_gateway_identity::MitmPacketDirection::Outbound => {
                (Some(self.flow.client), destination)
            }
            usque_gateway_identity::MitmPacketDirection::Incoming => {
                (destination, Some(self.flow.client))
            }
        };
        self.recorder.packet(
            direction,
            source,
            destination,
            Some(self.flow.ip_protocol),
            None,
            None,
            packet,
        );
    }
}

impl Drop for MitmPacketFlow {
    fn drop(&mut self) {
        self.recorder.finish(None);
    }
}

pub struct MitmDatagramFlow {
    handle: MitmProfileHandle,
    _permit: FlowLease,
    recorder: Arc<FlowRecorder>,
    read_only: bool,
}

impl MitmDatagramFlow {
    pub fn outbound(&self, payload: &[u8]) -> Option<Vec<u8>> {
        self.apply(
            MitmDirection::ClientToServer,
            TrafficDirection::Request,
            payload,
        )
    }

    pub fn inbound(&self, payload: &[u8]) -> Option<Vec<u8>> {
        self.apply(
            MitmDirection::ServerToClient,
            TrafficDirection::Response,
            payload,
        )
    }

    fn apply(
        &self,
        direction: MitmDirection,
        rule_direction: TrafficDirection,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        if !self.handle.is_running() {
            return None;
        }
        let forwarded = if self.read_only {
            payload.to_vec()
        } else {
            super::engine::try_apply_byte_rules(payload, &self.handle.rules(rule_direction), 65_535)
                .ok()?
        };
        self.recorder.datagram(direction, payload, &forwarded);
        Some(forwarded)
    }
}

impl Drop for MitmDatagramFlow {
    fn drop(&mut self) {
        self.recorder.finish(None);
    }
}

pub struct MitmProfileService {
    profile: MitmProfile,
    settings: MitigationConfig,
    objects: NetworkObjects,
    identity: Arc<IdentityStore>,
    handle: StdRwLock<Option<MitmProfileHandle>>,
    restart_count: AtomicU64,
    ca_generation: AtomicU64,
    last_error: StdMutex<Option<String>>,
}

impl MitmProfileService {
    pub fn new(
        profile: MitmProfile,
        settings: &MitigationConfig,
        objects: &NetworkObjects,
        identity: Arc<IdentityStore>,
    ) -> Self {
        Self {
            profile,
            settings: settings.clone(),
            objects: objects.clone(),
            identity,
            handle: StdRwLock::new(None),
            restart_count: AtomicU64::new(0),
            ca_generation: AtomicU64::new(0),
            last_error: StdMutex::new(None),
        }
    }

    pub fn profile_id(&self) -> &str {
        &self.profile.id
    }

    pub fn service_id(&self) -> String {
        format!("mitm-profile:{}", self.profile.id)
    }

    pub async fn start(&self) -> anyhow::Result<MitmProfileHandle> {
        if !self.profile.enabled {
            bail!("disabled MITM profiles cannot be started");
        }
        let mut current = self
            .handle
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(handle) = current.as_ref().filter(|handle| handle.is_running()) {
            return Ok(handle.clone());
        }
        let restarting = current.is_some();
        if let Some(handle) = current.take() {
            handle.shutdown();
        }
        match self.build_handle() {
            Ok(handle) => {
                if restarting {
                    self.restart_count.fetch_add(1, Ordering::Relaxed);
                }
                *self
                    .last_error
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = None;
                *current = Some(handle.clone());
                Ok(handle)
            }
            Err(error) => {
                *self
                    .last_error
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = Some(error.to_string());
                Err(error)
            }
        }
    }

    fn build_handle(&self) -> anyhow::Result<MitmProfileHandle> {
        let handle = MitmProfileHandle::new(
            self.profile.clone(),
            &self.settings,
            &self.objects,
            Arc::clone(&self.identity),
        )?;
        self.ca_generation
            .store(handle.ca_generation(), Ordering::Relaxed);
        Ok(handle)
    }

    pub async fn stop(&self) {
        let handle = self
            .handle
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        if let Some(handle) = handle {
            handle.shutdown();
        }
    }

    pub async fn restart(&self) -> anyhow::Result<MitmProfileHandle> {
        if !self.profile.enabled {
            bail!("disabled MITM profiles cannot be started");
        }
        let mut current = self
            .handle
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(handle) = current.take() {
            handle.shutdown();
        }
        self.restart_count.fetch_add(1, Ordering::Relaxed);
        match self.build_handle() {
            Ok(handle) => {
                *self
                    .last_error
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = None;
                *current = Some(handle.clone());
                Ok(handle)
            }
            Err(error) => {
                *self
                    .last_error
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = Some(error.to_string());
                Err(error)
            }
        }
    }

    pub fn current_handle(&self) -> Option<MitmProfileHandle> {
        self.handle
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .filter(|handle| handle.is_running())
            .cloned()
    }

    pub async fn handle(&self) -> Option<MitmProfileHandle> {
        self.current_handle()
    }

    pub fn matches_configuration(
        &self,
        profile: &MitmProfile,
        settings: &MitigationConfig,
        objects: &NetworkObjects,
    ) -> anyhow::Result<bool> {
        if service_configuration(&self.profile, &self.settings, &self.objects)?
            != service_configuration(profile, settings, objects)?
        {
            return Ok(false);
        }
        if !self.settings.generate_ca {
            return Ok(true);
        }
        Ok(self.identity.mitm_ca_metadata()?.is_some_and(|metadata| {
            metadata.generation == self.ca_generation.load(Ordering::Relaxed)
        }))
    }

    pub async fn status(&self) -> MitmProfileStatus {
        let handle = self.current_handle();
        let mut status = handle.map_or_else(
            || MitmProfileStatus {
                profile_id: self.profile.id.clone(),
                service_id: self.service_id(),
                state: if self.profile.enabled {
                    MitmProfileState::Stopped
                } else {
                    MitmProfileState::Disabled
                },
                restart_count: 0,
                last_error: None,
                active_flows: 0,
                active_intercepts: 0,
                capture_queued: 0,
                capture_queued_bytes: 0,
                capture_dropped: 0,
                storage_errors: 0,
                certificates_generated: 0,
                cached_certificates: 0,
            },
            |handle| handle.status(),
        );
        status.restart_count = self.restart_count.load(Ordering::Relaxed);
        status.last_error = self
            .last_error
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        status
    }
}

fn service_configuration(
    profile: &MitmProfile,
    settings: &MitigationConfig,
    objects: &NetworkObjects,
) -> anyhow::Result<Vec<u8>> {
    serde_json::to_vec(&(
        profile,
        objects,
        settings.generate_ca,
        &settings.ca_certificate_path,
        &settings.ca_private_key_path,
        &settings.upstream_ca_certificate_paths,
        &settings.capture,
        &settings.retention,
        &settings.resources,
        &settings.timeouts,
        settings.trust_service_enabled,
    ))
    .context("failed to compare MITM service configuration")
}

#[derive(Clone, Debug)]
pub(crate) struct HttpRequestContext {
    pub(crate) method: String,
    pub(crate) scheme: MitmScheme,
    pub(crate) authority: String,
    pub(crate) port: u16,
    pub(crate) path: String,
    pub(crate) query: Option<String>,
    pub(crate) body: Vec<u8>,
    pub(crate) client: SocketAddr,
    pub(crate) source_mac: Option<String>,
}

fn saved_response_matches(
    response: &MitmSavedResponse,
    matcher: &SavedResponseMatcher,
    request: &HttpRequestContext,
    objects: &NetworkObjects,
) -> bool {
    let scheme = match request.scheme {
        MitmScheme::Http => "http",
        MitmScheme::Https => "https",
    };
    let stored = &response.matcher;
    if !stored.method.eq_ignore_ascii_case(&request.method)
        || stored.scheme != scheme
        || !stored.authority.eq_ignore_ascii_case(&request.authority)
        || stored.port.unwrap_or(match request.scheme {
            MitmScheme::Http => 80,
            MitmScheme::Https => 443,
        }) != request.port
        || stored.path != request.path
        || stored.query != request.query
    {
        return false;
    }
    if matcher
        .method
        .as_ref()
        .is_some_and(|method| !method.eq_ignore_ascii_case(&request.method))
        || matcher.scheme.as_ref().is_some_and(|expected| {
            !matches!(
                (expected, request.scheme),
                (MitmScheme::Http, MitmScheme::Http) | (MitmScheme::Https, MitmScheme::Https)
            )
        })
        || matcher
            .authority
            .as_ref()
            .is_some_and(|authority| !authority.eq_ignore_ascii_case(&request.authority))
        || matcher.port.is_some_and(|port| port != request.port)
        || matcher
            .path
            .as_ref()
            .is_some_and(|path| path != &request.path)
        || matcher
            .query
            .as_ref()
            .is_some_and(|query| Some(query) != request.query.as_ref())
    {
        return false;
    }
    if let Some(body) = &matcher.body {
        let matches = match body {
            usque_gateway_core::config::SavedResponseBodyMatcher::Text { value } => {
                request.body == value.as_bytes()
            }
            usque_gateway_core::config::SavedResponseBodyMatcher::Bytes { value_hex } => {
                decode_hex(value_hex).is_ok_and(|bytes| bytes == request.body)
            }
        };
        if !matches {
            return false;
        }
    }
    if let Some(device) = &matcher.device {
        let ip_match = device.addresses.contains(&request.client.ip())
            || device
                .networks
                .iter()
                .any(|network| network.contains(&request.client.ip()))
            || device.ip_groups.iter().any(|name| {
                objects.ip_groups.iter().any(|group| {
                    group.name == *name
                        && (group.addresses.contains(&request.client.ip())
                            || group
                                .networks
                                .iter()
                                .any(|network| network.contains(&request.client.ip())))
                })
            });
        let mac_match = request.source_mac.as_ref().is_some_and(|actual| {
            device
                .macs
                .iter()
                .any(|expected| expected.to_string() == *actual)
        });
        if !(ip_match || mac_match) {
            return false;
        }
    }
    if let Some(expected) = &stored.request_body_sha256
        && hex(&Sha256::digest(&request.body)) != *expected
    {
        return false;
    }
    if let Some(expected) = &stored.client_ip {
        return expected.parse::<IpAddr>().ok() == Some(request.client.ip());
    }
    true
}

fn criteria_matches(
    criteria: &MitmMatchCriteria,
    flow: &FlowMetadata,
    protocol: Option<MitmProtocol>,
    method: Option<&str>,
    path: Option<&str>,
    objects: &NetworkObjects,
    empty_result: bool,
) -> bool {
    if criteria.protocols.is_empty()
        && criteria.hosts.is_empty()
        && criteria.ports.is_empty()
        && criteria.domain_groups.is_empty()
        && criteria.custom_domains.is_empty()
        && criteria.url_paths.is_empty()
        && criteria.methods.is_empty()
        && criteria.applications.is_empty()
    {
        return empty_result;
    }
    if !criteria.protocols.is_empty()
        && (protocol.is_some_and(|protocol| !criteria.protocols.contains(&protocol))
            || protocol.is_none() && !empty_result)
    {
        return false;
    }
    let port = flow.target.port();
    if !criteria.ports.is_empty()
        && !criteria
            .ports
            .iter()
            .any(|range| range.start <= port && port <= range.end)
    {
        return false;
    }
    if !criteria.applications.is_empty()
        && !flow.application.as_ref().is_some_and(|application| {
            criteria
                .applications
                .iter()
                .any(|expected| expected == application)
        })
    {
        return false;
    }
    if !criteria.methods.is_empty()
        && (method.is_some_and(|method| {
            !criteria
                .methods
                .iter()
                .any(|expected| expected.eq_ignore_ascii_case(method))
        }) || method.is_none() && !empty_result)
    {
        return false;
    }
    if !criteria.url_paths.is_empty()
        && (path.is_some_and(|path| !criteria.url_paths.iter().any(|expected| path == expected))
            || path.is_none() && !empty_result)
    {
        return false;
    }
    let host = flow
        .tls_sni
        .as_deref()
        .or_else(|| flow.target.domain())
        .map(canonical_name);
    if !criteria.hosts.is_empty()
        && !host.as_ref().is_some_and(|host| {
            criteria
                .hosts
                .iter()
                .any(|expected| canonical_name(expected) == *host)
        })
    {
        return false;
    }
    if !criteria.custom_domains.is_empty()
        && !host.as_ref().is_some_and(|host| {
            criteria
                .custom_domains
                .iter()
                .any(|pattern| domain_matches(pattern, host))
        })
    {
        return false;
    }
    if !criteria.domain_groups.is_empty()
        && !host.as_ref().is_some_and(|host| {
            criteria.domain_groups.iter().any(|name| {
                objects.domain_groups.iter().any(|group| {
                    group.name == *name
                        && group
                            .domains
                            .iter()
                            .any(|pattern| domain_matches(pattern, host))
                })
            })
        })
    {
        return false;
    }
    true
}

pub(crate) fn canonical_name(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn domain_matches(pattern: &str, host: &str) -> bool {
    let host = canonical_name(host);
    let pattern = canonical_name(pattern);
    let pattern = pattern
        .strip_prefix("*.")
        .or_else(|| pattern.strip_prefix('.'))
        .unwrap_or(&pattern);
    host == pattern
        || host
            .strip_suffix(pattern)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

pub(crate) fn decode_hex(value: &str) -> anyhow::Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        bail!("hex value must contain complete octets");
    }
    (0..value.len())
        .step_by(2)
        .map(|offset| {
            u8::from_str_radix(&value[offset..offset + 2], 16)
                .map_err(|_| anyhow!("invalid hexadecimal value"))
        })
        .collect()
}

pub(crate) fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn select_transparent_profile(
    profiles: &HashMap<String, MitmProfileHandle>,
    settings: &MitigationConfig,
    objects: &NetworkObjects,
    source_ip: IpAddr,
    source_mac: Option<&str>,
) -> anyhow::Result<Option<MitmProfileHandle>> {
    if !settings.transparent.enabled {
        return Ok(None);
    }
    let mut selected: Option<(&usque_gateway_core::config::TransparentMitmRule, u8)> = None;
    for rule in settings
        .transparent
        .rules
        .iter()
        .filter(|rule| rule.enabled)
    {
        let (matches, specificity) = match &rule.selector {
            TransparentMitmSelector::Mac { address } => (
                source_mac.is_some_and(|actual| actual.eq_ignore_ascii_case(&address.to_string())),
                128,
            ),
            TransparentMitmSelector::Ip { address } => (*address == source_ip, 128),
            TransparentMitmSelector::Cidr { network } => {
                (network.contains(&source_ip), network.prefix_len())
            }
            TransparentMitmSelector::IpGroup { name } => {
                let prefix = objects
                    .ip_groups
                    .iter()
                    .find(|group| group.name == *name)
                    .into_iter()
                    .flat_map(|group| {
                        group
                            .addresses
                            .iter()
                            .map(|address| ipnet::IpNet::from(*address))
                            .chain(group.networks.iter().copied())
                            .collect::<Vec<_>>()
                    })
                    .filter(|network| network.contains(&source_ip))
                    .map(|network| network.prefix_len())
                    .max();
                (prefix.is_some(), prefix.unwrap_or(0))
            }
        };
        if matches
            && selected.is_none_or(|(current, current_specificity)| {
                (rule.priority, specificity, std::cmp::Reverse(&rule.id))
                    > (
                        current.priority,
                        current_specificity,
                        std::cmp::Reverse(&current.id),
                    )
            })
        {
            selected = Some((rule, specificity));
        }
    }
    let profile_id = selected
        .map(|(rule, _)| rule.profile.as_str())
        .or(settings.transparent.default_profile.as_deref());
    let Some(profile_id) = profile_id else {
        return Ok(None);
    };
    profiles
        .get(profile_id)
        .cloned()
        .map(Some)
        .ok_or_else(|| anyhow!("selected MITM profile {profile_id} is unavailable"))
}

fn load_ca(
    settings: &MitigationConfig,
    identity: &Arc<IdentityStore>,
) -> anyhow::Result<(MitmCa, u64)> {
    if !settings.generate_ca {
        let certificate_path = settings
            .ca_certificate_path
            .as_ref()
            .ok_or_else(|| anyhow!("legacy MITM CA certificate is missing"))?;
        let key_path = settings
            .ca_private_key_path
            .as_ref()
            .ok_or_else(|| anyhow!("legacy MITM CA private key is missing"))?;
        let certificate = read_private_object(identity, certificate_path)?;
        let key = read_private_object(identity, key_path)?;
        let certificate =
            String::from_utf8(certificate.to_vec()).context("CA certificate must be PEM")?;
        let key =
            Zeroizing::new(String::from_utf8(key.to_vec()).context("CA private key must be PEM")?);
        let ca = MitmCa::from_pem(&certificate, key.as_str())?;
        return Ok((ca, 0));
    }
    static CA_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();
    let _guard = CA_LOCK
        .get_or_init(|| StdMutex::new(()))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if let Some(material) = identity.mitm_ca_material()? {
        let ca = MitmCa::from_der(&material.certificate_der, &material.private_key_pkcs8)?;
        return Ok((ca, material.metadata.generation));
    }
    let ca = MitmCa::generate()?;
    let key = ca.private_key_pkcs8();
    let metadata = identity.put_mitm_ca(
        ca.certificate_der(),
        &key,
        ca.not_before().unix_timestamp().max(0) as u64,
        ca.not_after().unix_timestamp().max(0) as u64,
        MITM_CA_ALGORITHM,
    )?;
    Ok((ca, metadata.generation))
}

fn read_private_object(
    identity: &IdentityStore,
    path: &Path,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let reference = path.to_string_lossy();
    if let Some(name) = reference.strip_prefix("object://") {
        return identity
            .object(name)?
            .ok_or_else(|| anyhow!("stored MITM CA object {name} is missing"));
    }
    Ok(Zeroizing::new(fs::read(path).with_context(|| {
        format!("failed to read configured CA object {}", path.display())
    })?))
}

fn upstream_tls(
    settings: &MitigationConfig,
    identity: &Arc<IdentityStore>,
) -> anyhow::Result<ClientConfig> {
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for path in &settings.upstream_ca_certificate_paths {
        let bytes = read_private_object(identity, path)?;
        let root = crate::upstream_ca::parse_upstream_root(&bytes)
            .with_context(|| format!("invalid configured upstream CA {}", path.display()))?;
        roots.add(root.certificate)?;
    }
    let verifier = super::upstream_verify::StrictUpstreamVerifier::new(roots)?;
    let mut config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

pub struct PrefixStream {
    prefix: Bytes,
    inner: BoxStream,
}

impl PrefixStream {
    pub(crate) fn new(prefix: impl Into<Bytes>, inner: BoxStream) -> Self {
        Self {
            prefix: prefix.into(),
            inner,
        }
    }
}

impl AsyncRead for PrefixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let length = self.prefix.len().min(output.remaining());
            output.put_slice(&self.prefix[..length]);
            self.prefix = self.prefix.slice(length..);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(context, output)
    }
}

impl AsyncWrite for PrefixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use usque_gateway_core::config::{InterceptTimeoutAction, MitmFilters};

    fn fixture() -> (MitmProfileHandle, Arc<IdentityStore>, std::path::PathBuf) {
        let directory =
            std::env::temp_dir().join(format!("usque-proxy-mitm-{}", uuid::Uuid::new_v4()));
        let identity = IdentityStore::open(&directory).expect("open test identity store");
        let settings = MitigationConfig {
            enabled: true,
            ..MitigationConfig::default()
        };
        let profile = MitmProfile {
            id: "test".to_owned(),
            name: "Test profile".to_owned(),
            enabled: true,
            filters: MitmFilters::default(),
            modifications: Vec::new(),
            capture: None,
            interactive: None,
            saved_responses: Vec::new(),
            retention: None,
            resources: None,
            block_udp_443: false,
        };
        let objects = NetworkObjects {
            ip_groups: Vec::new(),
            domain_groups: Vec::new(),
            port_groups: Vec::new(),
            region_groups: Vec::new(),
        };
        let handle = MitmProfileHandle::new(profile, &settings, &objects, Arc::clone(&identity))
            .expect("start test profile");
        (handle, identity, directory)
    }

    #[tokio::test]
    async fn certificate_generation_is_single_flight_and_shared_per_profile() {
        let (handle, _, directory) = fixture();
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let handle = handle.clone();
            tasks.spawn(async move { handle.tls_acceptor("example.com").await });
        }
        while let Some(result) = tasks.join_next().await {
            result.expect("join certificate task").expect("issue leaf");
        }
        assert_eq!(handle.status().certificates_generated, 1);
        assert_eq!(handle.status().cached_certificates, 1);
        handle.shutdown();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn intercept_resume_tokens_are_one_shot() {
        let (handle, _, directory) = fixture();
        let pending = PendingIntercept {
            token: uuid::Uuid::new_v4().to_string(),
            flow_id: uuid::Uuid::new_v4().to_string(),
            sequence: 1,
            direction: MitmDirection::ClientToServer,
            method: Some("GET".to_owned()),
            url: Some("/".to_owned()),
            status: None,
            headers: Vec::new(),
            body: b"original".to_vec(),
            expires_at: now() + 30,
        };
        let token = pending.token.clone();
        let waiter = {
            let handle = handle.clone();
            tokio::spawn(async move {
                handle
                    .intercept(
                        &MitmInterceptConfig {
                            enabled: true,
                            timeout_seconds: Some(30),
                            timeout_action: InterceptTimeoutAction::Continue,
                        },
                        pending,
                    )
                    .await
            })
        };
        for _ in 0..20 {
            if !handle.pending_intercepts().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(handle.pending_intercepts().len(), 1);
        handle
            .resume_intercept(
                &token,
                InterceptAction::Edit {
                    edit: InterceptEdit {
                        body: Some(b"changed".to_vec()),
                        ..InterceptEdit::default()
                    },
                },
            )
            .expect("resume intercept");
        assert!(matches!(
            waiter.await.expect("intercept task"),
            InterceptAction::Edit { .. }
        ));
        assert!(
            handle
                .resume_intercept(&token, InterceptAction::Continue)
                .is_err()
        );
        assert!(handle.pending_intercepts().is_empty());
        handle.shutdown();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn disabled_service_has_no_running_handle_or_writer() {
        let directory =
            std::env::temp_dir().join(format!("usque-proxy-disabled-{}", uuid::Uuid::new_v4()));
        let identity = IdentityStore::open(&directory).expect("open identity store");
        let profile = MitmProfile {
            id: "disabled".to_owned(),
            name: "Disabled".to_owned(),
            enabled: false,
            filters: MitmFilters::default(),
            modifications: Vec::new(),
            capture: None,
            interactive: None,
            saved_responses: Vec::new(),
            retention: None,
            resources: None,
            block_udp_443: false,
        };
        let objects = NetworkObjects {
            ip_groups: Vec::new(),
            domain_groups: Vec::new(),
            port_groups: Vec::new(),
            region_groups: Vec::new(),
        };
        let service =
            MitmProfileService::new(profile, &MitigationConfig::default(), &objects, identity);
        assert_eq!(service.status().await.state, MitmProfileState::Disabled);
        assert!(service.handle().await.is_none());
        assert!(service.start().await.is_err());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn capture_writer_enforces_global_and_profile_retention() {
        for (global_limit, profile_limit) in [(1, 2), (2, 1)] {
            let directory = std::env::temp_dir().join(format!(
                "usque-scoped-capture-{}-{}",
                global_limit,
                uuid::Uuid::new_v4()
            ));
            let identity = IdentityStore::open(&directory).expect("open identity store");
            let mut settings = MitigationConfig {
                enabled: true,
                ..MitigationConfig::default()
            };
            settings.retention.max_flows = global_limit;
            let mut profile = MitmProfile {
                id: "scoped".to_owned(),
                name: "Scoped".to_owned(),
                enabled: true,
                filters: MitmFilters::default(),
                modifications: Vec::new(),
                capture: Some(MitmCaptureConfig {
                    enabled: true,
                    ..MitmCaptureConfig::default()
                }),
                interactive: None,
                saved_responses: Vec::new(),
                retention: Some(MitmRetentionConfig {
                    max_flows: profile_limit,
                    ..MitmRetentionConfig::default()
                }),
                resources: None,
                block_udp_443: false,
            };
            profile.capture = Some(MitmCaptureConfig {
                enabled: true,
                ..MitmCaptureConfig::default()
            });
            let objects = NetworkObjects {
                ip_groups: Vec::new(),
                domain_groups: Vec::new(),
                port_groups: Vec::new(),
                region_groups: Vec::new(),
            };
            let handle =
                MitmProfileHandle::new(profile, &settings, &objects, Arc::clone(&identity))
                    .expect("start scoped profile");
            for _ in 0..2 {
                let flow = FlowMetadata::new(
                    usque_gateway_core::Protocol::Tcp,
                    "test",
                    "127.0.0.1:10000".parse().expect("client"),
                    usque_gateway_core::TargetAddress::Ip(
                        "127.0.0.1:10001".parse().expect("target"),
                    ),
                );
                let (permit, recorder) = handle.start_flow(&flow, "tcp").expect("start flow");
                recorder.finish(None);
                drop(permit);
                handle.finish_flow();
            }
            for _ in 0..100 {
                let stored = identity.mitm_storage_stats().expect("storage stats").flows;
                if stored != 0 && handle.status().capture_queued == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let flows = identity
                .list_mitm_flows(&usque_gateway_identity::MitmFlowQuery {
                    profile_id: Some("scoped".to_owned()),
                    ..usque_gateway_identity::MitmFlowQuery::default()
                })
                .expect("list scoped flows");
            assert_eq!(flows.flows.len(), 1);
            assert_eq!(handle.status().storage_errors, 0);
            handle.shutdown();
            let _ = std::fs::remove_dir_all(directory);
        }
    }

    #[tokio::test]
    async fn packet_and_decoded_flows_share_one_uuid_lifecycle() {
        let (handle, _, directory) = fixture();
        let flow = FlowMetadata::new(
            usque_gateway_core::Protocol::Tcp,
            "test",
            "127.0.0.1:10000".parse().expect("client"),
            usque_gateway_core::TargetAddress::Ip("127.0.0.1:10001".parse().expect("target")),
        );
        let (decoded, _) = handle.start_flow(&flow, "http1").expect("decoded flow");
        let packets = handle.packet_flow(&flow).expect("packet flow");
        packets.record(
            usque_gateway_identity::MitmPacketDirection::Outbound,
            b"packet",
        );
        assert_eq!(handle.active_flows(), 1);
        drop(decoded);
        assert_eq!(handle.active_flows(), 1);
        drop(packets);
        assert_eq!(handle.active_flows(), 0);
        handle.shutdown();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn configured_upstream_root_is_strictly_parsed_and_added_to_rustls() {
        let directory =
            std::env::temp_dir().join(format!("usque-upstream-ca-{}", uuid::Uuid::new_v4()));
        let identity = IdentityStore::open(&directory).expect("open identity store");
        let ca = MitmCa::generate().expect("test CA");
        let mut settings = MitigationConfig {
            upstream_ca_certificate_paths: vec![std::path::PathBuf::from(
                "object://verified-test-root.pem",
            )],
            ..MitigationConfig::default()
        };
        assert!(upstream_tls(&settings, &identity).is_err());
        identity
            .put_object(
                "verified-test-root.pem",
                "ca_certificate",
                ca.certificate_pem().as_bytes(),
            )
            .expect("store test root");
        upstream_tls(&settings, &identity).expect("verified root must be accepted");
        identity
            .put_object("verified-test-root.pem", "ca_certificate", b"not PEM")
            .expect("replace test root");
        settings.upstream_ca_certificate_paths =
            vec![std::path::PathBuf::from("object://verified-test-root.pem")];
        assert!(upstream_tls(&settings, &identity).is_err());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn ca_rotation_invalidates_unchanged_service_configuration() {
        let directory =
            std::env::temp_dir().join(format!("usque-ca-rotation-{}", uuid::Uuid::new_v4()));
        let identity = IdentityStore::open(&directory).expect("open identity store");
        let settings = MitigationConfig {
            enabled: true,
            ..MitigationConfig::default()
        };
        let profile = MitmProfile {
            id: "rotate".to_owned(),
            name: "Rotate".to_owned(),
            enabled: true,
            filters: MitmFilters::default(),
            modifications: Vec::new(),
            capture: None,
            interactive: None,
            saved_responses: Vec::new(),
            retention: None,
            resources: None,
            block_udp_443: false,
        };
        let objects = NetworkObjects {
            ip_groups: Vec::new(),
            domain_groups: Vec::new(),
            port_groups: Vec::new(),
            region_groups: Vec::new(),
        };
        let service =
            MitmProfileService::new(profile.clone(), &settings, &objects, Arc::clone(&identity));
        service.start().await.expect("start service");
        assert!(
            service
                .matches_configuration(&profile, &settings, &objects)
                .expect("initial configuration match")
        );
        let ca = MitmCa::generate().expect("rotated CA");
        identity
            .put_mitm_ca(
                ca.certificate_der(),
                &ca.private_key_pkcs8(),
                ca.not_before().unix_timestamp().max(0) as u64,
                ca.not_after().unix_timestamp().max(0) as u64,
                MITM_CA_ALGORITHM,
            )
            .expect("rotate CA");
        assert!(
            !service
                .matches_configuration(&profile, &settings, &objects)
                .expect("rotation configuration mismatch")
        );
        service.stop().await;
        let _ = std::fs::remove_dir_all(directory);
    }
}
