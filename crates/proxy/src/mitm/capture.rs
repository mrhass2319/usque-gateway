use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::{
    sync::{broadcast, mpsc},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::config::{MitmCaptureConfig, MitmRetentionConfig};
use usque_gateway_identity::{
    IdentityStore, MitmBodyKind, MitmBodyRecord, MitmDirection, MitmFlowRecord, MitmHeader,
    MitmMessageKind, MitmMessageRecord, MitmPacketDirection, MitmPacketRecord, MitmPayloadVariant,
    MitmRetentionPolicy,
};

use super::runtime::MitmResourceCounters;

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn retention_policy(config: &MitmRetentionConfig) -> MitmRetentionPolicy {
    MitmRetentionPolicy {
        max_age_seconds: config.retention_seconds,
        max_flows: config.max_flows as u64,
        max_messages: config.max_messages as u64,
        max_packets: config.max_packets as u64,
        max_ciphertext_bytes: config.max_stored_bytes,
        max_saved_responses: config.saved_response_max_count as u64,
        max_saved_response_bytes: config.saved_response_max_bytes,
        cleanup_batch_size: config.cleanup_batch_size,
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CaptureRetention {
    global: MitmRetentionPolicy,
    profile: MitmRetentionPolicy,
    body_limit: usize,
    packet_limit: usize,
}

impl CaptureRetention {
    pub(crate) fn new(
        global: &MitmRetentionConfig,
        profile: &MitmRetentionConfig,
        capture: &MitmCaptureConfig,
    ) -> Self {
        Self {
            global: retention_policy(global),
            profile: retention_policy(profile),
            body_limit: capture.max_body_bytes,
            packet_limit: capture.max_packet_bytes,
        }
    }
}

enum WriteOperation {
    Flow(Box<MitmFlowRecord>),
    Message(MitmMessageRecord),
    Body(MitmBodyRecord),
    Packet(MitmPacketRecord),
}

impl WriteOperation {
    fn approximate_bytes(&self) -> usize {
        match self {
            Self::Flow(_) => 64 * 1024,
            Self::Message(message) => {
                1024 + message
                    .headers
                    .iter()
                    .chain(&message.original_headers)
                    .map(|header| header.name.len() + header.value.len())
                    .sum::<usize>()
            }
            Self::Body(body) => body.data.len() + 512,
            Self::Packet(packet) => packet.data.len() + 512,
        }
    }
}

const MAX_QUEUED_CAPTURE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct CaptureQueue {
    config: MitmCaptureConfig,
    retention: CaptureRetention,
    writer: Option<mpsc::Sender<WriteOperation>>,
    live: broadcast::Sender<MitmFlowRecord>,
    counters: Arc<MitmResourceCounters>,
    max_queued_bytes: u64,
}

impl CaptureQueue {
    pub(crate) fn new(
        capture: MitmCaptureConfig,
        retention: CaptureRetention,
        identity: Arc<IdentityStore>,
        event_capacity: usize,
        queue_capacity: usize,
        counters: Arc<MitmResourceCounters>,
        cancellation: CancellationToken,
    ) -> (Self, JoinHandle<()>) {
        let (writer, receiver) = mpsc::channel(queue_capacity);
        let (live, _) = broadcast::channel(event_capacity);
        let writer_counters = Arc::clone(&counters);
        let task = tokio::spawn(run_writer(
            identity,
            retention,
            receiver,
            writer_counters,
            cancellation,
        ));
        (
            Self {
                config: capture,
                retention,
                writer: Some(writer),
                live,
                counters,
                max_queued_bytes: MAX_QUEUED_CAPTURE_BYTES as u64,
            },
            task,
        )
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<MitmFlowRecord> {
        self.live.subscribe()
    }

    pub(crate) fn enabled(&self) -> bool {
        self.config.enabled
            && self.retention.global.max_age_seconds != 0
            && self.retention.profile.max_age_seconds != 0
    }

    fn enqueue(&self, operation: WriteOperation) {
        if !self.enabled() {
            return;
        }
        let Some(writer) = &self.writer else {
            self.counters
                .capture_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let bytes = operation.approximate_bytes() as u64;
        let previous = self
            .counters
            .capture_queued_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        if previous.saturating_add(bytes) > self.max_queued_bytes {
            self.counters
                .capture_queued_bytes
                .fetch_sub(bytes, Ordering::Relaxed);
            self.counters
                .capture_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        if writer.try_send(operation).is_err() {
            self.counters
                .capture_queued_bytes
                .fetch_sub(bytes, Ordering::Relaxed);
            self.counters
                .capture_dropped
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters.capture_queued.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn publish(&self, flow: &MitmFlowRecord) {
        let _ = self.live.send(flow.clone());
        self.enqueue(WriteOperation::Flow(Box::new(flow.clone())));
    }
}

async fn run_writer(
    identity: Arc<IdentityStore>,
    retention: CaptureRetention,
    mut receiver: mpsc::Receiver<WriteOperation>,
    counters: Arc<MitmResourceCounters>,
    cancellation: CancellationToken,
) {
    loop {
        let operation = tokio::select! {
            _ = cancellation.cancelled() => break,
            operation = receiver.recv() => operation,
        };
        let Some(operation) = operation else {
            break;
        };
        counters.capture_queued.fetch_sub(1, Ordering::Relaxed);
        counters
            .capture_queued_bytes
            .fetch_sub(operation.approximate_bytes() as u64, Ordering::Relaxed);
        let identity = Arc::clone(&identity);
        let result = tokio::task::spawn_blocking(move || match operation {
            WriteOperation::Flow(flow) => identity
                .put_mitm_flow_scoped(&flow, &retention.global, &retention.profile)
                .map(|_| ()),
            WriteOperation::Message(message) => identity
                .put_mitm_message_scoped(&message, &retention.global, &retention.profile)
                .map(|_| ()),
            WriteOperation::Body(body) => identity
                .put_mitm_body_scoped(
                    &body,
                    retention.body_limit,
                    &retention.global,
                    &retention.profile,
                )
                .map(|_| ()),
            WriteOperation::Packet(packet) => identity
                .put_mitm_packet_scoped(
                    &packet,
                    retention.packet_limit,
                    &retention.global,
                    &retention.profile,
                )
                .map(|_| ()),
        })
        .await;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                counters.storage_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%error, "MITM capture write failed");
            }
            Err(error) => {
                counters.storage_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%error, "MITM capture writer failed");
            }
        }
    }
}

pub(crate) struct FlowRecorder {
    capture: CaptureQueue,
    record: Mutex<MitmFlowRecord>,
    sequence: AtomicU64,
}

impl FlowRecorder {
    pub(crate) fn new(capture: CaptureQueue, mut record: MitmFlowRecord) -> Arc<Self> {
        record.timings.connected_at = Some(now());
        capture.publish(&record);
        Arc::new(Self {
            capture,
            record: Mutex::new(record),
            sequence: AtomicU64::new(0),
        })
    }

    pub(crate) fn id(&self) -> String {
        self.record
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .id
            .clone()
    }

    pub(crate) fn update(&self, update: impl FnOnce(&mut MitmFlowRecord)) {
        let mut record = self
            .record
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        update(&mut record);
        self.capture.publish(&record);
    }

    fn next_sequence(&self) -> u64 {
        self.sequence.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub(crate) fn finish(&self, error: Option<String>) {
        self.update(|flow| {
            flow.timings.ended_at = Some(now());
            flow.error = error;
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn http_message_variants(
        &self,
        direction: MitmDirection,
        kind: MitmMessageKind,
        original_headers: Vec<MitmHeader>,
        headers: Vec<MitmHeader>,
        method: Option<String>,
        url: Option<String>,
        status: Option<u16>,
        original_body: &[u8],
        forwarded_body: &[u8],
        content_type: Option<String>,
    ) -> u64 {
        let sequence = self.next_sequence();
        let capture_headers = match direction {
            MitmDirection::ClientToServer => self.capture.config.request_headers,
            MitmDirection::ServerToClient => self.capture.config.response_headers,
        };
        let capture_bodies = match direction {
            MitmDirection::ClientToServer => self.capture.config.request_bodies,
            MitmDirection::ServerToClient => self.capture.config.response_bodies,
        };
        let stored_original_headers = if capture_headers {
            redact_headers(original_headers, self.capture.config.redact_sensitive)
        } else {
            Vec::new()
        };
        let stored_headers = if capture_headers {
            redact_headers(headers, self.capture.config.redact_sensitive)
        } else {
            Vec::new()
        };
        let truncated = original_body.len() > self.capture.config.max_body_bytes
            || forwarded_body.len() > self.capture.config.max_body_bytes;
        let body_sequence = capture_bodies.then_some(sequence);
        let message = MitmMessageRecord {
            flow_id: self.id(),
            sequence,
            timestamp: now(),
            kind,
            direction,
            headers: stored_headers,
            original_headers: stored_original_headers,
            method: method.clone(),
            url: url.clone(),
            status,
            body_sequence,
            truncated,
        };
        self.capture.enqueue(WriteOperation::Message(message));
        if capture_bodies {
            self.body(
                sequence,
                kind,
                MitmPayloadVariant::Original,
                original_body,
                content_type.clone(),
            );
            self.body(
                sequence,
                kind,
                MitmPayloadVariant::Forwarded,
                forwarded_body,
                content_type,
            );
        }
        self.update(|flow| {
            flow.message_count += 1;
            flow.truncated |= truncated;
            match direction {
                MitmDirection::ClientToServer => {
                    flow.request_bytes += forwarded_body.len() as u64;
                    flow.timings.request_at.get_or_insert_with(now);
                    if flow.method.is_none() {
                        flow.method = method;
                    }
                    if flow.url.is_none() {
                        flow.url = url;
                    }
                }
                MitmDirection::ServerToClient => {
                    flow.response_bytes += forwarded_body.len() as u64;
                    flow.timings.response_at.get_or_insert_with(now);
                    flow.status = status;
                }
            }
        });
        sequence
    }

    fn body(
        &self,
        sequence: u64,
        message_kind: MitmMessageKind,
        variant: MitmPayloadVariant,
        data: &[u8],
        content_type: Option<String>,
    ) {
        let kind = match (message_kind, variant) {
            (MitmMessageKind::HttpRequest, _) => MitmBodyKind::Request,
            (MitmMessageKind::HttpResponse, _) => MitmBodyKind::Response,
            (MitmMessageKind::WebSocketFrame | MitmMessageKind::WebSocketMessage, _) => {
                MitmBodyKind::Message
            }
            (MitmMessageKind::StreamChunk, _) => MitmBodyKind::Stream,
            (MitmMessageKind::UdpDatagram, _) => MitmBodyKind::Datagram,
        };
        let truncated = data.len() > self.capture.config.max_body_bytes;
        let stored = data[..data.len().min(self.capture.config.max_body_bytes)].to_vec();
        self.capture.enqueue(WriteOperation::Body(MitmBodyRecord {
            flow_id: self.id(),
            sequence,
            kind,
            variant,
            content_type,
            original_len: data.len() as u64,
            truncated,
            data: stored,
        }));
    }

    pub(crate) fn stream_chunk(&self, direction: MitmDirection, original: &[u8], forwarded: &[u8]) {
        if !self.capture.config.stream_chunks {
            return;
        }
        let sequence = self.next_sequence();
        let message = MitmMessageRecord {
            flow_id: self.id(),
            sequence,
            timestamp: now(),
            kind: MitmMessageKind::StreamChunk,
            direction,
            headers: Vec::new(),
            original_headers: Vec::new(),
            method: None,
            url: None,
            status: None,
            body_sequence: Some(sequence),
            truncated: original.len() > self.capture.config.max_stream_chunk_bytes
                || forwarded.len() > self.capture.config.max_stream_chunk_bytes,
        };
        self.capture.enqueue(WriteOperation::Message(message));
        for (variant, data) in [
            (MitmPayloadVariant::Original, original),
            (MitmPayloadVariant::Forwarded, forwarded),
        ] {
            let stored =
                data[..data.len().min(self.capture.config.max_stream_chunk_bytes)].to_vec();
            self.capture.enqueue(WriteOperation::Body(MitmBodyRecord {
                flow_id: self.id(),
                sequence,
                kind: MitmBodyKind::Stream,
                variant,
                content_type: None,
                original_len: data.len() as u64,
                truncated: data.len() > self.capture.config.max_stream_chunk_bytes,
                data: stored,
            }));
        }
        self.update(|flow| {
            flow.message_count += 1;
            match direction {
                MitmDirection::ClientToServer => flow.request_bytes += forwarded.len() as u64,
                MitmDirection::ServerToClient => flow.response_bytes += forwarded.len() as u64,
            }
        });
    }

    pub(crate) fn datagram(&self, direction: MitmDirection, original: &[u8], forwarded: &[u8]) {
        let sequence = self.next_sequence();
        let message = MitmMessageRecord {
            flow_id: self.id(),
            sequence,
            timestamp: now(),
            kind: MitmMessageKind::UdpDatagram,
            direction,
            headers: Vec::new(),
            original_headers: Vec::new(),
            method: None,
            url: None,
            status: None,
            body_sequence: Some(sequence),
            truncated: original.len() > self.capture.config.max_packet_bytes
                || forwarded.len() > self.capture.config.max_packet_bytes,
        };
        self.capture.enqueue(WriteOperation::Message(message));
        for (variant, data) in [
            (MitmPayloadVariant::Original, original),
            (MitmPayloadVariant::Forwarded, forwarded),
        ] {
            let stored = data[..data.len().min(self.capture.config.max_packet_bytes)].to_vec();
            self.capture.enqueue(WriteOperation::Body(MitmBodyRecord {
                flow_id: self.id(),
                sequence,
                kind: MitmBodyKind::Datagram,
                variant,
                content_type: None,
                original_len: data.len() as u64,
                truncated: data.len() > self.capture.config.max_packet_bytes,
                data: stored,
            }));
        }
        self.update(|flow| {
            flow.message_count += 1;
            match direction {
                MitmDirection::ClientToServer => flow.request_bytes += forwarded.len() as u64,
                MitmDirection::ServerToClient => flow.response_bytes += forwarded.len() as u64,
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn packet(
        &self,
        direction: MitmPacketDirection,
        source: Option<std::net::SocketAddr>,
        destination: Option<std::net::SocketAddr>,
        protocol: Option<u8>,
        tcp_flags: Option<u8>,
        tcp_sequence: Option<u32>,
        packet: &[u8],
    ) {
        if !self.capture.config.packets {
            return;
        }
        let sequence = self.next_sequence();
        let mut data = packet.to_vec();
        data.truncate(self.capture.config.max_packet_bytes);
        let truncated = data.len() != packet.len();
        self.capture
            .enqueue(WriteOperation::Packet(MitmPacketRecord {
                flow_id: self.id(),
                sequence,
                timestamp: now(),
                direction,
                source,
                destination,
                protocol,
                tcp_flags,
                tcp_sequence,
                original_len: packet.len() as u64,
                truncated,
                data,
            }));
        self.update(|flow| {
            flow.packet_count += 1;
            flow.truncated |= truncated;
        });
    }
}

pub(crate) fn redact_headers(headers: Vec<MitmHeader>, redact_sensitive: bool) -> Vec<MitmHeader> {
    headers
        .into_iter()
        .map(|mut header| {
            if redact_sensitive && sensitive_header(&header.name) {
                header.value = "[redacted]".to_owned();
            }
            header
        })
        .collect()
}

pub(crate) fn sensitive_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("set-cookie")
        || name.eq_ignore_ascii_case("x-api-key")
        || name.eq_ignore_ascii_case("api-key")
        || name.to_ascii_lowercase().contains("token")
}
