use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    ProxyUser,
    Viewer,
}

impl Role {
    pub fn can_use_web(self) -> bool {
        matches!(self, Self::Admin | Self::Viewer)
    }

    pub fn can_use_proxy(self) -> bool {
        matches!(self, Self::Admin | Self::ProxyUser)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub username: String,
    pub role: Role,
    pub enabled: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthSession {
    pub username: String,
    pub role: Role,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct UserRecord {
    pub password_hash: String,
    pub role: Role,
    pub enabled: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

impl UserRecord {
    pub fn public(self, username: &str) -> User {
        User {
            username: username.to_owned(),
            role: self.role,
            enabled: self.enabled,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CaptiveUser {
    pub username: String,
    pub enabled: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct CaptiveUserRecord {
    pub password_hash: String,
    pub enabled: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

impl CaptiveUserRecord {
    pub fn public(self, username: &str) -> CaptiveUser {
        CaptiveUser {
            username: username.to_owned(),
            enabled: self.enabled,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PortalGrant {
    pub portal_id: String,
    pub client_ip: String,
    pub username: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
pub enum PortalGrantChange {
    Granted(PortalGrant),
    Revoked {
        portal_id: String,
        client_ip: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct PortalGrantRecord {
    pub portal_id: String,
    pub client_ip: String,
    pub username: String,
    pub expires_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct SessionRecord {
    pub username: String,
    pub expires_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct StoredObject {
    pub kind: String,
    pub contents: Vec<u8>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjectMetadata {
    pub name: String,
    pub kind: String,
    pub size: usize,
    pub updated_at: u64,
}

pub const MITM_CA_ALGORITHM: &str = "ECDSA_P384_SHA384";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmCaMetadata {
    pub generation: u64,
    pub algorithm: String,
    pub certificate_sha256: String,
    pub not_before: u64,
    pub not_after: u64,
    pub created_at: u64,
}

pub struct MitmCaMaterial {
    pub metadata: MitmCaMetadata,
    pub certificate_der: Vec<u8>,
    pub private_key_pkcs8: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmTlsMetadata {
    pub version: String,
    pub cipher_suite: String,
    pub peer_certificate_sha256: String,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_before: Option<u64>,
    pub not_after: Option<u64>,
    pub subject_alt_names: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmFlowTimings {
    pub connected_at: Option<u64>,
    pub request_at: Option<u64>,
    pub response_at: Option<u64>,
    pub ended_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmFlowRecord {
    pub id: String,
    pub profile_id: String,
    pub service_id: String,
    pub listener_id: Option<String>,
    pub started_at: u64,
    pub timings: MitmFlowTimings,
    pub source: Option<SocketAddr>,
    pub original_destination: Option<SocketAddr>,
    pub destination_host: Option<String>,
    pub interface: Option<String>,
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
    pub application: Option<String>,
    pub sni: Option<String>,
    pub host: Option<String>,
    pub url: Option<String>,
    pub method: Option<String>,
    pub api_path: Option<String>,
    pub query: Option<String>,
    pub status: Option<u16>,
    pub protocol: String,
    pub alpn: Option<String>,
    pub tls: Option<MitmTlsMetadata>,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub message_count: u64,
    pub packet_count: u64,
    pub truncated: bool,
    pub modified: bool,
    pub replayed: bool,
    pub modifications: Vec<String>,
    pub error: Option<String>,
}

impl MitmFlowRecord {
    pub fn new(id: impl Into<String>, profile_id: impl Into<String>, started_at: u64) -> Self {
        Self {
            id: id.into(),
            profile_id: profile_id.into(),
            service_id: String::new(),
            listener_id: None,
            started_at,
            timings: MitmFlowTimings::default(),
            source: None,
            original_destination: None,
            destination_host: None,
            interface: None,
            source_mac: None,
            destination_mac: None,
            application: None,
            sni: None,
            host: None,
            url: None,
            method: None,
            api_path: None,
            query: None,
            status: None,
            protocol: String::new(),
            alpn: None,
            tls: None,
            request_bytes: 0,
            response_bytes: 0,
            message_count: 0,
            packet_count: 0,
            truncated: false,
            modified: false,
            replayed: false,
            modifications: Vec::new(),
            error: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitmMessageKind {
    HttpRequest,
    HttpResponse,
    WebSocketFrame,
    WebSocketMessage,
    StreamChunk,
    UdpDatagram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitmDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmMessageRecord {
    pub flow_id: String,
    pub sequence: u64,
    pub timestamp: u64,
    pub kind: MitmMessageKind,
    pub direction: MitmDirection,
    pub headers: Vec<MitmHeader>,
    #[serde(default)]
    pub original_headers: Vec<MitmHeader>,
    pub method: Option<String>,
    pub url: Option<String>,
    pub status: Option<u16>,
    pub body_sequence: Option<u64>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitmBodyKind {
    Request,
    Response,
    Message,
    Stream,
    Datagram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitmPayloadVariant {
    Original,
    Forwarded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmBodyRecord {
    pub flow_id: String,
    pub sequence: u64,
    pub kind: MitmBodyKind,
    pub variant: MitmPayloadVariant,
    pub content_type: Option<String>,
    pub original_len: u64,
    pub truncated: bool,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitmPacketDirection {
    Outbound,
    Incoming,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmPacketRecord {
    pub flow_id: String,
    pub sequence: u64,
    pub timestamp: u64,
    pub direction: MitmPacketDirection,
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    pub protocol: Option<u8>,
    pub tcp_flags: Option<u8>,
    pub tcp_sequence: Option<u32>,
    pub original_len: u64,
    pub truncated: bool,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmPacketMetadata {
    pub flow_id: String,
    pub sequence: u64,
    pub timestamp: u64,
    pub direction: MitmPacketDirection,
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    pub protocol: Option<u8>,
    pub tcp_flags: Option<u8>,
    pub tcp_sequence: Option<u32>,
    pub original_len: u64,
    pub captured_len: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmSavedResponseMatcher {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
    pub client_ip: Option<String>,
    pub request_body_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmSavedResponse {
    pub id: String,
    pub profile_id: String,
    pub name: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub matcher: MitmSavedResponseMatcher,
    pub status: u16,
    pub headers: Vec<MitmHeader>,
    #[serde(skip)]
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmSavedResponseMetadata {
    pub id: String,
    pub profile_id: String,
    pub name: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub matcher: MitmSavedResponseMatcher,
    pub status: u16,
    pub headers: Vec<MitmHeader>,
    pub body_len: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmFlowQuery {
    pub cursor: Option<String>,
    pub limit: Option<usize>,
    pub profile_id: Option<String>,
    pub listener_id: Option<String>,
    pub client_ip: Option<String>,
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
    pub application: Option<String>,
    pub host: Option<String>,
    pub url_contains: Option<String>,
    pub path_contains: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub modified: Option<bool>,
    pub replayed: Option<bool>,
    pub started_after: Option<u64>,
    pub started_before: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmFlowPage {
    pub flows: Vec<MitmFlowRecord>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmRetentionPolicy {
    pub max_age_seconds: u64,
    pub max_flows: u64,
    pub max_messages: u64,
    pub max_packets: u64,
    pub max_ciphertext_bytes: u64,
    pub max_saved_responses: u64,
    pub max_saved_response_bytes: u64,
    pub cleanup_batch_size: usize,
}

impl Default for MitmRetentionPolicy {
    fn default() -> Self {
        Self {
            max_age_seconds: 7 * 24 * 60 * 60,
            max_flows: 10_000,
            max_messages: 100_000,
            max_packets: 100_000,
            max_ciphertext_bytes: 256 * 1024 * 1024,
            max_saved_responses: 1_000,
            max_saved_response_bytes: 64 * 1024 * 1024,
            cleanup_batch_size: 128,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmCleanupReport {
    pub flows: u64,
    pub messages: u64,
    pub bodies: u64,
    pub packets: u64,
    pub saved_responses: u64,
    pub ciphertext_bytes: u64,
    pub saved_response_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmWriteResult {
    pub stored: bool,
    pub cleanup: MitmCleanupReport,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmStorageStats {
    pub flows: u64,
    pub messages: u64,
    pub bodies: u64,
    pub packets: u64,
    pub saved_responses: u64,
    pub ciphertext_bytes: u64,
    pub saved_response_bytes: u64,
    pub deleted: MitmCleanupReport,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmProfileStorageStats {
    pub profile_id: String,
    pub flows: u64,
    pub messages: u64,
    pub bodies: u64,
    pub packets: u64,
    pub saved_responses: u64,
    pub ciphertext_bytes: u64,
    pub saved_response_bytes: u64,
}
