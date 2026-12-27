use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Dns,
    Icmp,
    Other(u8),
}

impl From<u8> for Protocol {
    fn from(value: u8) -> Self {
        match value {
            6 => Self::Tcp,
            17 => Self::Udp,
            1 | 58 => Self::Icmp,
            other => Self::Other(other),
        }
    }
}

impl From<Protocol> for u8 {
    fn from(value: Protocol) -> Self {
        match value {
            Protocol::Tcp => 6,
            Protocol::Udp => 17,
            Protocol::Dns => 17,
            Protocol::Icmp => 1,
            Protocol::Other(number) => number,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum TargetAddress {
    Ip(SocketAddr),
    Domain { host: String, port: u16 },
}

impl TargetAddress {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(address) => address.port(),
            Self::Domain { port, .. } => *port,
        }
    }

    pub fn host(&self) -> String {
        match self {
            Self::Ip(address) => address.ip().to_string(),
            Self::Domain { host, .. } => host.clone(),
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(address) => Some(address.ip()),
            Self::Domain { .. } => None,
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            Self::Domain { host, .. } => Some(host),
            Self::Ip(_) => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowMetadata {
    pub id: Uuid,
    pub protocol: Protocol,
    #[serde(default)]
    pub ip_protocol: u8,
    pub ingress: String,
    pub client: SocketAddr,
    pub original_source: IpAddr,
    pub target: TargetAddress,
    pub tls_sni: Option<String>,
    pub application: Option<String>,
    #[serde(default)]
    pub source_interface: Option<String>,
    #[serde(default)]
    pub destination_interface: Option<String>,
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
    pub mac_label: Option<String>,
}

impl FlowMetadata {
    pub fn new(
        protocol: Protocol,
        ingress: impl Into<String>,
        client: SocketAddr,
        target: TargetAddress,
    ) -> Self {
        let application = match &target {
            TargetAddress::Domain { host, .. } => crate::classification::domain_application(host),
            TargetAddress::Ip(_) => None,
        };
        Self {
            id: Uuid::new_v4(),
            protocol,
            ip_protocol: protocol.into(),
            ingress: ingress.into(),
            client,
            original_source: client.ip(),
            target,
            tls_sni: None,
            application,
            source_interface: None,
            destination_interface: None,
            source_mac: None,
            destination_mac: None,
            mac_label: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowEvent {
    pub timestamp: String,
    pub flow_id: Uuid,
    pub protocol: Protocol,
    #[serde(default)]
    pub ip_protocol: u8,
    pub client: SocketAddr,
    pub original_source: IpAddr,
    pub target: TargetAddress,
    pub ingress: String,
    pub category: String,
    pub action: String,
    pub rule_id: String,
    pub tunnel_id: Option<String>,
    pub classification: Option<String>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    #[serde(default)]
    pub packets_sent: u64,
    #[serde(default)]
    pub packets_received: u64,
    #[serde(default)]
    pub source_mac: Option<String>,
    #[serde(default)]
    pub destination_mac: Option<String>,
    #[serde(default)]
    pub mac_label: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub ended_at: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    pub reason: Option<String>,
}

impl FlowEvent {
    pub fn decision(flow: &FlowMetadata, action: &str, rule_id: &str) -> Self {
        let category = if matches!(action, "tunnel" | "wireguard" | "openvpn") {
            "masque_wireguard"
        } else if flow.ingress.starts_with("web") {
            "web"
        } else {
            "routing"
        };
        Self {
            timestamp: unix_timestamp(),
            flow_id: flow.id,
            protocol: flow.protocol,
            ip_protocol: flow.ip_protocol,
            client: flow.client,
            original_source: flow.original_source,
            target: flow.target.clone(),
            ingress: flow.ingress.clone(),
            category: category.to_owned(),
            action: action.to_owned(),
            rule_id: rule_id.to_owned(),
            tunnel_id: None,
            classification: flow.application.clone(),
            bytes_sent: 0,
            bytes_received: 0,
            packets_sent: 0,
            packets_received: 0,
            source_mac: flow.source_mac.clone(),
            destination_mac: flow.destination_mac.clone(),
            mac_label: flow.mac_label.clone(),
            started_at: None,
            ended_at: None,
            state: None,
            reason: None,
        }
    }

    pub fn category(&self) -> &str {
        &self.category
    }

    pub fn system(category: &str, message: &str) -> Self {
        let flow = FlowMetadata::new(
            Protocol::Tcp,
            category,
            SocketAddr::from(([0, 0, 0, 0], 0)),
            TargetAddress::Ip(SocketAddr::from(([0, 0, 0, 0], 0))),
        );
        let mut event = Self::decision(&flow, "info", "service");
        event.category = category.to_owned();
        event.reason = Some(message.to_owned());
        event
    }
}

fn unix_timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    seconds.to_string()
}
