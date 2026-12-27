use std::{
    collections::{HashMap, HashSet},
    env, fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{OnceLock, RwLock},
};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("invalid configuration: {0}")]
    Invalid(String),
    #[error("required environment variable {0} is empty or missing")]
    MissingSecret(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub daemon: DaemonConfig,
    pub gateway: GatewayConfig,
    pub ingress: IngressConfig,
    pub masque: MasqueConfig,
    pub dns: DnsConfig,
    pub firewall: FirewallConfig,
    pub wireguard: WireGuardConfig,
    #[serde(default)]
    pub openvpn: OpenVpnConfig,
    #[serde(default)]
    pub mitigation: MitigationConfig,
    pub web: WebConfig,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let data = fs::read(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        let config: Self = serde_yaml::from_slice(&data)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != 1 {
            return invalid(format!("unsupported schema version {}", self.version));
        }
        self.ingress.validate()?;
        self.masque.validate()?;
        self.dns.validate()?;
        self.firewall.validate()?;
        for rule in &self.firewall.rules {
            if rule.kind != RuleKind::Route && !rule.proxy_list.is_empty() {
                return invalid(format!(
                    "rule {} can use proxy_list only for egress routes",
                    rule.id
                ));
            }
            for proxy in &rule.proxy_list {
                if proxy == "tun" {
                    if !self.gateway.enabled {
                        return invalid(format!(
                            "rule {} uses the transparent gateway ingress while gateway mode is disabled",
                            rule.id
                        ));
                    }
                } else if !self
                    .ingress
                    .listeners
                    .iter()
                    .any(|listener| listener.name == *proxy)
                {
                    return invalid(format!(
                        "rule {} references unknown proxy listener {proxy}",
                        rule.id
                    ));
                }
            }
        }
        self.web.validate()?;
        self.gateway.validate(&self.masque)?;
        if self.gateway.captive_portal_enabled {
            if !self.gateway.enabled {
                return invalid("transparent captive portal interception requires gateway mode");
            }
            let portal_id = self.gateway.captive_portal.as_deref().ok_or_else(|| {
                ConfigError::Invalid(
                    "transparent gateway requires a captive portal assignment".to_owned(),
                )
            })?;
            if !self
                .ingress
                .captive_portals
                .iter()
                .any(|portal| portal.id == portal_id && portal.enabled)
            {
                return invalid(format!(
                    "transparent gateway references unknown or disabled captive portal {portal_id}"
                ));
            }
            if self.ingress.portal_delivery.listen.is_none() {
                return invalid(
                    "transparent captive portal interception requires an HTTP portal listener for network probes",
                );
            }
            let public_url = self
                .ingress
                .portal_delivery
                .public_url
                .as_ref()
                .ok_or_else(|| {
                    ConfigError::Invalid(
                        "transparent captive portal interception requires a public portal URL"
                            .to_owned(),
                    )
                })?;
            if public_url.scheme() != "https" || self.ingress.portal_delivery.tls_listen.is_none() {
                return invalid(
                    "transparent captive portals require an HTTPS public URL and TLS portal listener",
                );
            }
        }
        self.wireguard.validate()?;
        self.openvpn.validate()?;
        self.mitigation
            .validate(&self.firewall.objects, &self.ingress.listeners)?;
        Ok(())
    }
}

fn invalid<T>(message: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError::Invalid(message.into()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    #[serde(default = "default_workers")]
    pub workers: usize,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_shutdown_timeout")]
    pub shutdown_timeout_seconds: u64,
}

fn default_workers() -> usize {
    0
}
fn default_log_level() -> String {
    "info".to_owned()
}
fn default_shutdown_timeout() -> u64 {
    15
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    pub enabled: bool,
    #[serde(default = "default_tun_name")]
    pub tun_name: String,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default = "default_mtu")]
    pub mtu: usize,
    pub local_networks: Vec<IpNet>,
    #[serde(default)]
    pub allowed_networks: Vec<IpNet>,
    #[serde(default)]
    pub bypass_ips: Vec<IpNet>,
    #[serde(default = "default_true")]
    pub preserve_source: bool,
    #[serde(default)]
    pub inter_lan_nat: bool,
    #[serde(default)]
    pub captive_portal_enabled: bool,
    #[serde(default)]
    pub captive_portal: Option<String>,
    #[serde(default)]
    pub captive_redirect_port: Option<u16>,
    #[serde(default = "default_nft_table")]
    pub nftables_table: String,
}
fn default_tun_name() -> String {
    "usque-gw0".to_owned()
}
fn default_mtu() -> usize {
    1280
}
fn default_true() -> bool {
    true
}
fn default_nft_table() -> String {
    "usque_gateway".to_owned()
}

impl GatewayConfig {
    pub fn effective_interfaces(&self) -> Vec<String> {
        if self.interfaces.is_empty() {
            vec!["eth0".to_owned()]
        } else {
            self.interfaces.clone()
        }
    }

    fn validate(&self, masque: &MasqueConfig) -> Result<(), ConfigError> {
        if !(576..=65_535).contains(&self.mtu) {
            return invalid("gateway.mtu must be between 576 and 65535");
        }
        if self.local_networks.is_empty() {
            return invalid("gateway.local_networks cannot be empty");
        }
        if self.enabled && self.allowed_networks.is_empty() {
            return invalid(
                "gateway.allowed_networks cannot be empty when gateway mode is enabled",
            );
        }
        if !self
            .tun_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            || !self
                .nftables_table
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return invalid(
                "gateway interface and nftables table names must contain only alphanumeric, underscore, or hyphen characters",
            );
        }
        let mut interfaces = HashSet::new();
        for interface in self.effective_interfaces() {
            if interface.is_empty()
                || interface.len() > 15
                || interface == "lo"
                || interface.starts_with("usque-")
                || !interface
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
            {
                return invalid(format!(
                    "invalid transparent gateway interface {interface:?}"
                ));
            }
            if !interfaces.insert(interface) {
                return invalid("gateway.interfaces contains a duplicate interface");
            }
        }
        if self.enabled
            && self.preserve_source
            && !masque
                .tunnels
                .iter()
                .any(|tunnel| matches!(tunnel.kind, TunnelKind::Mesh(_)))
        {
            return invalid("source-preserving gateway mode requires a configured mesh tunnel");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressConfig {
    pub listeners: Vec<ListenerConfig>,
    #[serde(default)]
    pub captive_portals: Vec<CaptivePortalConfig>,
    #[serde(default)]
    pub portal_delivery: PortalDeliveryConfig,
    #[serde(default = "default_sniff_timeout")]
    pub sniff_timeout_ms: u64,
    #[serde(default = "default_header_limit")]
    pub max_header_bytes: usize,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_io_buffer")]
    pub io_buffer_bytes: usize,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_seconds: u64,
}
fn default_sniff_timeout() -> u64 {
    5_000
}
fn default_header_limit() -> usize {
    32 * 1024
}
fn default_connections() -> usize {
    4_096
}
fn default_io_buffer() -> usize {
    128 * 1024
}
fn default_connect_timeout() -> u64 {
    10
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalDeliveryConfig {
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    #[serde(default)]
    pub tls_listen: Option<SocketAddr>,
    #[serde(default)]
    pub certificate_path: Option<PathBuf>,
    #[serde(default)]
    pub private_key_path: Option<PathBuf>,
    #[serde(default)]
    pub public_url: Option<Url>,
}

impl PortalDeliveryConfig {
    fn validate(&self, listeners: &[ListenerConfig]) -> Result<(), ConfigError> {
        let mut addresses = listeners
            .iter()
            .map(|listener| listener.address)
            .collect::<HashSet<_>>();
        for address in [self.listen, self.tls_listen].into_iter().flatten() {
            if !addresses.insert(address) {
                return invalid(format!(
                    "portal delivery address {address} duplicates another ingress listener"
                ));
            }
        }
        if self.tls_listen.is_some()
            != (self.certificate_path.is_some() && self.private_key_path.is_some())
        {
            return invalid(
                "portal TLS listener requires both a certificate and private key object",
            );
        }
        if self.tls_listen.is_none()
            && (self.certificate_path.is_some() || self.private_key_path.is_some())
        {
            return invalid("portal TLS certificate and key require a TLS listener");
        }
        for reference in [&self.certificate_path, &self.private_key_path]
            .into_iter()
            .flatten()
        {
            if !reference.to_string_lossy().starts_with("object://") {
                return invalid("portal TLS credentials must use secure object storage");
            }
        }
        if let Some(url) = &self.public_url {
            if !matches!(url.scheme(), "http" | "https")
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return invalid(
                    "portal public URL must be an HTTP or HTTPS URL without embedded credentials",
                );
            }
            if url
                .host_str()
                .is_some_and(|host| host == "0.0.0.0" || host == "::")
            {
                return invalid("portal public URL cannot use an unspecified listener address");
            }
        }
        Ok(())
    }
}

impl IngressConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.listeners.is_empty() {
            return invalid("at least one ingress listener is required");
        }
        if self.max_header_bytes < 1024 || self.max_header_bytes > 1024 * 1024 {
            return invalid("ingress.max_header_bytes must be between 1 KiB and 1 MiB");
        }
        if self.io_buffer_bytes < 4096 || self.io_buffer_bytes > 4 * 1024 * 1024 {
            return invalid("ingress.io_buffer_bytes must be between 4 KiB and 4 MiB");
        }
        if self.max_connections == 0
            || self.sniff_timeout_ms == 0
            || self.connect_timeout_seconds == 0
        {
            return invalid("ingress timeouts and connection limit must be nonzero");
        }
        self.portal_delivery.validate(&self.listeners)?;
        unique(
            self.captive_portals.iter().map(|portal| portal.id.as_str()),
            "captive portal",
        )?;
        for portal in &self.captive_portals {
            portal.validate()?;
        }
        unique(
            self.listeners.iter().map(|item| item.name.as_str()),
            "listener",
        )?;
        let mut addresses = HashSet::new();
        for listener in &self.listeners {
            if !addresses.insert(listener.address) {
                return invalid(format!("duplicate listener address {}", listener.address));
            }
            if listener.protocols.is_empty() {
                return invalid(format!("listener {} has no protocols", listener.name));
            }
            if listener.protocols.contains(&InboundProtocol::Shadowsocks) {
                let ss = listener.shadowsocks.as_ref().ok_or_else(|| {
                    ConfigError::Invalid(format!(
                        "listener {} requires shadowsocks settings",
                        listener.name
                    ))
                })?;
                CipherMethod::parse(&ss.method)?;
                let _ = ss.password.resolve()?;
            }
            if listener.protocols.contains(&InboundProtocol::Socks4)
                && listener.proxy_authentication_required()
            {
                return invalid(format!(
                    "listener {} cannot use SOCKS4 with proxy credentials",
                    listener.name
                ));
            }
            if listener.proxy_auth_enabled == Some(true)
                && listener.auth.is_none()
                && listener.local_users.is_empty()
            {
                return invalid(format!(
                    "listener {} enables proxy authentication without local credentials",
                    listener.name
                ));
            }
            if listener.captive_portal_enabled {
                if !listener.protocols.contains(&InboundProtocol::Http) {
                    return invalid(format!(
                        "listener {} requires HTTP for captive portal authentication",
                        listener.name
                    ));
                }
                let portal_id = listener.captive_portal.as_deref().ok_or_else(|| {
                    ConfigError::Invalid(format!(
                        "listener {} requires a captive portal assignment",
                        listener.name
                    ))
                })?;
                let portal = self
                    .captive_portals
                    .iter()
                    .find(|portal| portal.id == portal_id)
                    .ok_or_else(|| {
                        ConfigError::Invalid(format!(
                            "listener {} references unknown captive portal {portal_id}",
                            listener.name
                        ))
                    })?;
                if !portal.enabled {
                    return invalid(format!(
                        "listener {} references disabled captive portal {portal_id}",
                        listener.name
                    ));
                }
            }
            if let Some(auth) = &listener.auth {
                validate_proxy_username(&auth.username)?;
                let _ = auth.password.resolve()?;
            }
            unique(
                listener
                    .local_users
                    .iter()
                    .map(|user| user.username.as_str()),
                "listener-local user",
            )?;
            for user in &listener.local_users {
                validate_proxy_username(&user.username)?;
                if listener
                    .auth
                    .as_ref()
                    .is_some_and(|auth| auth.username == user.username)
                {
                    return invalid(format!(
                        "listener {} has duplicate local user {}",
                        listener.name, user.username
                    ));
                }
                let _ = user.password.resolve()?;
            }
            for username in &listener.allowed_users {
                validate_proxy_username(username)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptivePortalConfig {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub title: String,
    #[serde(default)]
    pub welcome_text: String,
    #[serde(default = "default_portal_button")]
    pub button_text: String,
    #[serde(default)]
    pub terms_of_service: String,
    #[serde(default = "default_true")]
    pub require_terms: bool,
    #[serde(default = "default_portal_timeout")]
    pub session_timeout_minutes: u32,
    #[serde(default)]
    pub allowed_users: Vec<String>,
    #[serde(default)]
    pub logo_object: Option<PathBuf>,
    #[serde(default)]
    pub background_object: Option<PathBuf>,
    #[serde(default = "default_portal_logo_size")]
    pub logo_size_px: u16,
    #[serde(default)]
    pub logo_position: PortalLogoPosition,
    #[serde(default = "default_portal_background")]
    pub background_color: String,
    #[serde(default = "default_portal_card")]
    pub card_color: String,
    #[serde(default = "default_portal_text")]
    pub text_color: String,
    #[serde(default = "default_portal_accent")]
    pub accent_color: String,
    #[serde(default = "default_portal_opacity")]
    pub card_opacity_percent: u8,
    #[serde(default = "default_portal_radius")]
    pub card_radius_px: u16,
    #[serde(default)]
    pub success_url: Option<Url>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortalLogoPosition {
    Left,
    #[default]
    Center,
    Right,
}

fn default_portal_button() -> String {
    "Sign in".to_owned()
}
fn default_portal_timeout() -> u32 {
    480
}
fn default_portal_logo_size() -> u16 {
    96
}
fn default_portal_background() -> String {
    "#101722".to_owned()
}
fn default_portal_card() -> String {
    "#f4f6f8".to_owned()
}
fn default_portal_text() -> String {
    "#17202a".to_owned()
}
fn default_portal_accent() -> String {
    "#f2752e".to_owned()
}
fn default_portal_opacity() -> u8 {
    96
}
fn default_portal_radius() -> u16 {
    24
}

impl CaptivePortalConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.id.is_empty()
            || self.id.len() > 64
            || !self
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return invalid(
                "captive portal IDs must contain 1-64 ASCII letters, digits, dots, dashes, or underscores",
            );
        }
        if self.name.trim().is_empty()
            || self.name.len() > 120
            || self.title.trim().is_empty()
            || self.title.len() > 160
        {
            return invalid(format!(
                "captive portal {} requires a name and title within the length limits",
                self.id
            ));
        }
        if self.welcome_text.len() > 4_000
            || self.terms_of_service.len() > 20_000
            || self.button_text.trim().is_empty()
            || self.button_text.len() > 80
        {
            return invalid(format!(
                "captive portal {} has invalid landing-page text",
                self.id
            ));
        }
        if !(5..=10_080).contains(&self.session_timeout_minutes) {
            return invalid(format!(
                "captive portal {} session timeout must be between 5 minutes and 7 days",
                self.id
            ));
        }
        if !(24..=256).contains(&self.logo_size_px)
            || !(10..=100).contains(&self.card_opacity_percent)
            || self.card_radius_px > 64
        {
            return invalid(format!(
                "captive portal {} has invalid appearance dimensions",
                self.id
            ));
        }
        for color in [
            &self.background_color,
            &self.card_color,
            &self.text_color,
            &self.accent_color,
        ] {
            if color.len() != 7
                || !color.starts_with('#')
                || !color[1..].bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return invalid(format!(
                    "captive portal {} colors must use #RRGGBB notation",
                    self.id
                ));
            }
        }
        for reference in [&self.logo_object, &self.background_object]
            .into_iter()
            .flatten()
        {
            if !reference.to_string_lossy().starts_with("object://") {
                return invalid(format!(
                    "captive portal {} images must use secure object storage",
                    self.id
                ));
            }
        }
        if self
            .success_url
            .as_ref()
            .is_some_and(|url| !matches!(url.scheme(), "http" | "https"))
        {
            return invalid(format!(
                "captive portal {} success URL must use HTTP or HTTPS",
                self.id
            ));
        }
        for username in &self.allowed_users {
            validate_proxy_username(username)?;
        }
        Ok(())
    }
}

fn validate_proxy_username(username: &str) -> Result<(), ConfigError> {
    if username.is_empty()
        || username.len() > 64
        || !username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@'))
    {
        return invalid(
            "proxy usernames must contain 1-64 ASCII letters, digits, dots, dashes, underscores, or @",
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    pub name: String,
    pub address: SocketAddr,
    pub protocols: Vec<InboundProtocol>,
    pub auth: Option<ProxyAuthConfig>,
    #[serde(default)]
    pub allow_configured_users: bool,
    #[serde(default)]
    pub allowed_users: Vec<String>,
    #[serde(default)]
    pub proxy_auth_enabled: Option<bool>,
    #[serde(default)]
    pub local_users: Vec<ProxyAuthConfig>,
    #[serde(default)]
    pub captive_portal_enabled: bool,
    #[serde(default)]
    pub captive_portal: Option<String>,
    #[serde(default)]
    pub mitm_enabled: bool,
    #[serde(default)]
    pub mitm_profile: Option<String>,
    pub shadowsocks: Option<ShadowsocksConfig>,
}

impl ListenerConfig {
    pub fn proxy_authentication_required(&self) -> bool {
        let has_local = self.auth.is_some() || !self.local_users.is_empty();
        self.allow_configured_users || (self.proxy_auth_enabled.unwrap_or(has_local) && has_local)
    }

    pub fn authentication_required(&self) -> bool {
        self.proxy_authentication_required() || self.captive_portal_enabled
    }

    pub fn portal<'a>(&self, ingress: &'a IngressConfig) -> Option<&'a CaptivePortalConfig> {
        if !self.captive_portal_enabled {
            return None;
        }
        let id = self.captive_portal.as_deref()?;
        ingress
            .captive_portals
            .iter()
            .find(|portal| portal.id == id && portal.enabled)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundProtocol {
    Http,
    Socks4,
    Socks5,
    Shadowsocks,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyAuthConfig {
    pub username: String,
    pub password: SecretRef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksConfig {
    pub method: String,
    pub password: SecretRef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    pub env: String,
}

impl SecretRef {
    pub fn resolve(&self) -> Result<Zeroizing<String>, ConfigError> {
        if self.env.is_empty()
            || !self
                .env
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return invalid(format!("invalid secret environment name {:?}", self.env));
        }
        if let Some(value) = secret_store()
            .read()
            .ok()
            .and_then(|secrets| secrets.get(&self.env).cloned())
        {
            return Ok(value);
        }
        let value =
            env::var(&self.env).map_err(|_| ConfigError::MissingSecret(self.env.clone()))?;
        if value.is_empty() {
            return Err(ConfigError::MissingSecret(self.env.clone()));
        }
        Ok(Zeroizing::new(value))
    }
}

#[derive(Debug, Clone, Copy)]
pub enum CipherMethod {
    Aead,
    Aead2022,
}
impl CipherMethod {
    pub fn parse(value: &str) -> Result<Self, ConfigError> {
        match value {
            "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" => Ok(Self::Aead),
            "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
            | "2022-blake3-chacha8-poly1305" => Ok(Self::Aead2022),
            _ => invalid(format!(
                "unsupported Shadowsocks method {value:?}; stream ciphers are disabled"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_telemetry_interval")]
    pub interval_seconds: u64,
}
impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_seconds: default_telemetry_interval(),
        }
    }
}
fn default_telemetry_interval() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasqueConfig {
    pub enabled: bool,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub cloudflare_api_token: Option<SecretRef>,
    #[serde(default)]
    pub mesh_return_gateway: Option<IpAddr>,
    #[serde(default)]
    pub load_balance: LoadBalance,
    pub tunnels: Vec<TunnelConfig>,
    #[serde(default = "default_mtu")]
    pub mtu: usize,
    #[serde(default = "default_packet_queue")]
    pub packet_queue_capacity: usize,
    #[serde(default = "default_tcp_buffer")]
    pub tcp_buffer_bytes: usize,
    #[serde(default = "default_udp_buffer")]
    pub udp_buffer_bytes: usize,
    #[serde(default = "default_reconnect")]
    pub reconnect_delay_ms: u64,
}
fn default_packet_queue() -> usize {
    1_024
}
fn default_tcp_buffer() -> usize {
    256 * 1024
}
fn default_udp_buffer() -> usize {
    64 * 1024
}
fn default_reconnect() -> u64 {
    1_000
}

impl MasqueConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !(15..=300).contains(&self.telemetry.interval_seconds) {
            return invalid("masque.telemetry.interval_seconds must be between 15 and 300");
        }
        if !self.enabled {
            if !self.tunnels.is_empty() {
                return invalid("masque.tunnels must be empty when MASQUE is disabled");
            }
            return Ok(());
        }
        if !(1..=10).contains(&self.tunnels.len()) {
            return invalid("masque requires between 1 and 10 tunnel definitions");
        }
        if self.packet_queue_capacity < 16 || self.packet_queue_capacity > 16_384 {
            return invalid("masque.packet_queue_capacity must be between 16 and 16384");
        }
        unique(self.tunnels.iter().map(|item| item.id.as_str()), "tunnel")?;
        for tunnel in &self.tunnels {
            if tunnel.id.is_empty() || tunnel.profile.is_empty() {
                return invalid("tunnel id and profile cannot be empty");
            }
            if tunnel.sni.contains('/') || tunnel.sni.is_empty() {
                return invalid(format!("tunnel {} has invalid SNI", tunnel.id));
            }
            if tunnel.weight == 0 {
                return invalid(format!("tunnel {} weight must be nonzero", tunnel.id));
            }
            if tunnel.assigned_ipv4.is_unspecified() && tunnel.assigned_ipv6.is_unspecified() {
                return invalid(format!(
                    "tunnel {} needs at least one assigned address",
                    tunnel.id
                ));
            }
            if let TunnelKind::Mesh(mesh) = &tunnel.kind
                && mesh.source_networks.is_empty()
            {
                return invalid(format!(
                    "mesh tunnel {} requires source_networks",
                    tunnel.id
                ));
            }
            // Secret references are validated at startup, before listeners open.
            let _ = tunnel.identity.device_token.resolve()?;
            if let Some(access) = &tunnel.identity.access {
                if let Some(client_id) = &access.client_id {
                    let _ = client_id.resolve()?;
                }
                if let Some(client_secret) = &access.client_secret {
                    let _ = client_secret.resolve()?;
                }
                if access.client_id.is_some() != access.client_secret.is_some() {
                    return invalid("Access client ID and secret must be configured together");
                }
                if let Some(assertion) = &access.assertion {
                    let _ = assertion.resolve()?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalance {
    #[default]
    RoundRobin,
    Latency,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    pub id: String,
    pub profile: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub kind: TunnelKind,
    pub endpoint: SocketAddr,
    pub sni: String,
    #[serde(default = "default_connect_authority")]
    pub connect_authority: String,
    #[serde(default = "default_connect_path")]
    pub connect_path: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
    pub identity: IdentityConfig,
    pub assigned_ipv4: IpAddr,
    pub assigned_ipv6: IpAddr,
}
fn default_connect_authority() -> String {
    "cloudflareaccess.com".to_owned()
}
fn default_connect_path() -> String {
    "/".to_owned()
}
fn default_weight() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TunnelKind {
    Standard,
    Mesh(MeshConfig),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConfig {
    pub source_networks: Vec<IpNet>,
    #[serde(default = "default_true")]
    pub install_default_routes: bool,
    #[serde(default = "default_true")]
    pub install_baseline_firewall: bool,
    #[serde(default)]
    pub nat_mode: bool,
    #[serde(default)]
    pub connector_token: Option<SecretRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    pub certificate_path: PathBuf,
    pub private_key_path: PathBuf,
    pub endpoint_public_key_base64: String,
    pub device_id: String,
    pub device_token: SecretRef,
    #[serde(default)]
    pub account_tag: Option<String>,
    pub access: Option<AccessConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessConfig {
    #[serde(default)]
    pub organization: Option<String>,
    pub client_id: Option<SecretRef>,
    pub client_secret: Option<SecretRef>,
    pub assertion: Option<SecretRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    pub enabled: bool,
    pub udp_listen: Vec<SocketAddr>,
    pub tcp_listen: Vec<SocketAddr>,
    pub dot_listen: Option<DnsTlsListener>,
    pub doh_listen: Option<DnsHttpListener>,
    pub upstreams: Vec<DnsUpstream>,
    #[serde(default = "default_dns_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_dns_message")]
    pub max_message_bytes: usize,
    #[serde(default)]
    pub default_action: DnsAction,
    pub rules: Vec<DnsRule>,
}
fn default_dns_timeout() -> u64 {
    5
}
fn default_dns_message() -> usize {
    4096
}

impl DnsConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        if self.upstreams.is_empty() {
            return invalid("dns.upstreams cannot be empty");
        }
        if self.udp_listen.is_empty()
            && self.tcp_listen.is_empty()
            && self.dot_listen.is_none()
            && self.doh_listen.is_none()
        {
            return invalid("DNS requires at least one listener");
        }
        if !(512..=65_535).contains(&self.max_message_bytes) || self.timeout_seconds == 0 {
            return invalid("invalid DNS message limit or timeout");
        }
        for upstream in &self.upstreams {
            match upstream {
                DnsUpstream::Doh { url } if url.scheme() != "https" || url.host_str().is_none() => {
                    return invalid("DoH upstream must be an absolute HTTPS URL");
                }
                DnsUpstream::Dot { server_name, .. } if server_name.is_empty() => {
                    return invalid("DoT server_name cannot be empty");
                }
                _ => {}
            }
        }
        unique(self.rules.iter().map(|rule| rule.id.as_str()), "DNS rule")?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsTlsListener {
    pub address: SocketAddr,
    pub certificate_path: PathBuf,
    pub private_key_path: PathBuf,
}

pub type DnsHttpListener = DnsTlsListener;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DnsUpstream {
    Doh {
        url: Url,
    },
    Dot {
        server_name: String,
        address: SocketAddr,
    },
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsAction {
    #[default]
    Forward,
    Reject,
    Redirect,
}
impl DnsAction {
    pub fn redirect_ip(self) -> Option<IpAddr> {
        match self {
            Self::Redirect => Some(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRule {
    pub id: String,
    pub domain_group: String,
    pub action: DnsAction,
    pub redirect_to: Option<IpAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    #[serde(default = "default_true")]
    pub kill_switch: bool,
    pub default_action: RouteAction,
    #[serde(default)]
    pub default_acl_action: AclAction,
    #[serde(default = "default_mesh_ingress_action")]
    pub mesh_ingress_default_action: AclAction,
    pub objects: NetworkObjects,
    pub rules: Vec<FirewallRule>,
    #[serde(default = "default_log_capacity")]
    pub log_capacity: usize,
}
fn default_log_capacity() -> usize {
    2_048
}
fn default_mesh_ingress_action() -> AclAction {
    AclAction::Reject
}

impl FirewallConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.log_capacity < 16 || self.log_capacity > 100_000 {
            return invalid("firewall.log_capacity must be between 16 and 100000");
        }
        if matches!(self.default_action, RouteAction::Tunnel) && !self.kill_switch {
            return invalid("global kill switch cannot be disabled with a tunnel default action");
        }
        unique(
            self.objects.ip_groups.iter().map(|item| item.name.as_str()),
            "IP group",
        )?;
        unique(
            self.objects
                .domain_groups
                .iter()
                .map(|item| item.name.as_str()),
            "domain group",
        )?;
        unique(
            self.objects
                .port_groups
                .iter()
                .map(|item| item.name.as_str()),
            "port group",
        )?;
        unique(
            self.objects
                .region_groups
                .iter()
                .map(|item| item.name.as_str()),
            "region group",
        )?;
        unique(
            self.rules.iter().map(|rule| rule.id.as_str()),
            "firewall rule",
        )?;
        for rule in &self.rules {
            for name in rule.sources.iter().chain(rule.destinations.iter()) {
                if !self
                    .objects
                    .ip_groups
                    .iter()
                    .any(|group| group.name == *name)
                {
                    return invalid(format!(
                        "rule {} references unknown IP group {name}",
                        rule.id
                    ));
                }
            }
            for name in &rule.domain_groups {
                if !self
                    .objects
                    .domain_groups
                    .iter()
                    .any(|group| group.name == *name)
                {
                    return invalid(format!(
                        "rule {} references unknown domain group {name}",
                        rule.id
                    ));
                }
            }
            for name in &rule.port_groups {
                if !self
                    .objects
                    .port_groups
                    .iter()
                    .any(|group| group.name == *name)
                {
                    return invalid(format!(
                        "rule {} references unknown port group {name}",
                        rule.id
                    ));
                }
            }
            if matches!(
                rule.action,
                RouteAction::WireGuard | RouteAction::Tunnel | RouteAction::OpenVpn
            ) && rule.tunnel_pool.as_ref().is_none_or(Vec::is_empty)
            {
                return invalid(format!(
                    "rule {} must name at least one exit in tunnel_pool",
                    rule.id
                ));
            }
            if matches!(rule.kind, RuleKind::Acl | RuleKind::MeshIngress)
                && !matches!(rule.action, RouteAction::Direct | RouteAction::Reject)
            {
                return invalid(format!(
                    "ACL or Mesh ingress rule {} must use direct (allow) or reject",
                    rule.id
                ));
            }
        }
        Ok(())
    }
}

fn unique<'a>(values: impl Iterator<Item = &'a str>, kind: &str) -> Result<(), ConfigError> {
    let mut seen = HashSet::new();
    for value in values {
        if value.is_empty() || !seen.insert(value) {
            return invalid(format!("empty or duplicate {kind} name {value:?}"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    Direct,
    Reject,
    Tunnel,
    WireGuard,
    OpenVpn,
}
impl RouteAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Reject => "reject",
            Self::Tunnel => "tunnel",
            Self::WireGuard => "wireguard",
            Self::OpenVpn => "openvpn",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclAction {
    #[default]
    Allow,
    Reject,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    #[default]
    Route,
    Acl,
    MeshIngress,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkObjects {
    #[serde(default)]
    pub ip_groups: Vec<IpGroup>,
    #[serde(default)]
    pub domain_groups: Vec<DomainGroup>,
    #[serde(default)]
    pub port_groups: Vec<PortGroup>,
    #[serde(default)]
    pub region_groups: Vec<RegionGroup>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpGroup {
    pub name: String,
    pub networks: Vec<IpNet>,
    #[serde(default)]
    pub addresses: Vec<IpAddr>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainGroup {
    pub name: String,
    pub domains: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortGroup {
    pub name: String,
    pub ranges: Vec<PortRange>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegionGroup {
    pub name: String,
    pub country_codes: Vec<String>,
    #[serde(default)]
    pub networks: Vec<IpNet>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    pub id: String,
    pub priority: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub kind: RuleKind,
    pub action: RouteAction,
    #[serde(default)]
    pub proxy_list: Vec<String>,
    pub protocols: Vec<ProtocolSelector>,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub custom_sources: Vec<IpNet>,
    #[serde(default)]
    pub destinations: Vec<String>,
    #[serde(default)]
    pub custom_destinations: Vec<IpNet>,
    #[serde(default)]
    pub domain_groups: Vec<String>,
    #[serde(default)]
    pub custom_domains: Vec<String>,
    #[serde(default)]
    pub port_groups: Vec<String>,
    #[serde(default)]
    pub custom_ports: Vec<PortRange>,
    #[serde(default)]
    pub region_groups: Vec<String>,
    #[serde(default)]
    pub match_opposite_source: bool,
    #[serde(default)]
    pub match_opposite_destination: bool,
    #[serde(default)]
    pub match_opposite_port: bool,
    #[serde(default = "default_true")]
    pub log: bool,
    pub tunnel_pool: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolSelector {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardConfig {
    pub enabled: bool,
    pub profiles: Vec<WireGuardProfile>,
}
impl WireGuardConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled && !self.profiles.is_empty() {
            return invalid("wireguard.profiles requires wireguard.enabled");
        }
        unique(
            self.profiles.iter().map(|profile| profile.name.as_str()),
            "WireGuard profile",
        )?;
        for profile in &self.profiles {
            if profile.clients.is_empty() {
                return invalid(format!(
                    "WireGuard profile {} has no scoped clients",
                    profile.name
                ));
            }
            if profile.peers.is_empty() {
                return invalid(format!("WireGuard profile {} has no peers", profile.name));
            }
            let _ = profile.private_key.resolve()?;
            for peer in &profile.peers {
                if peer.endpoint.is_none() || peer.allowed_ips.is_empty() {
                    return invalid(format!(
                        "WireGuard peer {} requires an endpoint and allowed_ips",
                        peer.name
                    ));
                }
                if let Some(key) = &peer.preshared_key {
                    let _ = key.resolve()?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardProfile {
    pub name: String,
    pub interface: String,
    pub private_key: SecretRef,
    pub address: IpNet,
    pub listen_port: Option<u16>,
    pub dns: Vec<IpAddr>,
    pub peers: Vec<WireGuardPeer>,
    pub clients: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardPeer {
    pub name: String,
    pub public_key: String,
    pub preshared_key: Option<SecretRef>,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<IpNet>,
    pub persistent_keepalive_seconds: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVpnConfig {
    pub enabled: bool,
    #[serde(default)]
    pub profiles: Vec<OpenVpnProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVpnProfile {
    pub name: String,
    pub interface: String,
    pub config_path: PathBuf,
    #[serde(default)]
    pub clients: Vec<String>,
}

impl OpenVpnConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled && !self.profiles.is_empty() {
            return invalid("openvpn.profiles requires openvpn.enabled");
        }
        unique(
            self.profiles.iter().map(|profile| profile.name.as_str()),
            "OpenVPN profile",
        )?;
        for profile in &self.profiles {
            if profile.interface.is_empty()
                || profile.interface.len() > 15
                || !profile
                    .interface
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            {
                return invalid(format!(
                    "OpenVPN profile {} has an invalid interface",
                    profile.name
                ));
            }
            if profile.config_path.as_os_str().is_empty() {
                return invalid(format!(
                    "OpenVPN profile {} requires a configuration file",
                    profile.name
                ));
            }
        }
        Ok(())
    }
}

pub const LEGACY_MITM_PROFILE_ID: &str = "legacy";
const MAX_MITM_PROFILES: usize = 128;
const MAX_MITM_RULES: usize = 256;
const MAX_TRANSPARENT_MITM_RULES: usize = 1_024;
const MAX_MITM_BODY_CONFIG_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitigationConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub generate_ca: bool,
    #[serde(default)]
    pub ca_certificate_path: Option<PathBuf>,
    #[serde(default)]
    pub ca_private_key_path: Option<PathBuf>,
    #[serde(default)]
    pub upstream_ca_certificate_paths: Vec<PathBuf>,
    #[serde(default = "default_capture_limit")]
    pub max_capture_bytes: usize,
    #[serde(default = "default_true")]
    pub trust_service_enabled: bool,
    #[serde(default)]
    pub capture: MitmCaptureConfig,
    #[serde(default)]
    pub retention: MitmRetentionConfig,
    #[serde(default)]
    pub resources: MitmResourceConfig,
    #[serde(default)]
    pub timeouts: MitmTimeoutConfig,
    #[serde(default)]
    pub profiles: Vec<MitmProfile>,
    #[serde(default)]
    pub transparent: TransparentMitmConfig,
    #[serde(default)]
    pub rules: Vec<PayloadRule>,
}

fn default_capture_limit() -> usize {
    64 * 1024
}

impl Default for MitigationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            generate_ca: true,
            ca_certificate_path: None,
            ca_private_key_path: None,
            upstream_ca_certificate_paths: Vec::new(),
            max_capture_bytes: default_capture_limit(),
            trust_service_enabled: true,
            capture: MitmCaptureConfig::default(),
            retention: MitmRetentionConfig::default(),
            resources: MitmResourceConfig::default(),
            timeouts: MitmTimeoutConfig::default(),
            profiles: Vec::new(),
            transparent: TransparentMitmConfig::default(),
            rules: Vec::new(),
        }
    }
}

impl MitigationConfig {
    pub fn legacy_profile(&self) -> Option<MitmProfile> {
        if self.rules.is_empty() {
            return None;
        }
        let mut domain_groups = self
            .rules
            .iter()
            .map(|rule| rule.domain_group.clone())
            .collect::<Vec<_>>();
        domain_groups.sort();
        domain_groups.dedup();
        Some(MitmProfile {
            id: LEGACY_MITM_PROFILE_ID.to_owned(),
            name: "Legacy mitigation".to_owned(),
            enabled: true,
            filters: MitmFilters {
                include: MitmMatchCriteria {
                    domain_groups,
                    ..MitmMatchCriteria::default()
                },
                exclude: MitmMatchCriteria::default(),
            },
            modifications: self
                .rules
                .iter()
                .map(|rule| MitmModificationRule {
                    id: rule.id.clone(),
                    enabled: true,
                    direction: rule.direction,
                    action: MitmModification::ReplaceText {
                        pattern: rule.pattern.clone(),
                        replacement: rule.replacement.clone(),
                    },
                })
                .collect(),
            capture: Some(MitmCaptureConfig {
                enabled: true,
                max_body_bytes: self.max_capture_bytes,
                ..MitmCaptureConfig::default()
            }),
            interactive: None,
            saved_responses: Vec::new(),
            retention: None,
            resources: None,
            block_udp_443: false,
        })
    }

    pub fn profiles_including_legacy(&self) -> Vec<MitmProfile> {
        let mut profiles = self.profiles.clone();
        profiles.extend(self.legacy_profile());
        profiles
    }

    fn validate(
        &self,
        objects: &NetworkObjects,
        listeners: &[ListenerConfig],
    ) -> Result<(), ConfigError> {
        if self.max_capture_bytes > 1024 * 1024 {
            return invalid("mitigation.max_capture_bytes cannot exceed 1 MiB");
        }
        if self.ca_certificate_path.is_some() != self.ca_private_key_path.is_some() {
            return invalid("TLS mitigation requires both CA certificate and private key paths");
        }
        if self.upstream_ca_certificate_paths.len() > 32
            || self
                .upstream_ca_certificate_paths
                .iter()
                .any(|path| path.as_os_str().is_empty())
        {
            return invalid(
                "mitigation upstream CA paths must be nonempty and limited to 32 entries",
            );
        }
        self.capture.validate("mitigation.capture")?;
        self.retention.validate("mitigation.retention")?;
        self.resources.validate()?;
        self.timeouts.validate()?;
        if self.profiles.len() > MAX_MITM_PROFILES {
            return invalid(format!(
                "mitigation.profiles cannot exceed {MAX_MITM_PROFILES} entries"
            ));
        }
        unique(
            self.profiles.iter().map(|profile| profile.id.as_str()),
            "MITM profile",
        )?;
        for profile in &self.profiles {
            profile.validate(objects)?;
        }
        if self.rules.len() > MAX_MITM_RULES {
            return invalid(format!(
                "legacy mitigation.rules cannot exceed {MAX_MITM_RULES} entries"
            ));
        }
        unique(
            self.rules.iter().map(|rule| rule.id.as_str()),
            "legacy mitigation rule",
        )?;
        for rule in &self.rules {
            validate_config_id(&rule.id, "legacy mitigation rule")?;
            if !objects
                .domain_groups
                .iter()
                .any(|group| group.name == rule.domain_group)
            {
                return invalid(format!(
                    "legacy mitigation rule {} references unknown domain group {}",
                    rule.id, rule.domain_group
                ));
            }
            if rule.pattern.is_empty()
                || rule.pattern.len() > MAX_MITM_BODY_CONFIG_BYTES
                || rule.replacement.len() > MAX_MITM_BODY_CONFIG_BYTES
            {
                return invalid(format!(
                    "legacy mitigation rule {} has an empty or oversized pattern/replacement",
                    rule.id
                ));
            }
        }
        if self.enabled
            && !self.generate_ca
            && self.ca_certificate_path.is_none()
            && (self.profiles.iter().any(|profile| profile.enabled) || !self.rules.is_empty())
        {
            return invalid(
                "enabled MITM profiles require managed CA generation or both legacy CA paths",
            );
        }
        let profiles = self.profiles_including_legacy();
        self.transparent.validate(&profiles, objects)?;
        for listener in listeners {
            if listener.mitm_enabled && listener.mitm_profile.is_none() {
                return invalid(format!(
                    "listener {} enables MITM without a mitm_profile",
                    listener.name
                ));
            }
            if let Some(profile_id) = &listener.mitm_profile {
                let profile = profiles
                    .iter()
                    .find(|profile| profile.id == *profile_id)
                    .ok_or_else(|| {
                        ConfigError::Invalid(format!(
                            "listener {} references unknown MITM profile {profile_id}",
                            listener.name
                        ))
                    })?;
                if listener.mitm_enabled && !profile.enabled {
                    return invalid(format!(
                        "listener {} references disabled MITM profile {profile_id}",
                        listener.name
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitmProfile {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub filters: MitmFilters,
    #[serde(default)]
    pub modifications: Vec<MitmModificationRule>,
    #[serde(default)]
    pub capture: Option<MitmCaptureConfig>,
    #[serde(default)]
    pub interactive: Option<MitmInterceptConfig>,
    #[serde(default)]
    pub saved_responses: Vec<MitmSavedResponseRule>,
    #[serde(default)]
    pub retention: Option<MitmRetentionConfig>,
    #[serde(default)]
    pub resources: Option<MitmResourceConfig>,
    #[serde(default)]
    pub block_udp_443: bool,
}

impl MitmProfile {
    fn validate(&self, objects: &NetworkObjects) -> Result<(), ConfigError> {
        validate_config_id(&self.id, "MITM profile")?;
        if self.id == LEGACY_MITM_PROFILE_ID {
            return invalid("MITM profile ID 'legacy' is reserved for legacy mitigation rules");
        }
        if self.name.trim().is_empty()
            || self.name.len() > 120
            || self.name.chars().any(char::is_control)
        {
            return invalid(format!(
                "MITM profile {} requires a name of at most 120 printable characters",
                self.id
            ));
        }
        self.filters.validate(&self.id, objects)?;
        if self.modifications.len() > MAX_MITM_RULES {
            return invalid(format!(
                "MITM profile {} has too many modification rules",
                self.id
            ));
        }
        unique(
            self.modifications.iter().map(|rule| rule.id.as_str()),
            "MITM modification rule",
        )?;
        for rule in &self.modifications {
            rule.validate(&self.id)?;
        }
        if let Some(capture) = &self.capture {
            capture.validate(&format!("MITM profile {} capture", self.id))?;
        }
        if let Some(interactive) = &self.interactive {
            interactive.validate(&self.id)?;
        }
        if self.saved_responses.len() > MAX_MITM_RULES {
            return invalid(format!(
                "MITM profile {} has too many saved-response rules",
                self.id
            ));
        }
        unique(
            self.saved_responses.iter().map(|rule| rule.id.as_str()),
            "MITM saved-response rule",
        )?;
        for rule in &self.saved_responses {
            rule.validate(&self.id, objects)?;
        }
        if let Some(retention) = &self.retention {
            retention.validate(&format!("MITM profile {} retention", self.id))?;
        }
        if let Some(resources) = &self.resources {
            resources.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitmFilters {
    #[serde(default)]
    pub include: MitmMatchCriteria,
    #[serde(default)]
    pub exclude: MitmMatchCriteria,
}

impl MitmFilters {
    fn validate(&self, profile_id: &str, objects: &NetworkObjects) -> Result<(), ConfigError> {
        self.include.validate(profile_id, "include", objects)?;
        self.exclude.validate(profile_id, "exclude", objects)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitmMatchCriteria {
    #[serde(default)]
    pub protocols: Vec<MitmProtocol>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub ports: Vec<PortRange>,
    #[serde(default)]
    pub domain_groups: Vec<String>,
    #[serde(default)]
    pub custom_domains: Vec<String>,
    #[serde(default)]
    pub url_paths: Vec<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub applications: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitmProtocol {
    Http1,
    Http2,
    #[serde(rename = "websocket", alias = "web_socket")]
    WebSocket,
    Tls,
    Tcp,
    Udp,
    Quic,
}

impl MitmMatchCriteria {
    fn validate(
        &self,
        profile_id: &str,
        kind: &str,
        objects: &NetworkObjects,
    ) -> Result<(), ConfigError> {
        let context = format!("MITM profile {profile_id} {kind} filter");
        for (name, len) in [
            ("protocols", self.protocols.len()),
            ("hosts", self.hosts.len()),
            ("ports", self.ports.len()),
            ("domain_groups", self.domain_groups.len()),
            ("custom_domains", self.custom_domains.len()),
            ("url_paths", self.url_paths.len()),
            ("methods", self.methods.len()),
            ("applications", self.applications.len()),
        ] {
            if len > MAX_MITM_RULES {
                return invalid(format!(
                    "{context} {name} cannot exceed {MAX_MITM_RULES} entries"
                ));
            }
        }
        let mut protocols = HashSet::new();
        for protocol in &self.protocols {
            if !protocols.insert(protocol) {
                return invalid(format!("{context} contains a duplicate protocol"));
            }
        }
        unique(self.hosts.iter().map(String::as_str), "MITM host filter")?;
        for host in &self.hosts {
            validate_host(host, false, &context)?;
        }
        unique(
            self.custom_domains.iter().map(String::as_str),
            "MITM custom-domain filter",
        )?;
        for domain in &self.custom_domains {
            validate_host(domain, true, &context)?;
        }
        unique(
            self.domain_groups.iter().map(String::as_str),
            "MITM domain-group filter",
        )?;
        for name in &self.domain_groups {
            if !objects
                .domain_groups
                .iter()
                .any(|group| group.name == *name)
            {
                return invalid(format!("{context} references unknown domain group {name}"));
            }
        }
        validate_port_ranges(&self.ports, &context)?;
        unique(
            self.url_paths.iter().map(String::as_str),
            "MITM URL-path filter",
        )?;
        for path in &self.url_paths {
            validate_normalized_path(path, &context)?;
        }
        let mut methods = HashSet::new();
        for method in &self.methods {
            validate_method(method, &context)?;
            if !methods.insert(method.to_ascii_uppercase()) {
                return invalid(format!("{context} contains duplicate HTTP method {method}"));
            }
        }
        unique(
            self.applications.iter().map(String::as_str),
            "MITM application filter",
        )?;
        for application in &self.applications {
            if application.trim().is_empty()
                || application.len() > 128
                || application.chars().any(char::is_control)
            {
                return invalid(format!("{context} contains an invalid application name"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitmCaptureConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub request_headers: bool,
    #[serde(default = "default_true")]
    pub response_headers: bool,
    #[serde(default = "default_true")]
    pub request_bodies: bool,
    #[serde(default = "default_true")]
    pub response_bodies: bool,
    #[serde(default = "default_true")]
    pub packets: bool,
    #[serde(default = "default_true")]
    pub stream_chunks: bool,
    #[serde(default = "default_true")]
    pub redact_sensitive: bool,
    #[serde(default = "default_mitm_header_limit")]
    pub max_header_bytes: usize,
    #[serde(default = "default_capture_limit")]
    pub max_body_bytes: usize,
    #[serde(default = "default_mitm_packet_limit")]
    pub max_packet_bytes: usize,
    #[serde(default = "default_capture_limit")]
    pub max_stream_chunk_bytes: usize,
}

fn default_mitm_header_limit() -> usize {
    32 * 1024
}
fn default_mitm_packet_limit() -> usize {
    2 * 1024
}

impl Default for MitmCaptureConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            request_headers: true,
            response_headers: true,
            request_bodies: true,
            response_bodies: true,
            packets: true,
            stream_chunks: true,
            redact_sensitive: true,
            max_header_bytes: default_mitm_header_limit(),
            max_body_bytes: default_capture_limit(),
            max_packet_bytes: default_mitm_packet_limit(),
            max_stream_chunk_bytes: default_capture_limit(),
        }
    }
}

impl MitmCaptureConfig {
    fn validate(&self, context: &str) -> Result<(), ConfigError> {
        if !(128..=1024 * 1024).contains(&self.max_header_bytes) {
            return invalid(format!(
                "{context}.max_header_bytes must be between 128 bytes and 1 MiB"
            ));
        }
        if self.max_body_bytes > MAX_MITM_BODY_CONFIG_BYTES {
            return invalid(format!("{context}.max_body_bytes cannot exceed 16 MiB"));
        }
        if self.max_packet_bytes > 65_535 {
            return invalid(format!(
                "{context}.max_packet_bytes cannot exceed 65535 bytes"
            ));
        }
        if self.max_stream_chunk_bytes > 1024 * 1024 {
            return invalid(format!(
                "{context}.max_stream_chunk_bytes cannot exceed 1 MiB"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitmRetentionConfig {
    #[serde(default = "default_mitm_retention")]
    pub retention_seconds: u64,
    #[serde(default = "default_mitm_flow_quota")]
    pub max_flows: usize,
    #[serde(default = "default_mitm_message_quota")]
    pub max_messages: usize,
    #[serde(default = "default_mitm_packet_quota")]
    pub max_packets: usize,
    #[serde(default = "default_mitm_storage_quota")]
    pub max_stored_bytes: u64,
    #[serde(default = "default_saved_response_quota")]
    pub saved_response_max_count: usize,
    #[serde(default = "default_saved_response_bytes")]
    pub saved_response_max_bytes: u64,
    #[serde(default = "default_mitm_cleanup_batch")]
    pub cleanup_batch_size: usize,
}

fn default_mitm_retention() -> u64 {
    86_400
}
fn default_mitm_flow_quota() -> usize {
    100_000
}
fn default_mitm_message_quota() -> usize {
    500_000
}
fn default_mitm_packet_quota() -> usize {
    1_000_000
}
fn default_mitm_storage_quota() -> u64 {
    1024 * 1024 * 1024
}
fn default_saved_response_quota() -> usize {
    1_000
}
fn default_saved_response_bytes() -> u64 {
    256 * 1024 * 1024
}
fn default_mitm_cleanup_batch() -> usize {
    256
}

impl Default for MitmRetentionConfig {
    fn default() -> Self {
        Self {
            retention_seconds: default_mitm_retention(),
            max_flows: default_mitm_flow_quota(),
            max_messages: default_mitm_message_quota(),
            max_packets: default_mitm_packet_quota(),
            max_stored_bytes: default_mitm_storage_quota(),
            saved_response_max_count: default_saved_response_quota(),
            saved_response_max_bytes: default_saved_response_bytes(),
            cleanup_batch_size: default_mitm_cleanup_batch(),
        }
    }
}

impl MitmRetentionConfig {
    fn validate(&self, context: &str) -> Result<(), ConfigError> {
        if self.retention_seconds > 365 * 24 * 60 * 60 {
            return invalid(format!(
                "{context}.retention_seconds cannot exceed one year"
            ));
        }
        if self.max_flows == 0
            || self.max_flows > 10_000_000
            || self.max_messages == 0
            || self.max_messages > 50_000_000
            || self.max_packets == 0
            || self.max_packets > 100_000_000
        {
            return invalid(format!(
                "{context} flow/message/packet quotas must be nonzero and bounded"
            ));
        }
        if self.max_stored_bytes == 0 || self.max_stored_bytes > 1024 * 1024 * 1024 * 1024 {
            return invalid(format!(
                "{context}.max_stored_bytes must be between 1 byte and 1 TiB"
            ));
        }
        if self.saved_response_max_count == 0
            || self.saved_response_max_count > 100_000
            || self.saved_response_max_bytes == 0
            || self.saved_response_max_bytes > 1024 * 1024 * 1024 * 1024
        {
            return invalid(format!(
                "{context} saved-response quotas must be nonzero and bounded"
            ));
        }
        if self.cleanup_batch_size == 0 || self.cleanup_batch_size > 10_000 {
            return invalid(format!(
                "{context}.cleanup_batch_size must be between 1 and 10000"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitmResourceConfig {
    #[serde(default = "default_mitm_flow_concurrency")]
    pub max_concurrent_flows: usize,
    #[serde(default = "default_mitm_stream_concurrency")]
    pub max_concurrent_streams: usize,
    #[serde(default = "default_mitm_intercepts")]
    pub max_pending_intercepts: usize,
    #[serde(default = "default_mitm_intercept_bytes")]
    pub max_pending_intercept_bytes: usize,
    #[serde(default = "default_mitm_capture_queue")]
    pub capture_queue_capacity: usize,
    #[serde(default = "default_event_capacity")]
    pub event_queue_capacity: usize,
    #[serde(default = "default_mitm_certificate_cache")]
    pub certificate_cache_capacity: usize,
    #[serde(default = "default_mitm_certificate_ttl")]
    pub certificate_cache_ttl_seconds: u64,
    #[serde(default = "default_mitm_certificate_concurrency")]
    pub certificate_generation_concurrency: usize,
}

fn default_mitm_flow_concurrency() -> usize {
    256
}
fn default_mitm_stream_concurrency() -> usize {
    1_024
}
fn default_mitm_intercepts() -> usize {
    32
}
fn default_mitm_intercept_bytes() -> usize {
    8 * 1024 * 1024
}
fn default_mitm_capture_queue() -> usize {
    1_024
}
fn default_mitm_certificate_cache() -> usize {
    256
}
fn default_mitm_certificate_ttl() -> u64 {
    3_600
}
fn default_mitm_certificate_concurrency() -> usize {
    4
}

impl Default for MitmResourceConfig {
    fn default() -> Self {
        Self {
            max_concurrent_flows: default_mitm_flow_concurrency(),
            max_concurrent_streams: default_mitm_stream_concurrency(),
            max_pending_intercepts: default_mitm_intercepts(),
            max_pending_intercept_bytes: default_mitm_intercept_bytes(),
            capture_queue_capacity: default_mitm_capture_queue(),
            event_queue_capacity: default_event_capacity(),
            certificate_cache_capacity: default_mitm_certificate_cache(),
            certificate_cache_ttl_seconds: default_mitm_certificate_ttl(),
            certificate_generation_concurrency: default_mitm_certificate_concurrency(),
        }
    }
}

impl MitmResourceConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.max_concurrent_flows == 0
            || self.max_concurrent_flows > 100_000
            || self.max_concurrent_streams == 0
            || self.max_concurrent_streams > 1_000_000
            || self.max_pending_intercepts == 0
            || self.max_pending_intercepts > 4_096
        {
            return invalid(
                "MITM flow, stream, and intercept concurrency limits must be nonzero and bounded",
            );
        }
        if self.max_pending_intercept_bytes == 0
            || self.max_pending_intercept_bytes > 1024 * 1024 * 1024
        {
            return invalid("MITM pending-intercept memory must be between 1 byte and 1 GiB");
        }
        if self.capture_queue_capacity == 0
            || self.capture_queue_capacity > 65_536
            || self.event_queue_capacity == 0
            || self.event_queue_capacity > 65_536
            || self.certificate_cache_capacity == 0
            || self.certificate_cache_capacity > 100_000
        {
            return invalid(
                "MITM queue and certificate-cache capacities must be nonzero and bounded",
            );
        }
        if self.certificate_cache_ttl_seconds == 0
            || self.certificate_cache_ttl_seconds > 86_400
            || self.certificate_generation_concurrency == 0
            || self.certificate_generation_concurrency > 64
        {
            return invalid(
                "MITM certificate-cache TTL and generation concurrency are outside their bounds",
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitmTimeoutConfig {
    #[serde(default = "default_connect_timeout")]
    pub handshake_timeout_seconds: u64,
    #[serde(default = "default_mitm_body_timeout")]
    pub body_timeout_seconds: u64,
    #[serde(default = "default_mitm_intercept_timeout")]
    pub intercept_timeout_seconds: u64,
    #[serde(default = "default_mitm_stop_timeout")]
    pub stop_timeout_seconds: u64,
}

fn default_mitm_body_timeout() -> u64 {
    30
}
fn default_mitm_intercept_timeout() -> u64 {
    60
}
fn default_mitm_stop_timeout() -> u64 {
    30
}

impl Default for MitmTimeoutConfig {
    fn default() -> Self {
        Self {
            handshake_timeout_seconds: default_connect_timeout(),
            body_timeout_seconds: default_mitm_body_timeout(),
            intercept_timeout_seconds: default_mitm_intercept_timeout(),
            stop_timeout_seconds: default_mitm_stop_timeout(),
        }
    }
}

impl MitmTimeoutConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.handshake_timeout_seconds == 0
            || self.handshake_timeout_seconds > 300
            || self.body_timeout_seconds == 0
            || self.body_timeout_seconds > 3_600
            || self.intercept_timeout_seconds == 0
            || self.intercept_timeout_seconds > 3_600
            || self.stop_timeout_seconds == 0
            || self.stop_timeout_seconds > 300
        {
            return invalid("MITM handshake/body/intercept/stop timeouts are outside their bounds");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitmInterceptConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub timeout_action: InterceptTimeoutAction,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptTimeoutAction {
    Continue,
    #[default]
    Drop,
}

impl MitmInterceptConfig {
    fn validate(&self, profile_id: &str) -> Result<(), ConfigError> {
        if self
            .timeout_seconds
            .is_some_and(|timeout| timeout == 0 || timeout > 3_600)
        {
            return invalid(format!(
                "MITM profile {profile_id} interactive timeout must be between 1 and 3600 seconds"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitmModificationRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub direction: TrafficDirection,
    pub action: MitmModification,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MitmModification {
    SetHeader {
        name: String,
        value: String,
    },
    RemoveHeader {
        name: String,
    },
    SetStatus {
        status: u16,
    },
    SetUrl {
        url: Url,
    },
    SetMethod {
        method: String,
    },
    SetBody {
        value: String,
    },
    SetBodyBytes {
        value_hex: String,
    },
    ReplaceText {
        pattern: String,
        replacement: String,
    },
    ReplaceBytes {
        pattern_hex: String,
        replacement_hex: String,
    },
}

impl MitmModificationRule {
    fn validate(&self, profile_id: &str) -> Result<(), ConfigError> {
        validate_config_id(&self.id, "MITM modification rule")?;
        let context = format!("MITM profile {profile_id} modification rule {}", self.id);
        match &self.action {
            MitmModification::SetHeader { name, value } => {
                validate_header_name(name, &context)?;
                if value.len() > 65_536
                    || value.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0))
                {
                    return invalid(format!(
                        "{context} header value is oversized or contains forbidden characters"
                    ));
                }
            }
            MitmModification::RemoveHeader { name } => validate_header_name(name, &context)?,
            MitmModification::SetStatus { status } => {
                if self.direction != TrafficDirection::Response || !(200..=599).contains(status) {
                    return invalid(format!(
                        "{context} must be response-only with a final status between 200 and 599"
                    ));
                }
            }
            MitmModification::SetUrl { url } => {
                if self.direction != TrafficDirection::Request
                    || !matches!(url.scheme(), "http" | "https")
                    || url.host_str().is_none()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.fragment().is_some()
                {
                    return invalid(format!(
                        "{context} requires a request-only absolute HTTP(S) URL without credentials or a fragment"
                    ));
                }
            }
            MitmModification::SetMethod { method } => {
                if self.direction != TrafficDirection::Request {
                    return invalid(format!("{context} method changes must be request-only"));
                }
                validate_method(method, &context)?;
            }
            MitmModification::SetBody { value } => {
                if value.len() > MAX_MITM_BODY_CONFIG_BYTES {
                    return invalid(format!("{context} body exceeds 16 MiB"));
                }
            }
            MitmModification::SetBodyBytes { value_hex } => {
                validate_hex(value_hex, true, &context)?
            }
            MitmModification::ReplaceText {
                pattern,
                replacement,
            } => {
                if pattern.is_empty()
                    || pattern.len() > MAX_MITM_BODY_CONFIG_BYTES
                    || replacement.len() > MAX_MITM_BODY_CONFIG_BYTES
                {
                    return invalid(format!(
                        "{context} requires a nonempty pattern and bounded text values"
                    ));
                }
            }
            MitmModification::ReplaceBytes {
                pattern_hex,
                replacement_hex,
            } => {
                validate_hex(pattern_hex, false, &context)?;
                validate_hex(replacement_hex, true, &context)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitmSavedResponseRule {
    pub id: String,
    pub saved_response_id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub matcher: SavedResponseMatcher,
    #[serde(default)]
    pub apply_response_modifications: bool,
}

impl MitmSavedResponseRule {
    fn validate(&self, profile_id: &str, objects: &NetworkObjects) -> Result<(), ConfigError> {
        validate_config_id(&self.id, "MITM saved-response rule")?;
        validate_config_id(&self.saved_response_id, "saved response")?;
        self.matcher.validate(profile_id, &self.id, objects)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedResponseMatcher {
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub scheme: Option<MitmScheme>,
    #[serde(default)]
    pub authority: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub body: Option<SavedResponseBodyMatcher>,
    #[serde(default)]
    pub device: Option<SavedResponseDeviceMatcher>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitmScheme {
    Http,
    Https,
}

impl SavedResponseMatcher {
    fn validate(
        &self,
        profile_id: &str,
        rule_id: &str,
        objects: &NetworkObjects,
    ) -> Result<(), ConfigError> {
        let context = format!("MITM profile {profile_id} saved-response rule {rule_id}");
        if let Some(method) = &self.method {
            validate_method(method, &context)?;
        }
        if let Some(authority) = &self.authority {
            validate_host(authority, false, &context)?;
        }
        if self.port == Some(0) {
            return invalid(format!("{context} port must be nonzero"));
        }
        if let Some(path) = &self.path {
            validate_normalized_path(path, &context)?;
        }
        if let Some(query) = &self.query
            && (query.len() > 16_384 || query.chars().any(char::is_control) || query.contains('#'))
        {
            return invalid(format!("{context} query is invalid or oversized"));
        }
        if let Some(body) = &self.body {
            match body {
                SavedResponseBodyMatcher::Text { value }
                    if value.len() > MAX_MITM_BODY_CONFIG_BYTES =>
                {
                    return invalid(format!("{context} text body matcher exceeds 16 MiB"));
                }
                SavedResponseBodyMatcher::Bytes { value_hex } => {
                    validate_hex(value_hex, true, &context)?
                }
                _ => {}
            }
        }
        if let Some(device) = &self.device {
            device.validate(&context, objects)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SavedResponseBodyMatcher {
    Text { value: String },
    Bytes { value_hex: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedResponseDeviceMatcher {
    #[serde(default)]
    pub macs: Vec<MacAddress>,
    #[serde(default)]
    pub addresses: Vec<IpAddr>,
    #[serde(default)]
    pub networks: Vec<IpNet>,
    #[serde(default)]
    pub ip_groups: Vec<String>,
}

impl SavedResponseDeviceMatcher {
    fn validate(&self, context: &str, objects: &NetworkObjects) -> Result<(), ConfigError> {
        if self.macs.is_empty()
            && self.addresses.is_empty()
            && self.networks.is_empty()
            && self.ip_groups.is_empty()
        {
            return invalid(format!("{context} device matcher cannot be empty"));
        }
        if self.macs.len() + self.addresses.len() + self.networks.len() + self.ip_groups.len()
            > MAX_MITM_RULES
        {
            return invalid(format!("{context} device matcher has too many selectors"));
        }
        let mut macs = HashSet::new();
        for mac in &self.macs {
            if !macs.insert(mac) {
                return invalid(format!("{context} contains duplicate MAC {mac}"));
            }
        }
        let mut addresses = HashSet::new();
        for address in &self.addresses {
            if address.is_unspecified() || !addresses.insert(address) {
                return invalid(format!(
                    "{context} contains an unspecified or duplicate client address"
                ));
            }
        }
        validate_networks(&self.networks, context)?;
        unique(
            self.ip_groups.iter().map(String::as_str),
            "saved-response IP group",
        )?;
        for name in &self.ip_groups {
            if !objects.ip_groups.iter().any(|group| group.name == *name) {
                return invalid(format!("{context} references unknown IP group {name}"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransparentMitmConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub default_profile: Option<String>,
    #[serde(default)]
    pub rules: Vec<TransparentMitmRule>,
    #[serde(default)]
    pub quic_action: QuicAction,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicAction {
    #[default]
    Pass,
    Block,
}

impl TransparentMitmConfig {
    fn validate(
        &self,
        profiles: &[MitmProfile],
        objects: &NetworkObjects,
    ) -> Result<(), ConfigError> {
        if self.rules.len() > MAX_TRANSPARENT_MITM_RULES {
            return invalid(format!(
                "transparent MITM rules cannot exceed {MAX_TRANSPARENT_MITM_RULES} entries"
            ));
        }
        if let Some(profile_id) = &self.default_profile {
            let profile = profiles
                .iter()
                .find(|profile| profile.id == *profile_id)
                .ok_or_else(|| {
                    ConfigError::Invalid(format!(
                        "transparent MITM references unknown default profile {profile_id}"
                    ))
                })?;
            if self.enabled && !profile.enabled {
                return invalid(format!(
                    "transparent MITM references disabled default profile {profile_id}"
                ));
            }
        }
        unique(
            self.rules.iter().map(|rule| rule.id.as_str()),
            "transparent MITM rule",
        )?;
        let mut selectors = HashSet::new();
        for rule in &self.rules {
            validate_config_id(&rule.id, "transparent MITM rule")?;
            let profile = profiles
                .iter()
                .find(|profile| profile.id == rule.profile)
                .ok_or_else(|| {
                    ConfigError::Invalid(format!(
                        "transparent MITM rule {} references unknown profile {}",
                        rule.id, rule.profile
                    ))
                })?;
            if rule.enabled && !profile.enabled {
                return invalid(format!(
                    "transparent MITM rule {} references disabled profile {}",
                    rule.id, rule.profile
                ));
            }
            rule.selector.validate(&rule.id, objects)?;
            let key = rule.selector.key();
            if !selectors.insert(key) {
                return invalid(format!(
                    "transparent MITM rule {} duplicates another selector",
                    rule.id
                ));
            }
        }
        for (index, left) in self.rules.iter().enumerate() {
            for right in &self.rules[index + 1..] {
                if left.selector.is_exact_duplicate(&right.selector, objects) {
                    return invalid(format!(
                        "transparent MITM rules {} and {} have duplicate selectors",
                        left.id, right.id
                    ));
                }
                if left.enabled
                    && right.enabled
                    && left.priority == right.priority
                    && left.selector.has_ambiguous_tie(&right.selector, objects)
                {
                    return invalid(format!(
                        "transparent MITM rules {} and {} overlap at the same priority without unique longest-prefix precedence",
                        left.id, right.id
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransparentMitmRule {
    pub id: String,
    pub profile: String,
    pub priority: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub selector: TransparentMitmSelector,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TransparentMitmSelector {
    Mac { address: MacAddress },
    Ip { address: IpAddr },
    Cidr { network: IpNet },
    IpGroup { name: String },
}

impl TransparentMitmSelector {
    fn validate(&self, rule_id: &str, objects: &NetworkObjects) -> Result<(), ConfigError> {
        match self {
            Self::Mac { .. } => Ok(()),
            Self::Ip { address } if address.is_unspecified() => invalid(format!(
                "transparent MITM rule {rule_id} cannot select an unspecified IP address"
            )),
            Self::Ip { .. } => Ok(()),
            Self::Cidr { network } if *network != network.trunc() => invalid(format!(
                "transparent MITM rule {rule_id} network must use canonical CIDR notation"
            )),
            Self::Cidr { .. } => Ok(()),
            Self::IpGroup { name }
                if !objects.ip_groups.iter().any(|group| group.name == *name) =>
            {
                invalid(format!(
                    "transparent MITM rule {rule_id} references unknown IP group {name}"
                ))
            }
            Self::IpGroup { .. } => Ok(()),
        }
    }

    fn key(&self) -> String {
        match self {
            Self::Mac { address } => format!("mac:{address}"),
            Self::Ip { address } => format!("ip:{address}"),
            Self::Cidr { network } => format!("cidr:{network}"),
            Self::IpGroup { name } => format!("ip_group:{name}"),
        }
    }

    fn networks(&self, objects: &NetworkObjects) -> Vec<IpNet> {
        match self {
            Self::Mac { .. } => Vec::new(),
            Self::Ip { address } => vec![IpNet::from(*address)],
            Self::Cidr { network } => vec![*network],
            Self::IpGroup { name } => objects
                .ip_groups
                .iter()
                .find(|group| group.name == *name)
                .map(|group| {
                    group
                        .addresses
                        .iter()
                        .copied()
                        .map(IpNet::from)
                        .chain(group.networks.iter().copied())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    fn is_exact_duplicate(&self, other: &Self, objects: &NetworkObjects) -> bool {
        let left = self.networks(objects);
        let right = other.networks(objects);
        left.len() == 1 && right.len() == 1 && left[0] == right[0]
    }

    fn has_ambiguous_tie(&self, other: &Self, objects: &NetworkObjects) -> bool {
        match (self, other) {
            (Self::Mac { .. }, Self::Mac { .. }) => return false,
            (Self::Mac { .. }, _) | (_, Self::Mac { .. }) => return true,
            _ => {}
        }
        self.networks(objects).iter().any(|left| {
            other.networks(objects).iter().any(|right| {
                (left.contains(&right.network()) || right.contains(&left.network()))
                    && left.prefix_len() == right.prefix_len()
            })
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    pub fn octets(self) -> [u8; 6] {
        self.0
    }
}

impl std::str::FromStr for MacAddress {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        let mut octets = [0_u8; 6];
        if value.contains('.') {
            let groups = value.split('.').collect::<Vec<_>>();
            if groups.len() != 3
                || groups.iter().any(|group| {
                    group.len() != 4 || !group.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            {
                return invalid(format!("invalid MAC address {value:?}"));
            }
            for (index, group) in groups.iter().enumerate() {
                for (offset, byte) in octets[index * 2..index * 2 + 2].iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&group[offset * 2..offset * 2 + 2], 16).map_err(
                        |_| ConfigError::Invalid(format!("invalid MAC address {value:?}")),
                    )?;
                }
            }
        } else {
            let separator = if value.contains(':') { ':' } else { '-' };
            let groups = value.split(separator).collect::<Vec<_>>();
            if groups.len() != 6
                || groups.iter().any(|group| {
                    group.len() != 2 || !group.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            {
                return invalid(format!("invalid MAC address {value:?}"));
            }
            for (target, group) in octets.iter_mut().zip(groups) {
                *target = u8::from_str_radix(group, 16)
                    .map_err(|_| ConfigError::Invalid(format!("invalid MAC address {value:?}")))?;
            }
        }
        if octets == [0; 6] || octets == [0xff; 6] || octets[0] & 1 != 0 {
            return invalid("MAC selector must be a nonzero, unicast device address");
        }
        Ok(Self(octets))
    }
}

impl std::fmt::Display for MacAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl Serialize for MacAddress {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MacAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

fn validate_config_id(value: &str, kind: &str) -> Result<(), ConfigError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return invalid(format!(
            "{kind} IDs must contain 1-64 ASCII letters, digits, dots, dashes, or underscores"
        ));
    }
    Ok(())
}

fn validate_host(value: &str, allow_suffix: bool, context: &str) -> Result<(), ConfigError> {
    if let Ok(address) = value.parse::<IpAddr>() {
        if allow_suffix || address.is_unspecified() || address.to_string() != value {
            return invalid(format!("{context} contains invalid host {value:?}"));
        }
        return Ok(());
    }
    let domain = if allow_suffix {
        value.strip_prefix('.').unwrap_or(value)
    } else {
        value
    };
    if domain.is_empty()
        || domain.len() > 253
        || domain != domain.to_ascii_lowercase()
        || domain.ends_with('.')
        || domain.starts_with('-')
        || domain.ends_with('-')
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return invalid(format!(
            "{context} host/domain must be canonical lowercase DNS or IP notation: {value:?}"
        ));
    }
    Ok(())
}

fn validate_method(method: &str, context: &str) -> Result<(), ConfigError> {
    if method.is_empty()
        || method.len() > 64
        || method != method.to_ascii_uppercase()
        || !method.bytes().all(is_http_token_byte)
    {
        return invalid(format!(
            "{context} HTTP methods must be uppercase HTTP tokens of at most 64 bytes"
        ));
    }
    Ok(())
}

fn validate_header_name(name: &str, context: &str) -> Result<(), ConfigError> {
    if name.is_empty()
        || name.len() > 256
        || name != name.to_ascii_lowercase()
        || !name.bytes().all(is_http_token_byte)
    {
        return invalid(format!(
            "{context} header names must be lowercase HTTP tokens"
        ));
    }
    Ok(())
}

fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn validate_normalized_path(path: &str, context: &str) -> Result<(), ConfigError> {
    if path.is_empty()
        || path.len() > 4_096
        || !path.starts_with('/')
        || path.contains(['?', '#', '\\'])
        || path.chars().any(char::is_control)
        || path.split('/').any(|segment| matches!(segment, "." | ".."))
    {
        return invalid(format!(
            "{context} paths must be normalized absolute paths without query, fragment, or dot segments"
        ));
    }
    Ok(())
}

fn validate_hex(value: &str, allow_empty: bool, context: &str) -> Result<(), ConfigError> {
    if (!allow_empty && value.is_empty())
        || value.len() > MAX_MITM_BODY_CONFIG_BYTES * 2
        || !value.len().is_multiple_of(2)
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return invalid(format!(
            "{context} byte values must be bounded, even-length hexadecimal strings"
        ));
    }
    Ok(())
}

fn validate_port_ranges(ranges: &[PortRange], context: &str) -> Result<(), ConfigError> {
    let mut seen = HashSet::new();
    for range in ranges {
        if range.start == 0
            || range.end == 0
            || range.start > range.end
            || !seen.insert((range.start, range.end))
        {
            return invalid(format!(
                "{context} contains an invalid or duplicate port range"
            ));
        }
    }
    Ok(())
}

fn validate_networks(networks: &[IpNet], context: &str) -> Result<(), ConfigError> {
    let mut seen = HashSet::new();
    for network in networks {
        if *network != network.trunc() || !seen.insert(network) {
            return invalid(format!(
                "{context} contains a noncanonical or duplicate network"
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadRule {
    pub id: String,
    pub domain_group: String,
    pub direction: TrafficDirection,
    pub pattern: String,
    pub replacement: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficDirection {
    Request,
    Response,
    #[default]
    Both,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebTlsConfig {
    pub certificate_path: PathBuf,
    pub private_key_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    pub listen: SocketAddr,
    pub tls: Option<WebTlsConfig>,
    #[serde(default)]
    pub bearer_token: Option<SecretRef>,
    #[serde(default = "default_event_capacity")]
    pub event_capacity: usize,
}
fn default_event_capacity() -> usize {
    256
}
impl WebConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if let Some(token) = &self.bearer_token {
            let token = token.resolve()?;
            if token.len() < 32 {
                return invalid("legacy web bearer token must contain at least 32 characters");
            }
        }
        if !self.listen.ip().is_loopback() && self.tls.is_none() {
            return invalid("non-loopback web.listen requires TLS certificate and private key");
        }
        if self.event_capacity == 0 || self.event_capacity > 4096 {
            return invalid("web.event_capacity must be between 1 and 4096");
        }
        Ok(())
    }
}

pub fn validate_file_exists(path: &Path, description: &str) -> Result<(), ConfigError> {
    fs::metadata(path).map_err(|error| {
        ConfigError::Invalid(format!("{description} {}: {error}", path.display()))
    })?;
    Ok(())
}

pub fn object_names(objects: &NetworkObjects) -> HashMap<&str, &DomainGroup> {
    objects
        .domain_groups
        .iter()
        .map(|group| (group.name.as_str(), group))
        .collect()
}

fn secret_store() -> &'static RwLock<HashMap<String, Zeroizing<String>>> {
    static STORE: OnceLock<RwLock<HashMap<String, Zeroizing<String>>>> = OnceLock::new();
    STORE.get_or_init(|| RwLock::new(HashMap::new()))
}

pub fn ingest_secret(name: &str, value: &str) -> Result<(), ConfigError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return invalid("invalid secret environment name");
    }
    if value.is_empty() || value.len() > 64 * 1024 {
        return invalid("secret must contain between 1 and 65536 bytes");
    }
    let mut store = secret_store()
        .write()
        .map_err(|_| ConfigError::Invalid("secret store unavailable".into()))?;
    store.insert(name.to_owned(), Zeroizing::new(value.to_owned()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_configuration_is_safe_and_valid() {
        let config: Config = serde_yaml::from_str(include_str!("../../../config.example.yaml"))
            .expect("example schema");
        config.validate().expect("valid example configuration");
        assert_eq!(config.version, 1);
        assert!(config.masque.tunnels.is_empty());
        assert_eq!(config.dns.upstreams.len(), 2);
        assert!(!config.firewall.kill_switch);
        assert!(!config.gateway.enabled);
        assert!(config.web.listen.ip().is_loopback());
    }

    #[test]
    fn stream_shadowsocks_ciphers_are_rejected() {
        assert!(CipherMethod::parse("aes-256-cfb").is_err());
        assert!(matches!(
            CipherMethod::parse("2022-blake3-aes-128-gcm"),
            Ok(CipherMethod::Aead2022)
        ));
    }

    #[test]
    fn captive_portals_support_multiple_definitions_and_validate_assignments() {
        let config: Config = serde_yaml::from_str(include_str!("../../../config.example.yaml"))
            .expect("template schema");
        let mut ingress = config.ingress;
        let portal = CaptivePortalConfig {
            id: "guest".to_owned(),
            name: "Guest Network".to_owned(),
            enabled: true,
            title: "Guest Network".to_owned(),
            welcome_text: "Welcome".to_owned(),
            button_text: "Sign in".to_owned(),
            terms_of_service: "Terms".to_owned(),
            require_terms: true,
            session_timeout_minutes: 480,
            allowed_users: vec!["guest".to_owned()],
            logo_object: None,
            background_object: None,
            logo_size_px: 96,
            logo_position: PortalLogoPosition::Center,
            background_color: "#101722".to_owned(),
            card_color: "#f4f6f8".to_owned(),
            text_color: "#17202a".to_owned(),
            accent_color: "#f2752e".to_owned(),
            card_opacity_percent: 96,
            card_radius_px: 24,
            success_url: None,
        };
        let mut second = portal.clone();
        second.id = "contractors".to_owned();
        ingress.captive_portals = vec![portal, second];
        let listener = &mut ingress.listeners[0];
        listener.protocols = vec![InboundProtocol::Http];
        listener.shadowsocks = None;
        listener.captive_portal_enabled = true;
        listener.captive_portal = Some("guest".to_owned());
        ingress
            .validate()
            .expect("multiple portals and a valid listener assignment");
        ingress.listeners[0].captive_portal = Some("missing".to_owned());
        assert!(ingress.validate().is_err());
    }

    fn test_objects() -> NetworkObjects {
        serde_yaml::from_str(
            r#"
            ip_groups:
              - name: lan
                networks: [192.168.10.0/24]
                addresses: [192.168.20.5]
            domain_groups:
              - name: lab
                domains: [lab.example]
            port_groups: []
            region_groups: []
            "#,
        )
        .expect("network objects")
    }

    fn test_profile(id: &str) -> MitmProfile {
        serde_yaml::from_str(&format!("id: {id}\nname: Test profile\n")).expect("profile schema")
    }

    #[test]
    fn template_mitigation_schema_is_valid_and_disabled() {
        let config: Config = serde_yaml::from_str(include_str!("../../../config.example.yaml"))
            .expect("template schema");
        config
            .mitigation
            .validate(&config.firewall.objects, &config.ingress.listeners)
            .expect("valid MITM template");
        assert!(!config.mitigation.enabled);
        assert!(!config.mitigation.capture.enabled);
        assert!(!config.mitigation.transparent.enabled);
        assert!(
            config
                .ingress
                .listeners
                .iter()
                .all(|listener| !listener.mitm_enabled)
        );
        assert!(config.mitigation.profiles.is_empty());
    }

    #[test]
    fn omitted_mitigation_fields_have_secure_upgrade_defaults() {
        let mitigation: MitigationConfig =
            serde_yaml::from_str("enabled: false\nrules: []\n").expect("legacy schema");
        assert!(mitigation.generate_ca);
        assert!(mitigation.trust_service_enabled);
        assert!(!mitigation.capture.enabled);
        assert_eq!(mitigation.max_capture_bytes, 65_536);
        assert_eq!(mitigation.retention.retention_seconds, 86_400);
        assert_eq!(mitigation.resources.max_concurrent_flows, 256);
        assert!(mitigation.profiles.is_empty());
        assert!(mitigation.legacy_profile().is_none());

        let listener: ListenerConfig = serde_yaml::from_str(
            r#"
            name: legacy-listener
            address: 127.0.0.1:1080
            protocols: [http]
            auth: null
            shadowsocks: null
            "#,
        )
        .expect("legacy listener schema");
        assert!(!listener.mitm_enabled);
        assert_eq!(listener.mitm_profile, None);
    }

    #[test]
    fn legacy_rules_translate_to_one_scoped_compatibility_profile() {
        let mitigation: MitigationConfig = serde_yaml::from_str(
            r#"
            enabled: true
            generate_ca: false
            ca_certificate_path: object://legacy-ca-cert
            ca_private_key_path: object://legacy-ca-key
            max_capture_bytes: 1234
            rules:
              - id: replace-lab
                domain_group: lab
                direction: both
                pattern: before
                replacement: after
            "#,
        )
        .expect("legacy mitigation");
        mitigation
            .validate(&test_objects(), &[])
            .expect("legacy configuration remains valid");
        let profile = mitigation.legacy_profile().expect("compatibility profile");
        assert_eq!(profile.id, LEGACY_MITM_PROFILE_ID);
        assert_eq!(profile.filters.include.domain_groups, ["lab"]);
        assert_eq!(
            profile.capture.expect("capture override").max_body_bytes,
            1_234
        );
        assert_eq!(profile.modifications.len(), 1);
        assert!(matches!(
            profile.modifications[0].action,
            MitmModification::ReplaceText { ref pattern, ref replacement }
                if pattern == "before" && replacement == "after"
        ));
        assert_eq!(mitigation.profiles_including_legacy().len(), 1);
    }

    #[test]
    fn legacy_validation_rejects_unknown_groups_and_incomplete_ca() {
        let objects = test_objects();
        let mut mitigation: MitigationConfig = serde_yaml::from_str(
            r#"
            enabled: true
            generate_ca: false
            ca_certificate_path: object://legacy-ca-cert
            ca_private_key_path: object://legacy-ca-key
            rules:
              - id: legacy-rule
                domain_group: missing
                direction: request
                pattern: before
                replacement: after
            "#,
        )
        .expect("legacy schema");
        assert!(mitigation.validate(&objects, &[]).is_err());
        mitigation.rules[0].domain_group = "lab".to_owned();
        mitigation.ca_private_key_path = None;
        assert!(mitigation.validate(&objects, &[]).is_err());
    }

    #[test]
    fn mac_addresses_normalize_and_reject_invalid_device_selectors() {
        for input in ["02:00:00:AA:BB:CC", "02-00-00-AA-BB-CC", "0200.00aa.bbcc"] {
            let mac: MacAddress = input.parse().expect("valid MAC");
            assert_eq!(mac.to_string(), "02:00:00:aa:bb:cc");
            assert_eq!(
                serde_yaml::to_string(&mac).expect("serialized MAC"),
                "02:00:00:aa:bb:cc\n"
            );
        }
        for input in [
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "01:00:00:00:00:00",
            "02:00:00:00:00",
            "not-a-mac",
        ] {
            assert!(
                input.parse::<MacAddress>().is_err(),
                "accepted invalid MAC {input}"
            );
        }
        let parsed: MacAddress =
            serde_yaml::from_str("02-00-00-AA-BB-CC").expect("deserialize MAC");
        assert_eq!(parsed.to_string(), "02:00:00:aa:bb:cc");
    }

    #[test]
    fn listener_mitm_assignments_require_known_enabled_profiles() {
        let objects = test_objects();
        let mut mitigation = MitigationConfig {
            enabled: true,
            profiles: vec![test_profile("inspection")],
            ..MitigationConfig::default()
        };
        let mut listeners: Vec<ListenerConfig> = serde_yaml::from_str(
            r#"
            - name: proxy
              address: 127.0.0.1:1080
              protocols: [http]
              auth: null
              shadowsocks: null
              mitm_enabled: true
              mitm_profile: inspection
            "#,
        )
        .expect("listeners");
        mitigation
            .validate(&objects, &listeners)
            .expect("valid listener assignment");
        listeners[0].mitm_profile = None;
        assert!(mitigation.validate(&objects, &listeners).is_err());
        listeners[0].mitm_profile = Some("missing".to_owned());
        assert!(mitigation.validate(&objects, &listeners).is_err());
        listeners[0].mitm_profile = Some("inspection".to_owned());
        mitigation.profiles[0].enabled = false;
        assert!(mitigation.validate(&objects, &listeners).is_err());
        listeners[0].mitm_enabled = false;
        mitigation
            .validate(&objects, &listeners)
            .expect("disabled listeners may retain a profile selection");
    }

    #[test]
    fn transparent_rules_validate_references_and_canonical_duplicates() {
        let objects = test_objects();
        let mut mitigation = MitigationConfig {
            profiles: vec![test_profile("one"), test_profile("two")],
            ..MitigationConfig::default()
        };
        mitigation.transparent.enabled = true;
        mitigation.transparent.default_profile = Some("one".to_owned());
        mitigation.transparent.rules = vec![TransparentMitmRule {
            id: "device".to_owned(),
            profile: "one".to_owned(),
            priority: 10,
            enabled: true,
            selector: TransparentMitmSelector::Mac {
                address: "02:00:00:00:00:01".parse().expect("MAC"),
            },
        }];
        mitigation
            .validate(&objects, &[])
            .expect("valid transparent assignment");
        mitigation.transparent.rules.push(TransparentMitmRule {
            id: "second-device".to_owned(),
            profile: "two".to_owned(),
            priority: 10,
            enabled: true,
            selector: TransparentMitmSelector::Mac {
                address: "02-00-00-00-00-02".parse().expect("MAC"),
            },
        });
        mitigation
            .validate(&objects, &[])
            .expect("distinct MAC selectors do not overlap");
        mitigation.transparent.rules[1].selector = TransparentMitmSelector::Mac {
            address: "02-00-00-00-00-01".parse().expect("MAC"),
        };
        assert!(mitigation.validate(&objects, &[]).is_err());
        mitigation.transparent.rules.pop();
        mitigation.transparent.rules[0].selector = TransparentMitmSelector::IpGroup {
            name: "missing".to_owned(),
        };
        assert!(mitigation.validate(&objects, &[]).is_err());
        mitigation.transparent.rules[0].selector = TransparentMitmSelector::Ip {
            address: "192.168.10.5".parse().expect("IP"),
        };
        mitigation.profiles[0].enabled = false;
        assert!(mitigation.validate(&objects, &[]).is_err());
    }

    #[test]
    fn transparent_precedence_allows_longest_prefix_but_rejects_true_ties() {
        let objects = test_objects();
        let mut mitigation = MitigationConfig {
            profiles: vec![test_profile("one"), test_profile("two")],
            ..MitigationConfig::default()
        };
        mitigation.transparent.rules = vec![
            TransparentMitmRule {
                id: "network".to_owned(),
                profile: "one".to_owned(),
                priority: 10,
                enabled: true,
                selector: TransparentMitmSelector::Cidr {
                    network: "192.168.10.0/24".parse().expect("CIDR"),
                },
            },
            TransparentMitmRule {
                id: "host".to_owned(),
                profile: "two".to_owned(),
                priority: 10,
                enabled: true,
                selector: TransparentMitmSelector::Ip {
                    address: "192.168.10.5".parse().expect("IP"),
                },
            },
        ];
        mitigation
            .validate(&objects, &[])
            .expect("longest prefix resolves equal-priority overlap");
        mitigation.transparent.rules.push(TransparentMitmRule {
            id: "mac-tie".to_owned(),
            profile: "one".to_owned(),
            priority: 10,
            enabled: true,
            selector: TransparentMitmSelector::Mac {
                address: "02:00:00:00:00:02".parse().expect("MAC"),
            },
        });
        assert!(mitigation.validate(&objects, &[]).is_err());
        mitigation.transparent.rules.pop();
        mitigation.transparent.rules[0].selector = TransparentMitmSelector::IpGroup {
            name: "lan".to_owned(),
        };
        mitigation.transparent.rules[1].selector = TransparentMitmSelector::Cidr {
            network: "192.168.10.0/24".parse().expect("CIDR"),
        };
        assert!(
            mitigation.validate(&objects, &[]).is_err(),
            "equal-prefix IP-group overlap is ambiguous"
        );
        mitigation.transparent.rules[0].selector = TransparentMitmSelector::Ip {
            address: "192.168.10.5".parse().expect("IP"),
        };
        mitigation.transparent.rules[1].selector = TransparentMitmSelector::Cidr {
            network: "192.168.10.5/32".parse().expect("host CIDR"),
        };
        assert!(
            mitigation.validate(&objects, &[]).is_err(),
            "exact IP and its /32 are duplicates"
        );
    }

    #[test]
    fn profile_filters_and_modifications_validate_normalized_inputs() {
        let objects = test_objects();
        let mut mitigation = MitigationConfig::default();
        let mut profile = test_profile("inspection");
        profile.filters.include.domain_groups = vec!["lab".to_owned()];
        profile.filters.include.methods = vec!["GET".to_owned(), "M-SEARCH".to_owned()];
        profile.filters.include.url_paths = vec!["/api/v1".to_owned()];
        profile.modifications = vec![MitmModificationRule {
            id: "set-header".to_owned(),
            enabled: true,
            direction: TrafficDirection::Request,
            action: MitmModification::SetHeader {
                name: "x-inspection".to_owned(),
                value: "enabled".to_owned(),
            },
        }];
        mitigation.profiles.push(profile);
        mitigation
            .validate(&objects, &[])
            .expect("valid filters and modification");
        mitigation.profiles[0].filters.include.methods[0] = "get".to_owned();
        assert!(mitigation.validate(&objects, &[]).is_err());
        mitigation.profiles[0].filters.include.methods[0] = "GET".to_owned();
        mitigation.profiles[0].filters.include.url_paths[0] = "/api?secret=true".to_owned();
        assert!(mitigation.validate(&objects, &[]).is_err());
        mitigation.profiles[0].filters.include.url_paths[0] = "/api".to_owned();
        mitigation.profiles[0].modifications[0].action = MitmModification::SetHeader {
            name: "x-inspection".to_owned(),
            value: "bad\r\nInjected: true".to_owned(),
        };
        assert!(mitigation.validate(&objects, &[]).is_err());
    }

    #[test]
    fn saved_response_matchers_default_to_recorded_request_and_validate_overrides() {
        let objects = test_objects();
        let mut mitigation = MitigationConfig::default();
        let mut profile = test_profile("inspection");
        profile.saved_responses = vec![MitmSavedResponseRule {
            id: "replay".to_owned(),
            saved_response_id: "018f2c7a-8a7e-7c4a-9b0f-6f0a2a6db111".to_owned(),
            enabled: true,
            matcher: SavedResponseMatcher::default(),
            apply_response_modifications: false,
        }];
        mitigation.profiles.push(profile);
        mitigation
            .validate(&objects, &[])
            .expect("default exact matcher");
        let matcher = &mut mitigation.profiles[0].saved_responses[0].matcher;
        matcher.method = Some("POST".to_owned());
        matcher.scheme = Some(MitmScheme::Https);
        matcher.authority = Some("api.lab.example".to_owned());
        matcher.port = Some(443);
        matcher.path = Some("/v1/items".to_owned());
        matcher.query = Some("version=1".to_owned());
        matcher.body = Some(SavedResponseBodyMatcher::Bytes {
            value_hex: "00ff10".to_owned(),
        });
        matcher.device = Some(SavedResponseDeviceMatcher {
            macs: vec!["02:00:00:00:00:03".parse().expect("MAC")],
            addresses: Vec::new(),
            networks: Vec::new(),
            ip_groups: vec!["lan".to_owned()],
        });
        mitigation
            .validate(&objects, &[])
            .expect("explicit saved-response matcher");
        mitigation.profiles[0].saved_responses[0].matcher.device =
            Some(SavedResponseDeviceMatcher::default());
        assert!(mitigation.validate(&objects, &[]).is_err());
        mitigation.profiles[0].saved_responses[0].matcher.device = None;
        mitigation.profiles[0].saved_responses[0].matcher.body =
            Some(SavedResponseBodyMatcher::Bytes {
                value_hex: "abc".to_owned(),
            });
        assert!(mitigation.validate(&objects, &[]).is_err());
    }

    #[test]
    fn retention_zero_is_bounded_memory_only_not_unlimited() {
        let objects = test_objects();
        let mut mitigation = MitigationConfig::default();
        mitigation.retention.retention_seconds = 0;
        mitigation.capture.max_body_bytes = 0;
        mitigation
            .validate(&objects, &[])
            .expect("zero retention and body capture are valid limits");
        mitigation.retention.max_flows = 0;
        assert!(mitigation.validate(&objects, &[]).is_err());
        mitigation.retention.max_flows = 1;
        mitigation.resources.capture_queue_capacity = 0;
        assert!(mitigation.validate(&objects, &[]).is_err());
        mitigation.resources.capture_queue_capacity = 1;
        mitigation.timeouts.handshake_timeout_seconds = 0;
        assert!(mitigation.validate(&objects, &[]).is_err());
    }
}
