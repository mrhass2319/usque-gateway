use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use socket2::SockRef;
use tokio::net::{TcpSocket, TcpStream, lookup_host};
use usque_gateway_core::{FlowEvent, FlowMetadata, RouteAction, TargetAddress};
use usque_gateway_firewall::PolicyEngine;
use usque_gateway_masque::{OpenVpnPool, TunnelPool, WireGuardPool};

use crate::BoxStream;

#[derive(Default)]
struct EgressHandles {
    masque: Option<Arc<TunnelPool>>,
    wireguard: Option<Arc<WireGuardPool>>,
    openvpn: Option<Arc<OpenVpnPool>>,
}

#[derive(Clone)]
pub struct EgressRegistry {
    handles: Arc<RwLock<EgressHandles>>,
    connect_timeout_ms: Arc<AtomicU64>,
}

impl EgressRegistry {
    pub fn new(connect_timeout: Duration) -> Self {
        Self {
            handles: Arc::new(RwLock::new(EgressHandles::default())),
            connect_timeout_ms: Arc::new(AtomicU64::new(connect_timeout.as_millis() as u64)),
        }
    }

    pub fn set_masque(&self, pool: Option<Arc<TunnelPool>>) {
        self.handles
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .masque = pool;
    }

    pub fn set_wireguard(&self, pool: Option<Arc<WireGuardPool>>) {
        self.handles
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .wireguard = pool;
    }

    pub fn set_openvpn(&self, pool: Option<Arc<OpenVpnPool>>) {
        self.handles
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .openvpn = pool;
    }

    pub fn masque(&self) -> Option<Arc<TunnelPool>> {
        self.handles
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .masque
            .clone()
    }

    pub fn wireguard(&self) -> Option<Arc<WireGuardPool>> {
        self.handles
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .wireguard
            .clone()
    }

    pub fn openvpn(&self) -> Option<Arc<OpenVpnPool>> {
        self.handles
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .openvpn
            .clone()
    }

    pub fn set_connect_timeout(&self, timeout: Duration) {
        self.connect_timeout_ms
            .store(timeout.as_millis() as u64, Ordering::Relaxed);
    }

    fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.connect_timeout_ms.load(Ordering::Relaxed))
    }
}

#[derive(Clone)]
struct MitmRegistryState {
    legacy: Option<Arc<crate::Mitigator>>,
    profiles: std::collections::HashMap<String, crate::MitmProfileHandle>,
    services: std::collections::HashMap<String, Arc<crate::MitmProfileService>>,
    settings: usque_gateway_core::config::MitigationConfig,
    objects: usque_gateway_core::config::NetworkObjects,
}

impl Default for MitmRegistryState {
    fn default() -> Self {
        Self {
            legacy: None,
            profiles: std::collections::HashMap::new(),
            services: std::collections::HashMap::new(),
            settings: usque_gateway_core::config::MitigationConfig::default(),
            objects: usque_gateway_core::config::NetworkObjects {
                ip_groups: Vec::new(),
                domain_groups: Vec::new(),
                port_groups: Vec::new(),
                region_groups: Vec::new(),
            },
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MitmRegistryMerge {
    pub reused: Vec<String>,
    pub started: Vec<String>,
    pub replaced: Vec<String>,
    pub removed: Vec<String>,
    pub disabled: Vec<String>,
}

#[derive(Clone, Default)]
pub struct MitigatorRegistry {
    current: Arc<RwLock<MitmRegistryState>>,
    reconcile: Arc<tokio::sync::Mutex<()>>,
    reapers: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

pub type MitmProfileRegistry = MitigatorRegistry;

impl MitigatorRegistry {
    pub fn new(mitigator: Option<Arc<crate::Mitigator>>) -> Self {
        Self {
            current: Arc::new(RwLock::new(MitmRegistryState {
                legacy: mitigator,
                ..MitmRegistryState::default()
            })),
            reconcile: Arc::new(tokio::sync::Mutex::new(())),
            reapers: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    pub async fn from_config(
        config: &usque_gateway_core::config::MitigationConfig,
        objects: &usque_gateway_core::config::NetworkObjects,
        identity: Arc<usque_gateway_identity::IdentityStore>,
    ) -> anyhow::Result<Self> {
        let profiles = std::collections::HashMap::new();
        let mut services = std::collections::HashMap::new();
        for profile in config.profiles_including_legacy() {
            let service = Arc::new(crate::MitmProfileService::new(
                profile,
                config,
                objects,
                Arc::clone(&identity),
            ));
            services.insert(service.profile_id().to_owned(), service);
        }
        Ok(Self {
            current: Arc::new(RwLock::new(MitmRegistryState {
                legacy: None,
                profiles,
                services,
                settings: config.clone(),
                objects: objects.clone(),
            })),
            reconcile: Arc::new(tokio::sync::Mutex::new(())),
            reapers: Arc::new(std::sync::Mutex::new(Vec::new())),
        })
    }

    pub async fn merge_from_config(
        &self,
        config: &usque_gateway_core::config::MitigationConfig,
        objects: &usque_gateway_core::config::NetworkObjects,
        identity: Arc<usque_gateway_identity::IdentityStore>,
    ) -> anyhow::Result<MitmRegistryMerge> {
        let _merge = self.reconcile.lock().await;
        let previous = self
            .current
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let activate_unchanged = !previous.settings.enabled && config.enabled;
        let mut services = std::collections::HashMap::new();
        let mut created: Vec<Arc<crate::MitmProfileService>> = Vec::new();
        let mut activate: Vec<Arc<crate::MitmProfileService>> = Vec::new();
        let mut deactivate: Vec<Arc<crate::MitmProfileService>> = Vec::new();
        let mut merge = MitmRegistryMerge::default();
        for profile in config.profiles_including_legacy() {
            let id = profile.id.clone();
            if services.contains_key(&id) {
                for service in &created {
                    service.stop().await;
                }
                anyhow::bail!("duplicate MITM profile {id}");
            }
            let existing = previous.services.get(&id).cloned();
            let unchanged = match &existing {
                Some(service) => match service.matches_configuration(&profile, config, objects) {
                    Ok(unchanged) => unchanged,
                    Err(error) => {
                        for service in &created {
                            service.stop().await;
                        }
                        return Err(error);
                    }
                },
                None => false,
            };
            let service = if unchanged {
                let Some(service) = existing else {
                    for service in &created {
                        service.stop().await;
                    }
                    anyhow::bail!("unchanged MITM service {id} disappeared during merge");
                };
                merge.reused.push(id.clone());
                if !config.enabled && service.current_handle().is_some() {
                    deactivate.push(Arc::clone(&service));
                } else if activate_unchanged
                    && profile.enabled
                    && service.current_handle().is_none()
                {
                    activate.push(Arc::clone(&service));
                }
                service
            } else {
                let service = Arc::new(crate::MitmProfileService::new(
                    profile.clone(),
                    config,
                    objects,
                    Arc::clone(&identity),
                ));
                created.push(Arc::clone(&service));
                if config.enabled && profile.enabled {
                    if let Err(error) = service.start().await {
                        for created in &created {
                            created.stop().await;
                        }
                        return Err(error);
                    }
                    merge.started.push(id.clone());
                } else {
                    merge.disabled.push(id.clone());
                }
                if existing.is_some() {
                    merge.replaced.push(id.clone());
                }
                service
            };
            services.insert(id, service);
        }
        for id in previous.services.keys() {
            if !services.contains_key(id) {
                merge.removed.push(id.clone());
            }
        }
        for service in deactivate {
            service.stop().await;
        }
        let mut activated: Vec<Arc<crate::MitmProfileService>> = Vec::new();
        for service in activate {
            if let Err(error) = service.start().await {
                for service in &created {
                    service.stop().await;
                }
                for service in activated {
                    service.stop().await;
                }
                return Err(error);
            }
            activated.push(service);
        }
        let profiles = services
            .iter()
            .filter_map(|(id, service)| service.current_handle().map(|handle| (id.clone(), handle)))
            .collect();
        let removed_or_replaced = previous
            .services
            .iter()
            .filter(|(id, old)| services.get(*id).is_none_or(|new| !Arc::ptr_eq(*old, new)))
            .map(|(_, service)| Arc::clone(service))
            .collect::<Vec<_>>();
        {
            let mut state = self
                .current
                .write()
                .unwrap_or_else(|error| error.into_inner());
            state.profiles = profiles;
            state.services = services;
            state.settings = config.clone();
            state.objects = objects.clone();
            state.legacy = None;
        }
        for service in removed_or_replaced {
            self.retire_service(
                service,
                Duration::from_secs(config.timeouts.stop_timeout_seconds.max(1)),
            )
            .await;
        }
        merge.reused.sort();
        merge.started.sort();
        merge.replaced.sort();
        merge.removed.sort();
        merge.disabled.sort();
        Ok(merge)
    }

    async fn retire_service(&self, service: Arc<crate::MitmProfileService>, timeout: Duration) {
        self.reapers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|task| !task.is_finished());
        let Some(handle) = service.current_handle() else {
            return;
        };
        if handle.active_flows() == 0 {
            service.stop().await;
            return;
        }
        let task = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                if handle.active_flows() == 0 {
                    break;
                }
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10).min(deadline - now)).await;
            }
            service.stop().await;
        });
        self.reapers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(task);
    }

    pub fn refresh_profile(&self, profile_id: &str) -> Option<crate::MitmProfileHandle> {
        let handle = self
            .service(profile_id)
            .and_then(|service| service.current_handle());
        let mut state = self
            .current
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(handle) = &handle {
            state.profiles.insert(profile_id.to_owned(), handle.clone());
        } else {
            state.profiles.remove(profile_id);
        }
        handle
    }

    pub fn get(&self) -> Option<Arc<crate::Mitigator>> {
        self.current
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .legacy
            .clone()
    }

    pub fn set(&self, mitigator: Option<Arc<crate::Mitigator>>) {
        let mut state = self
            .current
            .write()
            .unwrap_or_else(|error| error.into_inner());
        state.legacy = mitigator;
        state.profiles.clear();
        state.services.clear();
    }

    pub fn profile(&self, profile_id: &str) -> Option<crate::MitmProfileHandle> {
        self.service(profile_id)
            .and_then(|service| service.current_handle())
    }

    pub fn service(&self, profile_id: &str) -> Option<Arc<crate::MitmProfileService>> {
        self.current
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .services
            .get(profile_id)
            .cloned()
    }

    pub fn profiles(&self) -> Vec<crate::MitmProfileHandle> {
        let mut profiles = self
            .current
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .services
            .values()
            .filter_map(|service| service.current_handle())
            .collect::<Vec<_>>();
        profiles.sort_by(|left, right| left.profile_id().cmp(right.profile_id()));
        profiles
    }

    pub fn select_listener(
        &self,
        listener: &usque_gateway_core::config::ListenerConfig,
    ) -> anyhow::Result<Option<crate::MitmProfileHandle>> {
        if listener.mitm_enabled {
            let profile_id = listener
                .mitm_profile
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("MITM listener has no assigned profile"))?;
            return self
                .profile(profile_id)
                .filter(|profile| profile.is_running())
                .map(Some)
                .ok_or_else(|| {
                    anyhow::anyhow!("assigned MITM profile {profile_id} is unavailable")
                });
        }
        Ok(self.get().and_then(|mitigator| mitigator.profile_handle()))
    }

    pub fn select_transparent(
        &self,
        source_ip: std::net::IpAddr,
        source_mac: Option<&str>,
    ) -> anyhow::Result<Option<crate::MitmProfileHandle>> {
        let state = self
            .current
            .read()
            .unwrap_or_else(|error| error.into_inner());
        let profiles = state
            .services
            .iter()
            .filter_map(|(id, service)| service.current_handle().map(|handle| (id.clone(), handle)))
            .collect();
        crate::mitm::runtime::select_transparent_profile(
            &profiles,
            &state.settings,
            &state.objects,
            source_ip,
            source_mac,
        )
    }
}

#[derive(Clone)]
pub struct GatewayRouter {
    policy: Arc<PolicyEngine>,
    egress: EgressRegistry,
    mitigators: MitigatorRegistry,
    identity: Option<Arc<usque_gateway_identity::IdentityStore>>,
}

impl GatewayRouter {
    pub fn new(
        policy: Arc<PolicyEngine>,
        masque: Option<Arc<TunnelPool>>,
        wireguard: Option<Arc<WireGuardPool>>,
        openvpn: Option<Arc<OpenVpnPool>>,
        mitigator: Option<Arc<crate::Mitigator>>,
        connect_timeout: Duration,
    ) -> Self {
        let egress = EgressRegistry::new(connect_timeout);
        egress.set_masque(masque);
        egress.set_wireguard(wireguard);
        egress.set_openvpn(openvpn);
        Self::dynamic(policy, egress, MitigatorRegistry::new(mitigator), None)
    }

    pub fn dynamic(
        policy: Arc<PolicyEngine>,
        egress: EgressRegistry,
        mitigators: MitigatorRegistry,
        identity: Option<Arc<usque_gateway_identity::IdentityStore>>,
    ) -> Self {
        Self {
            policy,
            egress,
            mitigators,
            identity,
        }
    }

    pub fn policy(&self) -> &Arc<PolicyEngine> {
        &self.policy
    }
    pub fn mitigator(&self) -> Option<Arc<crate::Mitigator>> {
        self.mitigators.get()
    }
    pub fn mitm_registry(&self) -> &MitigatorRegistry {
        &self.mitigators
    }
    pub fn mitm_for_listener(
        &self,
        listener: &usque_gateway_core::config::ListenerConfig,
    ) -> anyhow::Result<Option<crate::MitmProfileHandle>> {
        self.mitigators.select_listener(listener)
    }
    pub fn mitm_for_transparent(
        &self,
        source_ip: std::net::IpAddr,
        source_mac: Option<&str>,
    ) -> anyhow::Result<Option<crate::MitmProfileHandle>> {
        self.mitigators.select_transparent(source_ip, source_mac)
    }

    pub fn captive_portal_grant(
        &self,
        portal: &usque_gateway_core::config::CaptivePortalConfig,
        client_ip: std::net::IpAddr,
    ) -> Option<usque_gateway_identity::PortalGrant> {
        self.identity.as_ref().and_then(|identity| {
            identity
                .portal_authorized(&portal.id, client_ip, &portal.allowed_users)
                .ok()
                .flatten()
        })
    }

    pub fn captive_portal_authorized(
        &self,
        portal: &usque_gateway_core::config::CaptivePortalConfig,
        client_ip: std::net::IpAddr,
    ) -> bool {
        self.captive_portal_grant(portal, client_ip).is_some()
    }

    pub fn captive_portal_login(
        &self,
        portal: &usque_gateway_core::config::CaptivePortalConfig,
        client_ip: std::net::IpAddr,
        username: &str,
        password: &str,
    ) -> anyhow::Result<Option<usque_gateway_identity::PortalGrant>> {
        let Some(identity) = &self.identity else {
            return Ok(None);
        };
        let Some(user) =
            identity.authenticate_captive_user(username, password, &portal.allowed_users)?
        else {
            return Ok(None);
        };
        identity
            .create_portal_grant(
                &portal.id,
                &user.username,
                client_ip,
                u64::from(portal.session_timeout_minutes) * 60,
            )
            .map(Some)
    }

    pub fn revoke_captive_portal(
        &self,
        portal_id: &str,
        client_ip: std::net::IpAddr,
    ) -> anyhow::Result<bool> {
        match &self.identity {
            Some(identity) => identity.revoke_portal_grant(portal_id, client_ip),
            None => Ok(false),
        }
    }

    pub fn materialize_portal_object(
        &self,
        reference: &std::path::Path,
    ) -> anyhow::Result<std::path::PathBuf> {
        match &self.identity {
            Some(identity) => identity.materialize(reference),
            None => anyhow::bail!("identity store unavailable"),
        }
    }

    pub fn captive_portal_image(
        &self,
        reference: &std::path::Path,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        match &self.identity {
            Some(identity) => Ok(identity
                .object(
                    reference
                        .to_string_lossy()
                        .strip_prefix("object://")
                        .unwrap_or_default(),
                )?
                .map(|contents| contents.to_vec())),
            None => Ok(None),
        }
    }

    pub fn authenticate_configured_user(
        &self,
        username: &str,
        password: &str,
        allowed_users: &[String],
    ) -> anyhow::Result<Option<usque_gateway_identity::AuthSession>> {
        match &self.identity {
            Some(identity) => identity.authenticate_proxy(username, password, allowed_users),
            None => Ok(None),
        }
    }

    pub async fn authorize(&self, flow: &FlowMetadata) -> io::Result<()> {
        let acl = self.policy.evaluate_acl(flow).await;
        if !acl.allowed {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("rejected by ACL {}", acl.rule_id),
            ));
        }
        let decision = self.policy.evaluate(flow).await;
        match decision.action {
            RouteAction::Reject => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("rejected by route {}", decision.rule_id),
            )),
            RouteAction::Tunnel if self.egress.masque().is_none() => Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "kill switch: no MASQUE pool",
            )),
            RouteAction::WireGuard if self.egress.wireguard().is_none() => Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "WireGuard pool unavailable",
            )),
            RouteAction::OpenVpn if self.egress.openvpn().is_none() => Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "OpenVPN pool unavailable",
            )),
            _ => Ok(()),
        }
    }

    pub async fn connect(&self, flow: &FlowMetadata) -> io::Result<BoxStream> {
        let acl = self.policy.evaluate_acl(flow).await;
        if !acl.allowed {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("rejected by ACL {}", acl.rule_id),
            ));
        }
        let decision = self.policy.evaluate(flow).await;
        match decision.action {
            RouteAction::Reject => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("rejected by route {}", decision.rule_id),
            )),
            RouteAction::Direct => {
                let targets = resolve_all_direct(&flow.target).await?;
                let mut last_error = None;
                for target in targets {
                    match tokio::time::timeout(
                        self.egress.connect_timeout(),
                        connect_direct(target),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => return Ok(Box::new(stream)),
                        Ok(Err(error)) => last_error = Some(error),
                        Err(_) => {
                            last_error = Some(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("connection to {target} timed out"),
                            ))
                        }
                    }
                }
                Err(last_error.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "DNS returned no addresses")
                }))
            }
            RouteAction::Tunnel => {
                let pool = self.egress.masque().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "kill switch: no MASQUE pool",
                    )
                })?;
                let (tunnel_id, stream) = pool
                    .connect_target(
                        &flow.target,
                        flow.original_source,
                        decision.tunnel_pool.as_deref(),
                    )
                    .await
                    .map_err(io::Error::other)?;
                let mut event = FlowEvent::decision(flow, "tunnel", &decision.rule_id);
                event.tunnel_id = Some(tunnel_id);
                self.policy.log().emit(event);
                Ok(Box::new(stream))
            }
            RouteAction::WireGuard => {
                let pool = self.egress.wireguard().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "WireGuard pool unavailable",
                    )
                })?;
                let (profile, stream) = pool
                    .connect_target(
                        &flow.target,
                        flow.original_source,
                        decision.tunnel_pool.as_deref(),
                    )
                    .await
                    .map_err(io::Error::other)?;
                let mut event = FlowEvent::decision(flow, "wireguard", &decision.rule_id);
                event.tunnel_id = Some(profile);
                self.policy.log().emit(event);
                Ok(Box::new(stream))
            }
            RouteAction::OpenVpn => {
                let pool = self.egress.openvpn().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionRefused, "OpenVPN pool unavailable")
                })?;
                let (profile, stream) = pool
                    .connect_target(&flow.target, decision.tunnel_pool.as_deref())
                    .await
                    .map_err(io::Error::other)?;
                let mut event = FlowEvent::decision(flow, "openvpn", &decision.rule_id);
                event.tunnel_id = Some(profile);
                self.policy.log().emit(event);
                Ok(Box::new(stream))
            }
        }
    }

    pub async fn bind_udp(
        &self,
        flow: &FlowMetadata,
        destination: &TargetAddress,
    ) -> io::Result<(String, crate::udp::UdpEgress, SocketAddr)> {
        let acl = self.policy.evaluate_acl(flow).await;
        if !acl.allowed {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("rejected by ACL {}", acl.rule_id),
            ));
        }
        let decision = self.policy.evaluate(flow).await;
        match decision.action {
            RouteAction::Reject => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "rejected by firewall",
            )),
            RouteAction::Direct => {
                let target = resolve_direct(destination).await?;
                let socket = if target.is_ipv4() {
                    tokio::net::UdpSocket::bind("0.0.0.0:0").await?
                } else {
                    tokio::net::UdpSocket::bind("[::]:0").await?
                };
                #[cfg(target_os = "linux")]
                SockRef::from(&socket).set_mark(usque_gateway_core::GATEWAY_MARK)?;
                socket.connect(target).await?;
                Ok((
                    "direct".to_owned(),
                    crate::udp::UdpEgress::Direct(Arc::new(socket)),
                    target,
                ))
            }
            RouteAction::Tunnel => {
                let pool = self.egress.masque().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "kill switch: no MASQUE pool",
                    )
                })?;
                let (id, socket, target) = pool
                    .bind_udp(
                        destination,
                        flow.original_source,
                        decision.tunnel_pool.as_deref(),
                    )
                    .await
                    .map_err(io::Error::other)?;
                Ok((id, crate::udp::UdpEgress::Masque(Arc::new(socket)), target))
            }
            RouteAction::WireGuard => {
                let pool = self.egress.wireguard().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "WireGuard pool unavailable",
                    )
                })?;
                let (id, socket, target) = pool
                    .bind_udp(
                        destination,
                        flow.original_source,
                        decision.tunnel_pool.as_deref(),
                    )
                    .await
                    .map_err(io::Error::other)?;
                Ok((
                    id,
                    crate::udp::UdpEgress::WireGuard(Arc::new(socket)),
                    target,
                ))
            }
            RouteAction::OpenVpn => {
                let pool = self.egress.openvpn().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionRefused, "OpenVPN pool unavailable")
                })?;
                let (id, socket, target) = pool
                    .bind_udp(destination, decision.tunnel_pool.as_deref())
                    .await
                    .map_err(io::Error::other)?;
                Ok((id, crate::udp::UdpEgress::OpenVpn(Arc::new(socket)), target))
            }
        }
    }
}

async fn resolve_direct(target: &TargetAddress) -> io::Result<SocketAddr> {
    resolve_all_direct(target)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "DNS returned no addresses"))
}
async fn resolve_all_direct(target: &TargetAddress) -> io::Result<Vec<SocketAddr>> {
    match target {
        TargetAddress::Ip(address) => Ok(vec![*address]),
        TargetAddress::Domain { host, port } => {
            let addresses: Vec<_> = lookup_host((host.as_str(), *port)).await?.collect();
            if addresses.is_empty() {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "DNS returned no addresses",
                ))
            } else {
                Ok(addresses)
            }
        }
    }
}
async fn connect_direct(target: SocketAddr) -> io::Result<TcpStream> {
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(target_os = "linux")]
    SockRef::from(&socket).set_mark(usque_gateway_core::GATEWAY_MARK)?;
    let stream = socket.connect(target).await?;
    stream.set_nodelay(true)?;
    let socket = SockRef::from(&stream);
    socket.set_send_buffer_size(256 * 1024)?;
    socket.set_recv_buffer_size(256 * 1024)?;
    Ok(stream)
}

#[cfg(test)]
mod mitm_registry_tests {
    use super::*;
    use usque_gateway_core::config::{MitmFilters, MitmProfile};

    fn objects() -> usque_gateway_core::config::NetworkObjects {
        usque_gateway_core::config::NetworkObjects {
            ip_groups: Vec::new(),
            domain_groups: Vec::new(),
            port_groups: Vec::new(),
            region_groups: Vec::new(),
        }
    }

    fn profile(id: &str, name: &str) -> MitmProfile {
        MitmProfile {
            id: id.to_owned(),
            name: name.to_owned(),
            enabled: true,
            filters: MitmFilters::default(),
            modifications: Vec::new(),
            capture: None,
            interactive: None,
            saved_responses: Vec::new(),
            retention: None,
            resources: None,
            block_udp_443: false,
        }
    }

    fn config(profiles: Vec<MitmProfile>) -> usque_gateway_core::config::MitigationConfig {
        usque_gateway_core::config::MitigationConfig {
            enabled: true,
            profiles,
            ..usque_gateway_core::config::MitigationConfig::default()
        }
    }

    async fn started_registry(
        config: &usque_gateway_core::config::MitigationConfig,
        identity: Arc<usque_gateway_identity::IdentityStore>,
    ) -> MitigatorRegistry {
        let registry = MitigatorRegistry::from_config(config, &objects(), identity)
            .await
            .expect("registry");
        for profile in config.profiles_including_legacy() {
            registry
                .service(&profile.id)
                .expect("service")
                .start()
                .await
                .expect("start service");
        }
        registry
    }

    #[tokio::test]
    async fn from_config_constructs_without_eager_start() {
        let directory =
            std::env::temp_dir().join(format!("usque-no-eager-{}", uuid::Uuid::new_v4()));
        let identity =
            usque_gateway_identity::IdentityStore::open(&directory).expect("identity store");
        let registry = MitigatorRegistry::from_config(
            &config(vec![profile("alpha", "Alpha")]),
            &objects(),
            Arc::clone(&identity),
        )
        .await
        .expect("registry");
        assert!(registry.profiles().is_empty());
        assert!(identity.mitm_ca_metadata().expect("CA metadata").is_none());
        registry
            .service("alpha")
            .expect("service")
            .start()
            .await
            .expect("independent start");
        assert!(registry.profile("alpha").is_some());
        registry.service("alpha").expect("service").stop().await;
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn direct_lifecycle_always_publishes_only_the_current_handle() {
        let directory =
            std::env::temp_dir().join(format!("usque-registry-lifecycle-{}", uuid::Uuid::new_v4()));
        let identity =
            usque_gateway_identity::IdentityStore::open(&directory).expect("identity store");
        let registry = started_registry(
            &config(vec![profile("alpha", "Alpha")]),
            Arc::clone(&identity),
        )
        .await;
        let service = registry.service("alpha").expect("service");
        let original = registry.profile("alpha").expect("running handle");
        service.stop().await;
        assert!(!original.is_running());
        assert!(registry.profile("alpha").is_none());
        let started = service.start().await.expect("start");
        assert!(started.is_running());
        assert!(
            registry
                .refresh_profile("alpha")
                .is_some_and(|handle| handle.is_running())
        );
        service.restart().await.expect("restart");
        assert!(!started.is_running());
        assert!(
            registry
                .profile("alpha")
                .is_some_and(|handle| handle.is_running())
        );
        let restarts = service.status().await.restart_count;
        service.start().await.expect("idempotent start");
        assert_eq!(service.status().await.restart_count, restarts);
        service.stop().await;
        drop(registry);
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn merge_reuses_unchanged_services_and_replaces_only_changes() {
        let directory =
            std::env::temp_dir().join(format!("usque-registry-merge-{}", uuid::Uuid::new_v4()));
        let identity =
            usque_gateway_identity::IdentityStore::open(&directory).expect("identity store");
        let initial = config(vec![profile("alpha", "Alpha"), profile("beta", "Beta")]);
        let registry = started_registry(&initial, Arc::clone(&identity)).await;
        registry.service("alpha").expect("alpha").stop().await;
        let beta = registry.profile("beta").expect("beta handle");
        let report = registry
            .merge_from_config(&initial, &objects(), Arc::clone(&identity))
            .await
            .expect("unchanged merge");
        assert_eq!(report.reused, ["alpha", "beta"]);
        assert!(report.started.is_empty() && report.replaced.is_empty());
        assert!(registry.profile("alpha").is_none());
        assert!(beta.is_running());

        let changed = config(vec![
            profile("alpha", "Alpha changed"),
            profile("beta", "Beta"),
        ]);
        let report = registry
            .merge_from_config(&changed, &objects(), Arc::clone(&identity))
            .await
            .expect("changed merge");
        assert_eq!(report.replaced, ["alpha"]);
        assert_eq!(report.reused, ["beta"]);
        assert!(
            registry
                .profile("alpha")
                .is_some_and(|handle| handle.is_running())
        );
        assert!(beta.is_running());

        let removed = config(vec![profile("alpha", "Alpha changed")]);
        let report = registry
            .merge_from_config(&removed, &objects(), Arc::clone(&identity))
            .await
            .expect("removal merge");
        assert_eq!(report.removed, ["beta"]);
        assert!(!beta.is_running());
        assert!(registry.service("beta").is_none());
        let services = registry
            .current
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .services
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for service in services {
            service.stop().await;
        }
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn replacement_drains_existing_flows_before_stopping_old_handle() {
        use usque_gateway_core::{
            FlowMetadata, Protocol, TargetAddress,
            config::{MitmModification, MitmModificationRule, TrafficDirection},
        };

        fn rule(replacement: &str) -> MitmModificationRule {
            MitmModificationRule {
                id: "replace-payload".to_owned(),
                enabled: true,
                direction: TrafficDirection::Both,
                action: MitmModification::ReplaceText {
                    pattern: "payload".to_owned(),
                    replacement: replacement.to_owned(),
                },
            }
        }

        let directory =
            std::env::temp_dir().join(format!("usque-registry-drain-{}", uuid::Uuid::new_v4()));
        let identity =
            usque_gateway_identity::IdentityStore::open(&directory).expect("identity store");
        let mut original_profile = profile("alpha", "Original");
        original_profile.modifications = vec![rule("old")];
        let registry =
            started_registry(&config(vec![original_profile]), Arc::clone(&identity)).await;
        let original = registry.profile("alpha").expect("original handle");
        let flow = FlowMetadata::new(
            Protocol::Udp,
            "test",
            "127.0.0.1:10000".parse().expect("client"),
            TargetAddress::Ip("127.0.0.1:10001".parse().expect("target")),
        );
        let existing = original.datagram_flow(&flow).expect("existing flow");
        assert_eq!(existing.outbound(b"payload").expect("forward"), b"old");

        let mut replacement_profile = profile("alpha", "Replacement");
        replacement_profile.modifications = vec![rule("new")];
        registry
            .merge_from_config(
                &config(vec![replacement_profile]),
                &objects(),
                Arc::clone(&identity),
            )
            .await
            .expect("replace profile");
        assert!(original.is_running());
        assert_eq!(existing.outbound(b"payload").expect("old flow"), b"old");
        let replacement = registry.profile("alpha").expect("replacement handle");
        let new_flow = replacement.datagram_flow(&flow).expect("new flow");
        assert_eq!(new_flow.outbound(b"payload").expect("new flow"), b"new");

        drop(existing);
        for _ in 0..100 {
            if !original.is_running() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!original.is_running());
        drop(new_flow);
        if let Some(service) = registry.service("alpha") {
            service.stop().await;
        }
        let _ = std::fs::remove_dir_all(directory);
    }
}
