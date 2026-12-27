use std::{
    collections::{BTreeMap, HashSet},
    sync::{
        Arc, RwLock as StdRwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    sync::{Mutex, RwLock},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{
    Config,
    config::{MitigationConfig, MitmRetentionConfig},
};
use usque_gateway_dns::server::DnsForwarder;
use usque_gateway_firewall::PolicyEngine;
use usque_gateway_identity::{IdentityStore, MitmRetentionPolicy};
use usque_gateway_masque::{
    DexPool, MeshIngressContext, OpenVpnPool, TelemetryPool, TunnelPool, WireGuardPool,
};
use usque_gateway_proxy::{
    EgressRegistry, GatewayRouter, MitigatorRegistry, MitmProfileHandle, MitmProfileService,
    MitmRegistryMerge,
};

use crate::{
    Health, ManagedService, ServiceDefinition, ServiceInstance, ServiceReconciliation,
    ServiceStatus, SupervisorHandle, mitm_service_name,
};

#[derive(Clone)]
pub struct RuntimeContext {
    inner: Arc<RuntimeInner>,
}

struct RuntimeInner {
    config: Arc<RwLock<Config>>,
    policy: Arc<PolicyEngine>,
    identity: Arc<IdentityStore>,
    egress: EgressRegistry,
    mitigators: StdRwLock<MitigatorRegistry>,
    mitm_config: StdRwLock<Config>,
    mitm_magic_enabled: Arc<AtomicBool>,
    mitm_reconcile: Mutex<()>,
    router: StdRwLock<GatewayRouter>,
    supervisor: StdRwLock<Option<SupervisorHandle>>,
    mesh_ingress: RwLock<Option<MeshIngressContext>>,
    telemetry: RwLock<Option<Arc<TelemetryPool>>>,
    dex: RwLock<Option<Arc<DexPool>>>,
    dns: RwLock<Option<DnsForwarder>>,
}

impl RuntimeContext {
    pub async fn new(
        config: Config,
        policy: Arc<PolicyEngine>,
        identity: Arc<IdentityStore>,
    ) -> anyhow::Result<Self> {
        let mitigators = MitigatorRegistry::from_config(
            &config.mitigation,
            &config.firewall.objects,
            Arc::clone(&identity),
        )
        .await?;
        let egress =
            EgressRegistry::new(Duration::from_secs(config.ingress.connect_timeout_seconds));
        let mitm_config = config.clone();
        let mitm_magic_enabled = Arc::new(AtomicBool::new(
            config.mitigation.enabled
                && config.mitigation.transparent.enabled
                && config.mitigation.trust_service_enabled,
        ));
        let router = GatewayRouter::dynamic(
            Arc::clone(&policy),
            egress.clone(),
            mitigators.clone(),
            Some(Arc::clone(&identity)),
        );
        Ok(Self {
            inner: Arc::new(RuntimeInner {
                config: Arc::new(RwLock::new(config)),
                policy,
                identity,
                egress,
                mitigators: StdRwLock::new(mitigators),
                mitm_config: StdRwLock::new(mitm_config),
                mitm_magic_enabled,
                mitm_reconcile: Mutex::new(()),
                router: StdRwLock::new(router),
                supervisor: StdRwLock::new(None),
                mesh_ingress: RwLock::new(None),
                telemetry: RwLock::new(None),
                dex: RwLock::new(None),
                dns: RwLock::new(None),
            }),
        })
    }

    pub fn shared_config(&self) -> Arc<RwLock<Config>> {
        Arc::clone(&self.inner.config)
    }

    pub fn mitm_magic_enabled(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.inner.mitm_magic_enabled)
    }

    pub fn policy(&self) -> &Arc<PolicyEngine> {
        &self.inner.policy
    }

    pub fn identity(&self) -> &Arc<IdentityStore> {
        &self.inner.identity
    }

    pub fn router(&self) -> GatewayRouter {
        self.inner
            .router
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn egress(&self) -> &EgressRegistry {
        &self.inner.egress
    }

    pub fn mitigators(&self) -> MitigatorRegistry {
        self.inner
            .mitigators
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn set_supervisor(&self, supervisor: SupervisorHandle) {
        *self
            .inner
            .supervisor
            .write()
            .unwrap_or_else(|error| error.into_inner()) = Some(supervisor);
    }

    pub fn mitm_service_definitions(
        &self,
        config: &Config,
    ) -> anyhow::Result<Vec<ServiceDefinition>> {
        let mitigators = self.mitigators();
        definitions_for(&mitigators, config, Arc::clone(&self.inner.identity))
    }

    pub async fn reconcile_mitm(&self, config: &Config) -> anyhow::Result<Vec<ServiceStatus>> {
        let _reconcile = self.inner.mitm_reconcile.lock().await;
        let previous = self
            .inner
            .mitm_config
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let registry = self.mitigators();
        let supervisor = self
            .inner
            .supervisor
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if previous.mitigation.enabled
            && !config.mitigation.enabled
            && let Some(supervisor) = &supervisor
        {
            for profile in previous.mitigation.profiles_including_legacy() {
                supervisor
                    .stop(&mitm_service_name(&profile.id))
                    .await
                    .map_err(|error| anyhow::anyhow!(error))?;
            }
        }
        let merge = registry
            .merge_from_config(
                &config.mitigation,
                &config.firewall.objects,
                Arc::clone(&self.inner.identity),
            )
            .await?;
        let Some(supervisor) = supervisor else {
            *self
                .inner
                .mitm_config
                .write()
                .unwrap_or_else(|error| error.into_inner()) = config.clone();
            self.inner.mitm_magic_enabled.store(
                config.mitigation.enabled
                    && config.mitigation.transparent.enabled
                    && config.mitigation.trust_service_enabled,
                Ordering::Release,
            );
            return Ok(Vec::new());
        };
        let master_changed = previous.mitigation.enabled != config.mitigation.enabled;
        match self
            .apply_merge(&registry, config, &merge, master_changed, &supervisor)
            .await
        {
            Ok(statuses) => {
                *self
                    .inner
                    .mitm_config
                    .write()
                    .unwrap_or_else(|error| error.into_inner()) = config.clone();
                self.inner.mitm_magic_enabled.store(
                    config.mitigation.enabled
                        && config.mitigation.transparent.enabled
                        && config.mitigation.trust_service_enabled,
                    Ordering::Release,
                );
                Ok(statuses)
            }
            Err(error) => {
                let rollback = async {
                    let rollback_merge = registry
                        .merge_from_config(
                            &previous.mitigation,
                            &previous.firewall.objects,
                            Arc::clone(&self.inner.identity),
                        )
                        .await
                        .map_err(|error| error.to_string())?;
                    self.apply_merge(
                        &registry,
                        &previous,
                        &rollback_merge,
                        master_changed,
                        &supervisor,
                    )
                    .await
                    .map(|_| ())
                }
                .await;
                Err(match rollback {
                    Ok(()) => anyhow::anyhow!("{error}; reconciliation rolled back"),
                    Err(rollback) => {
                        anyhow::anyhow!("{error}; reconciliation rollback also failed: {rollback}")
                    }
                })
            }
        }
    }

    async fn apply_merge(
        &self,
        registry: &MitigatorRegistry,
        config: &Config,
        merge: &MitmRegistryMerge,
        master_changed: bool,
        supervisor: &SupervisorHandle,
    ) -> Result<Vec<ServiceStatus>, String> {
        let mut affected = merge
            .started
            .iter()
            .chain(&merge.replaced)
            .chain(&merge.disabled)
            .map(|id| mitm_service_name(id))
            .collect::<HashSet<_>>();
        if master_changed {
            affected.extend(profile_names(config));
        }
        let existing = supervisor
            .list()
            .await?
            .into_iter()
            .map(|status| status.name)
            .collect::<HashSet<_>>();
        let mut reconciliation = ServiceReconciliation::new();
        for definition in definitions_for(registry, config, Arc::clone(&self.inner.identity))
            .map_err(|error| error.to_string())?
        {
            if affected.contains(&definition.name) {
                reconciliation = reconciliation.upsert(definition);
            }
        }
        for id in &merge.removed {
            let name = mitm_service_name(id);
            if existing.contains(&name) {
                reconciliation = reconciliation.remove(name);
            }
        }
        supervisor
            .reconcile_with_timeout(
                reconciliation,
                Duration::from_secs(config.mitigation.timeouts.stop_timeout_seconds),
            )
            .await
    }

    pub async fn rebuild_mitigator(&self, config: &Config) -> anyhow::Result<()> {
        self.reconcile_mitm(config).await.map(|_| ())
    }

    pub async fn start_mitm_profile(&self, profile_id: &str) -> Result<ServiceStatus, String> {
        let status = self
            .supervisor()?
            .start(&mitm_service_name(profile_id))
            .await;
        self.mitigators().refresh_profile(profile_id);
        status
    }

    pub async fn stop_mitm_profile(&self, profile_id: &str) -> Result<ServiceStatus, String> {
        let status = self
            .supervisor()?
            .stop(&mitm_service_name(profile_id))
            .await;
        self.mitigators().refresh_profile(profile_id);
        status
    }

    pub async fn restart_mitm_profile(&self, profile_id: &str) -> Result<ServiceStatus, String> {
        let status = self
            .supervisor()?
            .restart(&mitm_service_name(profile_id))
            .await;
        self.mitigators().refresh_profile(profile_id);
        status
    }

    pub async fn mitm_profile_status(&self, profile_id: &str) -> Result<ServiceStatus, String> {
        let name = mitm_service_name(profile_id);
        self.supervisor()?
            .list()
            .await?
            .into_iter()
            .find(|status| status.name == name)
            .ok_or_else(|| format!("unknown managed service {name}"))
    }

    fn supervisor(&self) -> Result<SupervisorHandle, String> {
        self.inner
            .supervisor
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
            .ok_or_else(|| "supervisor is not running".to_owned())
    }

    pub fn spawn_mitm_retention_cleanup(&self, cancellation: CancellationToken) -> JoinHandle<()> {
        let runtime = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = cancellation.cancelled() => break,
                    _ = interval.tick() => runtime.cleanup_mitm_retention().await,
                }
            }
        })
    }

    async fn cleanup_mitm_retention(&self) {
        let mitigation = self.inner.config.read().await.mitigation.clone();
        let identity = Arc::clone(&self.inner.identity);
        let result =
            tokio::task::spawn_blocking(move || cleanup_retention(&identity, &mitigation)).await;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(%error, "MITM retention cleanup failed"),
            Err(error) => tracing::warn!(%error, "MITM retention cleanup task failed"),
        }
    }

    pub async fn mesh_ingress(&self) -> Option<MeshIngressContext> {
        self.inner.mesh_ingress.read().await.clone()
    }

    pub async fn set_mesh_ingress(&self, mesh: Option<MeshIngressContext>) {
        *self.inner.mesh_ingress.write().await = mesh;
    }

    pub fn masque(&self) -> Option<Arc<TunnelPool>> {
        self.inner.egress.masque()
    }

    pub fn wireguard(&self) -> Option<Arc<WireGuardPool>> {
        self.inner.egress.wireguard()
    }

    pub fn openvpn(&self) -> Option<Arc<OpenVpnPool>> {
        self.inner.egress.openvpn()
    }

    pub async fn telemetry(&self) -> Option<Arc<TelemetryPool>> {
        self.inner.telemetry.read().await.clone()
    }

    pub async fn set_telemetry(&self, telemetry: Option<Arc<TelemetryPool>>) {
        *self.inner.telemetry.write().await = telemetry;
    }

    pub async fn dex(&self) -> Option<Arc<DexPool>> {
        self.inner.dex.read().await.clone()
    }

    pub async fn set_dex(&self, dex: Option<Arc<DexPool>>) {
        *self.inner.dex.write().await = dex;
    }

    pub async fn dns(&self) -> Option<DnsForwarder> {
        self.inner.dns.read().await.clone()
    }

    pub async fn set_dns(&self, dns: Option<DnsForwarder>) {
        *self.inner.dns.write().await = dns;
    }
}

fn profile_names(config: &Config) -> HashSet<String> {
    config
        .mitigation
        .profiles_including_legacy()
        .into_iter()
        .map(|profile| mitm_service_name(&profile.id))
        .collect()
}

fn definitions_for(
    registry: &MitigatorRegistry,
    config: &Config,
    identity: Arc<IdentityStore>,
) -> anyhow::Result<Vec<ServiceDefinition>> {
    config
        .mitigation
        .profiles_including_legacy()
        .into_iter()
        .map(|profile| {
            let service = registry
                .service(&profile.id)
                .ok_or_else(|| anyhow::anyhow!("MITM profile service {} is missing", profile.id))?;
            Ok(ServiceDefinition::new(
                mitm_service_name(&profile.id),
                &[],
                Arc::new(SupervisedMitmProfile {
                    service,
                    enabled: config.mitigation.enabled && profile.enabled,
                    identity: Arc::clone(&identity),
                    registry: registry.clone(),
                    stop_timeout: Duration::from_secs(
                        config.mitigation.timeouts.stop_timeout_seconds.max(1),
                    ),
                }),
            ))
        })
        .collect()
}

struct SupervisedMitmProfile {
    service: Arc<MitmProfileService>,
    enabled: bool,
    identity: Arc<IdentityStore>,
    registry: MitigatorRegistry,
    stop_timeout: Duration,
}

#[async_trait]
impl ManagedService for SupervisedMitmProfile {
    async fn enabled(&self) -> bool {
        self.enabled
    }

    async fn start(
        &self,
        _cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>> {
        let started = self.service.start().await;
        self.registry.refresh_profile(self.service.profile_id());
        let handle = started?;
        Ok(Box::new(MitmInstance {
            service: Arc::clone(&self.service),
            handle,
            identity: Arc::clone(&self.identity),
            registry: self.registry.clone(),
            stop_timeout: self.stop_timeout,
        }))
    }
}

struct MitmInstance {
    service: Arc<MitmProfileService>,
    handle: MitmProfileHandle,
    identity: Arc<IdentityStore>,
    registry: MitigatorRegistry,
    stop_timeout: Duration,
}

#[async_trait]
impl ServiceInstance for MitmInstance {
    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        let deadline = tokio::time::Instant::now() + self.stop_timeout;
        while self.handle.active_flows() != 0 {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10).min(deadline - now)).await;
        }
        self.service.stop().await;
        self.registry.refresh_profile(self.service.profile_id());
        Ok(())
    }

    fn health(&self) -> Health {
        if self.handle.is_running() {
            Health::Healthy
        } else {
            Health::Unhealthy("MITM profile engine stopped".to_owned())
        }
    }

    fn resources(&self) -> BTreeMap<String, u64> {
        let status = self.handle.status();
        let stored_bytes = self
            .identity
            .list_mitm_profile_storage_stats()
            .ok()
            .and_then(|profiles| {
                profiles
                    .into_iter()
                    .find(|profile| profile.profile_id == status.profile_id)
            })
            .map(|profile| profile.ciphertext_bytes + profile.saved_response_bytes)
            .unwrap_or(0);
        BTreeMap::from([
            ("active_flows".to_owned(), status.active_flows),
            ("active_intercepts".to_owned(), status.active_intercepts),
            ("capture_queued".to_owned(), status.capture_queued),
            ("capture_dropped".to_owned(), status.capture_dropped),
            ("dropped_captures".to_owned(), status.capture_dropped),
            ("storage_errors".to_owned(), status.storage_errors),
            (
                "certificates_generated".to_owned(),
                status.certificates_generated,
            ),
            (
                "cached_certificates".to_owned(),
                status.cached_certificates as u64,
            ),
            ("stored_bytes".to_owned(), stored_bytes),
        ])
    }
}

fn cleanup_retention(
    identity: &IdentityStore,
    mitigation: &MitigationConfig,
) -> anyhow::Result<()> {
    let mut errors = Vec::new();
    if let Err(error) = identity.cleanup_mitm_storage(&retention_policy(&mitigation.retention)) {
        errors.push(format!("global cleanup: {error}"));
    }
    for profile in mitigation.profiles_including_legacy() {
        if let Some(retention) = profile.retention.as_ref()
            && let Err(error) =
                identity.cleanup_mitm_profile(&profile.id, &retention_policy(retention))
        {
            errors.push(format!("profile {} cleanup: {error}", profile.id));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(errors.join("; ")))
    }
}

fn retention_policy(config: &MitmRetentionConfig) -> MitmRetentionPolicy {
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

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use usque_gateway_core::config::{
        DomainGroup, MitmFilters, MitmProfile, PayloadRule, TrafficDirection, TransparentMitmRule,
        TransparentMitmSelector,
    };

    use super::*;

    fn profile(id: &str, enabled: bool) -> MitmProfile {
        MitmProfile {
            id: id.to_owned(),
            name: id.to_owned(),
            enabled,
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

    fn identity() -> (Arc<IdentityStore>, std::path::PathBuf) {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "usque-supervisor-runtime-{}-{unique}",
            std::process::id()
        ));
        let identity = IdentityStore::open(&directory).expect("open test identity store");
        (identity, directory)
    }

    #[tokio::test]
    async fn definitions_cover_each_named_and_legacy_profile_exactly_once() {
        let (identity, directory) = identity();
        let mut config =
            serde_yaml::from_str::<Config>(include_str!("../../../config.example.yaml"))
                .expect("template configuration");
        config.firewall.objects.domain_groups.push(DomainGroup {
            name: "legacy-domains".to_owned(),
            domains: vec!["example.com".to_owned()],
        });
        config.mitigation.profiles = vec![profile("alpha", false), profile("beta", false)];
        config.mitigation.rules = vec![PayloadRule {
            id: "legacy-rule".to_owned(),
            domain_group: "legacy-domains".to_owned(),
            direction: TrafficDirection::Both,
            pattern: "before".to_owned(),
            replacement: "after".to_owned(),
        }];
        let registry = MitigatorRegistry::from_config(
            &config.mitigation,
            &config.firewall.objects,
            Arc::clone(&identity),
        )
        .await
        .expect("build disabled profile registry");
        let definitions = definitions_for(&registry, &config, identity).expect("definitions");
        let mut names = definitions
            .iter()
            .map(|definition| definition.name.clone())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(
            names,
            [
                "mitm-profile:alpha".to_owned(),
                "mitm-profile:beta".to_owned(),
                "mitm-profile:legacy".to_owned(),
            ]
        );
        for definition in definitions {
            assert!(!definition.service.enabled().await);
        }
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn rollback_reconciles_the_installed_profile_set_not_pending_config() {
        let (identity, directory) = identity();
        let mut original =
            serde_yaml::from_str::<Config>(include_str!("../../../config.example.yaml"))
                .expect("template configuration");
        original.mitigation.profiles = vec![profile("alpha", false)];
        let events = usque_gateway_firewall::EventLog::new(16);
        let policy = Arc::new(PolicyEngine::new(&original.firewall, events));
        let runtime = RuntimeContext::new(original.clone(), policy, identity)
            .await
            .expect("runtime");
        let (mut supervisor, control) = crate::Supervisor::new(Duration::from_secs(1));
        runtime.set_supervisor(control.clone());
        for definition in runtime
            .mitm_service_definitions(&original)
            .expect("initial definitions")
        {
            supervisor.register(definition).expect("register profile");
        }
        let task = tokio::spawn(supervisor.run());

        let mut renamed = original.clone();
        renamed.mitigation.profiles = vec![profile("beta", false)];
        runtime.reconcile_mitm(&renamed).await.expect("rename");
        let names = control
            .list()
            .await
            .expect("renamed services")
            .into_iter()
            .map(|status| status.name)
            .collect::<Vec<_>>();
        assert_eq!(names, [mitm_service_name("beta")]);

        runtime
            .reconcile_mitm(&original)
            .await
            .expect("rollback rename");
        let names = control
            .list()
            .await
            .expect("rolled back services")
            .into_iter()
            .map(|status| status.name)
            .collect::<Vec<_>>();
        assert_eq!(names, [mitm_service_name("alpha")]);
        control.shutdown().await.expect("shutdown");
        task.await.expect("supervisor task");
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn scoped_merge_reuses_unchanged_services_and_refreshes_direct_lifecycle() {
        let (identity, directory) = identity();
        let mut original =
            serde_yaml::from_str::<Config>(include_str!("../../../config.example.yaml"))
                .expect("template configuration");
        original.mitigation.enabled = true;
        original.mitigation.transparent.enabled = true;
        original.mitigation.profiles = vec![profile("alpha", true), profile("beta", true)];
        let events = usque_gateway_firewall::EventLog::new(16);
        let policy = Arc::new(PolicyEngine::new(&original.firewall, events));
        let runtime = RuntimeContext::new(original.clone(), policy, identity)
            .await
            .expect("runtime");
        assert!(runtime.mitigators().profiles().is_empty());
        assert!(runtime.mitm_magic_enabled().load(Ordering::Acquire));
        let (mut supervisor, control) = crate::Supervisor::new(Duration::from_secs(1));
        runtime.set_supervisor(control.clone());
        for definition in runtime
            .mitm_service_definitions(&original)
            .expect("initial definitions")
        {
            supervisor.register(definition).expect("register profile");
        }
        let task = tokio::spawn(supervisor.run());
        let registry = runtime.mitigators();
        let alpha = registry.service("alpha").expect("alpha service");
        let beta = registry.service("beta").expect("beta service");
        let mut beta_handle = None;
        for _ in 0..50 {
            beta_handle = registry.profile("beta");
            if beta_handle.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let beta_handle = beta_handle.expect("running beta");

        let mut edited = original.clone();
        edited.mitigation.profiles[0].name = "Edited alpha".to_owned();
        runtime.reconcile_mitm(&edited).await.expect("scoped edit");
        let registry = runtime.mitigators();
        assert!(!Arc::ptr_eq(
            &alpha,
            &registry.service("alpha").expect("edited alpha")
        ));
        assert!(Arc::ptr_eq(
            &beta,
            &registry.service("beta").expect("reused beta")
        ));
        assert!(beta_handle.is_running());
        assert_eq!(beta.status().await.restart_count, 0);
        let router_service = runtime
            .router()
            .mitm_registry()
            .service("alpha")
            .expect("router alpha");
        assert!(Arc::ptr_eq(
            &router_service,
            &registry.service("alpha").expect("runtime alpha")
        ));

        runtime
            .stop_mitm_profile("alpha")
            .await
            .expect("stop alpha");
        assert!(runtime.mitigators().profile("alpha").is_none());
        runtime
            .start_mitm_profile("alpha")
            .await
            .expect("start alpha");
        let started = runtime
            .mitigators()
            .profile("alpha")
            .expect("published alpha");
        assert!(started.is_running());
        runtime
            .restart_mitm_profile("alpha")
            .await
            .expect("restart alpha");
        assert!(!started.is_running());
        assert!(
            runtime
                .mitigators()
                .profile("alpha")
                .is_some_and(|handle| handle.is_running())
        );
        assert!(beta_handle.is_running());

        let mut disabled = edited.clone();
        disabled.mitigation.enabled = false;
        let flow = usque_gateway_core::FlowMetadata::new(
            usque_gateway_core::Protocol::Tcp,
            "test",
            "192.168.50.10:50000".parse().expect("client"),
            usque_gateway_core::TargetAddress::Ip("192.0.2.10:443".parse().expect("origin")),
        );
        let drain_session = beta_handle.packet_flow(&flow).expect("drain session");
        let disable_runtime = runtime.clone();
        let mut disable =
            tokio::spawn(async move { disable_runtime.reconcile_mitm(&disabled).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!disable.is_finished());
        drop(drain_session);
        tokio::time::timeout(Duration::from_secs(2), &mut disable)
            .await
            .expect("disable deadline")
            .expect("disable task")
            .expect("master disable");
        assert!(
            control
                .list()
                .await
                .expect("disabled services")
                .iter()
                .all(|status| {
                    status.state == crate::ServiceState::Disabled && !status.configured_enabled
                })
        );
        assert!(runtime.mitigators().profiles().is_empty());
        assert!(!runtime.mitm_magic_enabled().load(Ordering::Acquire));
        runtime
            .reconcile_mitm(&edited)
            .await
            .expect("master reenable");
        assert!(
            control
                .list()
                .await
                .expect("reenabled services")
                .iter()
                .all(|status| {
                    status.state == crate::ServiceState::Running && status.configured_enabled
                })
        );
        assert!(runtime.mitm_magic_enabled().load(Ordering::Acquire));

        control.shutdown().await.expect("shutdown");
        task.await.expect("supervisor task");
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn stop_waits_for_shared_flow_sessions_to_drain() {
        let (identity, directory) = identity();
        let mut config =
            serde_yaml::from_str::<Config>(include_str!("../../../config.example.yaml"))
                .expect("template configuration");
        config.mitigation.enabled = true;
        config.mitigation.profiles = vec![profile("drain", true)];
        let registry = MitigatorRegistry::from_config(
            &config.mitigation,
            &config.firewall.objects,
            Arc::clone(&identity),
        )
        .await
        .expect("registry");
        let service = registry.service("drain").expect("service");
        let handle = service.start().await.expect("start profile");
        registry.refresh_profile("drain");
        let flow = usque_gateway_core::FlowMetadata::new(
            usque_gateway_core::Protocol::Tcp,
            "test",
            "192.168.50.10:50000".parse().expect("client"),
            usque_gateway_core::TargetAddress::Ip("192.0.2.10:443".parse().expect("origin")),
        );
        let packets = handle.packet_flow(&flow).expect("packet session");
        assert_eq!(handle.active_flows(), 1);
        let instance = MitmInstance {
            service,
            handle: handle.clone(),
            identity,
            registry: registry.clone(),
            stop_timeout: Duration::from_millis(500),
        };
        let mut stop = tokio::spawn(async move { Box::new(instance).stop().await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!stop.is_finished());
        drop(packets);
        tokio::time::timeout(Duration::from_secs(1), &mut stop)
            .await
            .expect("drain deadline")
            .expect("stop task")
            .expect("stop instance");
        assert!(registry.profile("drain").is_none());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn transparent_selection_uses_priority_prefix_and_canonical_mac() {
        let (identity, directory) = identity();
        let mut config =
            serde_yaml::from_str::<Config>(include_str!("../../../config.example.yaml"))
                .expect("template configuration");
        config.mitigation.enabled = true;
        config.mitigation.profiles = vec![
            profile("default", true),
            profile("broad", true),
            profile("exact", true),
            profile("mac", true),
        ];
        config.mitigation.transparent.enabled = true;
        config.mitigation.transparent.default_profile = Some("default".to_owned());
        config.mitigation.transparent.rules = vec![
            TransparentMitmRule {
                id: "broad".to_owned(),
                profile: "broad".to_owned(),
                priority: 10,
                enabled: true,
                selector: TransparentMitmSelector::Cidr {
                    network: "192.168.50.0/24".parse().expect("CIDR"),
                },
            },
            TransparentMitmRule {
                id: "exact".to_owned(),
                profile: "exact".to_owned(),
                priority: 10,
                enabled: true,
                selector: TransparentMitmSelector::Ip {
                    address: "192.168.50.10".parse().expect("IP"),
                },
            },
            TransparentMitmRule {
                id: "mac".to_owned(),
                profile: "mac".to_owned(),
                priority: 20,
                enabled: true,
                selector: TransparentMitmSelector::Mac {
                    address: "02:00:00:00:00:ab".parse().expect("MAC"),
                },
            },
        ];
        let registry = MitigatorRegistry::from_config(
            &config.mitigation,
            &config.firewall.objects,
            Arc::clone(&identity),
        )
        .await
        .expect("start test profiles");
        for profile in &config.mitigation.profiles {
            registry
                .service(&profile.id)
                .expect("profile service")
                .start()
                .await
                .expect("start profile service");
        }
        let source: IpAddr = "192.168.50.10".parse().expect("source");
        assert_eq!(
            registry
                .select_transparent(source, None)
                .expect("select exact")
                .expect("profile")
                .profile_id(),
            "exact"
        );
        assert_eq!(
            registry
                .select_transparent(source, Some("02:00:00:00:00:AB"))
                .expect("select MAC")
                .expect("profile")
                .profile_id(),
            "mac"
        );
        assert_eq!(
            registry
                .select_transparent("192.168.50.11".parse().expect("IP"), Some("unknown"))
                .expect("select broad")
                .expect("profile")
                .profile_id(),
            "broad"
        );
        assert_eq!(
            registry
                .select_transparent("198.51.100.2".parse().expect("IP"), None)
                .expect("select default")
                .expect("profile")
                .profile_id(),
            "default"
        );
        let exact = registry.service("exact").expect("exact service");
        exact.stop().await;
        assert!(registry.select_transparent(source, None).is_err());
        exact.start().await.expect("restart exact");
        assert!(
            registry
                .refresh_profile("exact")
                .is_some_and(|handle| handle.is_running())
        );
        assert_eq!(
            registry
                .select_transparent(source, None)
                .expect("select refreshed profile")
                .expect("profile")
                .profile_id(),
            "exact"
        );
        for profile in config.mitigation.profiles {
            if let Some(service) = registry.service(&profile.id) {
                service.stop().await;
            }
        }
        let _ = std::fs::remove_dir_all(directory);
    }
}
