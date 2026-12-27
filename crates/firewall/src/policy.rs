use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use ipnet::IpNet;
use serde::Serialize;
use tokio::sync::{Mutex, RwLock};
use usque_gateway_core::{
    FlowEvent, FlowMetadata, Protocol, RouteAction,
    config::{
        AclAction, DomainGroup, FirewallConfig, FirewallRule, IpGroup, PortGroup, PortRange,
        ProtocolSelector, RegionGroup, RuleKind,
    },
};

use crate::EventLog;

#[derive(Debug, Clone, Serialize)]
pub struct Decision {
    pub action: RouteAction,
    pub rule_id: String,
    pub tunnel_pool: Option<Vec<String>>,
    pub log: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AclDecision {
    pub allowed: bool,
    pub rule_id: String,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    id: String,
    action: RouteAction,
    proxy_list: Vec<String>,
    protocols: Vec<ProtocolSelector>,
    sources: Vec<IpMatcher>,
    destinations: Vec<IpMatcher>,
    domains: Vec<DomainMatcher>,
    ports: Vec<PortMatcher>,
    regions: Vec<IpMatcher>,
    opposite_source: bool,
    opposite_destination: bool,
    opposite_port: bool,
    log: bool,
    tunnel_pool: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default)]
struct IpMatcher {
    networks: Vec<IpNet>,
    addresses: Vec<IpAddr>,
}
impl IpMatcher {
    fn from_group(group: &IpGroup) -> Self {
        Self {
            networks: group.networks.clone(),
            addresses: group.addresses.clone(),
        }
    }
    fn from_region(group: &RegionGroup) -> Self {
        Self {
            networks: group.networks.clone(),
            addresses: Vec::new(),
        }
    }
    fn matches(&self, ip: IpAddr) -> bool {
        self.addresses.contains(&ip) || self.networks.iter().any(|network| network.contains(&ip))
    }
}

#[derive(Debug, Clone)]
struct DomainMatcher(Vec<String>);
impl DomainMatcher {
    fn from_group(group: &DomainGroup) -> Self {
        Self(
            group
                .domains
                .iter()
                .map(|domain| normalize_domain(domain))
                .collect(),
        )
    }
    fn custom(domains: &[String]) -> Self {
        Self(
            domains
                .iter()
                .map(|domain| normalize_domain(domain))
                .collect(),
        )
    }
    fn matches(&self, host: &str) -> bool {
        let host = normalize_domain(host);
        self.0.iter().any(|pattern| {
            let suffix = pattern
                .strip_prefix("*.")
                .or_else(|| pattern.strip_prefix('.'));
            if let Some(suffix) = suffix {
                host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            } else {
                host == *pattern
                    || (host.len() > pattern.len()
                        && host.ends_with(pattern)
                        && host.as_bytes()[host.len() - pattern.len() - 1] == b'.')
            }
        })
    }
}
fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug, Clone)]
struct PortMatcher(Vec<std::ops::RangeInclusive<u16>>);
impl PortMatcher {
    fn from_group(group: &PortGroup) -> Self {
        Self(ranges(&group.ranges))
    }
    fn custom(ports: &[PortRange]) -> Self {
        Self(ranges(ports))
    }
    fn matches(&self, port: u16) -> bool {
        self.0.iter().any(|range| range.contains(&port))
    }
}
fn ranges(ports: &[PortRange]) -> Vec<std::ops::RangeInclusive<u16>> {
    ports.iter().map(|range| range.start..=range.end).collect()
}

#[derive(Debug, Clone)]
struct CompiledPolicy {
    routes: Vec<CompiledRule>,
    acls: Vec<CompiledRule>,
    mesh_ingress: Vec<CompiledRule>,
    default_action: RouteAction,
    default_acl_action: AclAction,
    mesh_ingress_default_action: AclAction,
    kill_switch: bool,
}

impl CompiledPolicy {
    fn new(config: &FirewallConfig) -> Self {
        let ip_groups = config
            .objects
            .ip_groups
            .iter()
            .map(|group| (group.name.as_str(), IpMatcher::from_group(group)))
            .collect::<HashMap<_, _>>();
        let domain_groups = config
            .objects
            .domain_groups
            .iter()
            .map(|group| (group.name.as_str(), DomainMatcher::from_group(group)))
            .collect::<HashMap<_, _>>();
        let port_groups = config
            .objects
            .port_groups
            .iter()
            .map(|group| (group.name.as_str(), PortMatcher::from_group(group)))
            .collect::<HashMap<_, _>>();
        let region_groups = config
            .objects
            .region_groups
            .iter()
            .map(|group| (group.name.as_str(), IpMatcher::from_region(group)))
            .collect::<HashMap<_, _>>();
        let mut enabled = config
            .rules
            .iter()
            .filter(|rule| rule.enabled)
            .collect::<Vec<_>>();
        enabled.sort_by_key(|rule| rule.priority);
        let mut routes = Vec::new();
        let mut acls = Vec::new();
        let mut mesh_ingress = Vec::new();
        for rule in enabled {
            let compiled = compile_rule(
                rule,
                &ip_groups,
                &domain_groups,
                &port_groups,
                &region_groups,
            );
            match rule.kind {
                RuleKind::Route => routes.push(compiled),
                RuleKind::Acl => acls.push(compiled),
                RuleKind::MeshIngress => mesh_ingress.push(compiled),
            }
        }
        Self {
            routes,
            acls,
            mesh_ingress,
            default_action: config.default_action,
            default_acl_action: config.default_acl_action,
            mesh_ingress_default_action: config.mesh_ingress_default_action,
            kill_switch: config.kill_switch,
        }
    }

    fn decide(&self, flow: &FlowMetadata) -> Decision {
        for rule in &self.routes {
            if rule.matches(flow) {
                return Decision {
                    action: rule.action,
                    rule_id: rule.id.clone(),
                    tunnel_pool: rule.tunnel_pool.clone(),
                    log: rule.log,
                };
            }
        }
        Decision {
            action: self.default_action,
            rule_id: "default-route".to_owned(),
            tunnel_pool: None,
            log: true,
        }
    }

    fn decide_acl(&self, flow: &FlowMetadata) -> AclDecision {
        for rule in &self.acls {
            if rule.matches(flow) {
                return AclDecision {
                    allowed: rule.action == RouteAction::Direct,
                    rule_id: rule.id.clone(),
                };
            }
        }
        AclDecision {
            allowed: self.default_acl_action == AclAction::Allow,
            rule_id: "default-acl".to_owned(),
        }
    }

    fn decide_mesh_ingress(&self, flow: &FlowMetadata) -> AclDecision {
        for rule in &self.mesh_ingress {
            if rule.matches(flow) {
                return AclDecision {
                    allowed: rule.action == RouteAction::Direct,
                    rule_id: rule.id.clone(),
                };
            }
        }
        AclDecision {
            allowed: self.mesh_ingress_default_action == AclAction::Allow,
            rule_id: "default-mesh-ingress".to_owned(),
        }
    }
}

impl CompiledRule {
    fn matches(&self, flow: &FlowMetadata) -> bool {
        if !self.proxy_list.is_empty() && !self.proxy_list.iter().any(|name| name == &flow.ingress)
        {
            return false;
        }
        if !self.protocols.is_empty()
            && !self.protocols.iter().any(|protocol| {
                matches!(
                    (protocol, flow.protocol),
                    (ProtocolSelector::Tcp, Protocol::Tcp)
                        | (ProtocolSelector::Udp, Protocol::Udp | Protocol::Dns)
                        | (ProtocolSelector::Icmp, Protocol::Icmp)
                )
            })
        {
            return false;
        }
        if !match_selector(&self.sources, self.opposite_source, |matcher| {
            matcher.matches(flow.original_source)
        }) {
            return false;
        }
        if !self.destinations.is_empty() {
            let Some(ip) = flow.target.ip() else {
                return false;
            };
            if !match_selector(&self.destinations, self.opposite_destination, |matcher| {
                matcher.matches(ip)
            }) {
                return false;
            }
        } else if self.opposite_destination {
            return false;
        }
        if !self.domains.is_empty() {
            let Some(domain) = flow.target.domain().or(flow.tls_sni.as_deref()) else {
                return false;
            };
            if !self.domains.iter().any(|group| group.matches(domain)) {
                return false;
            }
        }
        if !match_selector(&self.ports, self.opposite_port, |matcher| {
            matcher.matches(flow.target.port())
        }) {
            return false;
        }
        if !self.regions.is_empty() {
            let Some(ip) = flow.target.ip() else {
                return false;
            };
            if !self.regions.iter().any(|group| group.matches(ip)) {
                return false;
            }
        }
        true
    }
}

fn match_selector<T>(matchers: &[T], opposite: bool, matches: impl Fn(&T) -> bool) -> bool {
    if matchers.is_empty() {
        return !opposite;
    }
    let matched = matchers.iter().any(matches);
    if opposite { !matched } else { matched }
}

fn compile_rule(
    rule: &FirewallRule,
    ip_groups: &HashMap<&str, IpMatcher>,
    domain_groups: &HashMap<&str, DomainMatcher>,
    port_groups: &HashMap<&str, PortMatcher>,
    region_groups: &HashMap<&str, IpMatcher>,
) -> CompiledRule {
    let mut sources = rule
        .sources
        .iter()
        .filter_map(|name| ip_groups.get(name.as_str()).cloned())
        .collect::<Vec<_>>();
    sources.extend(rule.custom_sources.iter().map(|network| IpMatcher {
        networks: vec![*network],
        addresses: Vec::new(),
    }));
    let mut destinations = rule
        .destinations
        .iter()
        .filter_map(|name| ip_groups.get(name.as_str()).cloned())
        .collect::<Vec<_>>();
    destinations.extend(rule.custom_destinations.iter().map(|network| IpMatcher {
        networks: vec![*network],
        addresses: Vec::new(),
    }));
    let mut domains = rule
        .domain_groups
        .iter()
        .filter_map(|name| domain_groups.get(name.as_str()).cloned())
        .collect::<Vec<_>>();
    if !rule.custom_domains.is_empty() {
        domains.push(DomainMatcher::custom(&rule.custom_domains));
    }
    let mut ports = rule
        .port_groups
        .iter()
        .filter_map(|name| port_groups.get(name.as_str()).cloned())
        .collect::<Vec<_>>();
    if !rule.custom_ports.is_empty() {
        ports.push(PortMatcher::custom(&rule.custom_ports));
    }
    CompiledRule {
        id: rule.id.clone(),
        action: rule.action,
        proxy_list: rule.proxy_list.clone(),
        protocols: rule.protocols.clone(),
        sources,
        destinations,
        domains,
        ports,
        regions: rule
            .region_groups
            .iter()
            .filter_map(|name| region_groups.get(name.as_str()).cloned())
            .collect(),
        opposite_source: rule.match_opposite_source,
        opposite_destination: rule.match_opposite_destination,
        opposite_port: rule.match_opposite_port,
        log: rule.log,
        tunnel_pool: rule.tunnel_pool.clone(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicySnapshot {
    pub config: FirewallConfig,
    pub revision: u64,
    pub kill_switch: bool,
}

pub struct PolicyEngine {
    policy: RwLock<Arc<CompiledPolicy>>,
    current: RwLock<Arc<FirewallConfig>>,
    revision: AtomicU64,
    mutation: Mutex<()>,
    log: Arc<EventLog>,
    audit: Arc<crate::AuditLog>,
}
impl PolicyEngine {
    pub fn new(config: &FirewallConfig, log: Arc<EventLog>) -> Self {
        Self {
            policy: RwLock::new(Arc::new(CompiledPolicy::new(config))),
            current: RwLock::new(Arc::new(config.clone())),
            revision: AtomicU64::new(1),
            mutation: Mutex::new(()),
            audit: crate::AuditLog::new(config.log_capacity),
            log,
        }
    }

    pub async fn replace(
        &self,
        config: &FirewallConfig,
    ) -> Result<PolicySnapshot, usque_gateway_core::config::ConfigError> {
        self.apply(config, "system", "replace").await
    }

    pub async fn apply(
        &self,
        config: &FirewallConfig,
        actor: &str,
        action: &str,
    ) -> Result<PolicySnapshot, usque_gateway_core::config::ConfigError> {
        let _guard = self.mutation.lock().await;
        if let Err(error) = config.validate() {
            self.audit.record(
                actor,
                action,
                self.revision.load(Ordering::Relaxed),
                false,
                Some(error.to_string()),
            );
            return Err(error);
        }
        let compiled = CompiledPolicy::new(config);
        *self.policy.write().await = Arc::new(compiled);
        *self.current.write().await = Arc::new(config.clone());
        let revision = self.revision.fetch_add(1, Ordering::Relaxed) + 1;
        self.audit.record(actor, action, revision, true, None);
        self.log.emit(FlowEvent::system(
            "firewall",
            &format!("Firewall policy revision {revision} applied by {actor}: {action}"),
        ));
        Ok(PolicySnapshot {
            config: config.clone(),
            revision,
            kill_switch: config.kill_switch,
        })
    }

    pub async fn rollback(&self, snapshot: &PolicySnapshot, actor: &str) -> PolicySnapshot {
        let _guard = self.mutation.lock().await;
        *self.policy.write().await = Arc::new(CompiledPolicy::new(&snapshot.config));
        *self.current.write().await = Arc::new(snapshot.config.clone());
        let revision = self.revision.fetch_add(1, Ordering::Relaxed) + 1;
        self.audit.record(
            actor,
            "rollback",
            revision,
            true,
            Some(format!("restored revision {}", snapshot.revision)),
        );
        self.log.emit(FlowEvent::system(
            "firewall",
            &format!(
                "Firewall policy rolled back to revision {} by {actor}",
                snapshot.revision
            ),
        ));
        PolicySnapshot {
            config: snapshot.config.clone(),
            revision,
            kill_switch: snapshot.config.kill_switch,
        }
    }

    pub async fn snapshot(&self) -> PolicySnapshot {
        let _guard = self.mutation.lock().await;
        PolicySnapshot {
            config: self.current.read().await.as_ref().clone(),
            revision: self.revision.load(Ordering::Relaxed),
            kill_switch: self.policy.read().await.kill_switch,
        }
    }

    pub async fn kill_switch(&self) -> bool {
        self.policy.read().await.kill_switch
    }
    pub async fn evaluate(&self, flow: &FlowMetadata) -> Decision {
        let decision = self.policy.read().await.decide(flow);
        if decision.log {
            self.log.emit(FlowEvent::decision(
                flow,
                decision.action.as_str(),
                &decision.rule_id,
            ));
        }
        decision
    }
    pub async fn evaluate_acl(&self, flow: &FlowMetadata) -> AclDecision {
        let decision = self.policy.read().await.decide_acl(flow);
        let mut event = FlowEvent::decision(
            flow,
            if decision.allowed { "allow" } else { "reject" },
            &decision.rule_id,
        );
        event.category = "firewall".to_owned();
        self.log.emit(event);
        decision
    }
    pub async fn evaluate_mesh_ingress(&self, flow: &FlowMetadata) -> AclDecision {
        let decision = self.policy.read().await.decide_mesh_ingress(flow);
        let mut event = FlowEvent::decision(
            flow,
            if decision.allowed { "allow" } else { "reject" },
            &decision.rule_id,
        );
        event.category = "masque_wireguard".to_owned();
        self.log.emit(event);
        decision
    }
    pub fn log(&self) -> &Arc<EventLog> {
        &self.log
    }
    pub fn audit(&self) -> &Arc<crate::AuditLog> {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use usque_gateway_core::{TargetAddress, config::*};

    fn rule(kind: RuleKind, action: RouteAction) -> FirewallRule {
        FirewallRule {
            id: format!("{kind:?}"),
            priority: 10,
            enabled: true,
            kind,
            action,
            proxy_list: vec![],
            protocols: vec![ProtocolSelector::Tcp],
            sources: vec![],
            custom_sources: vec![],
            destinations: vec![],
            custom_destinations: vec![],
            domain_groups: vec![],
            custom_domains: vec![],
            port_groups: vec![],
            custom_ports: vec![],
            region_groups: vec![],
            match_opposite_source: false,
            match_opposite_destination: false,
            match_opposite_port: false,
            log: true,
            tunnel_pool: None,
        }
    }
    fn config() -> FirewallConfig {
        FirewallConfig {
            kill_switch: true,
            default_action: RouteAction::Tunnel,
            default_acl_action: AclAction::Reject,
            mesh_ingress_default_action: AclAction::Allow,
            objects: NetworkObjects {
                ip_groups: vec![],
                domain_groups: vec![DomainGroup {
                    name: "direct-sites".into(),
                    domains: vec!["example.com".into()],
                }],
                port_groups: vec![],
                region_groups: vec![],
            },
            rules: vec![
                rule(RuleKind::Route, RouteAction::Direct),
                rule(RuleKind::Acl, RouteAction::Direct),
            ],
            log_capacity: 16,
        }
    }
    fn flow() -> FlowMetadata {
        FlowMetadata::new(
            Protocol::Tcp,
            "test",
            SocketAddr::from(([192, 168, 1, 2], 50000)),
            TargetAddress::Domain {
                host: "www.example.com".into(),
                port: 443,
            },
        )
    }

    #[test]
    fn domain_boundaries_prevent_suffix_spoofing() {
        let matcher = DomainMatcher(vec!["example.com".to_owned()]);
        assert!(matcher.matches("WWW.EXAMPLE.COM."));
        assert!(matcher.matches("www.example.com"));
        assert!(!matcher.matches("notexample.com"));
        assert!(!matcher.matches("example.com.attacker.test"));
    }

    #[tokio::test]
    async fn routing_and_acl_have_separate_decisions() {
        let mut config = config();
        config.rules[0].domain_groups = vec!["direct-sites".into()];
        config.rules[1].custom_sources = vec!["192.168.1.0/24".parse().expect("network")];
        let log = EventLog::new(16);
        let engine = PolicyEngine::new(&config, log);
        assert_eq!(engine.evaluate(&flow()).await.action, RouteAction::Direct);
        assert!(engine.evaluate_acl(&flow()).await.allowed);
        assert_eq!(engine.log.recent(2)[0].category, "firewall");
    }

    #[tokio::test]
    async fn unmatched_acl_defaults_to_reject_without_changing_route() {
        let mut config = config();
        config.rules[0].custom_sources = vec!["192.168.1.0/24".parse().expect("network")];
        config.rules[1].custom_sources = vec!["192.168.1.0/24".parse().expect("network")];
        let engine = PolicyEngine::new(&config, EventLog::new(16));
        let mut denied = flow();
        denied.client = SocketAddr::from(([10, 0, 0, 2], 50000));
        denied.original_source = denied.client.ip();
        assert!(!engine.evaluate_acl(&denied).await.allowed);
        assert_eq!(engine.evaluate(&denied).await.action, RouteAction::Tunnel);
    }

    #[test]
    fn opposite_port_selector_excludes_matches() {
        let mut value = rule(RuleKind::Route, RouteAction::Direct);
        value.custom_ports = vec![PortRange {
            start: 443,
            end: 443,
        }];
        value.match_opposite_port = true;
        let rule = compile_rule(
            &value,
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
        );
        assert!(!rule.matches(&flow()));
        let mut other = flow();
        other.target = TargetAddress::Ip(SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 80)));
        assert!(rule.matches(&other));
    }

    #[tokio::test]
    async fn disabled_rules_fall_through_and_reenable_dynamically() {
        let mut config = config();
        config.rules[0].enabled = false;
        config.rules[1].enabled = false;
        let engine = PolicyEngine::new(&config, EventLog::new(16));
        assert_eq!(engine.evaluate(&flow()).await.action, RouteAction::Tunnel);
        assert!(!engine.evaluate_acl(&flow()).await.allowed);

        config.rules[0].enabled = true;
        config.rules[1].enabled = true;
        engine
            .apply(&config, "test", "enable_rules")
            .await
            .expect("enable rules");
        assert_eq!(engine.evaluate(&flow()).await.action, RouteAction::Direct);
        assert!(engine.evaluate_acl(&flow()).await.allowed);
    }

    #[tokio::test]
    async fn proxy_list_selects_only_named_listeners() {
        let mut config = config();
        config.rules[0].proxy_list = vec!["lan-proxy".to_owned()];
        let engine = PolicyEngine::new(&config, EventLog::new(16));
        let mut selected = flow();
        selected.ingress = "lan-proxy".to_owned();
        assert_eq!(engine.evaluate(&selected).await.action, RouteAction::Direct);
        let mut other = flow();
        other.ingress = "other-proxy".to_owned();
        assert_eq!(engine.evaluate(&other).await.action, RouteAction::Tunnel);
        let mut gateway = flow();
        gateway.ingress = "tun".to_owned();
        assert_eq!(engine.evaluate(&gateway).await.action, RouteAction::Tunnel);

        config.rules[0].proxy_list = vec!["tun".to_owned()];
        let engine = PolicyEngine::new(&config, EventLog::new(16));
        assert_eq!(engine.evaluate(&gateway).await.action, RouteAction::Direct);
        assert_eq!(engine.evaluate(&other).await.action, RouteAction::Tunnel);
    }

    #[tokio::test]
    async fn invalid_update_preserves_the_active_policy_and_is_audited() {
        let mut initial = config();
        let engine = PolicyEngine::new(&initial, EventLog::new(16));
        let before = engine.snapshot().await;
        initial.rules[0].action = RouteAction::Tunnel;
        initial.rules[0].tunnel_pool = None;
        assert!(
            engine
                .apply(&initial, "test", "invalid_update")
                .await
                .is_err()
        );
        let after = engine.snapshot().await;
        assert_eq!(after.revision, before.revision);
        assert_eq!(after.config.rules[0].action, RouteAction::Direct);
        assert_eq!(engine.evaluate(&flow()).await.action, RouteAction::Direct);
        let audit = engine.audit().recent(1);
        assert!(!audit[0].success);
        assert_eq!(audit[0].action, "invalid_update");
    }

    #[tokio::test]
    async fn rollback_restores_the_last_known_good_policy() {
        let mut initial = config();
        let engine = PolicyEngine::new(&initial, EventLog::new(16));
        let before = engine.snapshot().await;
        initial.rules[0].action = RouteAction::Reject;
        let applied = engine
            .apply(&initial, "test", "reject_rule")
            .await
            .expect("apply policy");
        assert!(applied.revision > before.revision);
        assert_eq!(engine.evaluate(&flow()).await.action, RouteAction::Reject);
        engine.rollback(&before, "test").await;
        assert_eq!(engine.evaluate(&flow()).await.action, RouteAction::Direct);
        assert!(engine.audit().recent(2).iter().all(|event| event.success));
    }
}
