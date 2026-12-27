use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Healthy,
    Unhealthy(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Starting,
    Running,
    Stopping,
    Stopped,
    Disabled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub name: String,
    pub state: ServiceState,
    pub configured_enabled: bool,
    pub restart_count: u64,
    pub consecutive_failures: u32,
    pub uptime_seconds: Option<u64>,
    pub last_error: Option<String>,
    pub dependencies: Vec<String>,
    pub resources: BTreeMap<String, u64>,
    pub cpu_percent: Option<f64>,
    pub memory_rss_bytes: Option<u64>,
}

#[async_trait]
pub trait ServiceInstance: Send + Sync + 'static {
    async fn stop(self: Box<Self>) -> anyhow::Result<()>;
    fn health(&self) -> Health {
        Health::Healthy
    }
    fn resources(&self) -> BTreeMap<String, u64> {
        BTreeMap::new()
    }
}

#[async_trait]
pub trait ManagedService: Send + Sync + 'static {
    async fn enabled(&self) -> bool;
    async fn start(
        &self,
        cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>>;
}

#[derive(Clone)]
pub struct ServiceDefinition {
    pub name: String,
    pub dependencies: Vec<String>,
    pub service: Arc<dyn ManagedService>,
}

impl ServiceDefinition {
    pub fn new(
        name: impl Into<String>,
        dependencies: &[&str],
        service: Arc<dyn ManagedService>,
    ) -> Self {
        Self {
            name: name.into(),
            dependencies: dependencies.iter().map(|name| (*name).to_owned()).collect(),
            service,
        }
    }
}

pub const MITM_SERVICE_PREFIX: &str = "mitm-profile:";

pub fn mitm_service_name(profile_id: &str) -> String {
    format!("{MITM_SERVICE_PREFIX}{profile_id}")
}

#[derive(Default)]
pub struct ServiceReconciliation {
    pub upserts: Vec<ServiceDefinition>,
    pub removals: Vec<String>,
}

impl ServiceReconciliation {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(mut self, definition: ServiceDefinition) -> Self {
        self.upserts.push(definition);
        self
    }

    pub fn remove(mut self, name: impl Into<String>) -> Self {
        self.removals.push(name.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DesiredState {
    Running,
    Stopped,
}

struct ServiceEntry {
    definition: ServiceDefinition,
    instance: Option<Box<dyn ServiceInstance>>,
    cancellation: Option<CancellationToken>,
    state: ServiceState,
    desired: DesiredState,
    configured_enabled: bool,
    restart_count: u64,
    consecutive_failures: u32,
    started_at: Option<Instant>,
    last_error: Option<String>,
    next_retry: Option<Instant>,
}

impl ServiceEntry {
    fn new(definition: ServiceDefinition) -> Self {
        Self {
            definition,
            instance: None,
            cancellation: None,
            state: ServiceState::Stopped,
            desired: DesiredState::Running,
            configured_enabled: true,
            restart_count: 0,
            consecutive_failures: 0,
            started_at: None,
            last_error: None,
            next_retry: None,
        }
    }

    fn snapshot(&self) -> Self {
        Self {
            definition: self.definition.clone(),
            instance: None,
            cancellation: None,
            state: self.state,
            desired: self.desired,
            configured_enabled: self.configured_enabled,
            restart_count: self.restart_count,
            consecutive_failures: self.consecutive_failures,
            started_at: self.started_at,
            last_error: self.last_error.clone(),
            next_retry: self.next_retry,
        }
    }

    fn replace_definition(&mut self, definition: ServiceDefinition, enabled: bool) {
        self.definition = definition;
        self.instance = None;
        self.cancellation = None;
        self.state = if enabled {
            ServiceState::Stopped
        } else {
            ServiceState::Disabled
        };
        self.desired = if enabled {
            DesiredState::Running
        } else {
            DesiredState::Stopped
        };
        self.configured_enabled = enabled;
        self.started_at = None;
        self.next_retry = None;
    }

    fn status(&self) -> ServiceStatus {
        ServiceStatus {
            name: self.definition.name.clone(),
            state: self.state,
            configured_enabled: self.configured_enabled,
            restart_count: self.restart_count,
            consecutive_failures: self.consecutive_failures,
            uptime_seconds: self.started_at.map(|started| started.elapsed().as_secs()),
            last_error: self.last_error.clone(),
            dependencies: self.definition.dependencies.clone(),
            resources: self
                .instance
                .as_ref()
                .map(|instance| instance.resources())
                .unwrap_or_default(),
            cpu_percent: None,
            memory_rss_bytes: None,
        }
    }

    fn status_with_resources(&self, usage: &crate::ProcessResourceUsage) -> ServiceStatus {
        let mut status = self.status();
        status.cpu_percent = usage.cpu_percent;
        status.memory_rss_bytes = usage.memory_rss_bytes;
        status
    }
}

type ControlResult = Result<ServiceStatus, String>;
type ReloadResult = Result<Vec<ServiceStatus>, String>;
type DependencyGraph = BTreeMap<String, Vec<String>>;
type ReconciliationPlan = (DependencyGraph, DependencyGraph, HashSet<String>);

enum Command {
    List(oneshot::Sender<Vec<ServiceStatus>>),
    Start(String, oneshot::Sender<ControlResult>),
    Stop(String, oneshot::Sender<ControlResult>),
    Restart(String, oneshot::Sender<ControlResult>),
    Reload(Vec<String>, oneshot::Sender<ReloadResult>),
    RestartAll(oneshot::Sender<ReloadResult>),
    Register(ServiceDefinition, oneshot::Sender<ControlResult>),
    Remove(String, Option<Duration>, oneshot::Sender<ControlResult>),
    Reconcile(
        ServiceReconciliation,
        Option<Duration>,
        oneshot::Sender<ReloadResult>,
    ),
    Shutdown(oneshot::Sender<()>),
}

#[derive(Clone)]
pub struct SupervisorHandle {
    sender: mpsc::Sender<Command>,
}

impl SupervisorHandle {
    async fn request<R>(
        &self,
        build: impl FnOnce(oneshot::Sender<R>) -> Command,
    ) -> Result<R, String> {
        let (sender, receiver) = oneshot::channel();
        self.sender
            .send(build(sender))
            .await
            .map_err(|_| "supervisor is not running".to_owned())?;
        receiver
            .await
            .map_err(|_| "supervisor dropped the control request".to_owned())
    }

    pub async fn list(&self) -> Result<Vec<ServiceStatus>, String> {
        self.request(Command::List).await
    }

    pub async fn start(&self, name: &str) -> ControlResult {
        self.request(|sender| Command::Start(name.to_owned(), sender))
            .await?
    }

    pub async fn stop(&self, name: &str) -> ControlResult {
        self.request(|sender| Command::Stop(name.to_owned(), sender))
            .await?
    }

    pub async fn restart(&self, name: &str) -> ControlResult {
        self.request(|sender| Command::Restart(name.to_owned(), sender))
            .await?
    }

    pub async fn reload(&self, names: &[String]) -> ReloadResult {
        self.request(|sender| Command::Reload(names.to_vec(), sender))
            .await?
    }

    pub async fn restart_all(&self) -> ReloadResult {
        self.request(Command::RestartAll).await?
    }

    pub async fn register(&self, definition: ServiceDefinition) -> ControlResult {
        self.request(|sender| Command::Register(definition, sender))
            .await?
    }

    pub async fn remove(&self, name: &str) -> ControlResult {
        self.request(|sender| Command::Remove(name.to_owned(), None, sender))
            .await?
    }

    pub async fn remove_with_timeout(&self, name: &str, timeout: Duration) -> ControlResult {
        self.request(|sender| Command::Remove(name.to_owned(), Some(timeout), sender))
            .await?
    }

    pub async fn reconcile(&self, changes: ServiceReconciliation) -> ReloadResult {
        self.request(|sender| Command::Reconcile(changes, None, sender))
            .await?
    }

    pub async fn reconcile_with_timeout(
        &self,
        changes: ServiceReconciliation,
        timeout: Duration,
    ) -> ReloadResult {
        self.request(|sender| Command::Reconcile(changes, Some(timeout), sender))
            .await?
    }

    pub async fn shutdown(&self) -> Result<(), String> {
        self.request(Command::Shutdown).await
    }
}

pub struct Supervisor {
    entries: Vec<ServiceEntry>,
    receiver: mpsc::Receiver<Command>,
    shutdown_timeout: Duration,
    process_monitor: Arc<Mutex<crate::ProcessMonitor>>,
}

impl Supervisor {
    pub fn new(shutdown_timeout: Duration) -> (Self, SupervisorHandle) {
        let (sender, receiver) = mpsc::channel(128);
        (
            Self {
                entries: Vec::new(),
                receiver,
                shutdown_timeout,
                process_monitor: Arc::new(Mutex::new(crate::ProcessMonitor::new())),
            },
            SupervisorHandle { sender },
        )
    }

    pub fn register(&mut self, definition: ServiceDefinition) -> anyhow::Result<()> {
        if self
            .entries
            .iter()
            .any(|entry| entry.definition.name == definition.name)
        {
            anyhow::bail!("duplicate managed service {}", definition.name);
        }
        self.entries.push(ServiceEntry::new(definition));
        Ok(())
    }

    pub async fn run(mut self) {
        for index in 0..self.entries.len() {
            let enabled = self.entries[index].definition.service.enabled().await;
            self.entries[index].configured_enabled = enabled;
            if enabled {
                let _ = self.start_entry(index).await;
            } else {
                self.entries[index].desired = DesiredState::Stopped;
                self.entries[index].state = ServiceState::Disabled;
            }
        }
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                command = self.receiver.recv() => {
                    let Some(command) = command else { break; };
                    if self.handle_command(command).await { break; }
                }
                _ = ticker.tick() => self.check_services().await,
            }
        }
        self.stop_all().await;
    }

    async fn handle_command(&mut self, command: Command) -> bool {
        match command {
            Command::List(reply) => {
                let _ = reply.send(self.statuses());
            }
            Command::Start(name, reply) => {
                let _ = reply.send(self.start_service(&name).await);
            }
            Command::Stop(name, reply) => {
                let _ = reply.send(self.stop_service(&name).await);
            }
            Command::Restart(name, reply) => {
                let _ = reply.send(self.restart_service(&name).await);
            }
            Command::Reload(names, reply) => {
                let _ = reply.send(self.reload(&names).await);
            }
            Command::RestartAll(reply) => {
                let names = self.names();
                let _ = reply.send(self.restart_many(&names, false).await);
            }
            Command::Register(definition, reply) => {
                let _ = reply.send(self.register_service(definition).await);
            }
            Command::Remove(name, timeout, reply) => {
                let _ = reply.send(self.remove_service(&name, timeout).await);
            }
            Command::Reconcile(changes, timeout, reply) => {
                let _ = reply.send(self.reconcile_services(changes, timeout).await);
            }
            Command::Shutdown(reply) => {
                self.stop_all().await;
                let _ = reply.send(());
                return true;
            }
        }
        false
    }

    fn names(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|entry| entry.definition.name.clone())
            .collect()
    }

    fn statuses(&self) -> Vec<ServiceStatus> {
        let usage = self
            .process_monitor
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .sample();
        self.entries
            .iter()
            .map(|entry| entry.status_with_resources(&usage))
            .collect()
    }

    fn index(&self, name: &str) -> Result<usize, String> {
        self.entries
            .iter()
            .position(|entry| entry.definition.name == name)
            .ok_or_else(|| format!("unknown managed service {name}"))
    }

    fn dependency_graph(&self) -> BTreeMap<String, Vec<String>> {
        self.entries
            .iter()
            .map(|entry| {
                (
                    entry.definition.name.clone(),
                    entry.definition.dependencies.clone(),
                )
            })
            .collect()
    }

    fn validate_definition(definition: &ServiceDefinition) -> Result<(), String> {
        if definition.name.is_empty() {
            return Err("managed service name cannot be empty".to_owned());
        }
        if definition.name == MITM_SERVICE_PREFIX {
            return Err("MITM profile service name requires a profile ID".to_owned());
        }
        let mut dependencies = HashSet::new();
        for dependency in &definition.dependencies {
            if dependency == &definition.name {
                return Err(format!(
                    "managed service {} cannot depend on itself",
                    definition.name
                ));
            }
            if !dependencies.insert(dependency) {
                return Err(format!(
                    "managed service {} has duplicate dependency {dependency}",
                    definition.name
                ));
            }
        }
        Ok(())
    }

    fn start_order(
        graph: &BTreeMap<String, Vec<String>>,
        selected: &HashSet<String>,
    ) -> Result<Vec<String>, String> {
        let selected_count = graph.keys().filter(|name| selected.contains(*name)).count();
        let mut order = Vec::with_capacity(selected_count);
        let mut placed = HashSet::with_capacity(selected_count);
        while order.len() < selected_count {
            let mut progressed = false;
            for (name, dependencies) in graph {
                if !selected.contains(name) || placed.contains(name) {
                    continue;
                }
                if dependencies
                    .iter()
                    .all(|dependency| !selected.contains(dependency) || placed.contains(dependency))
                {
                    placed.insert(name.clone());
                    order.push(name.clone());
                    progressed = true;
                }
            }
            if !progressed {
                return Err("managed service dependency cycle detected".to_owned());
            }
        }
        Ok(order)
    }

    fn extend_affected(graph: &BTreeMap<String, Vec<String>>, affected: &mut HashSet<String>) {
        loop {
            let mut changed = false;
            for (name, dependencies) in graph {
                if !affected.contains(name)
                    && dependencies
                        .iter()
                        .any(|dependency| affected.contains(dependency))
                {
                    changed |= affected.insert(name.clone());
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn validate_reconciliation(
        &self,
        changes: &ServiceReconciliation,
    ) -> Result<ReconciliationPlan, String> {
        let current = self.dependency_graph();
        let mut final_graph = current.clone();
        let mut upserts = HashSet::new();
        let mut removals = HashSet::new();
        for definition in &changes.upserts {
            Self::validate_definition(definition)?;
            if !upserts.insert(definition.name.clone()) {
                return Err(format!(
                    "duplicate reconciled managed service {}",
                    definition.name
                ));
            }
        }
        for name in &changes.removals {
            if !current.contains_key(name) {
                return Err(format!("unknown managed service {name}"));
            }
            if !removals.insert(name.clone()) {
                return Err(format!("duplicate removed managed service {name}"));
            }
            if upserts.contains(name) {
                return Err(format!(
                    "managed service {name} cannot be upserted and removed together"
                ));
            }
            final_graph.remove(name);
        }
        for definition in &changes.upserts {
            final_graph.insert(definition.name.clone(), definition.dependencies.clone());
        }
        for (name, dependencies) in &final_graph {
            for dependency in dependencies {
                if !final_graph.contains_key(dependency) {
                    return Err(format!(
                        "managed service {name} references unknown dependency {dependency}"
                    ));
                }
            }
        }
        let all_names = final_graph.keys().cloned().collect();
        Self::start_order(&final_graph, &all_names)?;
        let mut affected = upserts;
        affected.extend(removals);
        Self::extend_affected(&current, &mut affected);
        Self::extend_affected(&final_graph, &mut affected);
        Ok((current, final_graph, affected))
    }

    async fn register_service(&mut self, definition: ServiceDefinition) -> ControlResult {
        Self::validate_definition(&definition)?;
        if self.index(&definition.name).is_ok() {
            return Err(format!("duplicate managed service {}", definition.name));
        }
        let mut graph = self.dependency_graph();
        for dependency in &definition.dependencies {
            if !graph.contains_key(dependency) {
                return Err(format!(
                    "managed service {} references unknown dependency {dependency}",
                    definition.name
                ));
            }
        }
        graph.insert(definition.name.clone(), definition.dependencies.clone());
        let names = graph.keys().cloned().collect();
        Self::start_order(&graph, &names)?;

        let enabled = definition.service.enabled().await;
        let name = definition.name.clone();
        let mut entry = ServiceEntry::new(definition);
        entry.replace_definition(entry.definition.clone(), enabled);
        self.entries.push(entry);
        let index = self.entries.len() - 1;
        if enabled {
            self.start_entry(index).await?;
        }
        Ok(self.entries[self.index(&name)?].status())
    }

    async fn remove_service(&mut self, name: &str, timeout: Option<Duration>) -> ControlResult {
        let changes = ServiceReconciliation::new().remove(name);
        self.validate_reconciliation(&changes)?;
        let index = self.index(name)?;
        let timeout = timeout.unwrap_or(self.shutdown_timeout);
        self.stop_entry_with_timeout(index, ServiceState::Stopped, timeout)
            .await;
        let entry = self.entries.remove(index);
        Ok(entry.status())
    }

    async fn reconcile_services(
        &mut self,
        changes: ServiceReconciliation,
        timeout: Option<Duration>,
    ) -> ReloadResult {
        if changes.upserts.is_empty() && changes.removals.is_empty() {
            return Ok(self.statuses());
        }
        let (current, final_graph, affected) = self.validate_reconciliation(&changes)?;
        let timeout = timeout.unwrap_or(self.shutdown_timeout);
        let previous = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| affected.contains(&entry.definition.name))
            .map(|(index, entry)| (index, entry.snapshot()))
            .collect::<Vec<_>>();

        let stop_order = Self::start_order(&current, &affected)?;
        for name in stop_order.iter().rev() {
            if let Ok(index) = self.index(name) {
                self.stop_entry_with_timeout(index, ServiceState::Stopped, timeout)
                    .await;
            }
        }

        let mut entries = Vec::with_capacity(self.entries.len());
        for entry in std::mem::take(&mut self.entries) {
            if !affected.contains(&entry.definition.name) {
                entries.push(entry);
            }
        }
        self.entries = entries;

        for definition in changes.upserts {
            let enabled = definition.service.enabled().await;
            let mut entry = previous
                .iter()
                .find(|(_, entry)| entry.definition.name == definition.name)
                .map(|(_, entry)| entry.snapshot())
                .unwrap_or_else(|| ServiceEntry::new(definition.clone()));
            entry.replace_definition(definition, enabled);
            self.entries.push(entry);
        }
        let restored_dependents = previous
            .iter()
            .filter(|(_, entry)| {
                !changes.removals.contains(&entry.definition.name)
                    && !self
                        .entries
                        .iter()
                        .any(|candidate| candidate.definition.name == entry.definition.name)
            })
            .map(|(index, entry)| (*index, entry.snapshot()))
            .collect::<Vec<_>>();
        for (index, entry) in restored_dependents {
            self.entries.insert(index.min(self.entries.len()), entry);
        }

        let start_order = Self::start_order(&final_graph, &affected)?;
        for name in start_order {
            let index = self.index(&name)?;
            if self.entries[index].desired == DesiredState::Running
                && let Err(error) = self.start_entry(index).await
            {
                let rollback_errors = self
                    .rollback_reconciliation(previous, &affected, timeout)
                    .await;
                return Err(if rollback_errors.is_empty() {
                    format!("{error}; reconciliation rolled back")
                } else {
                    format!(
                        "{error}; reconciliation rollback also failed: {}",
                        rollback_errors.join("; ")
                    )
                });
            }
        }
        Ok(self.statuses())
    }

    async fn rollback_reconciliation(
        &mut self,
        previous: Vec<(usize, ServiceEntry)>,
        affected: &HashSet<String>,
        timeout: Duration,
    ) -> Vec<String> {
        let current = self.dependency_graph();
        let Ok(stop_order) = Self::start_order(&current, affected) else {
            return vec!["could not order rollback service stops".to_owned()];
        };
        for name in stop_order.iter().rev() {
            if let Ok(index) = self.index(name) {
                self.stop_entry_with_timeout(index, ServiceState::Stopped, timeout)
                    .await;
            }
        }
        let mut entries = Vec::with_capacity(self.entries.len());
        for entry in std::mem::take(&mut self.entries) {
            if !affected.contains(&entry.definition.name) {
                entries.push(entry);
            }
        }
        self.entries = entries;
        for (index, entry) in previous {
            self.entries.insert(index.min(self.entries.len()), entry);
        }

        let graph = self.dependency_graph();
        let Ok(start_order) = Self::start_order(&graph, affected) else {
            return vec!["could not order rollback service starts".to_owned()];
        };
        let mut errors = Vec::new();
        for name in start_order {
            let Ok(index) = self.index(&name) else {
                continue;
            };
            if self.entries[index].desired == DesiredState::Running
                && let Err(error) = self.start_entry(index).await
            {
                errors.push(error);
            }
        }
        errors
    }

    fn affected(&self, names: &[String]) -> Result<HashSet<usize>, String> {
        let mut affected = HashSet::new();
        for name in names {
            affected.insert(self.index(name)?);
        }
        loop {
            let mut changed = false;
            for (index, entry) in self.entries.iter().enumerate() {
                if affected.contains(&index) {
                    continue;
                }
                let depends_on_affected = entry.definition.dependencies.iter().any(|dependency| {
                    self.index(dependency)
                        .is_ok_and(|dependency| affected.contains(&dependency))
                });
                if depends_on_affected {
                    changed |= affected.insert(index);
                }
            }
            if !changed {
                break;
            }
        }
        Ok(affected)
    }

    async fn start_service(&mut self, name: &str) -> ControlResult {
        let index = self.index(name)?;
        if !self.entries[index].configured_enabled {
            return Ok(self.entries[index].status());
        }
        let affected = self.affected(&[name.to_owned()])?;
        for index in 0..self.entries.len() {
            if !affected.contains(&index) {
                continue;
            }
            if self.entries[index].configured_enabled {
                self.entries[index].desired = DesiredState::Running;
                if self.entries[index].state != ServiceState::Running {
                    self.start_entry(index).await?;
                }
            } else {
                self.entries[index].desired = DesiredState::Stopped;
                self.entries[index].state = ServiceState::Disabled;
            }
        }
        Ok(self.entries[index].status())
    }

    async fn stop_service(&mut self, name: &str) -> ControlResult {
        let affected = self.affected(&[name.to_owned()])?;
        for index in (0..self.entries.len()).rev() {
            if affected.contains(&index) {
                self.entries[index].desired = DesiredState::Stopped;
                self.stop_entry(index, ServiceState::Stopped).await;
            }
        }
        Ok(self.entries[self.index(name)?].status())
    }

    async fn restart_service(&mut self, name: &str) -> ControlResult {
        let index = self.index(name)?;
        if !self.entries[index].configured_enabled {
            return Ok(self.entries[index].status());
        }
        self.entries[index].desired = DesiredState::Running;
        self.restart_many(&[name.to_owned()], true).await?;
        Ok(self.entries[index].status())
    }

    async fn reload(&mut self, names: &[String]) -> ReloadResult {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let affected = self.affected(names)?;
        for &index in &affected {
            let enabled = self.entries[index].definition.service.enabled().await;
            self.entries[index].configured_enabled = enabled;
            self.entries[index].desired = if enabled {
                DesiredState::Running
            } else {
                DesiredState::Stopped
            };
        }
        self.restart_affected(&affected).await
    }

    async fn restart_many(&mut self, names: &[String], count_restart: bool) -> ReloadResult {
        let affected = self.affected(names)?;
        if count_restart {
            for &index in &affected {
                self.entries[index].restart_count =
                    self.entries[index].restart_count.saturating_add(1);
            }
        }
        self.restart_affected(&affected).await
    }

    async fn restart_affected(&mut self, affected: &HashSet<usize>) -> ReloadResult {
        for index in (0..self.entries.len()).rev() {
            if affected.contains(&index) {
                self.stop_entry(index, ServiceState::Stopped).await;
            }
        }
        let mut first_error = None;
        for index in 0..self.entries.len() {
            if !affected.contains(&index) {
                continue;
            }
            if self.entries[index].desired == DesiredState::Running {
                if let Err(error) = self.start_entry(index).await
                    && first_error.is_none()
                {
                    first_error = Some(error);
                }
            } else {
                self.entries[index].state = ServiceState::Disabled;
            }
        }
        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(self.statuses())
        }
    }

    async fn start_entry(&mut self, index: usize) -> Result<(), String> {
        let name = self.entries[index].definition.name.clone();
        self.entries[index].state = ServiceState::Starting;
        self.entries[index].next_retry = None;
        let cancellation = CancellationToken::new();
        tracing::info!(service = %name, "starting managed service");
        let started = tokio::time::timeout(
            self.shutdown_timeout,
            self.entries[index]
                .definition
                .service
                .start(cancellation.clone()),
        )
        .await;
        match started {
            Ok(Ok(instance)) => {
                self.entries[index].instance = Some(instance);
                self.entries[index].cancellation = Some(cancellation);
                self.entries[index].state = ServiceState::Running;
                self.entries[index].started_at = Some(Instant::now());
                self.entries[index].consecutive_failures = 0;
                self.entries[index].last_error = None;
                tracing::info!(service = %name, "managed service started");
                Ok(())
            }
            Ok(Err(error)) => {
                cancellation.cancel();
                self.fail_start(index, error.to_string())
            }
            Err(_) => {
                cancellation.cancel();
                self.fail_start(
                    index,
                    format!(
                        "startup timed out after {} seconds",
                        self.shutdown_timeout.as_secs()
                    ),
                )
            }
        }
    }

    fn fail_start(&mut self, index: usize, error: String) -> Result<(), String> {
        let entry = &mut self.entries[index];
        entry.state = ServiceState::Failed;
        entry.instance = None;
        entry.cancellation = None;
        entry.started_at = None;
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_error = Some(error.clone());
        let delay =
            Duration::from_secs(1_u64 << entry.consecutive_failures.saturating_sub(1).min(6));
        entry.next_retry = Some(Instant::now() + delay);
        tracing::error!(service = %entry.definition.name, %error, retry_seconds = delay.as_secs(), "managed service failed to start");
        Err(format!("{}: {error}", entry.definition.name))
    }

    async fn stop_entry(&mut self, index: usize, final_state: ServiceState) {
        self.stop_entry_with_timeout(index, final_state, self.shutdown_timeout)
            .await;
    }

    async fn stop_entry_with_timeout(
        &mut self,
        index: usize,
        final_state: ServiceState,
        timeout: Duration,
    ) {
        let name = self.entries[index].definition.name.clone();
        self.entries[index].state = ServiceState::Stopping;
        self.entries[index].next_retry = None;
        if let Some(cancellation) = self.entries[index].cancellation.take() {
            cancellation.cancel();
        }
        if let Some(instance) = self.entries[index].instance.take() {
            tracing::info!(service = %name, "stopping managed service");
            match tokio::time::timeout(timeout, instance.stop()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    self.entries[index].last_error = Some(error.to_string());
                    tracing::warn!(service = %name, %error, "managed service shutdown failed");
                }
                Err(error) => {
                    self.entries[index].last_error = Some(format!("shutdown timed out: {error}"));
                    tracing::warn!(service = %name, "managed service shutdown timed out");
                }
            }
        }
        self.entries[index].state = final_state;
        self.entries[index].started_at = None;
    }

    async fn check_services(&mut self) {
        let now = Instant::now();
        for index in 0..self.entries.len() {
            if self.entries[index].desired != DesiredState::Running {
                continue;
            }
            let retry = self.entries[index].state == ServiceState::Failed
                && self.entries[index]
                    .next_retry
                    .is_some_and(|next| next <= now);
            if retry {
                self.entries[index].restart_count =
                    self.entries[index].restart_count.saturating_add(1);
                let _ = self.start_entry(index).await;
                continue;
            }
            let unhealthy =
                self.entries[index].instance.as_ref().and_then(|instance| {
                    match instance.health() {
                        Health::Healthy => None,
                        Health::Unhealthy(reason) => Some(reason),
                    }
                });
            if let Some(reason) = unhealthy {
                let name = self.entries[index].definition.name.clone();
                tracing::error!(service = %name, %reason, "managed service health check failed");
                self.entries[index].last_error = Some(reason);
                let _ = self.restart_many(&[name], true).await;
                break;
            }
        }
    }

    async fn stop_all(&mut self) {
        for index in (0..self.entries.len()).rev() {
            self.entries[index].desired = DesiredState::Stopped;
            self.stop_entry(index, ServiceState::Stopped).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use tokio::sync::Notify;

    use super::*;

    struct TestService {
        enabled: bool,
        fail_start: Arc<AtomicBool>,
        healthy: Arc<AtomicBool>,
        starts: Arc<AtomicUsize>,
        stops: Arc<AtomicUsize>,
    }

    impl TestService {
        fn new(enabled: bool) -> Self {
            Self {
                enabled,
                fail_start: Arc::new(AtomicBool::new(false)),
                healthy: Arc::new(AtomicBool::new(true)),
                starts: Arc::new(AtomicUsize::new(0)),
                stops: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    struct TestInstance {
        healthy: Arc<AtomicBool>,
        stops: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ServiceInstance for TestInstance {
        async fn stop(self: Box<Self>) -> anyhow::Result<()> {
            self.stops.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn health(&self) -> Health {
            if self.healthy.load(Ordering::Relaxed) {
                Health::Healthy
            } else {
                Health::Unhealthy("injected failure".to_owned())
            }
        }
    }

    #[async_trait]
    impl ManagedService for TestService {
        async fn enabled(&self) -> bool {
            self.enabled
        }

        async fn start(
            &self,
            _cancellation: CancellationToken,
        ) -> anyhow::Result<Box<dyn ServiceInstance>> {
            self.starts.fetch_add(1, Ordering::Relaxed);
            if self.fail_start.load(Ordering::Relaxed) {
                anyhow::bail!("injected startup failure");
            }
            self.healthy.store(true, Ordering::Relaxed);
            Ok(Box::new(TestInstance {
                healthy: Arc::clone(&self.healthy),
                stops: Arc::clone(&self.stops),
            }))
        }
    }

    #[tokio::test]
    async fn restarts_only_the_failed_service_and_its_dependents() {
        let (mut supervisor, control) = Supervisor::new(Duration::from_secs(2));
        let primary = Arc::new(TestService::new(true));
        let dependent = Arc::new(TestService::new(true));
        let independent = Arc::new(TestService::new(true));
        supervisor
            .register(ServiceDefinition::new("primary", &[], primary.clone()))
            .expect("register primary");
        supervisor
            .register(ServiceDefinition::new(
                "dependent",
                &["primary"],
                dependent.clone(),
            ))
            .expect("register dependent");
        supervisor
            .register(ServiceDefinition::new(
                "independent",
                &[],
                independent.clone(),
            ))
            .expect("register independent");
        let task = tokio::spawn(supervisor.run());

        control.restart("primary").await.expect("restart primary");
        assert_eq!(primary.starts.load(Ordering::Relaxed), 2);
        assert_eq!(dependent.starts.load(Ordering::Relaxed), 2);
        assert_eq!(independent.starts.load(Ordering::Relaxed), 1);

        primary.healthy.store(false, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert_eq!(primary.starts.load(Ordering::Relaxed), 3);
        assert_eq!(dependent.starts.load(Ordering::Relaxed), 3);
        assert_eq!(independent.starts.load(Ordering::Relaxed), 1);
        let statuses = control.list().await.expect("service list");
        assert!(
            statuses
                .iter()
                .all(|status| status.state == ServiceState::Running)
        );

        control.stop("primary").await.expect("stop primary");
        let stopped = control.list().await.expect("stopped service list");
        assert_eq!(stopped[1].state, ServiceState::Stopped);
        control
            .start("primary")
            .await
            .expect("start primary and dependent");
        let recovered = control.list().await.expect("recovered service list");
        assert_eq!(recovered[0].state, ServiceState::Running);
        assert_eq!(recovered[1].state, ServiceState::Running);
        assert_eq!(recovered[2].state, ServiceState::Running);

        control.shutdown().await.expect("shutdown");
        task.await.expect("supervisor task");
    }

    #[tokio::test]
    async fn startup_failure_does_not_block_an_independent_service() {
        let (mut supervisor, control) = Supervisor::new(Duration::from_secs(2));
        let failed = Arc::new(TestService::new(true));
        let healthy = Arc::new(TestService::new(true));
        failed.fail_start.store(true, Ordering::Relaxed);
        supervisor
            .register(ServiceDefinition::new("failed", &[], failed.clone()))
            .expect("register failed");
        supervisor
            .register(ServiceDefinition::new("healthy", &[], healthy))
            .expect("register healthy");
        let task = tokio::spawn(supervisor.run());

        let statuses = control.list().await.expect("service list");
        assert_eq!(statuses[0].state, ServiceState::Failed);
        assert_eq!(statuses[1].state, ServiceState::Running);
        failed.fail_start.store(false, Ordering::Relaxed);
        let recovered = control
            .start("failed")
            .await
            .expect("recover failed service");
        assert_eq!(recovered.state, ServiceState::Running);

        control.shutdown().await.expect("shutdown");
        task.await.expect("supervisor task");
    }

    fn profile_definition(id: &str, service: Arc<TestService>) -> ServiceDefinition {
        ServiceDefinition::new(mitm_service_name(id), &[], service)
    }

    async fn profile_status(control: &SupervisorHandle, id: &str) -> Option<ServiceStatus> {
        control
            .list()
            .await
            .expect("service list")
            .into_iter()
            .find(|status| status.name == mitm_service_name(id))
    }

    #[tokio::test]
    async fn dynamic_profile_create_edit_rename_delete_and_disabled_visibility() {
        let (supervisor, control) = Supervisor::new(Duration::from_secs(2));
        let task = tokio::spawn(supervisor.run());
        let disabled = Arc::new(TestService::new(false));
        let status = control
            .register(profile_definition("alpha", disabled.clone()))
            .await
            .expect("register disabled profile");
        assert_eq!(status.state, ServiceState::Disabled);
        assert!(!status.configured_enabled);
        assert_eq!(disabled.starts.load(Ordering::Relaxed), 0);

        let beta = Arc::new(TestService::new(true));
        control
            .register(profile_definition("beta", beta.clone()))
            .await
            .expect("register enabled profile");
        let duplicate = Arc::new(TestService::new(true));
        let error = control
            .register(profile_definition("beta", duplicate.clone()))
            .await
            .expect_err("duplicate profile must fail");
        assert!(error.contains("duplicate managed service"));
        assert_eq!(duplicate.starts.load(Ordering::Relaxed), 0);
        assert_eq!(beta.starts.load(Ordering::Relaxed), 1);

        let edited = Arc::new(TestService::new(true));
        control
            .reconcile(
                ServiceReconciliation::new().upsert(profile_definition("alpha", edited.clone())),
            )
            .await
            .expect("enable edited profile");
        assert_eq!(
            profile_status(&control, "alpha")
                .await
                .expect("edited status")
                .state,
            ServiceState::Running
        );
        assert_eq!(edited.starts.load(Ordering::Relaxed), 1);
        assert_eq!(beta.starts.load(Ordering::Relaxed), 1);

        let renamed = Arc::new(TestService::new(true));
        control
            .reconcile(
                ServiceReconciliation::new()
                    .upsert(profile_definition("gamma", renamed.clone()))
                    .remove(mitm_service_name("alpha")),
            )
            .await
            .expect("rename profile ID");
        assert!(profile_status(&control, "alpha").await.is_none());
        assert_eq!(
            profile_status(&control, "gamma")
                .await
                .expect("renamed status")
                .state,
            ServiceState::Running
        );
        assert_eq!(beta.starts.load(Ordering::Relaxed), 1);

        let removed = control
            .remove(&mitm_service_name("beta"))
            .await
            .expect("delete profile");
        assert_eq!(removed.state, ServiceState::Stopped);
        assert_eq!(beta.stops.load(Ordering::Relaxed), 1);
        assert!(profile_status(&control, "beta").await.is_none());
        control
            .reconcile(ServiceReconciliation::new().remove(mitm_service_name("gamma")))
            .await
            .expect("reconcile deletion");
        let statuses = control.list().await.expect("empty service list");
        assert!(statuses.is_empty());

        control.shutdown().await.expect("shutdown");
        task.await.expect("supervisor task");
    }

    #[tokio::test]
    async fn reconciliation_updates_dependencies_without_touching_independent_services() {
        let (supervisor, control) = Supervisor::new(Duration::from_secs(2));
        let task = tokio::spawn(supervisor.run());
        let primary = Arc::new(TestService::new(true));
        let dependent = Arc::new(TestService::new(true));
        let independent = Arc::new(TestService::new(true));
        control
            .register(ServiceDefinition::new("primary", &[], primary.clone()))
            .await
            .expect("register primary");
        control
            .register(ServiceDefinition::new(
                "dependent",
                &["primary"],
                dependent.clone(),
            ))
            .await
            .expect("register dependent");
        control
            .register(ServiceDefinition::new(
                "independent",
                &[],
                independent.clone(),
            ))
            .await
            .expect("register independent");

        let edited = Arc::new(TestService::new(true));
        control
            .reconcile(ServiceReconciliation::new().upsert(ServiceDefinition::new(
                "primary",
                &[],
                edited.clone(),
            )))
            .await
            .expect("edit primary");
        assert_eq!(edited.starts.load(Ordering::Relaxed), 1);
        assert_eq!(dependent.starts.load(Ordering::Relaxed), 2);
        assert_eq!(independent.starts.load(Ordering::Relaxed), 1);

        let renamed = Arc::new(TestService::new(true));
        let edited_dependent = Arc::new(TestService::new(true));
        control
            .reconcile(
                ServiceReconciliation::new()
                    .upsert(ServiceDefinition::new("renamed", &[], renamed.clone()))
                    .upsert(ServiceDefinition::new(
                        "dependent",
                        &["renamed"],
                        edited_dependent.clone(),
                    ))
                    .remove("primary"),
            )
            .await
            .expect("rename dependency");
        let statuses = control.list().await.expect("renamed service list");
        assert!(!statuses.iter().any(|status| status.name == "primary"));
        assert_eq!(
            statuses
                .iter()
                .filter(|status| status.name == "renamed")
                .count(),
            1
        );
        assert_eq!(
            statuses
                .iter()
                .find(|status| status.name == "dependent")
                .expect("dependent status")
                .dependencies,
            vec!["renamed"]
        );
        assert_eq!(independent.starts.load(Ordering::Relaxed), 1);
        assert_eq!(independent.stops.load(Ordering::Relaxed), 0);

        let error = control
            .reconcile(ServiceReconciliation::new().remove("renamed"))
            .await
            .expect_err("removing a required dependency must fail");
        assert!(error.contains("unknown dependency renamed"));
        assert!(
            control
                .list()
                .await
                .expect("unchanged list")
                .iter()
                .any(|status| {
                    status.name == "renamed" && status.state == ServiceState::Running
                })
        );

        control.shutdown().await.expect("shutdown");
        task.await.expect("supervisor task");
    }

    #[tokio::test]
    async fn failed_reconciliation_restores_previous_services_independently() {
        let (supervisor, control) = Supervisor::new(Duration::from_secs(2));
        let task = tokio::spawn(supervisor.run());
        let old_alpha = Arc::new(TestService::new(true));
        let old_beta = Arc::new(TestService::new(true));
        let independent = Arc::new(TestService::new(true));
        control
            .register(profile_definition("alpha", old_alpha.clone()))
            .await
            .expect("register alpha");
        control
            .register(profile_definition("beta", old_beta.clone()))
            .await
            .expect("register beta");
        control
            .register(profile_definition("independent", independent.clone()))
            .await
            .expect("register independent");

        let new_alpha = Arc::new(TestService::new(true));
        let new_beta = Arc::new(TestService::new(true));
        new_beta.fail_start.store(true, Ordering::Relaxed);
        let error = control
            .reconcile(
                ServiceReconciliation::new()
                    .upsert(profile_definition("alpha", new_alpha.clone()))
                    .upsert(profile_definition("beta", new_beta.clone())),
            )
            .await
            .expect_err("candidate failure must roll back");
        assert!(error.contains("reconciliation rolled back"));
        assert_eq!(old_alpha.starts.load(Ordering::Relaxed), 2);
        assert_eq!(old_beta.starts.load(Ordering::Relaxed), 2);
        assert_eq!(new_alpha.stops.load(Ordering::Relaxed), 1);
        assert_eq!(independent.starts.load(Ordering::Relaxed), 1);
        assert_eq!(independent.stops.load(Ordering::Relaxed), 0);
        for id in ["alpha", "beta", "independent"] {
            assert_eq!(
                profile_status(&control, id)
                    .await
                    .expect("restored service")
                    .state,
                ServiceState::Running
            );
        }

        let failed_creation = Arc::new(TestService::new(true));
        failed_creation.fail_start.store(true, Ordering::Relaxed);
        control
            .reconcile(
                ServiceReconciliation::new()
                    .upsert(profile_definition("new-failure", failed_creation)),
            )
            .await
            .expect_err("failed creation must roll back");
        assert!(profile_status(&control, "new-failure").await.is_none());
        assert_eq!(independent.starts.load(Ordering::Relaxed), 1);

        control.shutdown().await.expect("shutdown");
        task.await.expect("supervisor task");
    }

    struct DrainService {
        stopping: Arc<Notify>,
        release: Arc<Notify>,
        stops: Arc<AtomicUsize>,
        block: bool,
    }

    struct DrainInstance {
        stopping: Arc<Notify>,
        release: Arc<Notify>,
        stops: Arc<AtomicUsize>,
        block: bool,
    }

    #[async_trait]
    impl ManagedService for DrainService {
        async fn enabled(&self) -> bool {
            true
        }

        async fn start(
            &self,
            _cancellation: CancellationToken,
        ) -> anyhow::Result<Box<dyn ServiceInstance>> {
            Ok(Box::new(DrainInstance {
                stopping: Arc::clone(&self.stopping),
                release: Arc::clone(&self.release),
                stops: Arc::clone(&self.stops),
                block: self.block,
            }))
        }
    }

    #[async_trait]
    impl ServiceInstance for DrainInstance {
        async fn stop(self: Box<Self>) -> anyhow::Result<()> {
            self.stopping.notify_one();
            if self.block {
                std::future::pending::<()>().await;
            } else {
                self.release.notified().await;
            }
            self.stops.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[tokio::test]
    async fn removal_waits_for_drain_and_enforces_its_deadline() {
        let (supervisor, control) = Supervisor::new(Duration::from_secs(2));
        let task = tokio::spawn(supervisor.run());
        let stopping = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let stops = Arc::new(AtomicUsize::new(0));
        control
            .register(ServiceDefinition::new(
                mitm_service_name("draining"),
                &[],
                Arc::new(DrainService {
                    stopping: Arc::clone(&stopping),
                    release: Arc::clone(&release),
                    stops: Arc::clone(&stops),
                    block: false,
                }),
            ))
            .await
            .expect("register draining profile");

        let removal_control = control.clone();
        let mut removal =
            tokio::spawn(
                async move { removal_control.remove(&mitm_service_name("draining")).await },
            );
        stopping.notified().await;
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut removal)
                .await
                .is_err()
        );
        assert_eq!(stops.load(Ordering::Relaxed), 0);
        release.notify_one();
        removal
            .await
            .expect("removal task")
            .expect("drained removal");
        assert_eq!(stops.load(Ordering::Relaxed), 1);
        assert!(profile_status(&control, "draining").await.is_none());

        control
            .register(ServiceDefinition::new(
                mitm_service_name("deadline"),
                &[],
                Arc::new(DrainService {
                    stopping: Arc::new(Notify::new()),
                    release: Arc::new(Notify::new()),
                    stops: Arc::new(AtomicUsize::new(0)),
                    block: true,
                }),
            ))
            .await
            .expect("register blocked profile");
        let removed = control
            .remove_with_timeout(&mitm_service_name("deadline"), Duration::from_millis(20))
            .await
            .expect("deadline removal");
        assert!(
            removed
                .last_error
                .is_some_and(|error| error.contains("timed out"))
        );
        assert!(profile_status(&control, "deadline").await.is_none());

        control.shutdown().await.expect("shutdown");
        task.await.expect("supervisor task");
    }
}
