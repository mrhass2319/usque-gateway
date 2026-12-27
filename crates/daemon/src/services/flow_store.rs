use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use async_trait::async_trait;
use tokio::{sync::broadcast, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::FlowEvent;
use usque_gateway_identity::IdentityStore;
use usque_gateway_supervisor::{Health, ManagedService, RuntimeContext, ServiceInstance};

pub struct FlowStoreService(pub RuntimeContext);

#[async_trait]
impl ManagedService for FlowStoreService {
    async fn enabled(&self) -> bool {
        true
    }

    async fn start(
        &self,
        cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>> {
        let resources = Arc::new(FlowStoreResources::default());
        let task = tokio::spawn(run_store(
            self.0.identity().clone(),
            self.0.policy().log().subscribe(),
            cancellation,
            Arc::clone(&resources),
        ));
        Ok(Box::new(FlowStoreInstance { task, resources }))
    }
}

#[derive(Default)]
struct FlowStoreResources {
    written: AtomicU64,
    batches: AtomicU64,
    errors: AtomicU64,
}

struct FlowStoreInstance {
    task: JoinHandle<()>,
    resources: Arc<FlowStoreResources>,
}

#[async_trait]
impl ServiceInstance for FlowStoreInstance {
    fn health(&self) -> Health {
        if self.task.is_finished() {
            Health::Unhealthy("flow persistence task stopped unexpectedly".to_owned())
        } else {
            Health::Healthy
        }
    }

    fn resources(&self) -> std::collections::BTreeMap<String, u64> {
        std::collections::BTreeMap::from([
            (
                "records_written".to_owned(),
                self.resources.written.load(Ordering::Relaxed),
            ),
            (
                "batches_written".to_owned(),
                self.resources.batches.load(Ordering::Relaxed),
            ),
            (
                "write_errors".to_owned(),
                self.resources.errors.load(Ordering::Relaxed),
            ),
        ])
    }

    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        let _ = self.task.await;
        Ok(())
    }
}

async fn run_store(
    identity: Arc<IdentityStore>,
    mut events: broadcast::Receiver<Arc<FlowEvent>>,
    cancellation: CancellationToken,
    resources: Arc<FlowStoreResources>,
) {
    let mut batch = Vec::with_capacity(500);
    let mut flush_interval = tokio::time::interval(std::time::Duration::from_secs(1));
    flush_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut retention_interval = tokio::time::interval(std::time::Duration::from_secs(60 * 60));
    retention_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            _ = flush_interval.tick() => flush(&identity, &resources, &mut batch).await,
            _ = retention_interval.tick() => {
                if let Err(error) = identity.purge_expired_flows() {
                    resources.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(%error, "could not purge expired flow records");
                }
            }
            event = events.recv() => {
                match event {
                    Ok(event) => {
                        batch.push(event.as_ref().clone());
                        if batch.len() >= 500 {
                            flush(&identity, &resources, &mut batch).await;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(count)) => {
                        tracing::warn!(count, "flow persistence subscriber lagged");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    flush(&identity, &resources, &mut batch).await;
}

async fn flush(
    identity: &Arc<IdentityStore>,
    resources: &FlowStoreResources,
    batch: &mut Vec<FlowEvent>,
) {
    if batch.is_empty() {
        return;
    }
    let events = std::mem::take(batch);
    match identity.append_flow_events(&events) {
        Ok(count) => {
            resources.written.fetch_add(count as u64, Ordering::Relaxed);
            resources.batches.fetch_add(1, Ordering::Relaxed);
        }
        Err(error) => {
            resources.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%error, count = events.len(), "could not persist flow event batch");
        }
    }
}
