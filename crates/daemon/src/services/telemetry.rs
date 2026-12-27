use std::sync::Arc;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use usque_gateway_masque::TelemetryPool;
use usque_gateway_supervisor::{ManagedService, RuntimeContext, ServiceInstance};

pub struct TelemetryService(pub RuntimeContext);

#[async_trait]
impl ManagedService for TelemetryService {
    async fn enabled(&self) -> bool {
        let config = self.0.shared_config();
        let config = config.read().await;
        config.masque.enabled && config.masque.telemetry.enabled
    }

    async fn start(
        &self,
        cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>> {
        let config = self.0.shared_config().read().await.masque.clone();
        let pool = self
            .0
            .masque()
            .ok_or_else(|| anyhow::anyhow!("MASQUE pool is not running"))?;
        let telemetry = TelemetryPool::start(&config, pool, cancellation);
        self.0.set_telemetry(Some(Arc::clone(&telemetry))).await;
        Ok(Box::new(TelemetryInstance {
            runtime: self.0.clone(),
            telemetry,
        }))
    }
}

struct TelemetryInstance {
    runtime: RuntimeContext,
    telemetry: Arc<TelemetryPool>,
}

#[async_trait]
impl ServiceInstance for TelemetryInstance {
    fn resources(&self) -> std::collections::BTreeMap<String, u64> {
        self.telemetry.resource_usage()
    }

    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        self.runtime.set_telemetry(None).await;
        self.telemetry.shutdown();
        Ok(())
    }
}
