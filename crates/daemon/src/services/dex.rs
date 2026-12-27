use std::sync::Arc;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use usque_gateway_masque::DexPool;
use usque_gateway_supervisor::{ManagedService, RuntimeContext, ServiceInstance};

pub struct DexService(pub RuntimeContext);

#[async_trait]
impl ManagedService for DexService {
    async fn enabled(&self) -> bool {
        self.0.shared_config().read().await.masque.enabled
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
        let dex = DexPool::start(&config, pool, cancellation);
        self.0.set_dex(Some(Arc::clone(&dex))).await;
        Ok(Box::new(DexInstance {
            runtime: self.0.clone(),
            dex,
        }))
    }
}

struct DexInstance {
    runtime: RuntimeContext,
    dex: Arc<DexPool>,
}

#[async_trait]
impl ServiceInstance for DexInstance {
    fn resources(&self) -> std::collections::BTreeMap<String, u64> {
        self.dex.resource_usage()
    }

    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        self.runtime.set_dex(None).await;
        self.dex.shutdown();
        Ok(())
    }
}
