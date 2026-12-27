use std::sync::Arc;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use usque_gateway_core::FlowEvent;
use usque_gateway_masque::WireGuardPool;
use usque_gateway_supervisor::{Health, ManagedService, RuntimeContext, ServiceInstance};

pub struct WireGuardService(pub RuntimeContext);

#[async_trait]
impl ManagedService for WireGuardService {
    async fn enabled(&self) -> bool {
        self.0.shared_config().read().await.wireguard.enabled
    }

    async fn start(
        &self,
        cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>> {
        let config = self.0.shared_config().read().await.clone();
        let pool =
            WireGuardPool::start(&config.wireguard, &config.firewall.objects, cancellation).await?;
        self.0.egress().set_wireguard(Some(Arc::clone(&pool)));
        self.0.policy().log().emit(FlowEvent::system(
            "service",
            &format!(
                "WireGuard started with {} profile(s)",
                config.wireguard.profiles.len()
            ),
        ));
        Ok(Box::new(WireGuardInstance {
            runtime: self.0.clone(),
            pool,
        }))
    }
}

struct WireGuardInstance {
    runtime: RuntimeContext,
    pool: Arc<WireGuardPool>,
}

#[async_trait]
impl ServiceInstance for WireGuardInstance {
    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        self.runtime.egress().set_wireguard(None);
        self.pool.shutdown().await;
        Ok(())
    }

    fn resources(&self) -> std::collections::BTreeMap<String, u64> {
        self.pool.resource_usage()
    }

    fn health(&self) -> Health {
        match self.pool.health() {
            Ok(()) => Health::Healthy,
            Err(error) => Health::Unhealthy(error),
        }
    }
}
