use std::sync::Arc;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{FlowEvent, config::TunnelKind};
use usque_gateway_masque::TunnelPool;
use usque_gateway_supervisor::{Health, ManagedService, RuntimeContext, ServiceInstance};

pub struct MasqueService(pub RuntimeContext);

#[async_trait]
impl ManagedService for MasqueService {
    async fn enabled(&self) -> bool {
        self.0.shared_config().read().await.masque.enabled
    }

    async fn start(
        &self,
        cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>> {
        let config = self.0.shared_config().read().await.clone();
        let mesh = self.0.mesh_ingress().await;
        if config.gateway.enabled && mesh.is_none() {
            anyhow::bail!("mesh ingress is required by gateway mode but is not running");
        }
        let pool = TunnelPool::start(
            &config.masque,
            cancellation.clone(),
            mesh,
            self.0.identity().clone(),
        )
        .await?;
        self.0.egress().set_masque(Some(Arc::clone(&pool)));
        for tunnel in config.masque.tunnels.iter().filter(|tunnel| tunnel.enabled) {
            let mode = match &tunnel.kind {
                TunnelKind::Standard => "One Client",
                TunnelKind::Mesh(_) => "Mesh",
            };
            self.0.policy().log().emit(FlowEvent::system(
                "service",
                &format!("MASQUE tunnel {} started in {mode} mode", tunnel.id),
            ));
        }
        Ok(Box::new(MasqueInstance {
            runtime: self.0.clone(),
            pool,
        }))
    }
}

struct MasqueInstance {
    runtime: RuntimeContext,
    pool: Arc<TunnelPool>,
}

#[async_trait]
impl ServiceInstance for MasqueInstance {
    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        self.runtime.egress().set_masque(None);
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
