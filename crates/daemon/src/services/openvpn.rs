use std::sync::Arc;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use usque_gateway_core::FlowEvent;
use usque_gateway_masque::OpenVpnPool;
use usque_gateway_supervisor::{Health, ManagedService, RuntimeContext, ServiceInstance};

pub struct OpenVpnService(pub RuntimeContext);

#[async_trait]
impl ManagedService for OpenVpnService {
    async fn enabled(&self) -> bool {
        self.0.shared_config().read().await.openvpn.enabled
    }

    async fn start(
        &self,
        cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>> {
        let config = self.0.shared_config().read().await.openvpn.clone();
        let pool = OpenVpnPool::start(&config, self.0.identity().clone(), cancellation).await?;
        self.0.egress().set_openvpn(Some(Arc::clone(&pool)));
        self.0.policy().log().emit(FlowEvent::system(
            "service",
            &format!("OpenVPN started with {} profile(s)", config.profiles.len()),
        ));
        Ok(Box::new(OpenVpnInstance {
            runtime: self.0.clone(),
            pool,
        }))
    }
}

struct OpenVpnInstance {
    runtime: RuntimeContext,
    pool: Arc<OpenVpnPool>,
}

#[async_trait]
impl ServiceInstance for OpenVpnInstance {
    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        self.runtime.egress().set_openvpn(None);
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
