use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use usque_gateway_core::FlowEvent;
use usque_gateway_proxy::IngressServer;
use usque_gateway_supervisor::{Health, ManagedService, RuntimeContext, ServiceInstance};

pub struct IngressService(pub RuntimeContext);

#[async_trait]
impl ManagedService for IngressService {
    async fn enabled(&self) -> bool {
        true
    }

    async fn start(
        &self,
        cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>> {
        let config = self.0.shared_config().read().await.clone();
        let server = IngressServer::start(
            &config.ingress,
            &config.gateway,
            self.0.router(),
            cancellation,
        )
        .await?;
        for listener in &config.ingress.listeners {
            self.0.policy().log().emit(FlowEvent::system(
                "service",
                &format!(
                    "Proxy listener {} started on {} with protocols {:?}",
                    listener.name, listener.address, listener.protocols
                ),
            ));
        }
        Ok(Box::new(IngressInstance { server }))
    }
}

struct IngressInstance {
    server: IngressServer,
}

#[async_trait]
impl ServiceInstance for IngressInstance {
    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        let mut server = self.server;
        server.shutdown().await;
        Ok(())
    }

    fn resources(&self) -> std::collections::BTreeMap<String, u64> {
        self.server.resource_usage()
    }

    fn health(&self) -> Health {
        match self.server.health() {
            Ok(()) => Health::Healthy,
            Err(error) => Health::Unhealthy(error),
        }
    }
}
