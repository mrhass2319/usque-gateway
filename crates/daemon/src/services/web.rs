use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use usque_gateway_core::FlowEvent;
use usque_gateway_gui::server::WebServer;
use usque_gateway_supervisor::{
    Health, ManagedService, RuntimeContext, ServiceInstance, SupervisorHandle,
};

pub struct WebService {
    pub runtime: RuntimeContext,
    pub control: SupervisorHandle,
}

#[async_trait]
impl ManagedService for WebService {
    async fn enabled(&self) -> bool {
        true
    }

    async fn start(
        &self,
        cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>> {
        let config = self.runtime.shared_config().read().await.web.clone();
        let server = WebServer::new(
            &config,
            self.runtime.clone(),
            self.control.clone(),
            cancellation,
        )
        .await?;
        self.runtime.policy().log().emit(FlowEvent::system(
            "web",
            &format!("Web administration started on {}", server.address()),
        ));
        tracing::info!(address = %server.address(), "gateway control plane started");
        Ok(Box::new(WebInstance { server }))
    }
}

struct WebInstance {
    server: WebServer,
}

#[async_trait]
impl ServiceInstance for WebInstance {
    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        self.server.shutdown().await;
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
