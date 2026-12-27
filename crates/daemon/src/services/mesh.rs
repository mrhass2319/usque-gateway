use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{FlowEvent, config::TunnelKind};
use usque_gateway_masque::{MeshIngressContext, MeshIngressHandle};
use usque_gateway_supervisor::{Health, ManagedService, RuntimeContext, ServiceInstance};

pub struct MeshService(pub RuntimeContext);

#[async_trait]
impl ManagedService for MeshService {
    async fn enabled(&self) -> bool {
        self.0.shared_config().read().await.gateway.enabled
    }

    async fn start(
        &self,
        cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>> {
        let config = self.0.shared_config().read().await.clone();
        let nat_mode = config.masque.tunnels.iter().any(|tunnel| {
            matches!(&tunnel.kind, TunnelKind::Mesh(mesh) if tunnel.enabled && mesh.nat_mode)
        });
        let mesh = MeshIngressHandle::new(
            &config.gateway,
            config.masque.mesh_return_gateway,
            nat_mode,
            cancellation.clone(),
        )?
        .context(self.0.policy().clone());
        self.0.set_mesh_ingress(Some(mesh.clone())).await;
        self.0
            .policy()
            .log()
            .emit(FlowEvent::system("service", "Mesh ingress started"));
        Ok(Box::new(MeshInstance {
            runtime: self.0.clone(),
            cancellation,
            mesh,
        }))
    }
}

struct MeshInstance {
    runtime: RuntimeContext,
    cancellation: CancellationToken,
    mesh: MeshIngressContext,
}

#[async_trait]
impl ServiceInstance for MeshInstance {
    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        self.cancellation.cancel();
        self.runtime.set_mesh_ingress(None).await;
        self.mesh.shutdown().await;
        Ok(())
    }

    fn resources(&self) -> std::collections::BTreeMap<String, u64> {
        self.mesh.resource_usage()
    }

    fn health(&self) -> Health {
        match self.mesh.health() {
            Ok(()) => Health::Healthy,
            Err(error) => Health::Unhealthy(error),
        }
    }
}
