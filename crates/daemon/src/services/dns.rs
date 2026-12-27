use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use usque_gateway_core::FlowEvent;
use usque_gateway_dns::server::{DnsServer, MagicMitmDns};
use usque_gateway_supervisor::{Health, ManagedService, RuntimeContext, ServiceInstance};

pub struct DnsService(pub RuntimeContext);

#[async_trait]
impl ManagedService for DnsService {
    async fn enabled(&self) -> bool {
        self.0.shared_config().read().await.dns.enabled
    }

    async fn start(
        &self,
        cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>> {
        let config = self.0.shared_config().read().await.clone();
        let magic = Some(MagicMitmDns {
            gateway_v4: "198.18.0.1".parse().expect("gateway IPv4"),
            gateway_v6: "fd00::1".parse().expect("gateway IPv6"),
            enabled: self.0.mitm_magic_enabled(),
        });
        let (server, forwarder) = DnsServer::start(
            &config.dns,
            &config.firewall,
            self.0.policy().log().clone(),
            self.0.identity().clone(),
            magic,
            cancellation,
        )
        .await?;
        self.0.set_dns(Some(forwarder)).await;
        self.0.policy().log().emit(FlowEvent::system(
            "service",
            "Encrypted DNS service started",
        ));
        Ok(Box::new(DnsInstance {
            runtime: self.0.clone(),
            server,
        }))
    }
}

struct DnsInstance {
    runtime: RuntimeContext,
    server: DnsServer,
}

#[async_trait]
impl ServiceInstance for DnsInstance {
    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        self.runtime.set_dns(None).await;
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
