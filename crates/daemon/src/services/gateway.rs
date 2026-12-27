use async_trait::async_trait;
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{Config, FlowEvent, config::GatewayConfig};
use usque_gateway_supervisor::{Health, ManagedService, RuntimeContext, ServiceInstance};

use crate::gateway::GatewayServer;

pub struct GatewayService(pub RuntimeContext);

#[async_trait]
impl ManagedService for GatewayService {
    async fn enabled(&self) -> bool {
        self.0.shared_config().read().await.gateway.enabled
    }

    async fn start(
        &self,
        cancellation: CancellationToken,
    ) -> anyhow::Result<Box<dyn ServiceInstance>> {
        let config = self.0.shared_config().read().await.clone();
        let gateway_config = gateway_config(&config);
        let server = GatewayServer::start(&gateway_config, self.0.clone(), cancellation).await?;
        usque_gateway_proxy::synchronize_portal_grants(
            self.0.identity(),
            &config.gateway.nftables_table,
        );
        self.0.policy().log().emit(FlowEvent::system(
            "service",
            &format!(
                "Transparent Gateway started on {}",
                config.gateway.effective_interfaces().join(", ")
            ),
        ));
        Ok(Box::new(GatewayInstance { server }))
    }
}

fn gateway_config(config: &Config) -> GatewayConfig {
    let mut gateway = config.gateway.clone();
    gateway.captive_redirect_port = config
        .ingress
        .portal_delivery
        .listen
        .map(|address| address.port());
    gateway.bypass_ips.extend(
        config
            .masque
            .tunnels
            .iter()
            .map(|tunnel| ipnet::IpNet::from(tunnel.endpoint.ip())),
    );
    gateway.bypass_ips.extend(
        config
            .wireguard
            .profiles
            .iter()
            .flat_map(|profile| profile.peers.iter())
            .filter_map(|peer| {
                peer.endpoint
                    .map(|endpoint| ipnet::IpNet::from(endpoint.ip()))
            }),
    );
    gateway.bypass_ips.extend([
        "162.159.137.105/32"
            .parse::<ipnet::IpNet>()
            .expect("Cloudflare API IPv4"),
        "162.159.138.105/32".parse().expect("Cloudflare API IPv4"),
        "2606:4700:7::a29f:8969/128"
            .parse()
            .expect("Cloudflare API IPv6"),
        "2606:4700:7::a29f:8a69/128"
            .parse()
            .expect("Cloudflare API IPv6"),
        "1.1.1.1/32".parse().expect("Cloudflare DNS IPv4"),
        "1.0.0.1/32".parse().expect("Cloudflare DNS IPv4"),
    ]);
    gateway.bypass_ips.sort();
    gateway.bypass_ips.dedup();
    gateway
}

struct GatewayInstance {
    server: GatewayServer,
}

#[async_trait]
impl ServiceInstance for GatewayInstance {
    async fn stop(self: Box<Self>) -> anyhow::Result<()> {
        self.server.shutdown().await;
        Ok(())
    }

    fn resources(&self) -> std::collections::BTreeMap<String, u64> {
        std::collections::BTreeMap::from([("active_flows".to_owned(), self.server.active_flows())])
    }

    fn health(&self) -> Health {
        match self.server.health() {
            Ok(()) => Health::Healthy,
            Err(error) => Health::Unhealthy(error),
        }
    }
}
