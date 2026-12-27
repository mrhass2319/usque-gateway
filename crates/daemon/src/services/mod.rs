mod dex;
mod dns;
mod flow_store;
mod gateway;
mod ingress;
mod masque;
mod mesh;
mod openvpn;
mod telemetry;
mod web;
mod wireguard;

use std::sync::Arc;

use usque_gateway_supervisor::{RuntimeContext, ServiceDefinition, Supervisor, SupervisorHandle};

pub async fn register_all(
    supervisor: &mut Supervisor,
    runtime: RuntimeContext,
    control: SupervisorHandle,
) -> anyhow::Result<()> {
    runtime.set_supervisor(control.clone());
    let config = runtime.shared_config().read().await.clone();
    for definition in runtime.mitm_service_definitions(&config)? {
        supervisor.register(definition)?;
    }
    supervisor.register(ServiceDefinition::new(
        "flow-store",
        &[],
        Arc::new(flow_store::FlowStoreService(runtime.clone())),
    ))?;
    supervisor.register(ServiceDefinition::new(
        "mesh-ingress",
        &[],
        Arc::new(mesh::MeshService(runtime.clone())),
    ))?;
    supervisor.register(ServiceDefinition::new(
        "masque",
        &["mesh-ingress"],
        Arc::new(masque::MasqueService(runtime.clone())),
    ))?;
    supervisor.register(ServiceDefinition::new(
        "telemetry",
        &["masque"],
        Arc::new(telemetry::TelemetryService(runtime.clone())),
    ))?;
    supervisor.register(ServiceDefinition::new(
        "dex",
        &["masque"],
        Arc::new(dex::DexService(runtime.clone())),
    ))?;
    supervisor.register(ServiceDefinition::new(
        "wireguard",
        &[],
        Arc::new(wireguard::WireGuardService(runtime.clone())),
    ))?;
    supervisor.register(ServiceDefinition::new(
        "openvpn",
        &[],
        Arc::new(openvpn::OpenVpnService(runtime.clone())),
    ))?;
    supervisor.register(ServiceDefinition::new(
        "gateway-tun",
        &[],
        Arc::new(gateway::GatewayService(runtime.clone())),
    ))?;
    supervisor.register(ServiceDefinition::new(
        "proxy-ingress",
        &[],
        Arc::new(ingress::IngressService(runtime.clone())),
    ))?;
    supervisor.register(ServiceDefinition::new(
        "dns",
        &[],
        Arc::new(dns::DnsService(runtime.clone())),
    ))?;
    supervisor.register(ServiceDefinition::new(
        "web-gui",
        &[],
        Arc::new(web::WebService { runtime, control }),
    ))?;
    Ok(())
}
