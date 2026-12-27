mod control;
mod dex;
mod enrollment;
mod host_telemetry;
mod kernel;
mod mesh_ingress;
mod openvpn;
mod pool;
mod protocol;
mod resolver;
mod session;
mod telemetry;
mod tls;
mod wireguard;

pub const CLOUDFLARE_CLIENT_VERSION: &str = "l-2026.8.2115.0";

pub use control::{
    AccountInventory, MeshRoute, RegistrationControl, account_api_addresses, create_route,
    delete_registration, delete_route, inventory, registration_control, update_route,
};
pub use dex::{DexPool, DexTestStatus, DiagnosticResult, connectivity_check, speed_test};
pub use enrollment::{
    CloudflareProfile, EnrollmentMaterial, enroll, profile_from_registration, registration,
    rotate_keys,
};
pub use host_telemetry::{HostSnapshot, HostTelemetryCollector};
pub use mesh_ingress::{MeshIngressContext, MeshIngressHandle};
pub use openvpn::{OpenVpnPool, OpenVpnStatus};
pub use pool::{TunnelPool, TunnelState, TunnelStatus, TunnelTcpStream, TunnelUdpSocket};
pub use protocol::{ConnectIpCapsule, IpDatagram, PeerNetworkState};
pub use telemetry::{TelemetryPool, TelemetryStatus};
pub use wireguard::{WireGuardPool, WireGuardStatus};
