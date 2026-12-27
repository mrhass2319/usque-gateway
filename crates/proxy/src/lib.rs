mod auth;
mod http;
mod mitigation;
mod mitm;
pub mod mitm_ca;
mod portal;
mod portal_delivery;
mod portal_firewall;
mod router;
mod server;
mod shadowsocks;
mod socks;
mod udp;
pub mod upstream_ca;

pub use mitigation::Mitigator;
pub use mitm::{
    InterceptAction, InterceptEdit, MitmDatagramFlow, MitmPacketFlow, MitmProfileHandle,
    MitmProfileService, MitmProfileState, MitmProfileStatus, PendingIntercept, TrustResponse,
    serve_magic_connection,
};
pub use portal_firewall::{
    install_portal_grant_listener, portal_firewall_set_name, synchronize_portal_grants,
};
pub use router::{
    EgressRegistry, GatewayRouter, MitigatorRegistry, MitmProfileRegistry, MitmRegistryMerge,
};
pub use server::{IngressServer, ProxyError, relay};

pub trait IoStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T> IoStream for T where T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
pub type BoxStream = Box<dyn IoStream>;
