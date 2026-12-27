pub mod classification;
pub mod config;
pub mod flow;

pub const GATEWAY_MARK: u32 = 0x55;

pub use config::{
    Config, MacAddress, MitigationConfig, MitmProfile, RouteAction, TransparentMitmSelector,
};
pub use flow::{FlowEvent, FlowMetadata, Protocol, TargetAddress};
