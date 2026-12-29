//! Multicast DNS (RFC 6762) and DNS-SD (RFC 6763) service discovery and advertisement
//! for Native Shell (`nshm`).

#![warn(missing_docs)]
#![forbid(unsafe_code)]

/// Typed errors and error code mappings.
pub mod error;
/// Native Shell (`nshm`) bindings (`Mdns`, `MdnsBrowser`, `MdnsAdvertiser`).
pub mod nsh_api;
/// Pure-Rust mDNS daemon management and discovery helpers.
pub mod service;
/// Shared service descriptors, events, validation, and capability checks.
pub mod types;

pub use error::MdnsError;
pub use nsh_api::{GuardedMdnsEvent, Mdns, MdnsAdvertiser, MdnsBrowser};
pub use service::{DaemonHandle, resolve_once_on_port, resolve_once_on_port_with_families};
pub use types::{
    MDNS_IPV4_HOST, MDNS_IPV4_TARGET, MDNS_IPV6_HOST, MDNS_PORT, MdnsAddressFamilies, MdnsEvent,
    MdnsEventKind, MdnsRegisterConfig, MdnsServiceInfo, authorize_mdns, validate_instance_name,
    validate_service_type, validate_txt_records,
};

#[nsh_core::prelude::native_module("nsh-mdns")]
fn native(registry: &mut nsh_core::prelude::Registry) {
    registry
        .module::<Mdns>()
        .class::<MdnsBrowser>()
        .class::<MdnsAdvertiser>();
}
