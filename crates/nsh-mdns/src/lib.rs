//! Multicast DNS (RFC 6762) and DNS-SD (RFC 6763) service discovery and advertisement
//! for Native Shell (`nshm`), backed by [`libmdns_rs`].

#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Typed errors and Native Shell error code mappings.
pub mod error;
/// Native Shell (`nshm`) bindings (`Mdns`, `MdnsBrowser`, `MdnsAdvertiser`).
pub mod nsh_api;
/// mDNS daemon management and discovery helpers.
pub mod service;
/// Shared service descriptors, events, validation, and capability checks.
pub mod types;

pub use error::{ERR_ACCESS_DENIED, ERR_TIMED_OUT, MdnsError, error_to_js};
pub use nsh_api::{GuardedMdnsEvent, Mdns, MdnsAdvertiser, MdnsBrowser};
pub use service::{
    DaemonHandle, PreparedRegister, StopBrowseAttempt, UnregisterAttempt, collect_resolved_events,
    existing_shared_runtime, resolve_once_on_port, resolve_once_on_port_with_families, service_registry_key,
    shared_runtime, spawn_event_forwarder, validate_register_config,
};
pub use types::{
    MDNS_IPV4_HOST, MDNS_IPV4_TARGET, MDNS_IPV6_HOST, MDNS_MAX_UDP_PAYLOAD_BYTES, MDNS_PORT,
    MdnsAddressFamilies, MdnsEvent, MdnsEventKind, MdnsRegisterConfig, MdnsServiceInfo, authorize_mdns,
    dns_name_wire_len, encoded_txt_rdata_len, is_valid_txt_key, validate_instance_name,
    validate_service_type, validate_txt_packet_size, validate_txt_records,
};

#[nsh_core::prelude::native_module("nsh-mdns")]
fn native(registry: &mut nsh_core::prelude::Registry) {
    registry
        .module::<Mdns>()
        .class::<MdnsBrowser>()
        .class::<MdnsAdvertiser>();
}
