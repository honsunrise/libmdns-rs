//! Pure-Rust Multicast DNS (RFC 6762) and DNS-SD (RFC 6763) service discovery,
//! browsing, and advertisement engine.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Typed errors and stable error code mappings.
pub mod error;
/// Pure-Rust mDNS daemon management and discovery helpers.
pub mod service;
/// Shared service descriptors, events, and RFC 6762/6763 validation helpers.
pub mod types;

pub use error::{ERR_ACCESS_DENIED, ERR_TIMED_OUT, MdnsError};
pub use service::{
    DaemonHandle, PreparedRegister, StopBrowseAttempt, UnregisterAttempt, collect_resolved_events,
    existing_shared_runtime, resolve_once_on_port, resolve_once_on_port_with_families, service_registry_key,
    shared_runtime, spawn_event_forwarder, validate_register_config,
};
pub use types::{
    MDNS_IPV4_HOST, MDNS_IPV4_TARGET, MDNS_IPV6_HOST, MDNS_MAX_UDP_PAYLOAD_BYTES, MDNS_PORT,
    MdnsAddressFamilies, MdnsEvent, MdnsEventKind, MdnsRegisterConfig, MdnsServiceInfo, dns_name_wire_len,
    encoded_txt_rdata_len, is_valid_txt_key, validate_instance_name, validate_service_type,
    validate_txt_packet_size, validate_txt_records,
};
