use std::collections::{HashMap, HashSet};

use nsh_core::element::System;
use serde::{Deserialize, Serialize};

use crate::error::MdnsError;

/// Standard mDNS IPv4 multicast socket target (`224.0.0.251:5353`).
pub const MDNS_IPV4_TARGET: &str = "224.0.0.251:5353";
/// Standard mDNS IPv4 multicast address.
pub const MDNS_IPV4_HOST: &str = "224.0.0.251";
/// Standard mDNS IPv6 multicast address.
pub const MDNS_IPV6_HOST: &str = "ff02::fb";
/// Standard mDNS UDP port (RFC 6762).
pub const MDNS_PORT: u16 = 5353;
/// Conservative maximum UDP payload for a standalone mDNS packet (RFC 6762 §17 IPv6 ceiling: 9000 - 40 - 8).
pub const MDNS_MAX_UDP_PAYLOAD_BYTES: usize = 8_952;

const DNS_HEADER_BYTES: usize = 12;
const DNS_RR_FIXED_BYTES: usize = 10;

/// Information about a discovered or registered DNS-SD service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, nsh_core::prelude::JsObject)]
pub struct MdnsServiceInfo {
    /// Fully qualified instance name (`<instance>._<service>._tcp.local.`).
    pub fullname: String,
    /// Service type and domain (`_<service>._tcp.local.`).
    pub service_type: String,
    /// Unescaped human-readable service instance name.
    pub instance_name: String,
    /// Hostname advertised by SRV records (`host.local.`).
    pub hostname: String,
    /// UDP or TCP service port.
    pub port: u16,
    /// Resolved IPv4 and IPv6 addresses.
    pub addresses: Vec<String>,
    /// Key-value properties decoded from the TXT record as UTF-8 strings.
    pub txt: HashMap<String, String>,
    /// Raw RFC 6763 TXT properties preserving valueless keys (`None`) and raw bytes (`Some(bytes)`).
    #[serde(default)]
    pub txt_raw: HashMap<String, Option<Vec<u8>>>,
}

/// Kind of event emitted while browsing for mDNS services.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, nsh_core::prelude::PropEnum)]
pub enum MdnsEventKind {
    /// A new service instance was discovered before resolution completed.
    Found,
    /// A service instance was resolved with host, port, addresses, and TXT records.
    Resolved,
    /// A previously discovered service instance was removed or expired.
    Removed,
    /// Browsing started for a service type.
    SearchStarted,
    /// Browsing stopped for a service type.
    SearchStopped,
}

/// Event delivered to mDNS browse listeners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, nsh_core::prelude::JsObject)]
pub struct MdnsEvent {
    /// Event kind.
    pub kind: MdnsEventKind,
    /// Service type being browsed.
    pub service_type: String,
    /// Escaped service fullname when applicable.
    pub fullname: Option<String>,
    /// Resolved service details when `kind` is `resolved`.
    pub service: Option<MdnsServiceInfo>,
}

/// Configuration for registering a DNS-SD service via mDNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, nsh_core::prelude::JsObject)]
pub struct MdnsRegisterConfig {
    /// DNS-SD service type (`_<name>._tcp.local.` or `_<name>._udp.local.`).
    pub service_type: String,
    /// Instance name presented to browsers.
    pub instance_name: String,
    /// Port on which the advertised service listens.
    pub port: u16,
    /// Optional hostname (`<name>.local.`). Defaults to the local machine hostname.
    pub host_name: Option<String>,
    /// Optional IP addresses to advertise. Auto-detected from local interfaces when omitted.
    pub addresses: Option<Vec<String>>,
    /// Optional RFC 6763 TXT key-value pairs.
    pub txt: Option<HashMap<String, String>>,
}

/// Validates and normalizes a DNS-SD service type (`_<name>._tcp.local.` or `_<name>._udp.local.`).
pub fn validate_service_type(service_type: &str) -> Result<String, MdnsError> {
    let trimmed = service_type.trim();
    if trimmed.is_empty() {
        return Err(MdnsError::InvalidInput("service_type must not be empty".to_owned()));
    }

    let mut normalized = if trimmed.ends_with('.') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}.")
    };
    normalized.make_ascii_lowercase();

    let without_domain = normalized
        .strip_suffix("._tcp.local.")
        .or_else(|| normalized.strip_suffix("._udp.local."))
        .ok_or_else(|| {
            MdnsError::InvalidInput(format!(
                "invalid service_type `{service_type}`: expected `_<name>._tcp.local.` or `_<name>._udp.local.`"
            ))
        })?;

    let service_label = without_domain.strip_prefix('_').ok_or_else(|| {
        MdnsError::InvalidInput(format!(
            "invalid service_type `{service_type}`: service label must start with `_`"
        ))
    })?;

    if service_label.is_empty() || service_label.len() > 15 {
        return Err(MdnsError::InvalidInput(format!(
            "invalid service_type `{service_type}`: RFC 6763 service name length must be 1..=15 bytes"
        )));
    }

    let valid_chars = service_label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !valid_chars
        || service_label.starts_with('-')
        || service_label.ends_with('-')
        || service_label.contains("--")
    {
        return Err(MdnsError::InvalidInput(format!(
            "invalid service_type `{service_type}`: service label may only contain ASCII letters, digits, or single interior `-`"
        )));
    }
    if !service_label.bytes().any(|b| b.is_ascii_alphabetic()) {
        return Err(MdnsError::InvalidInput(format!(
            "invalid service_type `{service_type}`: service label must contain at least one ASCII letter"
        )));
    }

    Ok(normalized)
}

/// Validates a DNS-SD service instance name per RFC 6763.
pub fn validate_instance_name(name: &str) -> Result<(), MdnsError> {
    if name.is_empty() {
        return Err(MdnsError::InvalidInput("instance_name must not be empty".to_owned()));
    }
    if name.len() > 63 {
        return Err(MdnsError::InvalidInput(format!(
            "instance_name `{name}` exceeds 63-byte DNS label limit"
        )));
    }
    if name.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F) {
        return Err(MdnsError::InvalidInput(
            "instance_name must not contain control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Returns the wire length of an encoded RFC 6763 TXT RDATA payload.
pub fn encoded_txt_rdata_len(txt: &HashMap<String, String>) -> usize {
    if txt.is_empty() {
        return 1;
    }
    txt.iter()
        .map(|(key, value)| 1 + key.len() + 1 + value.len())
        .sum()
}

/// Returns the uncompressed wire length of a DNS domain name.
pub fn dns_name_wire_len(name: &str) -> usize {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        return 1;
    }
    trimmed.split('.').map(|label| 1 + label.len()).sum::<usize>() + 1
}

/// Returns `true` if `key` is a valid RFC 6763 §6.4 TXT property key
/// (non-empty printable ASCII `0x20..=0x7E` excluding `=`).
pub fn is_valid_txt_key(key: &str) -> bool {
    !key.is_empty() && key.bytes().all(|b| (0x20..=0x7E).contains(&b) && b != b'=')
}

/// Validates RFC 6763 TXT record entries and total encoded TXT RDATA length.
pub fn validate_txt_records(txt: &HashMap<String, String>) -> Result<(), MdnsError> {
    let mut seen_keys = HashSet::with_capacity(txt.len());
    let mut total_rdata_len = 0usize;
    for (key, value) in txt {
        if key.is_empty() {
            return Err(MdnsError::InvalidInput("TXT record key must not be empty".to_owned()));
        }
        if !is_valid_txt_key(key) {
            return Err(MdnsError::InvalidInput(format!(
                "TXT record key `{key}` must contain printable ASCII excluding `=`"
            )));
        }
        if !seen_keys.insert(key.to_ascii_lowercase()) {
            return Err(MdnsError::InvalidInput(format!(
                "duplicate TXT record key `{key}`: RFC 6763 keys are case-insensitive"
            )));
        }
        let entry_len = key.len() + 1 + value.len();
        if entry_len > u8::MAX as usize {
            return Err(MdnsError::InvalidInput(format!(
                "TXT record `{key}` length ({entry_len} bytes) exceeds 255-byte RFC 6763 limit"
            )));
        }
        total_rdata_len = total_rdata_len.saturating_add(1 + entry_len);
    }

    let max_rdata_budget = MDNS_MAX_UDP_PAYLOAD_BYTES - DNS_HEADER_BYTES - DNS_RR_FIXED_BYTES;
    if total_rdata_len > max_rdata_budget {
        return Err(MdnsError::InvalidInput(format!(
            "encoded TXT record size ({total_rdata_len} bytes) exceeds {max_rdata_budget}-byte mDNS UDP packet ceiling"
        )));
    }
    Ok(())
}

/// Validates that a standalone TXT resource record for `instance_name` and `service_type`
/// fits within the RFC 6762 §17 IPv6 UDP payload ceiling (`8952` bytes).
pub fn validate_txt_packet_size(
    service_type: &str,
    instance_name: &str,
    txt: &HashMap<String, String>,
) -> Result<(), MdnsError> {
    let owner_wire_len = 1 + instance_name.len() + dns_name_wire_len(service_type);
    let rdata_len = encoded_txt_rdata_len(txt);
    let packet_len = DNS_HEADER_BYTES + owner_wire_len + DNS_RR_FIXED_BYTES + rdata_len;
    if packet_len > MDNS_MAX_UDP_PAYLOAD_BYTES {
        return Err(MdnsError::InvalidInput(format!(
            "encoded TXT resource record packet ({packet_len} bytes) exceeds {MDNS_MAX_UDP_PAYLOAD_BYTES}-byte RFC 6762 UDP payload limit"
        )));
    }
    Ok(())
}

/// Authorized IP address families for an mDNS daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MdnsAddressFamilies {
    /// Whether IPv4 multicast (`224.0.0.251`) is permitted.
    pub ipv4: bool,
    /// Whether IPv6 multicast (`ff02::fb`) is permitted.
    pub ipv6: bool,
}

impl MdnsAddressFamilies {
    /// Both IPv4 and IPv6 multicast enabled (default for unsandboxed Rust APIs).
    pub const BOTH: Self = Self {
        ipv4: true,
        ipv6: true,
    };

    /// IPv4-only multicast (`224.0.0.251`).
    pub const IPV4_ONLY: Self = Self {
        ipv4: true,
        ipv6: false,
    };

    /// IPv6-only multicast (`ff02::fb`).
    pub const IPV6_ONLY: Self = Self {
        ipv4: false,
        ipv6: true,
    };

    /// Returns `true` if at least one address family is permitted.
    pub const fn is_any(self) -> bool {
        self.ipv4 || self.ipv6
    }

    /// Returns `true` if `addr` belongs to a permitted address family.
    pub const fn allows_ip(self, addr: std::net::IpAddr) -> bool {
        match addr {
            std::net::IpAddr::V4(_) => self.ipv4,
            std::net::IpAddr::V6(_) => self.ipv6,
        }
    }
}

/// Checks NSH connection policy and network socket capabilities for mDNS multicast traffic,
/// returning the exact set of authorized address families (IPv4, IPv6, or both).
pub fn authorize_mdns(sys: &System, port: u16) -> Result<MdnsAddressFamilies, nsh_core::element::JsError> {
    let v4_target = format!("{MDNS_IPV4_HOST}:{port}");
    let v6_target = format!("[{MDNS_IPV6_HOST}]:{port}");

    let v4_access = sys.access.is_unrestricted() || sys.access.allows_socket(MDNS_IPV4_HOST, port);
    let v6_access = sys.access.is_unrestricted() || sys.access.allows_socket(MDNS_IPV6_HOST, port);

    if !v4_access && !v6_access {
        sys.check_connection(&v4_target)?;
        return Err(nsh_core::element::JsError::access_denied(
            format!(
                "mDNS multicast access requires `capabilities.network.sockets` to include `{MDNS_IPV4_HOST}:{port}` or `[{MDNS_IPV6_HOST}]:{port}`"
            ),
            "network",
            v4_target,
        ));
    }

    let v4_conn = if v4_access {
        sys.check_connection(&v4_target)
    } else {
        Ok(())
    };
    let v6_conn = if v6_access {
        sys.check_connection(&v6_target)
    } else {
        Ok(())
    };

    let ipv4 = v4_access && v4_conn.is_ok();
    let ipv6 = v6_access && v6_conn.is_ok();

    if !ipv4 && !ipv6 {
        v4_conn?;
        v6_conn?;
    }

    Ok(MdnsAddressFamilies { ipv4, ipv6 })
}
