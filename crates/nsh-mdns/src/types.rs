//! Shared mDNS / DNS-SD data types and Native Shell capability authorization helpers.

use std::collections::HashMap;

pub use libmdns_rs::types::{
    MDNS_IPV4_HOST, MDNS_IPV4_TARGET, MDNS_IPV6_HOST, MDNS_MAX_UDP_PAYLOAD_BYTES, MDNS_PORT,
    MdnsAddressFamilies, dns_name_wire_len, encoded_txt_rdata_len, is_valid_txt_key, validate_instance_name,
    validate_service_type, validate_txt_packet_size, validate_txt_records,
};
use nsh_core::element::{JsError, System};
use serde::{Deserialize, Serialize};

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

impl From<libmdns_rs::MdnsServiceInfo> for MdnsServiceInfo {
    fn from(value: libmdns_rs::MdnsServiceInfo) -> Self {
        Self {
            fullname: value.fullname,
            service_type: value.service_type,
            instance_name: value.instance_name,
            hostname: value.hostname,
            port: value.port,
            addresses: value.addresses,
            txt: value.txt,
            txt_raw: value.txt_raw,
        }
    }
}

impl From<MdnsServiceInfo> for libmdns_rs::MdnsServiceInfo {
    fn from(value: MdnsServiceInfo) -> Self {
        Self {
            fullname: value.fullname,
            service_type: value.service_type,
            instance_name: value.instance_name,
            hostname: value.hostname,
            port: value.port,
            addresses: value.addresses,
            txt: value.txt,
            txt_raw: value.txt_raw,
        }
    }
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

impl From<libmdns_rs::MdnsEventKind> for MdnsEventKind {
    fn from(value: libmdns_rs::MdnsEventKind) -> Self {
        match value {
            libmdns_rs::MdnsEventKind::Found => Self::Found,
            libmdns_rs::MdnsEventKind::Resolved => Self::Resolved,
            libmdns_rs::MdnsEventKind::Removed => Self::Removed,
            libmdns_rs::MdnsEventKind::SearchStarted => Self::SearchStarted,
            libmdns_rs::MdnsEventKind::SearchStopped => Self::SearchStopped,
        }
    }
}

impl From<MdnsEventKind> for libmdns_rs::MdnsEventKind {
    fn from(value: MdnsEventKind) -> Self {
        match value {
            MdnsEventKind::Found => Self::Found,
            MdnsEventKind::Resolved => Self::Resolved,
            MdnsEventKind::Removed => Self::Removed,
            MdnsEventKind::SearchStarted => Self::SearchStarted,
            MdnsEventKind::SearchStopped => Self::SearchStopped,
        }
    }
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

impl From<libmdns_rs::MdnsEvent> for MdnsEvent {
    fn from(value: libmdns_rs::MdnsEvent) -> Self {
        Self {
            kind: value.kind.into(),
            service_type: value.service_type,
            fullname: value.fullname,
            service: value.service.map(Into::into),
        }
    }
}

impl From<MdnsEvent> for libmdns_rs::MdnsEvent {
    fn from(value: MdnsEvent) -> Self {
        Self {
            kind: value.kind.into(),
            service_type: value.service_type,
            fullname: value.fullname,
            service: value.service.map(Into::into),
        }
    }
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

impl From<MdnsRegisterConfig> for libmdns_rs::MdnsRegisterConfig {
    fn from(value: MdnsRegisterConfig) -> Self {
        Self {
            service_type: value.service_type,
            instance_name: value.instance_name,
            port: value.port,
            host_name: value.host_name,
            addresses: value.addresses,
            txt: value.txt,
        }
    }
}

impl From<&MdnsRegisterConfig> for libmdns_rs::MdnsRegisterConfig {
    fn from(value: &MdnsRegisterConfig) -> Self {
        Self {
            service_type: value.service_type.clone(),
            instance_name: value.instance_name.clone(),
            port: value.port,
            host_name: value.host_name.clone(),
            addresses: value.addresses.clone(),
            txt: value.txt.clone(),
        }
    }
}

impl From<libmdns_rs::MdnsRegisterConfig> for MdnsRegisterConfig {
    fn from(value: libmdns_rs::MdnsRegisterConfig) -> Self {
        Self {
            service_type: value.service_type,
            instance_name: value.instance_name,
            port: value.port,
            host_name: value.host_name,
            addresses: value.addresses,
            txt: value.txt,
        }
    }
}

/// Checks NSH connection policy and network socket capabilities for mDNS multicast traffic,
/// returning the exact set of authorized address families (IPv4, IPv6, or both).
pub fn authorize_mdns(sys: &System, port: u16) -> Result<MdnsAddressFamilies, JsError> {
    let v4_target = format!("{MDNS_IPV4_HOST}:{port}");
    let v6_target = format!("[{MDNS_IPV6_HOST}]:{port}");

    let v4_access = sys.access.is_unrestricted() || sys.access.allows_socket(MDNS_IPV4_HOST, port);
    let v6_access = sys.access.is_unrestricted() || sys.access.allows_socket(MDNS_IPV6_HOST, port);

    if !v4_access && !v6_access {
        sys.check_connection(&v4_target)?;
        return Err(JsError::access_denied(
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
