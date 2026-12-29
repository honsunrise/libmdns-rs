use std::fmt;

use nsh_core::element::{JsError, codes};

/// Errors produced by `nsh-mdns` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdnsError {
    /// Invalid service type, instance name, TXT record, or address input.
    InvalidInput(String),
    /// Capability or host connection policy denied mDNS access.
    AccessDenied {
        /// Human-readable reason.
        message: String,
        /// Target socket resource.
        resource: String,
    },
    /// Timed out waiting for discovery results.
    TimedOut(String),
    /// Requested service registration or browse subscription was not found.
    NotFound(String),
    /// Daemon or underlying socket operation failed.
    Daemon(String),
}

impl MdnsError {
    /// Returns the stable error code associated with this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "EINVAL",
            Self::AccessDenied { .. } => codes::ACCESS_DENIED,
            Self::TimedOut(_) => codes::TIMED_OUT,
            Self::NotFound(_) => "ENOENT",
            Self::Daemon(_) => "EIO",
        }
    }
}

impl fmt::Display for MdnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) | Self::TimedOut(msg) | Self::NotFound(msg) | Self::Daemon(msg) => {
                f.write_str(msg)
            },
            Self::AccessDenied { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for MdnsError {}

impl From<MdnsError> for JsError {
    fn from(err: MdnsError) -> Self {
        match err {
            MdnsError::InvalidInput(msg) => JsError::Type(msg).with_code("EINVAL"),
            MdnsError::AccessDenied { message, resource } => {
                JsError::access_denied(message, "network", resource)
            },
            MdnsError::TimedOut(msg) => JsError::Error(msg).with_code(codes::TIMED_OUT),
            MdnsError::NotFound(msg) => JsError::Error(msg).with_code("ENOENT"),
            MdnsError::Daemon(msg) => JsError::Error(msg).with_code("EIO"),
        }
    }
}
