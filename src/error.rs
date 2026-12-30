use std::fmt;

/// Stable error code for capability or access denials.
pub const ERR_ACCESS_DENIED: &str = "ERR_ACCESS_DENIED";
/// Stable error code for discovery or operation timeouts.
pub const ERR_TIMED_OUT: &str = "ETIMEDOUT";

/// Errors produced by `libmdns-rs` operations.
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
            Self::AccessDenied { .. } => ERR_ACCESS_DENIED,
            Self::TimedOut(_) => ERR_TIMED_OUT,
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
