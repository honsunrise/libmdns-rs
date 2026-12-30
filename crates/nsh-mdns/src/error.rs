//! Typed errors and Native Shell [`nsh_core::element::JsError`] mappings for `nsh-mdns`.

pub use libmdns_rs::error::{ERR_ACCESS_DENIED, ERR_TIMED_OUT, MdnsError};
use nsh_core::element::{JsError, codes};

/// Converts a [`libmdns_rs::MdnsError`] into an NSH [`JsError`] with stable error codes.
pub fn error_to_js(err: MdnsError) -> JsError {
    match err {
        MdnsError::InvalidInput(msg) => JsError::Type(msg).with_code("EINVAL"),
        MdnsError::AccessDenied { message, resource } => JsError::access_denied(message, "network", resource),
        MdnsError::TimedOut(msg) => JsError::Error(msg).with_code(codes::TIMED_OUT),
        MdnsError::NotFound(msg) => JsError::Error(msg).with_code("ENOENT"),
        MdnsError::Daemon(msg) => JsError::Error(msg).with_code("EIO"),
    }
}
