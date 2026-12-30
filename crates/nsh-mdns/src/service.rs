//! mDNS daemon management and discovery helpers backed by [`libmdns_rs::service`].

use std::sync::atomic::AtomicUsize;
use std::time::Duration;

pub use libmdns_rs::service::{
    PreparedRegister, StopBrowseAttempt, UnregisterAttempt, existing_shared_runtime, service_registry_key,
    shared_runtime,
};
use mdns_sd::{Receiver, ServiceEvent};
use tokio::sync::{mpsc, watch};

use crate::error::MdnsError;
use crate::types::{MdnsAddressFamilies, MdnsEvent, MdnsRegisterConfig, MdnsServiceInfo};

/// Validates and normalizes `config` without requiring an active daemon.
pub fn validate_register_config(config: &MdnsRegisterConfig) -> Result<PreparedRegister, MdnsError> {
    let core_config = libmdns_rs::MdnsRegisterConfig::from(config);
    libmdns_rs::service::validate_register_config(&core_config)
}

/// Handle wrapping [`libmdns_rs::DaemonHandle`] for use with `nsh-mdns` JS-bridged types.
pub struct DaemonHandle(libmdns_rs::DaemonHandle);

impl DaemonHandle {
    /// Creates a new dual-stack mDNS daemon bound to non-zero UDP `port`.
    pub fn bind_port(port: u16) -> Result<Self, MdnsError> {
        libmdns_rs::DaemonHandle::bind_port(port).map(Self)
    }

    /// Creates a new mDNS daemon bound to non-zero UDP `port`, restricting active interfaces
    /// and multicast memberships to `families`.
    pub fn bind_port_with_families(port: u16, families: MdnsAddressFamilies) -> Result<Self, MdnsError> {
        libmdns_rs::DaemonHandle::bind_port_with_families(port, families).map(Self)
    }

    /// Returns a reference to the underlying pure-Rust [`libmdns_rs::DaemonHandle`].
    pub fn as_inner(&self) -> &libmdns_rs::DaemonHandle {
        &self.0
    }

    /// Returns the UDP port bound by this daemon.
    pub fn port(&self) -> u16 {
        self.0.port()
    }

    /// Returns the IP address families enabled on this daemon.
    pub fn address_families(&self) -> MdnsAddressFamilies {
        self.0.address_families()
    }

    /// Returns `true` if [`DaemonHandle::close`] has been called or the underlying
    /// `mdns-sd` daemon thread has shut down.
    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    /// Pure atomic state check safe to invoke while holding external locks.
    pub fn is_closed_atomic(&self) -> bool {
        self.0.is_closed_atomic()
    }

    /// Checks whether the underlying daemon thread is still alive.
    pub fn is_alive(&self) -> bool {
        self.0.is_alive()
    }

    /// Registers a DNS-SD service with the daemon.
    pub fn register(&self, config: &MdnsRegisterConfig) -> Result<MdnsServiceInfo, MdnsError> {
        let core_config = libmdns_rs::MdnsRegisterConfig::from(config);
        self.0.register(&core_config).map(MdnsServiceInfo::from)
    }

    /// Registers a pre-validated service payload and returns its public info and generation token.
    pub fn register_prepared_with_generation(
        &self,
        prepared: PreparedRegister,
    ) -> Result<(MdnsServiceInfo, u64), MdnsError> {
        self.0
            .register_prepared_with_generation(prepared)
            .map(|(info, generation)| (info.into(), generation))
    }

    /// Unregisters a previously registered service by its `fullname`.
    pub fn unregister(&self, fullname: &str) -> Result<(), MdnsError> {
        self.0.unregister(fullname)
    }

    /// Attempts to unregister `fullname` only if its active registration matches `expected_generation`.
    pub fn try_unregister_if_generation(
        &self,
        fullname: &str,
        expected_generation: u64,
    ) -> UnregisterAttempt {
        self.0.try_unregister_if_generation(fullname, expected_generation)
    }

    /// Starts browsing `service_type` and returns the normalized type and event stream.
    pub fn browse(&self, service_type: &str) -> Result<(String, Receiver<ServiceEvent>), MdnsError> {
        self.0.browse(service_type)
    }

    /// Stops browsing for `service_type`.
    pub fn stop_browse(&self, service_type: &str) -> Result<(), MdnsError> {
        self.0.stop_browse(service_type)
    }

    /// Attempts to stop browsing `service_type`, distinguishing queue pressure from fatal errors.
    pub fn try_stop_browse(&self, service_type: &str) -> StopBrowseAttempt {
        self.0.try_stop_browse(service_type)
    }

    /// Shuts down the daemon and releases its UDP sockets.
    pub fn close(&self) {
        self.0.close();
    }

    /// Shuts down the daemon iff no registrations or active handles remain.
    pub fn close_if_idle(&self, handle_counter: &AtomicUsize) -> bool {
        self.0.close_if_idle(handle_counter)
    }
}

/// Spawns a background forwarder converting `mdns_sd` events into [`MdnsEvent`] values,
/// running `on_exit` when the forwarder terminates for any reason.
pub fn spawn_event_forwarder(
    service_type: String,
    receiver: Receiver<ServiceEvent>,
    sender: mpsc::UnboundedSender<MdnsEvent>,
    mut stop_rx: watch::Receiver<bool>,
    on_exit: impl FnOnce() + Send + 'static,
) -> Result<(), MdnsError> {
    let rt = shared_runtime()?;
    rt.spawn(async move {
        loop {
            if *stop_rx.borrow_and_update() {
                break;
            }
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow_and_update() {
                        break;
                    }
                }
                _ = sender.closed() => break,
                event = receiver.recv_async() => match event {
                    Ok(ev) => {
                        if let Some(mapped) = libmdns_rs::service::map_service_event(ev, &service_type)
                            && sender.send(mapped.into()).is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        on_exit();
    });
    Ok(())
}

/// Resolves services of `service_type` on non-zero UDP `port` within `timeout` across both IPv4 and IPv6.
pub async fn resolve_once_on_port(
    service_type: &str,
    port: u16,
    timeout: Duration,
) -> Result<Vec<MdnsServiceInfo>, MdnsError> {
    libmdns_rs::resolve_once_on_port(service_type, port, timeout)
        .await
        .map(|services| services.into_iter().map(MdnsServiceInfo::from).collect())
}

/// Resolves services of `service_type` on non-zero UDP `port` within `timeout`, restricted to `families`.
pub async fn resolve_once_on_port_with_families(
    service_type: &str,
    port: u16,
    families: MdnsAddressFamilies,
    timeout: Duration,
) -> Result<Vec<MdnsServiceInfo>, MdnsError> {
    libmdns_rs::resolve_once_on_port_with_families(service_type, port, families, timeout)
        .await
        .map(|services| services.into_iter().map(MdnsServiceInfo::from).collect())
}

/// Collects resolved services from an active `mdns_sd` browse receiver until `timeout`.
pub async fn collect_resolved_events(
    service_type: &str,
    receiver: &Receiver<ServiceEvent>,
    timeout: Duration,
) -> Result<Vec<MdnsServiceInfo>, MdnsError> {
    libmdns_rs::collect_resolved_events(service_type, receiver, timeout)
        .await
        .map(|services| services.into_iter().map(MdnsServiceInfo::from).collect())
}
