use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use mdns_sd::{
    DaemonStatus, EnabledIntf, IfKind, Receiver, ServiceDaemon, ServiceEvent, ServiceInfo, UnregisterStatus,
};
use tokio::sync::{mpsc, oneshot, watch};

use crate::error::MdnsError;
use crate::types::{
    MdnsAddressFamilies, MdnsEvent, MdnsEventKind, MdnsRegisterConfig, MdnsServiceInfo, is_valid_txt_key,
    validate_instance_name, validate_service_type, validate_txt_packet_size, validate_txt_records,
};

const STATE_OPEN: u8 = 0;
const STATE_CLOSING: u8 = 1;
const STATE_CLOSED: u8 = 2;

const MAX_DNS_HOSTNAME_BYTES: usize = 253;
const MAX_DNS_LABEL_BYTES: usize = 63;

const SYNC_SHUTDOWN_ATTEMPTS: usize = 10;
const SYNC_SHUTDOWN_RETRY_DELAY: Duration = Duration::from_millis(5);
const SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_millis(250);
const STATUS_RETRY_ATTEMPTS: usize = 5;
const STATUS_RETRY_DELAY: Duration = Duration::from_millis(5);
const STATUS_WAIT_TIMEOUT: Duration = Duration::from_millis(500);
// `mdns-sd 0.23.1` resends unregister goodbye at +120ms and receivers expire TTL 0
// address records after 1000ms (RFC 6762 §10.1), while upstream enforces a 1000ms
// per-record multicast rate limit. Generation-checked sibling re-announcements at
// +220ms, +770ms, and +1150ms refresh shared host A/AAAA records before expiry when
// unthrottled and restore them immediately past the 1000ms window in worst-case timing.
const SIBLING_REANNOUNCE_DELAYS: [Duration; 3] = [
    Duration::from_millis(220),
    Duration::from_millis(550),
    Duration::from_millis(380),
];
// `mdns-sd 0.23.1` retransmits unregister goodbye at +120ms without checking if the
// same fullname was re-registered in the meantime, and its multicast rate limit is 1000ms.
// For immediate re-registrations of a recently unregistered fullname, generation-checked
// follow-up taps at +220ms, +1050ms (+830ms), and +1400ms (+350ms) defend against both
// the +120ms stale goodbye retransmission and upstream's mixed-case `RegisterResend` gap.
const REREGISTER_REANNOUNCE_DELAYS: [Duration; 3] = [
    Duration::from_millis(220),
    Duration::from_millis(830),
    Duration::from_millis(350),
];
const RECENT_UNREGISTER_WINDOW: Duration = Duration::from_millis(1_500);

static NEXT_REGISTRATION_GENERATION: AtomicU64 = AtomicU64::new(1);

static SHARED_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static SHARED_RUNTIME_INIT: Mutex<()> = Mutex::new(());

fn build_shared_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .thread_name("nsh-mdns-tokio")
        .build()
}

/// Lazily initializes and returns the shared Tokio runtime used for background mDNS tasks.
pub fn shared_runtime() -> Result<&'static tokio::runtime::Runtime, MdnsError> {
    if let Some(rt) = SHARED_RUNTIME.get() {
        return Ok(rt);
    }
    let _guard = SHARED_RUNTIME_INIT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(rt) = SHARED_RUNTIME.get() {
        return Ok(rt);
    }
    // If called from within an existing Tokio runtime (e.g. `resolve_once_on_port` polled on
    // a caller's executor), building the shared runtime directly on this thread would panic
    // inside Tokio's `BlockingPool` drop path if worker thread creation fails partway through.
    // Offloading construction to a dedicated non-async thread avoids dropping a partial
    // runtime inside an async context and propagates OS thread-creation failures cleanly.
    let runtime = if tokio::runtime::Handle::try_current().is_ok() {
        let handle = std::thread::Builder::new()
            .name("nsh-mdns-rt-init".to_owned())
            .spawn(build_shared_runtime)
            .map_err(|err| {
                MdnsError::Daemon(format!("failed to spawn nsh-mdns runtime init thread: {err}"))
            })?;
        handle
            .join()
            .map_err(|_| MdnsError::Daemon("nsh-mdns runtime init thread panicked".to_owned()))?
            .map_err(|err| MdnsError::Daemon(format!("failed to build nsh-mdns Tokio runtime: {err}")))?
    } else {
        build_shared_runtime()
            .map_err(|err| MdnsError::Daemon(format!("failed to build nsh-mdns Tokio runtime: {err}")))?
    };
    let _ = SHARED_RUNTIME.set(runtime);
    SHARED_RUNTIME
        .get()
        .ok_or_else(|| MdnsError::Daemon("failed to initialize nsh-mdns Tokio runtime".to_owned()))
}

/// Returns the shared Tokio runtime if it has already been initialized.
pub fn existing_shared_runtime() -> Option<&'static tokio::runtime::Runtime> {
    SHARED_RUNTIME.get()
}

/// Validated and normalized DNS-SD service registration payload ready for daemon submission.
#[derive(Clone)]
pub struct PreparedRegister {
    service_type: String,
    instance_name: String,
    host_name: String,
    port: u16,
    parsed_ips: Option<Vec<IpAddr>>,
    txt_map: HashMap<String, String>,
}

impl PreparedRegister {
    fn is_auto_addr(&self) -> bool {
        self.parsed_ips.is_none()
    }

    /// Verifies that any explicit IP addresses in this registration belong to `families`.
    pub fn validate_families(&self, families: MdnsAddressFamilies) -> Result<(), MdnsError> {
        if let Some(ips) = &self.parsed_ips {
            for ip in ips {
                if !families.allows_ip(*ip) {
                    return Err(MdnsError::InvalidInput(format!(
                        "explicit IP address `{ip}` is not permitted by authorized mDNS address families (ipv4={}, ipv6={})",
                        families.ipv4, families.ipv6
                    )));
                }
            }
        }
        Ok(())
    }

    fn build_service_info(&self) -> Result<ServiceInfo, MdnsError> {
        match &self.parsed_ips {
            None => Ok(ServiceInfo::new(
                &self.service_type,
                &self.instance_name,
                &self.host_name,
                "",
                self.port,
                Some(self.txt_map.clone()),
            )
            .map_err(|err| MdnsError::InvalidInput(err.to_string()))?
            .enable_addr_auto()),
            Some(ips) => ServiceInfo::new(
                &self.service_type,
                &self.instance_name,
                &self.host_name,
                ips.as_slice(),
                self.port,
                Some(self.txt_map.clone()),
            )
            .map_err(|err| MdnsError::InvalidInput(err.to_string())),
        }
    }
}

/// Validates and normalizes `config` without requiring an active daemon.
pub fn validate_register_config(config: &MdnsRegisterConfig) -> Result<PreparedRegister, MdnsError> {
    let service_type = validate_service_type(&config.service_type)?;
    validate_instance_name(&config.instance_name)?;
    if config.port == 0 {
        return Err(MdnsError::InvalidInput("service port must be between 1 and 65535".to_owned()));
    }

    let txt_map = config.txt.clone().unwrap_or_default();
    validate_txt_records(&txt_map)?;
    validate_txt_packet_size(&service_type, &config.instance_name, &txt_map)?;

    let host_name = normalize_and_validate_host_name(config.host_name.as_deref())?;
    let parsed_ips = parse_explicit_addresses(config.addresses.as_deref())?;

    Ok(PreparedRegister {
        service_type,
        instance_name: config.instance_name.clone(),
        host_name,
        port: config.port,
        parsed_ips,
        txt_map,
    })
}

struct RegisteredEntry {
    generation: u64,
    fullname: String,
    ascii_fullname: String,
    actual_hostname: String,
    prepared: PreparedRegister,
}

#[derive(Default)]
struct RegistryState {
    entries: HashMap<String, RegisteredEntry>,
    recent_unregisters: HashMap<String, Instant>,
}

/// Outcome of attempting to unregister a service on a [`DaemonHandle`].
pub enum UnregisterAttempt {
    /// Service was unregistered by the daemon.
    Unregistered,
    /// Service was not owned by the expected generation or was no longer registered.
    NotOwnedOrGone,
    /// Daemon command queue was temporarily full; caller retains ownership and may retry.
    QueueFull(MdnsError),
    /// Unregister failed due to a daemon or shutdown error.
    Failed(MdnsError),
}

/// Outcome of attempting to stop browsing a service type on a [`DaemonHandle`].
pub enum StopBrowseAttempt {
    /// Browse subscription was stopped or the daemon is already closed.
    Stopped,
    /// Daemon command queue was temporarily full; caller may retry.
    QueueFull(MdnsError),
    /// Stopping the browse failed due to invalid input or a daemon error.
    Failed(MdnsError),
}

/// Normalizes a service fullname into the registry key used by `mdns-sd`.
pub fn service_registry_key(name: &str) -> String {
    // Matches `mdns-sd 0.23.1` (`register_service` / `unregister`), which keys `my_services`
    // using Unicode `str::to_lowercase()`.
    name.to_lowercase()
}

/// Pure-Rust handle wrapping an [`mdns_sd::ServiceDaemon`].
pub struct DaemonHandle {
    daemon: ServiceDaemon,
    port: u16,
    families: MdnsAddressFamilies,
    state: Arc<AtomicU8>,
    registry: Arc<Mutex<RegistryState>>,
}

impl DaemonHandle {
    /// Creates a new dual-stack mDNS daemon bound to non-zero UDP `port`.
    pub fn bind_port(port: u16) -> Result<Self, MdnsError> {
        Self::bind_port_with_families(port, MdnsAddressFamilies::BOTH)
    }

    /// Creates a new mDNS daemon bound to non-zero UDP `port`, restricting active interfaces
    /// and multicast memberships to `families`.
    pub fn bind_port_with_families(port: u16, families: MdnsAddressFamilies) -> Result<Self, MdnsError> {
        if port == 0 {
            return Err(MdnsError::InvalidInput("mDNS UDP port must be between 1 and 65535".to_owned()));
        }
        if !families.is_any() {
            return Err(MdnsError::InvalidInput(
                "at least one IP address family (IPv4 or IPv6) must be enabled".to_owned(),
            ));
        }
        let _ = shared_runtime()?;
        let daemon = ServiceDaemon::new_with_port(port)
            .map_err(|err| MdnsError::Daemon(format!("failed to start mDNS daemon: {err}")))?;

        let disable_family = |kind: IfKind| -> Result<(), MdnsError> {
            daemon.disable_interface(kind).map_err(|err| {
                if let Ok(rx) = daemon.shutdown() {
                    let _ = rx.recv_timeout(SHUTDOWN_WAIT_TIMEOUT);
                }
                MdnsError::Daemon(format!("failed to restrict mDNS interface family: {err}"))
            })
        };

        if !families.ipv4 {
            disable_family(IfKind::IPv4)?;
        }
        if !families.ipv6 {
            disable_family(IfKind::IPv6)?;
        }
        if !families.ipv4 || !families.ipv6 {
            // Drain the FIFO command queue via `status()` so `DisableInterface` has taken
            // effect (leaving unauthorized multicast groups and clearing unauthorized interface
            // addresses) before any browse or register command can be submitted, and verify that
            // the sole authorized address family's multicast socket is actually bound.
            match daemon.status() {
                Ok(rx) => match rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(DaemonStatus::Running(state)) => {
                        let (family_name, sock_state) = if families.ipv4 {
                            ("IPv4", state.ipv4_socket())
                        } else {
                            ("IPv6", state.ipv6_socket())
                        };
                        if !sock_state.is_bound() {
                            let reason = sock_state.bind_error().unwrap_or("multicast socket is not bound");
                            if let Ok(sd_rx) = daemon.shutdown() {
                                let _ = sd_rx.recv_timeout(SHUTDOWN_WAIT_TIMEOUT);
                            }
                            return Err(MdnsError::Daemon(format!(
                                "authorized {family_name} mDNS socket on port {port} failed to bind: {reason}"
                            )));
                        }
                    },
                    Ok(_) | Err(_) => {
                        if let Ok(sd_rx) = daemon.shutdown() {
                            let _ = sd_rx.recv_timeout(SHUTDOWN_WAIT_TIMEOUT);
                        }
                        return Err(MdnsError::Daemon(
                            "mDNS daemon failed to confirm address-family restriction".to_owned(),
                        ));
                    },
                },
                Err(err) => {
                    if let Ok(sd_rx) = daemon.shutdown() {
                        let _ = sd_rx.recv_timeout(SHUTDOWN_WAIT_TIMEOUT);
                    }
                    return Err(MdnsError::Daemon(format!(
                        "mDNS daemon failed to confirm address-family restriction: {err}"
                    )));
                },
            }
        }

        Ok(Self {
            daemon,
            port,
            families,
            state: Arc::new(AtomicU8::new(STATE_OPEN)),
            registry: Arc::new(Mutex::new(RegistryState::default())),
        })
    }

    /// Returns the UDP port bound by this daemon.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the IP address families enabled on this daemon.
    pub fn address_families(&self) -> MdnsAddressFamilies {
        self.families
    }

    /// Returns `true` if [`DaemonHandle::close`] has been called or the underlying
    /// `mdns-sd` daemon thread has shut down.
    pub fn is_closed(&self) -> bool {
        !self.is_alive()
    }

    /// Pure atomic state check safe to invoke while holding `self.registry`.
    pub fn is_closed_atomic(&self) -> bool {
        self.state.load(Ordering::Acquire) != STATE_OPEN
    }

    /// Checks whether the underlying daemon thread is still alive, marking this handle
    /// closed if upstream reports `DaemonShutdown`.
    pub fn is_alive(&self) -> bool {
        if self.is_closed_atomic() {
            return false;
        }
        match self.daemon.status() {
            Ok(rx) => match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(DaemonStatus::Running(_)) | Err(mdns_sd::RecvTimeoutError::Timeout) => true,
                Ok(DaemonStatus::Shutdown) | Err(mdns_sd::RecvTimeoutError::Disconnected) => {
                    self.mark_daemon_shutdown();
                    false
                },
                Ok(_) => true,
            },
            Err(mdns_sd::Error::DaemonShutdown) => {
                self.mark_daemon_shutdown();
                false
            },
            Err(_) => true,
        }
    }

    /// Registers a DNS-SD service with the daemon.
    pub fn register(&self, config: &MdnsRegisterConfig) -> Result<MdnsServiceInfo, MdnsError> {
        self.ensure_open_atomic()?;
        let prepared = validate_register_config(config)?;
        let (info, _generation) = self.register_prepared_with_generation(prepared)?;
        Ok(info)
    }

    /// Registers a pre-validated service payload and returns its public info and generation token.
    pub fn register_prepared_with_generation(
        &self,
        mut prepared: PreparedRegister,
    ) -> Result<(MdnsServiceInfo, u64), MdnsError> {
        self.ensure_open_atomic()?;
        prepared.validate_families(self.families)?;
        let auto_addr = prepared.is_auto_addr();
        let mut service_info = prepared.build_service_info()?;
        let mut result_info = service_info_to_public(&service_info);
        let mut actual_hostname = service_info.get_hostname().to_ascii_lowercase();
        let key = service_registry_key(&result_info.fullname);
        let ascii_fullname = result_info.fullname.to_ascii_lowercase();

        let (generation, reannounce_key) = loop {
            let conflict_msg = {
                let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                self.ensure_open_atomic()?;
                if let Some(existing) = reg.entries.get(&key) {
                    if existing.ascii_fullname != ascii_fullname {
                        Some(format!(
                            "instance `{}` conflicts with already-registered `{}` under mdns-sd Unicode case folding",
                            result_info.fullname, existing.fullname
                        ))
                    } else {
                        // Reuse the originally published instance spelling for ASCII case-equivalent
                        // updates so upstream `mdns-sd` updates the single published record in place
                        // instead of stranding the previous spelling on remote peers.
                        if existing.prepared.instance_name != prepared.instance_name {
                            prepared.instance_name = existing.prepared.instance_name.clone();
                            service_info = prepared.build_service_info()?;
                            result_info = service_info_to_public(&service_info);
                            actual_hostname = service_info.get_hostname().to_ascii_lowercase();
                        }
                        self.daemon.register(service_info).map_err(|err| {
                            self.map_daemon_err_locked("failed to register mDNS service", err, &mut reg)
                        })?;
                        let generation = NEXT_REGISTRATION_GENERATION.fetch_add(1, Ordering::Relaxed);
                        let now = Instant::now();
                        reg.recent_unregisters
                            .retain(|_, ts| now.saturating_duration_since(*ts) < RECENT_UNREGISTER_WINDOW);
                        let recently_unregistered = reg.recent_unregisters.contains_key(&key);
                        reg.entries.insert(
                            key.clone(),
                            RegisteredEntry {
                                generation,
                                fullname: result_info.fullname.clone(),
                                ascii_fullname,
                                actual_hostname,
                                prepared,
                            },
                        );
                        break (generation, recently_unregistered.then_some(key));
                    }
                } else {
                    self.daemon.register(service_info).map_err(|err| {
                        self.map_daemon_err_locked("failed to register mDNS service", err, &mut reg)
                    })?;
                    let generation = NEXT_REGISTRATION_GENERATION.fetch_add(1, Ordering::Relaxed);
                    let now = Instant::now();
                    reg.recent_unregisters
                        .retain(|_, ts| now.saturating_duration_since(*ts) < RECENT_UNREGISTER_WINDOW);
                    let recently_unregistered = reg.recent_unregisters.contains_key(&key);
                    reg.entries.insert(
                        key.clone(),
                        RegisteredEntry {
                            generation,
                            fullname: result_info.fullname.clone(),
                            ascii_fullname,
                            actual_hostname,
                            prepared,
                        },
                    );
                    break (generation, recently_unregistered.then_some(key));
                }
            };

            if let Some(msg) = conflict_msg {
                // Verify upstream daemon liveness outside the registry lock before rejecting with
                // EINVAL: if the daemon has already shut down, `is_alive()` clears stale registry
                // state and returning EIO lets `MdnsLocal` transparently rebuild a fresh daemon.
                if !self.is_alive() {
                    return Err(MdnsError::Daemon("mDNS daemon is closed".to_owned()));
                }
                return Err(MdnsError::InvalidInput(msg));
            }
        };

        if let Some(key) = reannounce_key {
            self.schedule_reregister_reannounce(key, generation);
        }

        if auto_addr {
            result_info.addresses = self.snapshot_auto_addresses()?;
        }
        Ok((result_info, generation))
    }

    /// Unregisters a previously registered service by its `fullname`.
    ///
    /// When sibling services remain registered on the same daemon and share the same host
    /// name, schedules serialized, generation-checked post-goodbye re-announcements so peers
    /// refresh the shared host address record without resurrecting removed or updated entries.
    pub fn unregister(&self, fullname: &str) -> Result<(), MdnsError> {
        match self.unregister_inner(fullname, None) {
            UnregisterAttempt::Unregistered => Ok(()),
            UnregisterAttempt::NotOwnedOrGone => {
                Err(MdnsError::NotFound(format!("service `{fullname}` is not registered")))
            },
            UnregisterAttempt::QueueFull(err) | UnregisterAttempt::Failed(err) => Err(err),
        }
    }

    /// Attempts to unregister `fullname` only if its active registration matches `expected_generation`.
    pub fn try_unregister_if_generation(
        &self,
        fullname: &str,
        expected_generation: u64,
    ) -> UnregisterAttempt {
        self.unregister_inner(fullname, Some(expected_generation))
    }

    fn unregister_inner(&self, fullname: &str, expected_generation: Option<u64>) -> UnregisterAttempt {
        if let Err(err) = self.ensure_open_atomic() {
            return UnregisterAttempt::Failed(err);
        }
        let (rx, sibling_recovery) = {
            let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(err) = self.ensure_open_atomic() {
                return UnregisterAttempt::Failed(err);
            }
            let key = service_registry_key(fullname);
            if let Some(expected_gen) = expected_generation
                && !reg
                    .entries
                    .get(&key)
                    .is_some_and(|entry| entry.generation == expected_gen)
            {
                return UnregisterAttempt::NotOwnedOrGone;
            }
            let rx = match self.daemon.unregister(fullname) {
                Ok(rx) => rx,
                Err(mdns_sd::Error::Again) => {
                    // Command was NOT enqueued: preserve `reg.entries` so caller can retry.
                    return UnregisterAttempt::QueueFull(MdnsError::Daemon(
                        "failed to unregister mDNS service: try again".to_owned(),
                    ));
                },
                Err(err) => {
                    return UnregisterAttempt::Failed(self.map_daemon_err_locked(
                        "failed to unregister mDNS service",
                        err,
                        &mut reg,
                    ));
                },
            };
            let now = Instant::now();
            reg.recent_unregisters
                .retain(|_, ts| now.saturating_duration_since(*ts) < RECENT_UNREGISTER_WINDOW);
            let sibling_recovery = match reg.entries.remove(&key) {
                Some(removed) => {
                    reg.recent_unregisters.insert(key, now);
                    let target_keys: Vec<String> = reg
                        .entries
                        .iter()
                        .filter(|(_, entry)| entry.actual_hostname == removed.actual_hostname)
                        .map(|(sib_key, _)| sib_key.clone())
                        .collect();
                    if target_keys.is_empty() {
                        None
                    } else {
                        Some((target_keys, removed.actual_hostname))
                    }
                },
                None => None,
            };
            (rx, sibling_recovery)
        };

        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(UnregisterStatus::OK) => {
                if let Some((target_keys, host_name)) = sibling_recovery {
                    self.schedule_shared_host_recovery(target_keys, host_name);
                }
                UnregisterAttempt::Unregistered
            },
            Ok(UnregisterStatus::NotFound) => UnregisterAttempt::NotOwnedOrGone,
            Err(mdns_sd::RecvTimeoutError::Disconnected) => {
                self.mark_daemon_shutdown();
                UnregisterAttempt::Failed(MdnsError::Daemon(
                    "mDNS daemon shut down while unregistering service".to_owned(),
                ))
            },
            Err(err) => UnregisterAttempt::Failed(MdnsError::Daemon(format!(
                "failed waiting for unregister status: {err}"
            ))),
        }
    }

    /// Starts browsing `service_type` and returns the normalized type and event stream.
    pub fn browse(&self, service_type: &str) -> Result<(String, Receiver<ServiceEvent>), MdnsError> {
        self.ensure_open_atomic()?;
        let normalized = validate_service_type(service_type)?;
        let rx = self
            .daemon
            .browse(&normalized)
            .map_err(|err| self.map_daemon_err(&format!("failed to browse `{normalized}`"), err))?;
        Ok((normalized, rx))
    }

    /// Stops browsing for `service_type`.
    pub fn stop_browse(&self, service_type: &str) -> Result<(), MdnsError> {
        match self.try_stop_browse(service_type) {
            StopBrowseAttempt::Stopped => Ok(()),
            StopBrowseAttempt::QueueFull(err) | StopBrowseAttempt::Failed(err) => Err(err),
        }
    }

    /// Attempts to stop browsing `service_type`, distinguishing queue pressure from fatal errors.
    pub fn try_stop_browse(&self, service_type: &str) -> StopBrowseAttempt {
        if self.is_closed_atomic() {
            return StopBrowseAttempt::Stopped;
        }
        let normalized = match validate_service_type(service_type) {
            Ok(normalized) => normalized,
            Err(err) => return StopBrowseAttempt::Failed(err),
        };
        match self.daemon.stop_browse(&normalized) {
            Ok(()) => StopBrowseAttempt::Stopped,
            Err(mdns_sd::Error::DaemonShutdown) => {
                self.mark_daemon_shutdown();
                StopBrowseAttempt::Stopped
            },
            Err(mdns_sd::Error::Again) => StopBrowseAttempt::QueueFull(MdnsError::Daemon(format!(
                "failed to stop browse `{normalized}`: try again"
            ))),
            Err(err) => StopBrowseAttempt::Failed(MdnsError::Daemon(format!(
                "failed to stop browse `{normalized}`: {err}"
            ))),
        }
    }

    /// Shuts down the daemon and releases its UDP sockets.
    ///
    /// If the underlying command queue is temporarily full (`Error::Again`), retries
    /// boundedly and hands off remaining retries to the background runtime so the daemon
    /// is never leaked.
    pub fn close(&self) {
        let should_shutdown = {
            let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            if self
                .state
                .compare_exchange(STATE_OPEN, STATE_CLOSING, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                reg.entries.clear();
                reg.recent_unregisters.clear();
                true
            } else {
                false
            }
        };
        if should_shutdown {
            self.finish_shutdown();
        }
    }

    /// Atomically transitions `STATE_OPEN -> STATE_CLOSING` iff the registration table is
    /// empty and `handle_counter` is zero, then shuts down the daemon outside the lock.
    ///
    /// Returns `true` if this call claimed shutdown of the daemon.
    pub fn close_if_idle(&self, handle_counter: &AtomicUsize) -> bool {
        let should_shutdown = {
            let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            if !reg.entries.is_empty() || handle_counter.load(Ordering::Acquire) != 0 {
                false
            } else if self
                .state
                .compare_exchange(STATE_OPEN, STATE_CLOSING, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                reg.entries.clear();
                reg.recent_unregisters.clear();
                true
            } else {
                false
            }
        };
        if should_shutdown {
            self.finish_shutdown();
        }
        should_shutdown
    }

    fn finish_shutdown(&self) {
        for attempt in 0..SYNC_SHUTDOWN_ATTEMPTS {
            match self.daemon.shutdown() {
                Ok(rx) => {
                    self.state.store(STATE_CLOSED, Ordering::Release);
                    let _ = rx.recv_timeout(SHUTDOWN_WAIT_TIMEOUT);
                    return;
                },
                Err(mdns_sd::Error::DaemonShutdown) => {
                    self.state.store(STATE_CLOSED, Ordering::Release);
                    return;
                },
                Err(mdns_sd::Error::Again) => {
                    if attempt + 1 < SYNC_SHUTDOWN_ATTEMPTS {
                        std::thread::sleep(SYNC_SHUTDOWN_RETRY_DELAY);
                    }
                },
                Err(_) => {
                    self.state.store(STATE_CLOSED, Ordering::Release);
                    return;
                },
            }
        }

        let daemon = self.daemon.clone();
        let state = Arc::clone(&self.state);
        if let Some(rt) = existing_shared_runtime().or_else(|| shared_runtime().ok()) {
            rt.spawn(async move {
                let mut delay = Duration::from_millis(10);
                let max_delay = Duration::from_millis(100);
                loop {
                    match daemon.shutdown() {
                        Ok(rx) => {
                            state.store(STATE_CLOSED, Ordering::Release);
                            let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv_async()).await;
                            break;
                        },
                        Err(mdns_sd::Error::DaemonShutdown) => {
                            state.store(STATE_CLOSED, Ordering::Release);
                            break;
                        },
                        Err(mdns_sd::Error::Again) => {
                            tokio::time::sleep(delay).await;
                            delay = (delay * 2).min(max_delay);
                        },
                        Err(_) => {
                            state.store(STATE_CLOSED, Ordering::Release);
                            break;
                        },
                    }
                }
            });
        } else {
            state.store(STATE_CLOSED, Ordering::Release);
        }
    }

    fn mark_daemon_shutdown(&self) {
        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        self.mark_daemon_shutdown_locked(&mut reg);
    }

    fn mark_daemon_shutdown_locked(&self, reg: &mut RegistryState) {
        self.state.store(STATE_CLOSED, Ordering::Release);
        reg.entries.clear();
        reg.recent_unregisters.clear();
    }

    fn map_daemon_err(&self, context: &str, err: mdns_sd::Error) -> MdnsError {
        if matches!(err, mdns_sd::Error::DaemonShutdown) {
            self.mark_daemon_shutdown();
        }
        MdnsError::Daemon(format!("{context}: {err}"))
    }

    fn map_daemon_err_locked(
        &self,
        context: &str,
        err: mdns_sd::Error,
        reg: &mut RegistryState,
    ) -> MdnsError {
        if matches!(err, mdns_sd::Error::DaemonShutdown) {
            self.mark_daemon_shutdown_locked(reg);
        }
        MdnsError::Daemon(format!("{context}: {err}"))
    }

    fn schedule_reregister_reannounce(&self, key: String, expected_generation: u64) {
        let Some(rt) = existing_shared_runtime().or_else(|| shared_runtime().ok()) else {
            return;
        };
        let daemon = self.daemon.clone();
        let state = Arc::clone(&self.state);
        let registry = Arc::clone(&self.registry);
        rt.spawn(async move {
            for delay in REREGISTER_REANNOUNCE_DELAYS {
                tokio::time::sleep(delay).await;
                let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
                if state.load(Ordering::Acquire) != STATE_OPEN {
                    break;
                }
                let Some(entry) = reg.entries.get(&key) else {
                    break;
                };
                if entry.generation != expected_generation {
                    break;
                }
                if let Ok(info) = entry.prepared.build_service_info()
                    && let Err(mdns_sd::Error::DaemonShutdown) = daemon.register(info)
                {
                    state.store(STATE_CLOSED, Ordering::Release);
                    reg.entries.clear();
                    reg.recent_unregisters.clear();
                    break;
                }
            }
        });
    }

    fn schedule_shared_host_recovery(&self, target_keys: Vec<String>, host_name: String) {
        let Some(rt) = existing_shared_runtime().or_else(|| shared_runtime().ok()) else {
            return;
        };
        let daemon = self.daemon.clone();
        let state = Arc::clone(&self.state);
        let registry = Arc::clone(&self.registry);
        rt.spawn(async move {
            for delay in SIBLING_REANNOUNCE_DELAYS {
                tokio::time::sleep(delay).await;
                let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
                if state.load(Ordering::Acquire) != STATE_OPEN {
                    break;
                }
                let mut any_active = false;
                let mut shutdown_observed = false;
                for key in &target_keys {
                    let Some(entry) = reg.entries.get(key) else {
                        continue;
                    };
                    if entry.actual_hostname != host_name {
                        continue;
                    }
                    any_active = true;
                    if let Ok(info) = entry.prepared.build_service_info()
                        && let Err(mdns_sd::Error::DaemonShutdown) = daemon.register(info)
                    {
                        shutdown_observed = true;
                        break;
                    }
                }
                if shutdown_observed {
                    state.store(STATE_CLOSED, Ordering::Release);
                    reg.entries.clear();
                    reg.recent_unregisters.clear();
                    break;
                }
                if !any_active {
                    break;
                }
            }
        });
    }

    /// Returns a snapshot of addresses currently enabled on this daemon.
    ///
    /// Propagates [`MdnsError::Daemon`] (`EIO`) when the daemon is confirmed shut down,
    /// while treating transient queue pressure or status timeout as an empty snapshot.
    fn snapshot_auto_addresses(&self) -> Result<Vec<String>, MdnsError> {
        for attempt in 0..STATUS_RETRY_ATTEMPTS {
            match self.daemon.status() {
                Ok(rx) => match rx.recv_timeout(STATUS_WAIT_TIMEOUT) {
                    Ok(DaemonStatus::Running(state)) => {
                        return Ok(collect_enabled_addresses(state.enabled_intfs()));
                    },
                    Ok(DaemonStatus::Shutdown) | Err(mdns_sd::RecvTimeoutError::Disconnected) => {
                        self.mark_daemon_shutdown();
                        return Err(MdnsError::Daemon(
                            "mDNS daemon shut down while reading local interface addresses".to_owned(),
                        ));
                    },
                    Err(mdns_sd::RecvTimeoutError::Timeout) | Ok(_) => return Ok(Vec::new()),
                },
                Err(mdns_sd::Error::DaemonShutdown) => {
                    self.mark_daemon_shutdown();
                    return Err(MdnsError::Daemon(
                        "mDNS daemon shut down while reading local interface addresses".to_owned(),
                    ));
                },
                Err(mdns_sd::Error::Again) if attempt + 1 < STATUS_RETRY_ATTEMPTS => {
                    std::thread::sleep(STATUS_RETRY_DELAY);
                },
                Err(_) => return Ok(Vec::new()),
            }
        }
        Ok(Vec::new())
    }

    fn ensure_open_atomic(&self) -> Result<(), MdnsError> {
        if self.is_closed_atomic() {
            return Err(MdnsError::Daemon("mDNS daemon is closed".to_owned()));
        }
        Ok(())
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.close();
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
                        if let Some(mapped) = map_service_event(ev, &service_type)
                            && sender.send(mapped).is_err()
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
    resolve_once_on_port_with_families(service_type, port, MdnsAddressFamilies::BOTH, timeout).await
}

/// Resolves services of `service_type` on non-zero UDP `port` within `timeout`, restricted to `families`.
pub async fn resolve_once_on_port_with_families(
    service_type: &str,
    port: u16,
    families: MdnsAddressFamilies,
    timeout: Duration,
) -> Result<Vec<MdnsServiceInfo>, MdnsError> {
    if port == 0 {
        return Err(MdnsError::InvalidInput("mDNS UDP port must be between 1 and 65535".to_owned()));
    }
    if !families.is_any() {
        return Err(MdnsError::InvalidInput(
            "at least one IP address family (IPv4 or IPv6) must be enabled".to_owned(),
        ));
    }
    let normalized = validate_service_type(service_type)?;
    let rt = shared_runtime()?;
    let (mut tx, rx) = oneshot::channel();
    rt.spawn(async move {
        let result = tokio::select! {
            biased;
            _ = tx.closed() => return,
            res = collect_resolved(&normalized, port, families, timeout) => res,
        };
        let _ = tx.send(result);
    });
    rx.await
        .map_err(|_| MdnsError::Daemon("resolve task cancelled".to_owned()))?
}

async fn collect_resolved(
    service_type: &str,
    port: u16,
    families: MdnsAddressFamilies,
    timeout: Duration,
) -> Result<Vec<MdnsServiceInfo>, MdnsError> {
    let handle = DaemonHandle::bind_port_with_families(port, families)?;
    let (normalized, receiver) = handle.browse(service_type)?;
    let result = collect_resolved_events(&normalized, &receiver, timeout).await;
    let _ = handle.stop_browse(&normalized);
    handle.close();
    result
}

#[derive(PartialEq, Eq)]
struct ServiceFingerprint {
    hostname: String,
    port: u16,
    txt_raw: HashMap<String, Option<Vec<u8>>>,
}

impl ServiceFingerprint {
    fn from_info(info: &MdnsServiceInfo) -> Self {
        Self {
            hostname: info.hostname.to_ascii_lowercase(),
            port: info.port,
            txt_raw: info
                .txt_raw
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect(),
        }
    }

    fn is_stale_refresh_of(&self, previous: &Self) -> bool {
        if self.hostname != previous.hostname || self.port != previous.port {
            return false;
        }
        // Treat either an identical SRV/TXT fingerprint (address-only refresh) or a
        // previously non-empty TXT disappearing to empty (independent TXT TTL expiration
        // in `mdns-sd`) as a stale refresh of a superseded spelling.
        self.txt_raw == previous.txt_raw || (!previous.txt_raw.is_empty() && self.txt_raw.is_empty())
    }
}

struct ResolvedEntry {
    info: Option<MdnsServiceInfo>,
    /// Most recently removed active spelling and its SRV/TXT fingerprint. Not placed into
    /// `superseded_spellings` immediately so the same spelling can recover if its SRV or
    /// host A/AAAA record returns without a new `ServiceFound`; promoted to
    /// `superseded_spellings` if a different spelling resolves afterward.
    last_removed: Option<(String, ServiceFingerprint)>,
    /// Spellings observed via `ServiceFound` that have not yet resolved; promoted into
    /// `superseded_spellings` if a different spelling resolves first so their late PTR
    /// expiry cannot remove the active spelling.
    observed_unresolved: HashSet<String>,
    /// Spellings superseded by a different spelling (`Some(fp)` if previously resolved,
    /// `None` if observed only via `ServiceFound`).
    superseded_spellings: HashMap<String, Option<ServiceFingerprint>>,
}

fn apply_resolve_event(
    resolved_by_key: &mut BTreeMap<String, ResolvedEntry>,
    service_type: &str,
    event: ServiceEvent,
) -> Result<(), MdnsError> {
    match event {
        ServiceEvent::ServiceFound(_, fullname) => {
            let key = fullname.to_ascii_lowercase();
            let entry = resolved_by_key.entry(key).or_insert_with(|| ResolvedEntry {
                info: None,
                last_removed: None,
                observed_unresolved: HashSet::new(),
                superseded_spellings: HashMap::new(),
            });
            entry.superseded_spellings.remove(&fullname);
            if entry.info.as_ref().is_none_or(|cur| cur.fullname != fullname) {
                entry.observed_unresolved.insert(fullname);
            }
        },
        ServiceEvent::ServiceResolved(resolved) => {
            let info = resolved_to_public(&resolved);
            let fingerprint = ServiceFingerprint::from_info(&info);
            let key = info.fullname.to_ascii_lowercase();
            let entry = resolved_by_key.entry(key).or_insert_with(|| ResolvedEntry {
                info: None,
                last_removed: None,
                observed_unresolved: HashSet::new(),
                superseded_spellings: HashMap::new(),
            });
            if let Some(Some(stale_fp)) = entry.superseded_spellings.get(&info.fullname)
                && fingerprint.is_stale_refresh_of(stale_fp)
            {
                return Ok(());
            }
            entry.superseded_spellings.remove(&info.fullname);
            entry.observed_unresolved.remove(&info.fullname);
            for other in entry.observed_unresolved.drain() {
                entry.superseded_spellings.entry(other).or_insert(None);
            }
            if let Some((removed_name, removed_fp)) = entry.last_removed.take()
                && removed_name != info.fullname
            {
                entry.superseded_spellings.insert(removed_name, Some(removed_fp));
            }
            if let Some(previous) = entry.info.replace(info)
                && entry
                    .info
                    .as_ref()
                    .is_some_and(|current| current.fullname != previous.fullname)
            {
                let prev_fp = ServiceFingerprint::from_info(&previous);
                entry
                    .superseded_spellings
                    .insert(previous.fullname, Some(prev_fp));
            }
        },
        ServiceEvent::ServiceRemoved(_, fullname) => {
            let key = fullname.to_ascii_lowercase();
            let Some(entry) = resolved_by_key.get_mut(&key) else {
                return Ok(());
            };
            if entry.observed_unresolved.remove(&fullname) {
                entry.superseded_spellings.entry(fullname).or_insert(None);
                return Ok(());
            }
            if entry.superseded_spellings.contains_key(&fullname) {
                return Ok(());
            }
            if let Some(removed) = entry.info.take() {
                let removed_fp = ServiceFingerprint::from_info(&removed);
                entry.last_removed = Some((removed.fullname, removed_fp));
            }
        },
        ServiceEvent::SearchStopped(_) => {
            return Err(MdnsError::Daemon(format!(
                "mDNS browse for `{service_type}` stopped unexpectedly before resolve timeout"
            )));
        },
        _ => {},
    }
    Ok(())
}

/// Collects resolved services from an active `mdns_sd` browse receiver until `timeout`.
///
/// Deduplicates ASCII case-variant fullnames while keeping the latest display spelling.
/// Retains superseded spelling fingerprints for the entire resolve window so delayed
/// expiry events or shared-host address refreshes for older spellings cannot overwrite
/// or erase a newer active instance, while honoring case-variant goodbye events and
/// genuine re-announcements (`ServiceFound` or changed SRV/TXT data).
///
/// Returns [`MdnsError::Daemon`] (`EIO`) if the browse stream stops or closes before
/// `timeout` expires (for example, due to `mdns-sd` event queue overflow).
pub async fn collect_resolved_events(
    service_type: &str,
    receiver: &Receiver<ServiceEvent>,
    timeout: Duration,
) -> Result<Vec<MdnsServiceInfo>, MdnsError> {
    let mut resolved_by_key: BTreeMap<String, ResolvedEntry> = BTreeMap::new();
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            _ = &mut deadline => {
                if receiver.is_disconnected() {
                    return Err(MdnsError::Daemon(format!(
                        "mDNS event channel for `{service_type}` closed unexpectedly before resolve timeout"
                    )));
                }
                let queued = receiver.len();
                for _ in 0..queued {
                    match receiver.try_recv() {
                        Ok(event) => apply_resolve_event(&mut resolved_by_key, service_type, event)?,
                        Err(mdns_sd::TryRecvError::Empty) => break,
                        Err(mdns_sd::TryRecvError::Disconnected) => {
                            return Err(MdnsError::Daemon(format!(
                                "mDNS event channel for `{service_type}` closed unexpectedly before resolve timeout"
                            )));
                        }
                    }
                }
                if receiver.is_disconnected() {
                    return Err(MdnsError::Daemon(format!(
                        "mDNS event channel for `{service_type}` closed unexpectedly before resolve timeout"
                    )));
                }
                break;
            }
            event = receiver.recv_async() => match event {
                Ok(event) => apply_resolve_event(&mut resolved_by_key, service_type, event)?,
                Err(_) => {
                    return Err(MdnsError::Daemon(format!(
                        "mDNS event channel for `{service_type}` closed unexpectedly before resolve timeout"
                    )));
                }
            }
        }
    }

    Ok(resolved_by_key
        .into_values()
        .filter_map(|entry| entry.info)
        .collect())
}

/// Converts an upstream `mdns_sd` [`ServiceEvent`] into a public [`MdnsEvent`].
pub fn map_service_event(event: ServiceEvent, normalized_service_type: &str) -> Option<MdnsEvent> {
    match event {
        ServiceEvent::SearchStarted(_) => Some(MdnsEvent {
            kind: MdnsEventKind::SearchStarted,
            service_type: normalized_service_type.to_owned(),
            fullname: None,
            service: None,
        }),
        ServiceEvent::ServiceFound(service_type, fullname) => Some(MdnsEvent {
            kind: MdnsEventKind::Found,
            service_type: service_type.to_ascii_lowercase(),
            fullname: Some(fullname),
            service: None,
        }),
        ServiceEvent::ServiceResolved(resolved) => {
            let service = resolved_to_public(&resolved);
            Some(MdnsEvent {
                kind: MdnsEventKind::Resolved,
                service_type: service.service_type.clone(),
                fullname: Some(service.fullname.clone()),
                service: Some(service),
            })
        },
        ServiceEvent::ServiceRemoved(service_type, fullname) => Some(MdnsEvent {
            kind: MdnsEventKind::Removed,
            service_type: service_type.to_ascii_lowercase(),
            fullname: Some(fullname),
            service: None,
        }),
        ServiceEvent::SearchStopped(_) => Some(MdnsEvent {
            kind: MdnsEventKind::SearchStopped,
            service_type: normalized_service_type.to_owned(),
            fullname: None,
            service: None,
        }),
        _ => None,
    }
}

fn resolved_to_public(resolved: &mdns_sd::ResolvedService) -> MdnsServiceInfo {
    let mut addresses: Vec<String> = resolved.addresses.iter().map(ToString::to_string).collect();
    addresses.sort();
    addresses.dedup();

    let mut txt = HashMap::new();
    let mut txt_raw = HashMap::new();
    for prop in resolved.txt_properties.iter() {
        let key = prop.key();
        if !is_valid_txt_key(key) {
            continue;
        }
        txt.insert(key.to_owned(), prop.val_str().to_owned());
        txt_raw.insert(key.to_owned(), prop.val().map(<[u8]>::to_vec));
    }

    MdnsServiceInfo {
        fullname: resolved.fullname.clone(),
        service_type: resolved.get_primary_type().to_ascii_lowercase(),
        instance_name: mdns_sd::instance_name_unescaped(&resolved.fullname),
        hostname: resolved.host.clone(),
        port: resolved.port,
        addresses,
        txt,
        txt_raw,
    }
}

fn service_info_to_public(info: &ServiceInfo) -> MdnsServiceInfo {
    let mut addresses: Vec<String> = info.get_addresses().iter().map(ToString::to_string).collect();
    addresses.sort();
    addresses.dedup();

    let mut txt = HashMap::new();
    let mut txt_raw = HashMap::new();
    for prop in info.get_properties().iter() {
        let key = prop.key();
        if !is_valid_txt_key(key) {
            continue;
        }
        txt.insert(key.to_owned(), prop.val_str().to_owned());
        txt_raw.insert(key.to_owned(), prop.val().map(<[u8]>::to_vec));
    }

    MdnsServiceInfo {
        fullname: info.get_fullname().to_owned(),
        service_type: info.get_type().to_ascii_lowercase(),
        instance_name: mdns_sd::instance_name_unescaped(info.get_fullname()),
        hostname: info.get_hostname().to_owned(),
        port: info.get_port(),
        addresses,
        txt,
        txt_raw,
    }
}

fn collect_enabled_addresses(enabled_intfs: &[EnabledIntf]) -> Vec<String> {
    let mut addresses = Vec::new();
    for intf in enabled_intfs {
        if let Some(v4) = intf.ipv4()
            && v4.is_joined()
        {
            addresses.extend(
                v4.addrs()
                    .iter()
                    .map(|addr| format_enabled_intf_addr(*addr, intf)),
            );
        }
        if let Some(v6) = intf.ipv6()
            && v6.is_joined()
        {
            addresses.extend(
                v6.addrs()
                    .iter()
                    .map(|addr| format_enabled_intf_addr(*addr, intf)),
            );
        }
    }
    addresses.sort();
    addresses.dedup();
    addresses
}

fn format_enabled_intf_addr(addr: IpAddr, intf: &EnabledIntf) -> String {
    match addr {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if intf.index() != 0 && is_unicast_link_local(&v6) {
                #[cfg(windows)]
                {
                    format!("{v6}%{}", intf.index())
                }
                #[cfg(not(windows))]
                {
                    format!("{v6}%{}", intf.name())
                }
            } else {
                v6.to_string()
            }
        },
    }
}

fn is_unicast_link_local(addr: &Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

fn normalize_and_validate_host_name(explicit: Option<&str>) -> Result<String, MdnsError> {
    let Some(raw) = explicit else {
        return Ok(sanitize_detected_host_name(&detect_local_hostname()));
    };

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MdnsError::InvalidInput(
            "invalid host_name: explicit host_name must not be empty".to_owned(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return Err(MdnsError::InvalidInput(format!(
            "invalid host_name `{raw}`: host_name may only contain ASCII letters, digits, `-`, and `.`"
        )));
    }

    let without_trailing_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let host_prefix = match without_trailing_dot.rsplit_once('.') {
        Some((prefix, last)) if last.eq_ignore_ascii_case("local") => prefix,
        _ => without_trailing_dot,
    };
    if host_prefix.is_empty() {
        return Err(MdnsError::InvalidInput(format!(
            "invalid host_name `{raw}`: hostname prefix before `.local.` must not be empty"
        )));
    }

    let normalized = format!("{host_prefix}.local.");
    let without_dot = normalized.strip_suffix('.').unwrap_or(&normalized);
    if without_dot.len() > MAX_DNS_HOSTNAME_BYTES {
        return Err(MdnsError::InvalidInput(format!(
            "invalid host_name `{raw}`: hostname length ({} bytes) exceeds {MAX_DNS_HOSTNAME_BYTES}-byte DNS limit",
            without_dot.len()
        )));
    }
    for label in without_dot.split('.') {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_BYTES {
            return Err(MdnsError::InvalidInput(format!(
                "invalid host_name `{raw}`: DNS label length must be 1..={MAX_DNS_LABEL_BYTES} bytes"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(MdnsError::InvalidInput(format!(
                "invalid host_name `{raw}`: DNS label `{label}` must not start or end with `-`"
            )));
        }
    }

    Ok(normalized)
}

fn sanitize_detected_host_name(raw: &str) -> String {
    let sanitized: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
        .collect();
    let without_trailing_dot = sanitized.strip_suffix('.').unwrap_or(&sanitized);
    let host_prefix = match without_trailing_dot.rsplit_once('.') {
        Some((prefix, last)) if last.eq_ignore_ascii_case("local") => prefix,
        _ => without_trailing_dot,
    };
    let safe_labels: Vec<&str> = host_prefix
        .trim_matches('.')
        .split('.')
        .map(|label| label.trim_matches('-'))
        .filter(|label| !label.is_empty())
        .map(|label| &label[..label.len().min(MAX_DNS_LABEL_BYTES)])
        .collect();
    if safe_labels.is_empty() {
        return "nsh-host.local.".to_owned();
    }
    let candidate = format!("{}.local.", safe_labels.join("."));
    if candidate.len().saturating_sub(1) > MAX_DNS_HOSTNAME_BYTES {
        "nsh-host.local.".to_owned()
    } else {
        candidate
    }
}

fn detect_local_hostname() -> String {
    #[cfg(windows)]
    {
        if let Some(name) = non_empty_env("COMPUTERNAME") {
            return name;
        }
        if let Some(name) = non_empty_env("HOSTNAME") {
            return name;
        }
    }
    #[cfg(not(windows))]
    {
        for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
            if let Ok(name) = std::fs::read_to_string(path) {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_owned();
                }
            }
        }
        if let Some(name) = non_empty_env("HOSTNAME") {
            return name;
        }
    }

    if let Some(name) = cached_hostname_command() {
        return name;
    }

    "nsh-host".to_owned()
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn cached_hostname_command() -> Option<String> {
    static CACHED: OnceLock<Option<String>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            let output = std::process::Command::new("hostname").output().ok()?;
            if !output.status.success() {
                return None;
            }
            let text = String::from_utf8(output.stdout).ok()?;
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        })
        .clone()
}

fn parse_explicit_addresses(addresses: Option<&[String]>) -> Result<Option<Vec<IpAddr>>, MdnsError> {
    let Some(list) = addresses else {
        return Ok(None);
    };
    if list.is_empty() {
        return Err(MdnsError::InvalidInput(
            "addresses must not be empty when explicitly provided; omit addresses for auto-detection"
                .to_owned(),
        ));
    }
    let mut parsed = Vec::with_capacity(list.len());
    for raw in list {
        let addr: IpAddr = raw
            .trim()
            .parse()
            .map_err(|_| MdnsError::InvalidInput(format!("invalid IP address `{raw}` in addresses")))?;
        if addr.is_unspecified() {
            return Err(MdnsError::InvalidInput(format!(
                "unspecified IP address `{raw}` cannot be advertised; omit addresses for auto-detection"
            )));
        }
        if addr.is_multicast() {
            return Err(MdnsError::InvalidInput(format!(
                "multicast IP address `{raw}` cannot be advertised as a service host address"
            )));
        }
        if matches!(addr, IpAddr::V4(v4) if v4.is_broadcast()) {
            return Err(MdnsError::InvalidInput(format!(
                "broadcast IP address `{raw}` cannot be advertised as a service host address"
            )));
        }
        parsed.push(addr);
    }
    Ok(Some(parsed))
}
