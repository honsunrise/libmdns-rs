use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak as RcWeak};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use nsh_core::element::{
    CallCx, Callback, CallbackArgs, ClassDef, JsError, JsHost, JsOwned, Local, PropError, Spawned, Stop,
    System, TsTypes,
};
use nsh_core::prelude::*;
use tokio::sync::{mpsc, watch};

use crate::error::{MdnsError, error_to_js};
use crate::service::{
    DaemonHandle, PreparedRegister, StopBrowseAttempt, UnregisterAttempt, existing_shared_runtime,
    resolve_once_on_port_with_families, service_registry_key, shared_runtime, spawn_event_forwarder,
    validate_register_config,
};
use crate::types::{
    MDNS_PORT, MdnsAddressFamilies, MdnsEvent, MdnsRegisterConfig, MdnsServiceInfo, authorize_mdns,
    validate_service_type,
};

const DEFAULT_RESOLVE_TIMEOUT_MS: u32 = 2_000;

/// Event argument wrapper for JS callbacks that aborts delivery at execution time if its
/// browse subscription has already been stopped.
///
/// Preserves the exact `(value: MdnsEvent) => void` TypeScript callback signature.
pub struct GuardedMdnsEvent {
    event: MdnsEvent,
    stopped: Arc<AtomicBool>,
}

impl GuardedMdnsEvent {
    /// Creates a subscription-guarded callback event.
    pub fn new(event: MdnsEvent, stopped: Arc<AtomicBool>) -> Self {
        Self { event, stopped }
    }

    /// Consumes this wrapper and returns the inner event only if the subscription is still active.
    pub fn try_take_event(self) -> Result<MdnsEvent, PropError> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(PropError("mDNS browse subscription stopped".to_owned()));
        }
        Ok(self.event)
    }
}

impl CallbackArgs for GuardedMdnsEvent {
    const ARITY: usize = <MdnsEvent as CallbackArgs>::ARITY;

    fn ts_params(types: &mut TsTypes, names: &[&str]) -> String {
        <MdnsEvent as CallbackArgs>::ts_params(types, names)
    }

    fn into_js_args<'a>(self, host: &'a dyn JsHost) -> Result<Vec<JsOwned<'a>>, PropError> {
        let event = self.try_take_event()?;
        <MdnsEvent as CallbackArgs>::into_js_args(event, host)
    }

    fn classes(out: &mut Vec<&'static ClassDef>) {
        <MdnsEvent as CallbackArgs>::classes(out);
    }
}

type AdvertiserKey = (u16, MdnsAddressFamilies);

#[derive(Default)]
struct MdnsLocal {
    closed: Cell<bool>,
    advertisers: RefCell<HashMap<AdvertiserKey, Arc<DaemonHandle>>>,
    open_advertiser_handles: RefCell<HashMap<AdvertiserKey, Arc<AtomicUsize>>>,
}

impl Local for MdnsLocal {
    fn close(&self) {
        self.closed.set(true);
        let handles: Vec<Arc<DaemonHandle>> = self.advertisers.borrow_mut().drain().map(|(_, d)| d).collect();
        self.open_advertiser_handles.borrow_mut().clear();
        for handle in handles {
            handle.close();
        }
    }
}

impl MdnsLocal {
    fn is_closed(&self) -> bool {
        self.closed.get()
    }

    fn handle_counter(&self, key: AdvertiserKey) -> Arc<AtomicUsize> {
        let mut counts = self.open_advertiser_handles.borrow_mut();
        Arc::clone(counts.entry(key).or_insert_with(|| Arc::new(AtomicUsize::new(0))))
    }

    fn increment_handles(&self, key: AdvertiserKey) -> Arc<AtomicUsize> {
        let counter = self.handle_counter(key);
        counter.fetch_add(1, Ordering::AcqRel);
        counter
    }

    fn decrement_handles(&self, key: AdvertiserKey, counter: &Arc<AtomicUsize>, has_pending_retries: bool) {
        let prev = counter.fetch_sub(1, Ordering::AcqRel);
        if !has_pending_retries && prev <= 1 {
            let daemon = self.advertisers.borrow().get(&key).map(Arc::clone);
            if let Some(daemon) = daemon
                && daemon.close_if_idle(counter)
            {
                self.clear_if_same(key, &daemon);
            }
        }
    }

    fn get_open(&self, key: AdvertiserKey) -> Option<Arc<DaemonHandle>> {
        let existing = self.advertisers.borrow().get(&key).map(Arc::clone)?;
        if existing.is_closed_atomic() {
            self.advertisers.borrow_mut().remove(&key);
            return None;
        }
        Some(existing)
    }

    fn clear_if_same(&self, key: AdvertiserKey, target: &Arc<DaemonHandle>) {
        let mut map = self.advertisers.borrow_mut();
        if map.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, target)) {
            map.remove(&key);
        }
    }

    fn has_live_on_port(&self, port: u16) -> bool {
        let candidates: Vec<(AdvertiserKey, Arc<DaemonHandle>)> = self
            .advertisers
            .borrow()
            .iter()
            .filter(|((p, _), _)| *p == port)
            .map(|(k, d)| (*k, Arc::clone(d)))
            .collect();
        let mut any_live = false;
        for (key, daemon) in candidates {
            if daemon.is_alive() {
                any_live = true;
            } else {
                self.clear_if_same(key, &daemon);
            }
        }
        any_live
    }

    fn register_prepared(
        &self,
        port: u16,
        families: MdnsAddressFamilies,
        prepared: PreparedRegister,
    ) -> Result<(MdnsServiceInfo, u64, Arc<DaemonHandle>), MdnsError> {
        prepared.validate_families(families)?;
        let key = (port, families);
        if let Some(existing) = self.get_open(key) {
            match existing.register_prepared_with_generation(prepared.clone()) {
                Ok((info, generation)) => return Ok((info, generation, existing)),
                Err(_) if existing.is_closed_atomic() => {
                    // The cached daemon shut down unexpectedly (`Error::DaemonShutdown`):
                    // evict it and transparently recreate a healthy daemon for this VM.
                    self.clear_if_same(key, &existing);
                },
                Err(err) => return Err(err),
            }
        }

        let created = Arc::new(DaemonHandle::bind_port_with_families(port, families)?);
        let (info, generation) = created.register_prepared_with_generation(prepared)?;
        self.advertisers.borrow_mut().insert(key, Arc::clone(&created));
        Ok((info, generation, created))
    }
}

struct ActiveBrowse {
    id: u64,
    stopped: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
    /// True after local callback delivery has been halted while upstream `StopBrowse`
    /// is still pending enqueue (e.g. `mdns-sd` returned `Error::Again`).
    stop_pending: bool,
    retry_spawned: bool,
}

type BrowseSubscriptions = Arc<Mutex<HashMap<String, ActiveBrowse>>>;

fn spawn_stop_browse_retry(
    subscriptions: BrowseSubscriptions,
    daemon: Arc<DaemonHandle>,
    service_type: String,
    sub_id: u64,
) {
    let Some(rt) = existing_shared_runtime().or_else(|| shared_runtime().ok()) else {
        return;
    };
    rt.spawn(async move {
        let mut delay = Duration::from_millis(5);
        let max_delay = Duration::from_millis(50);
        loop {
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(max_delay);
            let mut subs = subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            let matches = subs.get(&service_type).is_some_and(|active| active.id == sub_id);
            if !matches {
                break;
            }
            if daemon.is_closed_atomic() {
                subs.remove(&service_type);
                break;
            }
            match daemon.try_stop_browse(&service_type) {
                StopBrowseAttempt::Stopped | StopBrowseAttempt::Failed(_) => {
                    subs.remove(&service_type);
                    break;
                },
                StopBrowseAttempt::QueueFull(_) => {},
            }
        }
    });
}

fn stop_subscription_by_id(
    subscriptions: &BrowseSubscriptions,
    daemon: &Arc<DaemonHandle>,
    service_type: &str,
    sub_id: u64,
) {
    let should_spawn_retry = {
        let mut subs = subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        let Some(active) = subs.get_mut(service_type) else {
            return;
        };
        if active.id != sub_id {
            return;
        }
        active.stopped.swap(true, Ordering::AcqRel);
        let _ = active.stop_tx.send(true);
        match daemon.try_stop_browse(service_type) {
            StopBrowseAttempt::Stopped | StopBrowseAttempt::Failed(_) => {
                subs.remove(service_type);
                false
            },
            StopBrowseAttempt::QueueFull(_) => {
                active.stop_pending = true;
                if active.retry_spawned {
                    false
                } else {
                    active.retry_spawned = true;
                    true
                }
            },
        }
    };
    if should_spawn_retry {
        spawn_stop_browse_retry(
            Arc::clone(subscriptions),
            Arc::clone(daemon),
            service_type.to_owned(),
            sub_id,
        );
    }
}

async fn deliver_events(
    mut async_rx: mpsc::UnboundedReceiver<MdnsEvent>,
    mut loop_stop_rx: watch::Receiver<bool>,
    loop_stopped: Arc<AtomicBool>,
    listener: Callback<GuardedMdnsEvent>,
) {
    loop {
        if loop_stopped.load(Ordering::Acquire) || *loop_stop_rx.borrow_and_update() {
            break;
        }
        let event = tokio::select! {
            biased;
            changed = loop_stop_rx.changed() => {
                if changed.is_err() || *loop_stop_rx.borrow_and_update() {
                    break;
                }
                continue;
            }
            item = async_rx.recv() => match item {
                Some(event) => event,
                None => break,
            }
        };
        if loop_stopped.load(Ordering::Acquire) {
            break;
        }
        listener.post(GuardedMdnsEvent::new(event, Arc::clone(&loop_stopped)));
    }
}

/// DNS-SD service browser bound to an mDNS daemon.
///
/// Each browser maintains at most one active subscription per normalized service type.
/// Calling [`MdnsBrowser::browse`] for a service type that is already being browsed
/// returns an `EINVAL` error until the active subscription is stopped.
#[class]
pub struct MdnsBrowser {
    daemon: Arc<DaemonHandle>,
    subscriptions: BrowseSubscriptions,
    next_sub_id: u64,
}

impl MdnsBrowser {
    /// Creates a dual-stack browser bound to a non-zero custom UDP `port`.
    pub fn bind_port(port: u16) -> Result<Self, MdnsError> {
        Self::bind_port_with_families(port, MdnsAddressFamilies::BOTH)
    }

    /// Creates a browser bound to a non-zero custom UDP `port`, restricted to `families`.
    pub fn bind_port_with_families(port: u16, families: MdnsAddressFamilies) -> Result<Self, MdnsError> {
        let daemon = DaemonHandle::bind_port_with_families(port, families)?;
        Ok(Self {
            daemon: Arc::new(daemon),
            subscriptions: Arc::new(Mutex::new(HashMap::new())),
            next_sub_id: 1,
        })
    }

    /// Returns the IP address families enabled on this browser's daemon.
    pub fn address_families(&self) -> MdnsAddressFamilies {
        self.daemon.address_families()
    }

    /// Starts browsing for `service_type`, returning an event stream and a [`Stop`] handle.
    ///
    /// Rejects duplicate active subscriptions for the same normalized service type with
    /// [`MdnsError::InvalidInput`] (`EINVAL`).
    pub fn browse_stream(
        &mut self,
        service_type: &str,
    ) -> Result<(mpsc::UnboundedReceiver<MdnsEvent>, Stop), MdnsError> {
        let (rx, _stop_rx, _stopped, stop) = self.start_browse(service_type)?;
        Ok((rx, stop))
    }

    fn start_browse(
        &mut self,
        service_type: &str,
    ) -> Result<(mpsc::UnboundedReceiver<MdnsEvent>, watch::Receiver<bool>, Arc<AtomicBool>, Stop), MdnsError>
    {
        let normalized = validate_service_type(service_type)?;
        let _ = shared_runtime()?;
        let (tx, async_rx) = mpsc::unbounded_channel::<MdnsEvent>();
        let (stop_tx, stop_rx) = watch::channel(false);
        let stopped = Arc::new(AtomicBool::new(false));

        let (normalized, rx, sub_id) = {
            let mut subs = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = subs.get(&normalized) {
                if !existing.stop_pending {
                    return Err(MdnsError::InvalidInput(format!(
                        "already browsing `{normalized}` on this MdnsBrowser; stop the existing subscription first"
                    )));
                }
                match self.daemon.try_stop_browse(&normalized) {
                    StopBrowseAttempt::Stopped => {
                        subs.remove(&normalized);
                    },
                    StopBrowseAttempt::QueueFull(err) => return Err(err),
                    StopBrowseAttempt::Failed(err) => {
                        subs.remove(&normalized);
                        return Err(err);
                    },
                }
            }

            let (normalized, rx) = self.daemon.browse(&normalized)?;
            let sub_id = self.next_sub_id;
            self.next_sub_id = self.next_sub_id.wrapping_add(1);
            subs.insert(
                normalized.clone(),
                ActiveBrowse {
                    id: sub_id,
                    stopped: Arc::clone(&stopped),
                    stop_tx: stop_tx.clone(),
                    stop_pending: false,
                    retry_spawned: false,
                },
            );
            (normalized, rx, sub_id)
        };

        let cleanup_subs = Arc::clone(&self.subscriptions);
        let cleanup_daemon = Arc::clone(&self.daemon);
        let cleanup_service_type = normalized.clone();
        if let Err(err) = spawn_event_forwarder(normalized.clone(), rx, tx, stop_rx.clone(), move || {
            stop_subscription_by_id(&cleanup_subs, &cleanup_daemon, &cleanup_service_type, sub_id);
        }) {
            stop_subscription_by_id(&self.subscriptions, &self.daemon, &normalized, sub_id);
            return Err(err);
        }

        let stop_subs = Arc::clone(&self.subscriptions);
        let stop_daemon = Arc::clone(&self.daemon);
        let stop = Stop::new(move || {
            stop_subscription_by_id(&stop_subs, &stop_daemon, &normalized, sub_id);
        });

        Ok((async_rx, stop_rx, stopped, stop))
    }
}

#[class]
impl MdnsBrowser {
    /// Creates a new mDNS browser after verifying network permissions.
    pub fn new(sys: System) -> Result<Self, JsError> {
        let families = authorize_mdns(&sys, MDNS_PORT)?;
        Self::bind_port_with_families(MDNS_PORT, families).map_err(error_to_js)
    }

    /// Starts browsing for `service_type`, invoking `listener` on the engine thread.
    ///
    /// Returns an `EINVAL` error if this browser already has an active subscription for the
    /// same normalized `service_type`.
    pub fn browse(
        &mut self,
        service_type: String,
        listener: Callback<GuardedMdnsEvent>,
        cx: CallCx<'_>,
    ) -> Result<Stop, JsError> {
        let (async_rx, loop_stop_rx, loop_stopped, base_stop) =
            self.start_browse(&service_type).map_err(error_to_js)?;
        let delivery_slot: Rc<RefCell<Option<Spawned<()>>>> = Rc::new(RefCell::new(None));
        let cx_slot = Rc::clone(&delivery_slot);
        let cx_stopped = Arc::clone(&loop_stopped);
        // Spawn the long-lived listener loop on the engine executor and finish `cx.start`
        // immediately so `EngineControl::flush` can report `idle = true` when no events are queued.
        cx.start(async move {
            if cx_stopped.load(Ordering::Acquire) {
                return;
            }
            let spawned =
                nsh_core::element::spawn(deliver_events(async_rx, loop_stop_rx, cx_stopped, listener));
            *cx_slot.borrow_mut() = Some(spawned);
        });

        Ok(Stop::new(move || {
            drop(base_stop);
            if let Some(spawned) = delivery_slot.borrow_mut().take() {
                spawned.cancel();
            }
        }))
    }

    /// Stops an active browse subscription for `service_type`.
    pub fn stop_browse(&mut self, service_type: String) -> Result<(), JsError> {
        let normalized = validate_service_type(&service_type).map_err(error_to_js)?;
        let retry_target = {
            let mut subs = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            let Some(active) = subs.get_mut(&normalized) else {
                return Ok(());
            };
            active.stopped.swap(true, Ordering::AcqRel);
            let _ = active.stop_tx.send(true);
            match self.daemon.try_stop_browse(&normalized) {
                StopBrowseAttempt::Stopped => {
                    subs.remove(&normalized);
                    return Ok(());
                },
                StopBrowseAttempt::QueueFull(err) => {
                    active.stop_pending = true;
                    let spawn_id = if active.retry_spawned {
                        None
                    } else {
                        active.retry_spawned = true;
                        Some(active.id)
                    };
                    (spawn_id, err)
                },
                StopBrowseAttempt::Failed(err) => {
                    subs.remove(&normalized);
                    return Err(error_to_js(err));
                },
            }
        };
        if let Some(sub_id) = retry_target.0 {
            spawn_stop_browse_retry(
                Arc::clone(&self.subscriptions),
                Arc::clone(&self.daemon),
                normalized,
                sub_id,
            );
        }
        Err(error_to_js(retry_target.1))
    }

    /// Closes the browser and shuts down its underlying mDNS daemon.
    pub fn close(&mut self) {
        {
            let mut subs = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            for (_, entry) in subs.drain() {
                entry.stopped.swap(true, Ordering::AcqRel);
                let _ = entry.stop_tx.send(true);
            }
        }
        self.daemon.close();
    }
}

impl Drop for MdnsBrowser {
    fn drop(&mut self) {
        self.close();
    }
}

struct OwnedService {
    fullname: String,
    generation: u64,
    daemon: Weak<DaemonHandle>,
}

/// DNS-SD service advertiser publishing services on the local network.
///
/// Advertisers created within the same NSH VM share a per-port underlying daemon and
/// registration registry so unregistering or closing one advertiser preserves sibling
/// services sharing the same hostname on other advertisers or [`Mdns::register`].
#[class]
pub struct MdnsAdvertiser {
    local: RcWeak<MdnsLocal>,
    handle_counter: Arc<AtomicUsize>,
    port: u16,
    families: MdnsAddressFamilies,
    owned_services: HashMap<String, OwnedService>,
    closed: bool,
}

impl MdnsAdvertiser {
    /// Creates an advertiser bound to a custom non-zero UDP `port` within `sys`.
    pub fn new_on_port(sys: System, port: u16) -> Result<Self, JsError> {
        if port == 0 {
            return Err(error_to_js(MdnsError::InvalidInput(
                "mDNS UDP port must be between 1 and 65535".to_owned(),
            )));
        }
        let families = authorize_mdns(&sys, port)?;
        let local = sys.locals.get::<MdnsLocal>();
        let handle_counter = local.increment_handles((port, families));
        Ok(Self {
            local: Rc::downgrade(&local),
            handle_counter,
            port,
            families,
            owned_services: HashMap::new(),
            closed: false,
        })
    }

    /// Returns the IP address families authorized for this advertiser.
    pub fn address_families(&self) -> MdnsAddressFamilies {
        self.families
    }

    fn active_local(&mut self) -> Result<Rc<MdnsLocal>, JsError> {
        if self.closed {
            return Err(error_to_js(MdnsError::Daemon("mDNS advertiser is closed".to_owned())));
        }
        let Some(local) = self.local.upgrade().filter(|local| !local.is_closed()) else {
            self.close();
            return Err(error_to_js(MdnsError::Daemon("mDNS advertiser is closed".to_owned())));
        };
        Ok(local)
    }
}

#[class]
impl MdnsAdvertiser {
    /// Creates a new mDNS advertiser after verifying network permissions.
    pub fn new(sys: System) -> Result<Self, JsError> {
        Self::new_on_port(sys, MDNS_PORT)
    }

    /// Registers a service on the local network and returns its resolved metadata.
    pub fn register(&mut self, config: MdnsRegisterConfig) -> Result<MdnsServiceInfo, JsError> {
        let local = self.active_local()?;
        let prepared = validate_register_config(&config).map_err(error_to_js)?;
        prepared.validate_families(self.families).map_err(error_to_js)?;
        let (info, generation, daemon) = local
            .register_prepared(self.port, self.families, prepared)
            .map_err(error_to_js)?;
        self.owned_services.insert(
            service_registry_key(&info.fullname),
            OwnedService {
                fullname: info.fullname.clone(),
                generation,
                daemon: Arc::downgrade(&daemon),
            },
        );
        Ok(info)
    }

    /// Unregisters a previously registered service by `fullname`.
    pub fn unregister(&mut self, fullname: String) -> Result<(), JsError> {
        let local = self.active_local()?;
        let key = service_registry_key(&fullname);
        let Some(owned) = self.owned_services.get(&key) else {
            return Err(error_to_js(MdnsError::NotFound(format!(
                "service `{fullname}` is not registered"
            ))));
        };
        let Some(daemon) = owned.daemon.upgrade() else {
            self.owned_services.remove(&key);
            return Err(error_to_js(MdnsError::NotFound(format!(
                "service `{fullname}` is not registered"
            ))));
        };
        let expected_gen = owned.generation;
        let cache_key = (self.port, self.families);
        if daemon.is_closed_atomic() {
            local.clear_if_same(cache_key, &daemon);
            self.owned_services.remove(&key);
            return Err(error_to_js(MdnsError::Daemon("mDNS daemon is closed".to_owned())));
        }

        match daemon.try_unregister_if_generation(&fullname, expected_gen) {
            UnregisterAttempt::Unregistered => {
                self.owned_services.remove(&key);
                Ok(())
            },
            UnregisterAttempt::NotOwnedOrGone => {
                self.owned_services.remove(&key);
                Err(error_to_js(MdnsError::NotFound(format!(
                    "service `{fullname}` is not registered"
                ))))
            },
            UnregisterAttempt::QueueFull(err) => {
                // Command was not enqueued: retain ownership so caller can retry.
                Err(error_to_js(err))
            },
            UnregisterAttempt::Failed(err) => {
                if daemon.is_closed_atomic() {
                    local.clear_if_same(cache_key, &daemon);
                }
                self.owned_services.remove(&key);
                Err(error_to_js(err))
            },
        }
    }

    /// Closes the advertiser and unregisters all services owned by this instance.
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let owned: Vec<OwnedService> = self.owned_services.drain().map(|(_, entry)| entry).collect();
        let Some(local) = self.local.upgrade().filter(|local| !local.is_closed()) else {
            // The owning `MdnsLocal` was already closed via `sys.locals.close_all()` (which
            // already closed all its daemons). Decrement only the original paired counter
            // without touching `sys.locals` or reviving a new `MdnsLocal`.
            self.handle_counter.fetch_sub(1, Ordering::AcqRel);
            return;
        };

        let cache_key = (self.port, self.families);
        let mut pending_retries = Vec::new();
        for item in owned {
            let Some(daemon) = item.daemon.upgrade() else {
                continue;
            };
            if daemon.is_closed_atomic() {
                local.clear_if_same(cache_key, &daemon);
                continue;
            }
            match daemon.try_unregister_if_generation(&item.fullname, item.generation) {
                UnregisterAttempt::QueueFull(_) => {
                    pending_retries.push((daemon, item.fullname, item.generation));
                },
                UnregisterAttempt::Failed(_) if daemon.is_closed_atomic() => {
                    local.clear_if_same(cache_key, &daemon);
                },
                _ => {},
            }
        }

        let has_pending_retries = !pending_retries.is_empty();
        local.decrement_handles(cache_key, &self.handle_counter, has_pending_retries);

        if has_pending_retries {
            let handle_counter = Arc::clone(&self.handle_counter);
            if let Some(rt) = existing_shared_runtime().or_else(|| shared_runtime().ok()) {
                rt.spawn(async move {
                    let mut delay = Duration::from_millis(5);
                    let max_delay = Duration::from_millis(50);
                    let mut touched_daemons: Vec<Arc<DaemonHandle>> = Vec::new();
                    for (daemon, _, _) in &pending_retries {
                        if !touched_daemons.iter().any(|d| Arc::ptr_eq(d, daemon)) {
                            touched_daemons.push(Arc::clone(daemon));
                        }
                    }

                    let mut remaining = pending_retries;
                    while !remaining.is_empty() {
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(max_delay);
                        let mut next = Vec::new();
                        for (daemon, fullname, generation) in remaining {
                            if daemon.is_closed_atomic() {
                                continue;
                            }
                            if matches!(
                                daemon.try_unregister_if_generation(&fullname, generation),
                                UnregisterAttempt::QueueFull(_)
                            ) {
                                next.push((daemon, fullname, generation));
                            }
                        }
                        remaining = next;
                    }

                    for daemon in touched_daemons {
                        let _ = daemon.close_if_idle(&handle_counter);
                    }
                });
            } else {
                for (daemon, _, _) in pending_retries {
                    let _ = daemon.close_if_idle(&handle_counter);
                }
            }
        }
    }
}

impl Drop for MdnsAdvertiser {
    fn drop(&mut self) {
        self.close();
    }
}

/// High-level Native Shell module for mDNS / DNS-SD discovery and advertisement.
#[module]
pub struct Mdns;

impl Mdns {
    /// Returns `true` if `sys` currently holds a live VM-scoped mDNS advertiser daemon on `MDNS_PORT`.
    pub fn has_local_advertiser(sys: &System) -> bool {
        sys.locals.get::<MdnsLocal>().has_live_on_port(MDNS_PORT)
    }
}

#[module]
impl Mdns {
    /// Starts browsing for `service_type` and invokes `listener` with discovery events.
    pub fn browse(
        service_type: String,
        listener: Callback<GuardedMdnsEvent>,
        cx: CallCx<'_>,
        sys: System,
    ) -> Result<Stop, JsError> {
        let families = authorize_mdns(&sys, MDNS_PORT)?;
        let normalized = validate_service_type(&service_type).map_err(error_to_js)?;
        let daemon =
            Arc::new(DaemonHandle::bind_port_with_families(MDNS_PORT, families).map_err(error_to_js)?);
        let (normalized, rx) = daemon.browse(&normalized).map_err(error_to_js)?;
        let (tx, async_rx) = mpsc::unbounded_channel::<MdnsEvent>();
        let (stop_tx, loop_stop_rx) = watch::channel(false);
        let stopped = Arc::new(AtomicBool::new(false));

        let cleanup_stopped = Arc::clone(&stopped);
        let cleanup_stop_tx = stop_tx.clone();
        let cleanup_daemon = Arc::clone(&daemon);
        let cleanup_service_type = normalized.clone();
        if let Err(err) = spawn_event_forwarder(normalized.clone(), rx, tx, loop_stop_rx.clone(), move || {
            if !cleanup_stopped.swap(true, Ordering::AcqRel) {
                let _ = cleanup_stop_tx.send(true);
                let _ = cleanup_daemon.stop_browse(&cleanup_service_type);
                cleanup_daemon.close();
            }
        }) {
            if !stopped.swap(true, Ordering::AcqRel) {
                let _ = stop_tx.send(true);
                let _ = daemon.stop_browse(&normalized);
                daemon.close();
            }
            return Err(error_to_js(err));
        }

        let delivery_slot: Rc<RefCell<Option<Spawned<()>>>> = Rc::new(RefCell::new(None));
        let cx_slot = Rc::clone(&delivery_slot);
        let cx_stopped = Arc::clone(&stopped);
        cx.start(async move {
            if cx_stopped.load(Ordering::Acquire) {
                return;
            }
            let spawned =
                nsh_core::element::spawn(deliver_events(async_rx, loop_stop_rx, cx_stopped, listener));
            *cx_slot.borrow_mut() = Some(spawned);
        });

        Ok(Stop::new(move || {
            if let Some(spawned) = delivery_slot.borrow_mut().take() {
                spawned.cancel();
            }
            if stopped.swap(true, Ordering::AcqRel) {
                return;
            }
            let _ = stop_tx.send(true);
            let _ = daemon.stop_browse(&normalized);
            daemon.close();
        }))
    }

    /// Registers a service on the VM-scoped mDNS advertiser.
    pub fn register(config: MdnsRegisterConfig, sys: System) -> Result<MdnsServiceInfo, JsError> {
        let families = authorize_mdns(&sys, MDNS_PORT)?;
        let prepared = validate_register_config(&config).map_err(error_to_js)?;
        prepared.validate_families(families).map_err(error_to_js)?;
        let local = sys.locals.get::<MdnsLocal>();
        let (info, _generation, _daemon) = local
            .register_prepared(MDNS_PORT, families, prepared)
            .map_err(error_to_js)?;
        Ok(info)
    }

    /// Discovers and resolves services matching `service_type` within `timeout_ms`.
    pub async fn resolve_once(
        service_type: String,
        timeout_ms: Option<u32>,
        sys: System,
    ) -> Result<Vec<MdnsServiceInfo>, JsError> {
        let families = authorize_mdns(&sys, MDNS_PORT)?;
        let timeout_ms = timeout_ms.unwrap_or(DEFAULT_RESOLVE_TIMEOUT_MS).max(50);
        let services = resolve_once_on_port_with_families(
            &service_type,
            MDNS_PORT,
            families,
            Duration::from_millis(u64::from(timeout_ms)),
        )
        .await
        .map_err(error_to_js)?;
        Ok(services)
    }
}
