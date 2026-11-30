//! Resolve backend names with bounded positive and negative caching.

use std::collections::{HashMap, HashSet};
use std::ffi::{CString, c_char, c_int};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use tokio::net::lookup_host;
use tokio::sync::{Notify, watch};

const DEFAULT_POSITIVE_TTL: Duration = Duration::from_secs(15);
const DEFAULT_NEGATIVE_TTL: Duration = Duration::from_secs(15);
const DEFAULT_ZONE_CHECK_PERIOD: Duration = Duration::ZERO;
const ZERO_TTL_REFRESH: Duration = Duration::from_secs(1);
const MIN_REFRESH_INTERVAL: Duration = Duration::from_millis(10);

type LookupFuture = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static>>;
type LookupResolver = Arc<dyn Fn(String) -> LookupFuture + Send + Sync>;
type SoaFuture = Pin<Box<dyn Future<Output = io::Result<Option<u32>>> + Send + 'static>>;
type SoaResolver = Arc<dyn Fn(String) -> SoaFuture + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnsPolicy {
    pub(crate) max_ttl: Duration,
    nxdomain_ttl: Duration,
    zone_check_period: Duration,
}

impl DnsPolicy {
    pub(crate) fn from_options(options: &HashMap<String, String>) -> io::Result<Self> {
        Ok(Self {
            max_ttl: crate::txn_config::duration_option(
                options,
                "dns_max_ttl",
                DEFAULT_POSITIVE_TTL,
            )?,
            nxdomain_ttl: crate::txn_config::duration_option(
                options,
                "dns_nxdomain_ttl",
                DEFAULT_NEGATIVE_TTL,
            )?,
            zone_check_period: crate::txn_config::duration_option(
                options,
                "dns_zone_check_period",
                DEFAULT_ZONE_CHECK_PERIOD,
            )?,
        })
    }

    fn ttl_for(self, result: &LookupResult) -> Duration {
        match result {
            LookupResult::Positive(_) => self.max_ttl,
            LookupResult::Negative { .. } => self.nxdomain_ttl,
        }
    }

    fn refresh_interval(self, entry: Option<&CacheEntry>, now: Instant) -> Duration {
        let ttl = entry.map_or(self.max_ttl.min(self.nxdomain_ttl), |entry| {
            let ttl = self.ttl_for(&entry.result);
            if ttl.is_zero() {
                ZERO_TTL_REFRESH
            } else {
                ttl.saturating_sub(now.saturating_duration_since(entry.resolved_at))
            }
        });
        let ttl = if ttl.is_zero() { ZERO_TTL_REFRESH } else { ttl };
        let interval = if self.zone_check_period.is_zero() {
            ttl
        } else {
            ttl.min(self.zone_check_period)
        };
        interval.max(MIN_REFRESH_INTERVAL)
    }
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self {
            max_ttl: DEFAULT_POSITIVE_TTL,
            nxdomain_ttl: DEFAULT_NEGATIVE_TTL,
            zone_check_period: DEFAULT_ZONE_CHECK_PERIOD,
        }
    }
}

/// Caches system resolver results and retires leases for addresses that vanish.
pub struct DnsCache {
    hosts: Mutex<HashMap<String, Arc<Host>>>,
    zones: Mutex<HashMap<String, Weak<Zone>>>,
    policy: watch::Sender<DnsPolicy>,
    lookup: LookupResolver,
    soa: SoaResolver,
}

struct Host {
    state: Mutex<HostState>,
    addresses: Mutex<HashMap<SocketAddr, Weak<AtomicBool>>>,
    activity: LeaseActivity,
    zone: Option<Arc<Zone>>,
    refresh_started: AtomicBool,
    shutdown: Arc<Notify>,
}

struct Zone {
    state: Mutex<ZoneState>,
    activity: LeaseActivity,
    refresh_started: AtomicBool,
    shutdown: Arc<Notify>,
}

#[derive(Default)]
struct ZoneState {
    hosts: HashMap<String, (String, Weak<Host>)>,
    serial: Option<u32>,
}

#[derive(Default)]
struct HostState {
    cached: Option<CacheEntry>,
    resolving: Option<Arc<Resolution>>,
    current_addresses: Option<HashSet<SocketAddr>>,
}

struct CacheEntry {
    resolved_at: Instant,
    result: LookupResult,
}

struct Resolution {
    result: watch::Sender<Option<Arc<LookupResult>>>,
}

#[derive(Default)]
struct LeaseActivity {
    count: AtomicUsize,
    changed: Arc<Notify>,
}

#[derive(Clone)]
enum LookupResult {
    Positive(Vec<SocketAddr>),
    Negative {
        kind: io::ErrorKind,
        message: String,
    },
}

pub struct DnsLease {
    _host: Arc<Host>,
    stale: Arc<AtomicBool>,
}

impl DnsLease {
    pub fn staleness(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stale)
    }

    pub fn is_stale(&self) -> bool {
        self.stale.load(Ordering::Relaxed)
    }
}

impl Drop for DnsLease {
    fn drop(&mut self) {
        self._host.activity.remove();
        if let Some(zone) = &self._host.zone {
            zone.activity.remove();
        }
    }
}

impl LeaseActivity {
    fn add(&self) {
        self.count.fetch_add(1, Ordering::AcqRel);
        self.changed.notify_one();
    }

    fn remove(&self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
        self.changed.notify_one();
    }

    fn is_active(&self) -> bool {
        self.count.load(Ordering::Acquire) > 0
    }

    fn task_should_continue(&self, started: &AtomicBool) -> bool {
        if self.is_active() {
            return true;
        }

        started.store(false, Ordering::Release);
        if !self.is_active() {
            return false;
        }
        started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

impl DnsCache {
    pub(crate) fn new(policy: DnsPolicy) -> Self {
        let (policy, _) = watch::channel(policy);
        Self {
            hosts: Mutex::new(HashMap::new()),
            zones: Mutex::new(HashMap::new()),
            policy,
            lookup: Arc::new(|name| Box::pin(system_lookup(name))),
            soa: Arc::new(|zone| Box::pin(query_soa_serial(zone))),
        }
    }

    pub(crate) fn configure_from_options(
        &self,
        options: &HashMap<String, String>,
    ) -> io::Result<()> {
        let policy = DnsPolicy::from_options(options)?;
        if *self.policy.borrow() != policy {
            self.policy.send_replace(policy);
        }
        Ok(())
    }

    pub(crate) fn refresh_period(&self) -> Duration {
        let policy = *self.policy.borrow();
        let ttl_period = if policy.max_ttl.is_zero() {
            ZERO_TTL_REFRESH
        } else {
            policy.max_ttl
        };
        if policy.zone_check_period.is_zero() {
            ttl_period.max(MIN_REFRESH_INTERVAL)
        } else {
            ttl_period
                .min(policy.zone_check_period)
                .max(MIN_REFRESH_INTERVAL)
        }
    }

    /// Resolves through the platform resolver, including its hosts and NSS sources.
    pub async fn resolve(&self, name: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Ok(address) = name.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(address, port)]);
        }

        let host = self.host(name);
        self.ensure_refresh(name.to_owned(), &host);
        if let Some(zone) = &host.zone {
            self.ensure_zone_refresh(name, zone);
        }
        let result = host
            .resolve(
                name.to_owned(),
                self.policy.subscribe(),
                Arc::clone(&self.lookup),
                false,
            )
            .await;
        result.into_result().map(|addresses| {
            addresses
                .into_iter()
                .map(|mut address| {
                    address.set_port(port);
                    address
                })
                .collect()
        })
    }

    /// Tracks the actual peer for retiring existing connections after refresh.
    pub fn watch(&self, name: &str, peer: Option<SocketAddr>) -> Option<DnsLease> {
        let mut address = peer?;
        if name.starts_with('/') || name.parse::<IpAddr>().is_ok() {
            return None;
        }
        address.set_port(0);
        let host = self.host(name);
        let lease = host.watch(address);
        self.ensure_refresh(name.to_owned(), &host);
        if let Some(zone) = &host.zone {
            self.ensure_zone_refresh(name, zone);
        }
        Some(lease)
    }

    fn host(&self, name: &str) -> Arc<Host> {
        let key = name.to_ascii_lowercase();
        let policy = *self.policy.borrow();
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        hosts.retain(|_, host| {
            Arc::strong_count(host) > 1
                || host.is_resolving()
                || !host.cache_expired(policy, Instant::now())
        });
        if let Some(host) = hosts.get(&key) {
            return Arc::clone(host);
        }
        let zone = dns_zone(name).map(|zone_name| self.zone(&zone_name));
        let host = Arc::new(Host::new(zone.clone()));
        hosts.insert(key.clone(), Arc::clone(&host));
        drop(hosts);
        if let Some(zone) = &zone {
            zone.add_host(key, name.to_owned(), &host);
        }
        host
    }

    fn zone(&self, name: &str) -> Arc<Zone> {
        let mut zones = self.zones.lock().unwrap_or_else(PoisonError::into_inner);
        zones.retain(|_, zone| zone.strong_count() > 0);
        if let Some(zone) = zones.get(name).and_then(Weak::upgrade) {
            return zone;
        }
        let zone = Arc::new(Zone::default());
        zones.insert(name.to_owned(), Arc::downgrade(&zone));
        zone
    }

    fn ensure_refresh(&self, name: String, host: &Arc<Host>) {
        if !host.activity.is_active() {
            return;
        }
        if host
            .refresh_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let shutdown = Arc::clone(&host.shutdown);
        let host = Arc::downgrade(host);
        let mut policy = self.policy.subscribe();
        let lookup = Arc::clone(&self.lookup);
        tokio::spawn(async move {
            refresh_host(name, host, &mut policy, lookup, shutdown).await;
        });
    }

    fn ensure_zone_refresh(&self, name: &str, zone: &Arc<Zone>) {
        if !zone.activity.is_active() {
            return;
        }
        if zone
            .refresh_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let zone_name = dns_zone(name).expect("zone exists for hostname");
        let shutdown = Arc::clone(&zone.shutdown);
        let zone = Arc::downgrade(zone);
        let mut policy = self.policy.subscribe();
        let lookup = Arc::clone(&self.lookup);
        let soa = Arc::clone(&self.soa);
        tokio::spawn(async move {
            refresh_zone(zone_name, zone, &mut policy, lookup, soa, shutdown).await;
        });
    }

    #[cfg(test)]
    fn with_resolvers(policy: DnsPolicy, lookup: LookupResolver, soa: SoaResolver) -> Self {
        let (policy, _) = watch::channel(policy);
        Self {
            hosts: Mutex::new(HashMap::new()),
            zones: Mutex::new(HashMap::new()),
            policy,
            lookup,
            soa,
        }
    }
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new(DnsPolicy::default())
    }
}

impl Host {
    fn new(zone: Option<Arc<Zone>>) -> Self {
        Self {
            state: Mutex::new(HostState::default()),
            addresses: Mutex::new(HashMap::new()),
            activity: LeaseActivity::default(),
            zone,
            refresh_started: AtomicBool::new(false),
            shutdown: Arc::new(Notify::new()),
        }
    }

    fn is_resolving(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .resolving
            .is_some()
    }
}

impl Default for Zone {
    fn default() -> Self {
        Self {
            state: Mutex::new(ZoneState::default()),
            activity: LeaseActivity::default(),
            refresh_started: AtomicBool::new(false),
            shutdown: Arc::new(Notify::new()),
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.shutdown.notify_one();
    }
}

impl Drop for Zone {
    fn drop(&mut self) {
        self.shutdown.notify_one();
    }
}

impl Zone {
    fn add_host(&self, key: String, name: String, host: &Arc<Host>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.hosts.retain(|_, (_, host)| host.strong_count() > 0);
        state.hosts.insert(key, (name, Arc::downgrade(host)));
    }

    fn live_hosts(&self) -> Vec<(String, Arc<Host>)> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut hosts = Vec::new();
        state.hosts.retain(|_, (name, host)| {
            if let Some(host) = host.upgrade() {
                if host.activity.is_active() {
                    hosts.push((name.clone(), host));
                }
                true
            } else {
                false
            }
        });
        hosts
    }

    fn observe_serial(&self, serial: u32) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match state.serial {
            None => {
                state.serial = Some(serial);
                false
            }
            Some(previous) if serial_is_newer(serial, previous) => {
                state.serial = Some(serial);
                true
            }
            Some(_) => false,
        }
    }
}

impl Host {
    async fn resolve(
        self: &Arc<Self>,
        name: String,
        policy: watch::Receiver<DnsPolicy>,
        lookup: LookupResolver,
        force: bool,
    ) -> LookupResult {
        let resolution = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let current_policy = *policy.borrow();
            if !force
                && let Some(entry) = state.cached.as_ref()
                && entry.is_valid(current_policy, Instant::now())
            {
                return entry.result.clone();
            }
            if let Some(resolution) = &state.resolving {
                Arc::clone(resolution)
            } else {
                let (result, _) = watch::channel(None);
                let resolution = Arc::new(Resolution { result });
                state.resolving = Some(Arc::clone(&resolution));
                let host = Arc::clone(self);
                let policy = policy.clone();
                let resolution_task = Arc::clone(&resolution);
                tokio::spawn(async move {
                    host.complete_resolution(name, policy, lookup, resolution_task)
                        .await;
                });
                resolution
            }
        };

        let mut result = resolution.result.subscribe();
        loop {
            if let Some(result) = result.borrow().clone() {
                return (*result).clone();
            }
            if result.changed().await.is_err() {
                return LookupResult::negative(io::Error::other("DNS lookup stopped"));
            }
        }
    }

    async fn complete_resolution(
        self: Arc<Self>,
        name: String,
        policy: watch::Receiver<DnsPolicy>,
        lookup: LookupResolver,
        resolution: Arc<Resolution>,
    ) {
        let result = LookupResult::from_result(lookup(name).await);
        let current_addresses = match &result {
            LookupResult::Positive(addresses) => Some(
                addresses
                    .iter()
                    .copied()
                    .map(socket_addr_without_port)
                    .collect::<HashSet<_>>(),
            ),
            LookupResult::Negative { .. } => None,
        };

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let is_current = state
            .resolving
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &resolution));
        if is_current {
            state.resolving = None;
            let ttl = (*policy.borrow()).ttl_for(&result);
            if let Some(addresses) = current_addresses {
                self.update(addresses.clone());
                state.current_addresses = Some(addresses);
                state.cached = (!ttl.is_zero()).then_some(CacheEntry {
                    resolved_at: Instant::now(),
                    result: result.clone(),
                });
            } else {
                state.cached = (!ttl.is_zero()).then_some(CacheEntry {
                    resolved_at: Instant::now(),
                    result: result.clone(),
                });
            }
        }
        drop(state);
        resolution.result.send_replace(Some(Arc::new(result)));
    }

    fn watch(self: &Arc<Self>, address: SocketAddr) -> DnsLease {
        self.activity.add();
        if let Some(zone) = &self.zone {
            zone.activity.add();
        }
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut addresses = self
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = addresses.entry(address).or_default();
        let stale = entry.upgrade().unwrap_or_else(|| {
            let flag = Arc::new(AtomicBool::new(false));
            *entry = Arc::downgrade(&flag);
            flag
        });
        if state
            .current_addresses
            .as_ref()
            .is_some_and(|current| !current.contains(&address))
        {
            stale.store(true, Ordering::Relaxed);
        }
        drop(state);
        DnsLease {
            _host: self.clone(),
            stale,
        }
    }

    fn update(&self, current: HashSet<SocketAddr>) {
        let mut addresses = self
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        addresses.retain(|address, entry| {
            let Some(flag) = entry.upgrade() else {
                return false;
            };
            if current.contains(address) {
                return true;
            }
            flag.store(true, Ordering::Relaxed);
            false
        });
    }

    fn cache_expired(&self, policy: DnsPolicy, now: Instant) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !state
            .cached
            .as_ref()
            .is_some_and(|entry| entry.is_valid(policy, now))
    }

    fn next_refresh_interval(&self, policy: DnsPolicy) -> Duration {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        policy.refresh_interval(state.cached.as_ref(), Instant::now())
    }
}

fn socket_addr_without_port(mut address: SocketAddr) -> SocketAddr {
    address.set_port(0);
    address
}

impl CacheEntry {
    fn is_valid(&self, policy: DnsPolicy, now: Instant) -> bool {
        let ttl = policy.ttl_for(&self.result);
        !ttl.is_zero() && now.saturating_duration_since(self.resolved_at) < ttl
    }
}

impl LookupResult {
    fn from_result(result: io::Result<Vec<SocketAddr>>) -> Self {
        match result {
            Ok(addresses) if !addresses.is_empty() => Self::Positive(addresses),
            Ok(_) => Self::negative(io::Error::new(
                io::ErrorKind::NotFound,
                "name resolves to no addresses",
            )),
            Err(error) => Self::negative(error),
        }
    }

    fn negative(error: io::Error) -> Self {
        Self::Negative {
            kind: error.kind(),
            message: error.to_string(),
        }
    }

    fn into_result(self) -> io::Result<Vec<SocketAddr>> {
        match self {
            Self::Positive(addresses) => Ok(addresses),
            Self::Negative { kind, message } => Err(io::Error::new(kind, message)),
        }
    }
}

async fn system_lookup(name: String) -> io::Result<Vec<SocketAddr>> {
    Ok(lookup_host((name.as_str(), 0)).await?.collect())
}

async fn refresh_host(
    name: String,
    host: Weak<Host>,
    policy: &mut watch::Receiver<DnsPolicy>,
    lookup: LookupResolver,
    shutdown: Arc<Notify>,
) {
    loop {
        let Some(current_host) = host.upgrade() else {
            return;
        };
        if !current_host
            .activity
            .task_should_continue(&current_host.refresh_started)
        {
            return;
        }
        let current_policy = *policy.borrow();
        let interval = current_host.next_refresh_interval(current_policy);
        let lease_activity = Arc::clone(&current_host.activity.changed);
        drop(current_host);
        tokio::select! {
            _ = tokio::time::sleep(interval) => {},
            changed = policy.changed() => {
                if changed.is_err() {
                    return;
                }
                continue;
            },
            _ = lease_activity.notified() => continue,
            _ = shutdown.notified() => return,
        }

        let Some(host) = host.upgrade() else {
            return;
        };
        if !host.activity.task_should_continue(&host.refresh_started) {
            return;
        }
        let current_policy = *policy.borrow();
        if host.cache_expired(current_policy, Instant::now()) {
            let _ = host
                .resolve(name.clone(), policy.clone(), Arc::clone(&lookup), true)
                .await;
        }
    }
}

async fn refresh_zone(
    zone_name: String,
    zone: Weak<Zone>,
    policy: &mut watch::Receiver<DnsPolicy>,
    lookup: LookupResolver,
    soa: SoaResolver,
    shutdown: Arc<Notify>,
) {
    loop {
        let Some(current_zone) = zone.upgrade() else {
            return;
        };
        if !current_zone
            .activity
            .task_should_continue(&current_zone.refresh_started)
        {
            return;
        }
        let period = policy.borrow().zone_check_period;
        let lease_activity = Arc::clone(&current_zone.activity.changed);
        drop(current_zone);
        if period.is_zero() {
            tokio::select! {
                changed = policy.changed() => {
                    if changed.is_err() {
                        return;
                    }
                },
                _ = lease_activity.notified() => continue,
                _ = shutdown.notified() => return,
            }
            continue;
        }
        tokio::select! {
            _ = tokio::time::sleep(period.max(MIN_REFRESH_INTERVAL)) => {},
            changed = policy.changed() => {
                if changed.is_err() {
                    return;
                }
                continue;
            },
            _ = lease_activity.notified() => continue,
            _ = shutdown.notified() => return,
        }

        let Some(zone) = zone.upgrade() else {
            return;
        };
        if !zone.activity.task_should_continue(&zone.refresh_started) {
            return;
        }
        let Ok(Some(serial)) = soa(zone_name.clone()).await else {
            continue;
        };
        if !zone.observe_serial(serial) {
            continue;
        }
        for (name, host) in zone.live_hosts() {
            let policy = policy.clone();
            let lookup = Arc::clone(&lookup);
            tokio::spawn(async move {
                if host.activity.is_active() {
                    let _ = host.resolve(name, policy, lookup, true).await;
                }
            });
        }
    }
}

fn dns_zone(name: &str) -> Option<String> {
    let name = name.trim_end_matches('.');
    name.split_once('.')
        .map(|(_, zone)| zone.to_ascii_lowercase())
}

fn serial_is_newer(serial: u32, previous: u32) -> bool {
    serial != previous && serial.wrapping_sub(previous) < (1u32 << 31)
}

async fn query_soa_serial(zone: String) -> io::Result<Option<u32>> {
    let zone = CString::new(zone).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "DNS zone contains a null byte")
    })?;
    tokio::task::spawn_blocking(move || {
        let mut response = vec![0u8; u16::MAX as usize];
        let size = unsafe {
            res_query(
                zone.as_ptr(),
                1,
                6,
                response.as_mut_ptr(),
                response.len() as c_int,
            )
        };
        if size < 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "system resolver could not query the DNS zone SOA",
            ));
        }
        if size as usize > response.len() {
            return Err(invalid_dns_response());
        }
        response.truncate(size as usize);
        parse_soa_serial(&response)
    })
    .await
    .map_err(|error| io::Error::other(format!("DNS SOA query task failed: {error}")))?
}

#[link(name = "resolv")]
unsafe extern "C" {
    fn res_query(
        name: *const c_char,
        class: c_int,
        record_type: c_int,
        answer: *mut u8,
        answer_length: c_int,
    ) -> c_int;
}

fn parse_soa_serial(response: &[u8]) -> io::Result<Option<u32>> {
    if response.len() < 12 {
        return Err(invalid_dns_response());
    }
    let flags = read_u16(response, 2)?;
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 {
        return Err(invalid_dns_response());
    }
    if flags & 0x000f != 0 {
        return Ok(None);
    }

    let questions = read_u16(response, 4)?;
    let answers = read_u16(response, 6)?;
    let mut offset = 12;
    if questions == 0 {
        return Err(invalid_dns_response());
    }
    for _ in 0..questions {
        skip_dns_name(response, &mut offset)?;
        if read_u16(response, offset)? != 6 || read_u16(response, offset + 2)? != 1 {
            return Err(invalid_dns_response());
        }
        offset = offset
            .checked_add(4)
            .filter(|end| *end <= response.len())
            .ok_or_else(invalid_dns_response)?;
    }

    for _ in 0..answers {
        skip_dns_name(response, &mut offset)?;
        let record_type = read_u16(response, offset)?;
        let class = read_u16(response, offset + 2)?;
        let data_size = usize::from(read_u16(response, offset + 8)?);
        let data_start = offset.checked_add(10).ok_or_else(invalid_dns_response)?;
        let data_end = data_start
            .checked_add(data_size)
            .filter(|end| *end <= response.len())
            .ok_or_else(invalid_dns_response)?;
        if record_type == 6 && class == 1 {
            let mut serial_offset = data_start;
            skip_dns_name(response, &mut serial_offset)?;
            skip_dns_name(response, &mut serial_offset)?;
            if serial_offset + 4 > data_end {
                return Err(invalid_dns_response());
            }
            return Ok(Some(read_u32(response, serial_offset)?));
        }
        offset = data_end;
    }
    Ok(None)
}

fn skip_dns_name(packet: &[u8], position: &mut usize) -> io::Result<()> {
    let mut offset = *position;
    let mut jumped = false;
    let mut steps = 0;
    loop {
        let length = *packet.get(offset).ok_or_else(invalid_dns_response)?;
        match length & 0xc0 {
            0x00 if length == 0 => {
                if !jumped {
                    *position = offset + 1;
                }
                return Ok(());
            }
            0x00 => {
                offset = offset
                    .checked_add(1 + usize::from(length))
                    .filter(|end| *end <= packet.len())
                    .ok_or_else(invalid_dns_response)?;
            }
            0xc0 => {
                let low = *packet.get(offset + 1).ok_or_else(invalid_dns_response)?;
                let pointer = (usize::from(length & 0x3f) << 8) | usize::from(low);
                if pointer >= packet.len() {
                    return Err(invalid_dns_response());
                }
                if !jumped {
                    *position = offset + 2;
                    jumped = true;
                }
                offset = pointer;
            }
            _ => return Err(invalid_dns_response()),
        }
        steps += 1;
        if steps > packet.len() {
            return Err(invalid_dns_response());
        }
    }
}

fn read_u16(packet: &[u8], offset: usize) -> io::Result<u16> {
    let bytes = packet
        .get(offset..offset + 2)
        .ok_or_else(invalid_dns_response)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(packet: &[u8], offset: usize) -> io::Result<u32> {
    let bytes = packet
        .get(offset..offset + 4)
        .ok_or_else(invalid_dns_response)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn invalid_dns_response() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid DNS response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn resolver<F, Fut>(resolve: F) -> LookupResolver
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    {
        Arc::new(move |name| Box::pin(resolve(name)))
    }

    fn soa_resolver<F, Fut>(query: F) -> SoaResolver
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<Option<u32>>> + Send + 'static,
    {
        Arc::new(move |zone| Box::pin(query(zone)))
    }

    fn policy(max_ttl: Duration, nxdomain_ttl: Duration, zone_check_period: Duration) -> DnsPolicy {
        DnsPolicy {
            max_ttl,
            nxdomain_ttl,
            zone_check_period,
        }
    }

    fn one_address(address: [u8; 4]) -> io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::new(IpAddr::from(address), 0)])
    }

    #[tokio::test]
    async fn positive_lookups_are_cached_until_dns_max_ttl() {
        let calls = Arc::new(AtomicUsize::new(0));
        let lookup_calls = Arc::clone(&calls);
        let cache = DnsCache::with_resolvers(
            policy(
                Duration::from_secs(30),
                Duration::from_secs(30),
                Duration::ZERO,
            ),
            resolver(move |_| {
                lookup_calls.fetch_add(1, Ordering::Relaxed);
                async { one_address([192, 0, 2, 1]) }
            }),
            soa_resolver(|_| async { Ok(None) }),
        );

        let first = cache.resolve("db.example.test", 5432).await.unwrap();
        let second = cache.resolve("DB.EXAMPLE.TEST", 5432).await.unwrap();

        assert_eq!(first, vec!["192.0.2.1:5432".parse().unwrap()]);
        assert_eq!(second, first);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn positive_lookups_refresh_after_dns_max_ttl() {
        let calls = Arc::new(AtomicUsize::new(0));
        let lookup_calls = Arc::clone(&calls);
        let cache = DnsCache::with_resolvers(
            policy(
                Duration::from_millis(30),
                Duration::from_secs(30),
                Duration::ZERO,
            ),
            resolver(move |_| {
                let call = lookup_calls.fetch_add(1, Ordering::Relaxed);
                async move { one_address([192, 0, 2, 30 + call as u8]) }
            }),
            soa_resolver(|_| async { Ok(None) }),
        );

        let first = cache.resolve("db.example.test", 5432).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        let next = cache.resolve("db.example.test", 5432).await.unwrap();

        assert_ne!(first, next);
        assert!(calls.load(Ordering::Relaxed) >= 2);
    }

    #[tokio::test]
    async fn unused_positive_cache_expires_without_background_dns_queries() {
        let lookup_calls = Arc::new(AtomicUsize::new(0));
        let lookup_counter = Arc::clone(&lookup_calls);
        let soa_calls = Arc::new(AtomicUsize::new(0));
        let soa_counter = Arc::clone(&soa_calls);
        let positive_ttl = Duration::from_millis(200);
        let cache = DnsCache::with_resolvers(
            policy(positive_ttl, positive_ttl, Duration::from_millis(20)),
            resolver(move |_| {
                lookup_counter.fetch_add(1, Ordering::Relaxed);
                async { one_address([192, 0, 2, 50]) }
            }),
            soa_resolver(move |_| {
                soa_counter.fetch_add(1, Ordering::Relaxed);
                async { Ok(None) }
            }),
        );

        let addresses = cache.resolve("db.example.test", 5432).await.unwrap();
        let lease = cache
            .watch("db.example.test", addresses.first().copied())
            .unwrap();
        let host = Arc::clone(cache.hosts.lock().unwrap().get("db.example.test").unwrap());
        let zone = Arc::clone(host.zone.as_ref().unwrap());
        tokio::time::timeout(Duration::from_secs(1), async {
            while lookup_calls.load(Ordering::Relaxed) < 2 || soa_calls.load(Ordering::Relaxed) < 2
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();

        let last_active_result = cache.resolve("db.example.test", 5432).await.unwrap();
        assert_eq!(last_active_result, addresses);
        drop(lease);

        assert_eq!(
            cache.resolve("db.example.test", 5432).await.unwrap(),
            addresses
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while host.refresh_started.load(Ordering::Acquire)
                || zone.refresh_started.load(Ordering::Acquire)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let lookups_at_drop = lookup_calls.load(Ordering::Relaxed);
        let soa_at_drop = soa_calls.load(Ordering::Relaxed);

        tokio::time::sleep(positive_ttl * 3).await;
        assert_eq!(lookup_calls.load(Ordering::Relaxed), lookups_at_drop);
        assert_eq!(soa_calls.load(Ordering::Relaxed), soa_at_drop);
        assert!(host.cache_expired(
            policy(positive_ttl, positive_ttl, Duration::from_millis(20)),
            Instant::now()
        ));
        drop(host);
        drop(zone);
        cache.host("other.example.test");
        assert!(!cache.hosts.lock().unwrap().contains_key("db.example.test"));

        assert_eq!(
            cache.resolve("db.example.test", 5432).await.unwrap(),
            addresses
        );
        assert_eq!(lookup_calls.load(Ordering::Relaxed), lookups_at_drop + 1);
    }

    #[tokio::test]
    async fn temporary_refresh_failure_keeps_active_addresses_current() {
        let calls = Arc::new(AtomicUsize::new(0));
        let lookup_calls = Arc::clone(&calls);
        let cache = DnsCache::with_resolvers(
            policy(
                Duration::from_millis(20),
                Duration::from_secs(30),
                Duration::ZERO,
            ),
            resolver(move |_| {
                let call = lookup_calls.fetch_add(1, Ordering::Relaxed);
                async move {
                    if call == 0 {
                        one_address([192, 0, 2, 31])
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "temporary DNS timeout",
                        ))
                    }
                }
            }),
            soa_resolver(|_| async { Ok(None) }),
        );

        let addresses = cache.resolve("db.example.test", 5432).await.unwrap();
        let lease = cache
            .watch("db.example.test", addresses.first().copied())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while calls.load(Ordering::Relaxed) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        assert!(!lease.is_stale());
    }

    #[tokio::test]
    async fn lease_created_after_refresh_detects_address_change() {
        let calls = Arc::new(AtomicUsize::new(0));
        let lookup_calls = Arc::clone(&calls);
        let cache = DnsCache::with_resolvers(
            policy(Duration::ZERO, Duration::ZERO, Duration::ZERO),
            resolver(move |_| {
                let call = lookup_calls.fetch_add(1, Ordering::Relaxed);
                async move {
                    one_address(if call == 0 {
                        [192, 0, 2, 41]
                    } else {
                        [192, 0, 2, 42]
                    })
                }
            }),
            soa_resolver(|_| async { Ok(None) }),
        );

        let old_address = cache.resolve("db.example.test", 5432).await.unwrap()[0];
        let old_lease = cache.watch("db.example.test", Some(old_address)).unwrap();
        let current = cache.resolve("db.example.test", 5432).await.unwrap();
        let late_lease = cache.watch("db.example.test", Some(old_address)).unwrap();

        assert_eq!(current, vec!["192.0.2.42:5432".parse().unwrap()]);
        assert!(old_lease.is_stale());
        assert!(late_lease.is_stale());
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn nxdomain_errors_are_cached_for_the_negative_ttl_then_retried() {
        let calls = Arc::new(AtomicUsize::new(0));
        let lookup_calls = Arc::clone(&calls);
        let cache = DnsCache::with_resolvers(
            policy(
                Duration::from_secs(30),
                Duration::from_millis(30),
                Duration::ZERO,
            ),
            resolver(move |_| {
                let call = lookup_calls.fetch_add(1, Ordering::Relaxed);
                async move {
                    if call == 0 {
                        Err(io::Error::new(io::ErrorKind::NotFound, "no such name"))
                    } else {
                        one_address([192, 0, 2, 2])
                    }
                }
            }),
            soa_resolver(|_| async { Ok(None) }),
        );

        assert!(cache.resolve("missing.example.test", 5432).await.is_err());
        assert!(cache.resolve("missing.example.test", 5432).await.is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        tokio::time::sleep(Duration::from_millis(40)).await;
        let addresses = cache.resolve("missing.example.test", 5432).await.unwrap();
        assert_eq!(addresses, vec!["192.0.2.2:5432".parse().unwrap()]);
        assert!(calls.load(Ordering::Relaxed) >= 2);
    }

    #[tokio::test]
    async fn temporary_resolver_errors_are_coalesced_and_expire() {
        let calls = Arc::new(AtomicUsize::new(0));
        let lookup_calls = Arc::clone(&calls);
        let cache = Arc::new(DnsCache::with_resolvers(
            policy(
                Duration::from_secs(30),
                Duration::from_millis(30),
                Duration::ZERO,
            ),
            resolver(move |_| {
                let call = lookup_calls.fetch_add(1, Ordering::Relaxed);
                async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    if call == 0 {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "temporary DNS timeout",
                        ))
                    } else {
                        one_address([192, 0, 2, 43])
                    }
                }
            }),
            soa_resolver(|_| async { Ok(None) }),
        ));

        let mut tasks = Vec::new();
        for _ in 0..16 {
            let cache = Arc::clone(&cache);
            tasks.push(tokio::spawn(async move {
                cache.resolve("db.example.test", 5432).await
            }));
        }
        for task in tasks {
            assert!(task.await.unwrap().is_err());
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(cache.resolve("db.example.test", 5432).await.is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            cache.resolve("db.example.test", 5432).await.unwrap(),
            vec!["192.0.2.43:5432".parse().unwrap()]
        );
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn concurrent_cold_lookups_share_one_resolution_when_caching_is_disabled() {
        let calls = Arc::new(AtomicUsize::new(0));
        let lookup_calls = Arc::clone(&calls);
        let cache = Arc::new(DnsCache::with_resolvers(
            policy(Duration::ZERO, Duration::ZERO, Duration::ZERO),
            resolver(move |_| {
                lookup_calls.fetch_add(1, Ordering::Relaxed);
                async {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    one_address([192, 0, 2, 3])
                }
            }),
            soa_resolver(|_| async { Ok(None) }),
        ));

        let mut tasks = Vec::new();
        for _ in 0..16 {
            let cache = Arc::clone(&cache);
            tasks.push(tokio::spawn(async move {
                cache.resolve("cold.example.test", 5432).await.unwrap()
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap(), vec!["192.0.2.3:5432".parse().unwrap()]);
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        cache.resolve("cold.example.test", 5432).await.unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn zero_negative_ttl_retries_the_next_lookup() {
        let calls = Arc::new(AtomicUsize::new(0));
        let lookup_calls = Arc::clone(&calls);
        let cache = DnsCache::with_resolvers(
            policy(Duration::from_secs(30), Duration::ZERO, Duration::ZERO),
            resolver(move |_| {
                let call = lookup_calls.fetch_add(1, Ordering::Relaxed);
                async move {
                    if call == 0 {
                        Err(io::Error::new(io::ErrorKind::NotFound, "no such name"))
                    } else {
                        one_address([192, 0, 2, 4])
                    }
                }
            }),
            soa_resolver(|_| async { Ok(None) }),
        );

        assert!(cache.resolve("missing.example.test", 5432).await.is_err());
        assert_eq!(
            cache.resolve("missing.example.test", 5432).await.unwrap(),
            vec!["192.0.2.4:5432".parse().unwrap()]
        );
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn expired_unused_hostname_entries_are_reaped_on_new_names() {
        let cache = DnsCache::with_resolvers(
            policy(Duration::ZERO, Duration::ZERO, Duration::ZERO),
            resolver(|_| async { one_address([192, 0, 2, 5]) }),
            soa_resolver(|_| async { Ok(None) }),
        );

        cache.resolve("first.example.test", 5432).await.unwrap();
        tokio::task::yield_now().await;
        cache.resolve("second.example.test", 5432).await.unwrap();

        let hosts = cache.hosts.lock().unwrap();
        assert_eq!(hosts.len(), 1);
        assert!(hosts.contains_key("second.example.test"));
    }

    #[tokio::test]
    async fn reconfiguration_applies_zero_ttl_without_replacing_the_cache() {
        let calls = Arc::new(AtomicUsize::new(0));
        let lookup_calls = Arc::clone(&calls);
        let cache = DnsCache::with_resolvers(
            policy(
                Duration::from_secs(30),
                Duration::from_secs(30),
                Duration::ZERO,
            ),
            resolver(move |_| {
                let call = lookup_calls.fetch_add(1, Ordering::Relaxed);
                async move { one_address([192, 0, 2, 10 + call as u8]) }
            }),
            soa_resolver(|_| async { Ok(None) }),
        );

        let first = cache.resolve("db.example.test", 5432).await.unwrap();
        assert_eq!(cache.resolve("db.example.test", 5432).await.unwrap(), first);
        cache
            .configure_from_options(&HashMap::from([
                ("dns_max_ttl".to_owned(), "0".to_owned()),
                ("dns_nxdomain_ttl".to_owned(), "0".to_owned()),
                ("dns_zone_check_period".to_owned(), "0".to_owned()),
            ]))
            .unwrap();
        let second = cache.resolve("db.example.test", 5432).await.unwrap();
        assert_ne!(first, second);
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        cache
            .configure_from_options(&HashMap::from([
                ("dns_max_ttl".to_owned(), "30".to_owned()),
                ("dns_nxdomain_ttl".to_owned(), "30".to_owned()),
                ("dns_zone_check_period".to_owned(), "0".to_owned()),
            ]))
            .unwrap();
        cache.resolve("db.example.test", 5432).await.unwrap();
        cache.resolve("db.example.test", 5432).await.unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn soa_serial_change_re_resolves_hosts_in_the_zone() {
        let lookup_calls = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
        let lookup_counter = Arc::clone(&lookup_calls);
        let serial_calls = Arc::new(AtomicUsize::new(0));
        let serial_counter = Arc::clone(&serial_calls);
        let cache = DnsCache::with_resolvers(
            policy(
                Duration::from_secs(30),
                Duration::from_secs(30),
                Duration::from_millis(20),
            ),
            resolver(move |name| {
                let call = {
                    let mut calls = lookup_counter.lock().unwrap();
                    let call = calls.entry(name.clone()).or_default();
                    let previous = *call;
                    *call += 1;
                    previous
                };
                async move {
                    let address = match (name.as_str(), call) {
                        ("db.example.test", 0) => [192, 0, 2, 20],
                        ("db.example.test", _) => [192, 0, 2, 22],
                        ("other.example.test", 0) => [192, 0, 2, 21],
                        _ => [192, 0, 2, 23],
                    };
                    one_address(address)
                }
            }),
            soa_resolver(move |_| {
                let call = serial_counter.fetch_add(1, Ordering::Relaxed);
                async move { Ok(Some(if call == 0 { 41 } else { 42 })) }
            }),
        );

        let old_addresses = cache.resolve("db.example.test", 5432).await.unwrap();
        let other_addresses = cache.resolve("other.example.test", 5432).await.unwrap();
        let old = cache
            .watch("db.example.test", old_addresses.first().copied())
            .unwrap();
        let other = cache
            .watch("other.example.test", other_addresses.first().copied())
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while !old.is_stale() || !other.is_stale() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let lookups = lookup_calls.lock().unwrap();
        assert!(lookups["db.example.test"] >= 2);
        assert!(lookups["other.example.test"] >= 2);
        assert!(serial_calls.load(Ordering::Relaxed) >= 2);
        assert_eq!(cache.zones.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn system_resolution_uses_local_hosts_and_nss() {
        let cache = DnsCache::default();
        let addresses = cache.resolve("localhost", 5432).await.unwrap();

        assert!(!addresses.is_empty());
        assert!(addresses.iter().all(|address| address.ip().is_loopback()));
    }

    #[test]
    fn soa_parser_reads_the_serial_after_compressed_owner_name() {
        let query_id = 0x1234u16;
        let mut response = Vec::new();
        response.extend_from_slice(&query_id.to_be_bytes());
        response.extend_from_slice(&0x8180u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
        response.extend_from_slice(&[4, b't', b'e', b's', b't', 0]);
        response.extend_from_slice(&6u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&6u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        let mut data = Vec::new();
        data.extend_from_slice(&[2, b'n', b's', 0xc0, 0x0c]);
        data.extend_from_slice(&[5, b'a', b'd', b'm', b'i', b'n', 0xc0, 0x0c]);
        data.extend_from_slice(&1234u32.to_be_bytes());
        data.extend_from_slice(&3600u32.to_be_bytes());
        data.extend_from_slice(&600u32.to_be_bytes());
        data.extend_from_slice(&86400u32.to_be_bytes());
        data.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&(data.len() as u16).to_be_bytes());
        response.extend_from_slice(&data);

        assert_eq!(parse_soa_serial(&response).unwrap(), Some(1234));
    }

    #[test]
    fn numeric_addresses_and_unix_sockets_do_not_get_dns_leases() {
        let cache = DnsCache::default();
        let peer = Some("127.0.0.1:5432".parse().unwrap());
        assert!(cache.watch("127.0.0.1", peer).is_none());
        assert!(cache.watch("/var/run/postgresql", None).is_none());
    }

    #[test]
    fn soa_serial_comparison_handles_wrapping_and_old_replies() {
        assert!(serial_is_newer(0, u32::MAX));
        assert!(serial_is_newer(10, 9));
        assert!(!serial_is_newer(9, 10));
        assert!(!serial_is_newer(10, 10));
    }
}
