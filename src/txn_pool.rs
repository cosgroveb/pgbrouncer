#[cfg(test)]
use std::collections::HashMap;
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::{sleep_until, timeout};

use crate::protocol::{frame, frame_body, frame_kind};
use crate::txn_capacity::{CancelCapacity, CapacityAdmission, PoolCapacity, PoolSlot};
use crate::txn_config::{Level, LoadBalanceHosts, Route, bool_option, duration_option, log};
use crate::txn_dns::{DnsCache, DnsLease};
use crate::txn_params::{Tracking, Vars, Welcome};
use crate::txn_prepared::BackendStatements;
use crate::txn_startup::{self, BackendEndpoint, BackendKeyData, BackendSocket, Login};
use crate::txn_state::{Control, ServerInfo, ServerSlot, ServerState};

#[cfg(test)]
const DEFAULT_QUERY_WAIT: Duration = Duration::from_secs(120);
const DEFAULT_SERVER_CHECK_DELAY: Duration = Duration::from_secs(30);
const DEFAULT_SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const DEFAULT_SERVER_LIFETIME: Duration = Duration::from_secs(3600);
const DEFAULT_SERVER_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_LIVENESS_INTERVAL: Duration = Duration::from_secs(1);
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// One PostgreSQL connection owned by a pool. It holds one pool slot for as
/// long as it exists, whether idle or attached.
pub struct Backend {
    pub socket: BackendSocket,
    /// The endpoint that accepted this backend connection.
    pub endpoint: BackendEndpoint,
    /// The backend's PostgreSQL cancel key.
    pub backend_key: BackendKeyData,
    /// Parameter values PostgreSQL currently reports for this connection.
    pub vars: Vars,
    /// Named prepared statements that exist on this connection.
    pub statements: BackendStatements,
    pub server: ServerSlot,
    /// Held only for its drop, which frees the slot.
    _slot: PoolSlot,
    created: Instant,
    last_used: Instant,
    generation: u64,
    used: bool,
    dns_lease: Option<DnsLease>,
}

impl Backend {
    /// Reports whether an idle connection can still be used. Idle backends are
    /// not read by the session loop, so a zero-length read finds EOF, errors,
    /// or unexpected bytes without waiting.
    fn is_alive(&mut self) -> bool {
        matches!(self.socket.reader.poll_has_data(), Ok(false))
    }

    /// Runs the check query on an idle backend. Any response other than an
    /// idle ReadyForQuery, including an error, makes the backend unusable.
    async fn check(&mut self, query: &[u8]) -> io::Result<()> {
        let mut body = Vec::with_capacity(query.len() + 1);
        body.extend_from_slice(query);
        body.push(0);
        let request = frame(b'Q', &body)?;

        timeout(CHECK_TIMEOUT, async {
            self.socket.writer.write_all(&request).await?;
            loop {
                let message = self.socket.reader.read_frame().await?.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "backend closed")
                })?;
                match frame_kind(&message) {
                    b'C' | b'D' | b'I' | b'N' | b'T' => {}
                    b'Z' if frame_body(&message) == b"I"
                        && self.socket.reader.buffer_is_empty() =>
                    {
                        return Ok(());
                    }
                    _ => return Err(protocol_error("backend check query did not finish idle")),
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out checking backend"))?
    }

    /// Resets session state before this connection becomes available to a new
    /// client. Any error leaves the backend unusable.
    async fn reset(&mut self, query: &[u8], tracking: &Tracking) -> io::Result<()> {
        let mut body = Vec::with_capacity(query.len() + 1);
        body.extend_from_slice(query);
        body.push(0);
        let request = frame(b'Q', &body)?;

        timeout(CHECK_TIMEOUT, async {
            self.socket.writer.write_all(&request).await?;
            loop {
                let message = self.socket.reader.read_frame().await?.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "backend closed during reset")
                })?;
                match frame_kind(&message) {
                    b'C' | b'D' | b'I' | b'N' | b'T' => {}
                    b'S' => {
                        tracking.observe_status(&mut self.vars, None, &message);
                    }
                    b'Z' if frame_body(&message) == b"I"
                        && self.socket.reader.buffer_is_empty() =>
                    {
                        return Ok(());
                    }
                    _ => return Err(protocol_error("backend reset query did not finish idle")),
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out resetting backend"))?
    }
}

struct PoolState {
    idle: VecDeque<Backend>,
    welcome: Option<Arc<Welcome>>,
    generation: u64,
    close_needed: Arc<AtomicBool>,
    host_cursor: usize,
    paused: bool,
    retired: bool,
    failed_login: Option<CachedLoginFailure>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct TimerPolicy {
    check_delay: Duration,
    idle_timeout: Duration,
    lifetime: Duration,
    connect_timeout: Duration,
}

impl TimerPolicy {
    fn from_route(route: &Route) -> io::Result<Self> {
        let options = &route.options;
        Ok(Self {
            check_delay: duration_option(
                options,
                "server_check_delay",
                DEFAULT_SERVER_CHECK_DELAY,
            )?,
            idle_timeout: duration_option(
                options,
                "server_idle_timeout",
                DEFAULT_SERVER_IDLE_TIMEOUT,
            )?,
            lifetime: duration_option(options, "server_lifetime", DEFAULT_SERVER_LIFETIME)?,
            connect_timeout: duration_option(
                options,
                "server_connect_timeout",
                DEFAULT_SERVER_CONNECT_TIMEOUT,
            )?,
        })
    }
}

struct CachedLoginFailure {
    error: io::Error,
    last_attempt: Instant,
}

impl CachedLoginFailure {
    fn new(error: &io::Error, last_attempt: Instant) -> Self {
        let error = txn_startup::clone_login_error(error)
            .unwrap_or_else(|| io::Error::new(error.kind(), error.to_string()));
        Self {
            error,
            last_attempt,
        }
    }

    fn clone_error(&self) -> io::Error {
        txn_startup::clone_login_error(&self.error)
            .unwrap_or_else(|| io::Error::new(self.error.kind(), self.error.to_string()))
    }

    fn retry_remaining(&self, now: Instant, retry_delay: Duration) -> Option<Duration> {
        let remaining =
            retry_delay.saturating_sub(now.saturating_duration_since(self.last_attempt));
        (!remaining.is_zero()).then_some(remaining)
    }
}

/// Backends for one route. The welcome is shared by every login on the route
/// because PostgreSQL startup depends only on the route's user and database.
pub struct Pool {
    route: Mutex<Route>,
    control: Control,
    tracking: Tracking,
    #[cfg(test)]
    query_wait: Duration,
    reset_query: Option<Vec<u8>>,
    reset_query_always: bool,
    check_query: Option<Vec<u8>>,
    timers: Mutex<TimerPolicy>,
    server_login_retry: Mutex<Duration>,
    dns: Arc<DnsCache>,
    capacity: PoolCapacity,
    cancel_capacity: Arc<CancelCapacity>,
    login_serial: AsyncMutex<()>,
    idle_returned: Arc<Notify>,
    maintenance_started: AtomicBool,
    min_pool_opening: AtomicBool,
    min_pool_login: Mutex<Option<Arc<Login>>>,
    state: Mutex<PoolState>,
}

impl Pool {
    #[cfg(test)]
    pub fn new(route: Route, control: Control) -> io::Result<Self> {
        Self::new_with_dns(route, control, Arc::new(DnsCache::default()))
    }

    pub(crate) fn new_with_dns(
        route: Route,
        control: Control,
        dns: Arc<DnsCache>,
    ) -> io::Result<Self> {
        if route.hosts.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "database route has no backend hosts",
            ));
        }
        let options = &route.options;
        dns.configure_from_options(options)?;
        let timers = TimerPolicy::from_route(&route)?;
        let tracking = Tracking::from_options(options)?;
        let reset_query = options
            .get("server_reset_query")
            .map(String::as_str)
            .unwrap_or("DISCARD ALL");
        let check_query = match options.get("server_check_query").map(String::as_str) {
            None | Some("<empty>") => Some(Vec::new()),
            Some("") => None,
            Some(query) => Some(query.as_bytes().to_vec()),
        };
        let capacity = control.backend_capacity().register_pool(
            &route.name,
            &route.user,
            route.pool_size,
            route.limits.reserve_pool_size,
        );
        capacity.set_aggregate_limits(
            route.limits.max_db_connections,
            route.limits.max_user_connections,
        );
        let cancel_capacity = capacity.cancel_capacity();
        Ok(Self {
            #[cfg(test)]
            query_wait: duration_option(options, "query_wait_timeout", DEFAULT_QUERY_WAIT)?,
            reset_query: (!reset_query.is_empty()).then(|| reset_query.as_bytes().to_vec()),
            reset_query_always: bool_option(options, "server_reset_query_always", false)?,
            check_query,
            timers: Mutex::new(timers),
            server_login_retry: Mutex::new(route.server_login_retry),
            tracking,
            control,
            dns,
            capacity,
            cancel_capacity,
            login_serial: AsyncMutex::new(()),
            route: Mutex::new(route),
            idle_returned: Arc::new(Notify::new()),
            maintenance_started: AtomicBool::new(false),
            min_pool_opening: AtomicBool::new(false),
            min_pool_login: Mutex::new(None),
            state: Mutex::new(PoolState {
                idle: VecDeque::new(),
                welcome: None,
                generation: 0,
                close_needed: Arc::new(AtomicBool::new(false)),
                host_cursor: 0,
                paused: false,
                retired: false,
                failed_login: None,
            }),
        })
    }

    pub fn tracking(&self) -> &Tracking {
        &self.tracking
    }

    pub fn welcome(&self) -> Option<Arc<Welcome>> {
        self.state().welcome.clone()
    }

    pub fn is_retired(&self) -> bool {
        self.state().retired
    }

    pub fn is_paused(&self) -> bool {
        self.state().paused
    }

    pub fn route_matches(&self, route: &Route) -> bool {
        self.route
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .same_pool_configuration(route)
    }

    /// Applies settings that can change without retiring backend connections.
    pub fn reconfigure(&self, route: &Route) {
        let capacity_policy_changed = {
            let mut current = self.route.lock().unwrap_or_else(PoisonError::into_inner);
            if current.pool_size == route.pool_size
                && current.limits == route.limits
                && current.server_login_retry == route.server_login_retry
                && current.options == route.options
            {
                return;
            }
            let changed = current.limits.max_db_connections != route.limits.max_db_connections
                || current.limits.max_user_connections != route.limits.max_user_connections
                || current.limits.reserve_pool_timeout != route.limits.reserve_pool_timeout;
            *current = route.clone();
            changed
        };
        self.capacity.set_aggregate_limits(
            route.limits.max_db_connections,
            route.limits.max_user_connections,
        );
        self.dns
            .configure_from_options(&route.options)
            .expect("reloaded DNS settings were validated");
        let next_timers =
            TimerPolicy::from_route(route).expect("reloaded timer settings were validated");
        let timers_changed = {
            let mut timers = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
            if *timers == next_timers {
                false
            } else {
                *timers = next_timers;
                true
            }
        };
        *self
            .server_login_retry
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = route.server_login_retry;
        self.resize_capacity(route.pool_size, route.limits.reserve_pool_size);
        if capacity_policy_changed {
            self.capacity.notify_changed();
        }
        if timers_changed {
            self.idle_returned.notify_waiters();
        }
    }

    /// Changes the connection limit without replacing the pool. This keeps
    /// clients that wait during RECONNECT attached to the current pool.
    #[cfg(test)]
    pub fn resize(&self, pool_size: usize) {
        let reserve_pool_size = self.route().limits.reserve_pool_size;
        self.resize_capacity(pool_size, reserve_pool_size);
    }

    fn resize_capacity(&self, pool_size: usize, reserve_pool_size: usize) {
        if !self.capacity.resize(pool_size, reserve_pool_size) {
            return;
        }
        while self.capacity.over_limit() {
            let excess = self.state().idle.pop_front();
            let Some(excess) = excess else {
                break;
            };
            drop(excess);
        }
        self.idle_returned.notify_waiters();
    }

    fn timer_policy(&self) -> TimerPolicy {
        *self.timers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Marks every existing backend obsolete and rejects new work on this pool.
    /// Active transactions keep their socket until release; their generation
    /// then prevents the socket from returning to the idle list.
    pub fn retire(&self) {
        {
            let mut state = self.state();
            if state.retired {
                return;
            }
            state.retired = true;
            state.paused = true;
            state.close_needed.store(true, Ordering::Release);
            state.close_needed = Arc::new(AtomicBool::new(false));
            state.generation = state.generation.wrapping_add(1);
            state.idle.clear();
            state.welcome = None;
            state.failed_login = None;
        }
        self.clear_route_password();
        self.capacity.close();
        self.idle_returned.notify_waiters();
    }

    /// Closes current idle backends and closes active backends after their
    /// transactions finish, while keeping the pool open for new connections.
    pub fn reconnect(&self) {
        self.invalidate();
    }

    /// Closes current servers and blocks new server logins until resume.
    pub fn pause(&self) {
        {
            let mut state = self.state();
            if state.retired || state.paused {
                return;
            }
            state.paused = true;
        }
        self.invalidate();
    }

    /// Allows server logins after PAUSE.
    pub fn resume(&self) {
        let mut state = self.state();
        if state.retired {
            return;
        }
        state.paused = false;
        drop(state);
        self.idle_returned.notify_waiters();
    }

    /// Closes current servers and blocks new logins until RESUME.
    pub fn kill(&self) {
        let mut state = self.state();
        if state.retired {
            return;
        }
        state.paused = true;
        drop(state);
        self.invalidate();
    }

    fn invalidate(&self) {
        {
            let mut state = self.state();
            if state.retired {
                return;
            }
            state.close_needed.store(true, Ordering::Release);
            state.close_needed = Arc::new(AtomicBool::new(false));
            state.generation = state.generation.wrapping_add(1);
            state.idle.clear();
            state.welcome = None;
            state.failed_login = None;
        }
        self.idle_returned.notify_waiters();
    }

    /// Returns a backend that the caller may attach to a client. Waits up to
    /// `query_wait_timeout` for an idle connection or a free slot.
    #[cfg(test)]
    pub async fn checkout(self: Arc<Self>, login: Arc<Login>) -> io::Result<Backend> {
        let wait_timeout = self.query_wait;
        self.checkout_with_timeout(login, wait_timeout).await
    }

    /// Checks out a backend with the timeout resolved for the frontend login.
    /// A zero timeout disables the wait limit.
    pub async fn checkout_with_timeout(
        self: Arc<Self>,
        login: Arc<Login>,
        wait_timeout: Duration,
    ) -> io::Result<Backend> {
        self.ensure_maintenance();
        let result = if wait_timeout.is_zero() {
            self.acquire(&login).await
        } else {
            timeout(wait_timeout, self.acquire(&login))
                .await
                .map_err(|_| query_wait_error())?
        };
        let mut backend = match result {
            Ok(backend) => backend,
            Err(error) => {
                if txn_startup::is_password_authentication_failure(&error) {
                    log(
                        Level::Log,
                        format!("{}: closing because: {}", self.route().name, error),
                    );
                }
                return Err(error);
            }
        };
        backend.used = true;
        backend.server.set_state(ServerState::Active);
        Ok(backend)
    }

    /// Returns a backend that PostgreSQL reported idle at a transaction
    /// boundary. In transaction mode the reset query runs only when
    /// `server_reset_query_always` enables it.
    pub async fn release(&self, mut backend: Backend) {
        if self.reset_query_always
            && let Some(query) = &self.reset_query
        {
            if let Err(error) = backend.reset(query, &self.tracking).await {
                log(
                    Level::Log,
                    format!("{}: server reset query failed: {error}", self.route().name),
                );
                return;
            }
            if reset_query_clears_prepared_statements(query) {
                backend.statements = BackendStatements::new();
            }
        }
        self.return_clean_backend(backend);
    }

    /// Returns a transaction backend without delaying the client pump for a
    /// configured reset query. The spawned task owns the backend until reset
    /// finishes, so no other client can use its pool slot during the reset.
    pub fn release_after_transaction(self: &Arc<Self>, backend: Backend) {
        if self.reset_query_always && self.reset_query.is_some() {
            let pool = Arc::clone(self);
            tokio::spawn(async move { pool.release(backend).await });
        } else {
            self.return_clean_backend(backend);
        }
    }

    fn return_clean_backend(&self, mut backend: Backend) {
        let timers = self.timer_policy();
        let mut state = self.state();
        if state.retired
            || state.paused
            || backend.generation != state.generation
            || self.lifetime_expired(&backend, &timers)
            || backend.dns_lease.as_ref().is_some_and(DnsLease::is_stale)
            || self.capacity.over_limit()
        {
            return;
        }
        backend.last_used = Instant::now();
        backend.server.set_state(ServerState::Idle);
        state.idle.push_back(backend);
        drop(state);
        self.capacity.notify_changed();
        self.idle_returned.notify_waiters();
    }

    /// Opens a connection when the route has no welcome yet. The backend
    /// joins the idle list, and its welcome becomes the route's welcome.
    pub async fn login_fresh(self: Arc<Self>, login: Arc<Login>) -> io::Result<Arc<Welcome>> {
        self.ensure_maintenance();
        let login_future = async {
            let mut retrying_failed_host = self.failed_login().is_none();
            loop {
                self.wait_until_available().await?;
                let login_lock = self.login_serial.lock().await;
                if let Some(welcome) = self.welcome() {
                    drop(login_lock);
                    return Ok(welcome);
                }
                if let Some((error, remaining)) = self.failed_login() {
                    drop(login_lock);
                    if !self.has_usable_established()
                        && txn_startup::is_retryable_backend_login_failure(&error)
                    {
                        retrying_failed_host = true;
                        if !remaining.is_zero() {
                            self.wait_for_retry_or_backend(remaining).await;
                        }
                        continue;
                    }
                    if retrying_failed_host && !self.has_usable_established() {
                        return Err(error);
                    }
                    return Err(cached_login_error(error));
                }
                let slot = self.reserve_slot().await?;
                let backend = match self.open(slot, &login).await {
                    Ok(backend) => backend,
                    Err(error) => {
                        let retry = !self.has_usable_established()
                            && txn_startup::is_retryable_backend_login_failure(&error);
                        let remaining = self
                            .failed_login()
                            .map(|(_, remaining)| remaining)
                            .unwrap_or_default();
                        drop(login_lock);
                        if self.is_paused() {
                            self.wait_until_available().await?;
                            continue;
                        }
                        if retry {
                            retrying_failed_host = true;
                            if !remaining.is_zero() {
                                self.wait_for_retry_or_backend(remaining).await;
                            }
                            continue;
                        }
                        return Err(error);
                    }
                };
                let welcome = Arc::new(Welcome::from_frames(
                    &self.tracking,
                    &backend.socket.welcome,
                ));
                match self.store_initial_backend(backend, welcome) {
                    Ok(welcome) => {
                        drop(login_lock);
                        self.idle_returned.notify_waiters();
                        return Ok(welcome);
                    }
                    Err(()) => {
                        let retired = self.is_retired();
                        let paused = self.is_paused();
                        drop(login_lock);
                        if retired {
                            return Err(closed_error());
                        }
                        if paused {
                            self.wait_until_available().await?;
                        }
                    }
                }
            }
        };
        match login_future.await {
            Ok(welcome) => Ok(welcome),
            Err(error) => {
                if txn_startup::is_password_authentication_failure(&error) {
                    log(
                        Level::Log,
                        format!("{}: closing because: {}", self.route().name, error),
                    );
                }
                Err(error)
            }
        }
    }

    async fn acquire(&self, login: &Login) -> io::Result<Backend> {
        let mut retrying_failed_login = self.failed_login().is_none();
        let waiter_started = Instant::now();
        loop {
            let returned = self.idle_returned.notified();
            tokio::pin!(returned);
            returned.as_mut().enable();
            self.wait_until_available().await?;
            if let Some(mut backend) = self.pop_idle() {
                if self.pool_accepts_checkout()
                    && self.capacity.can_checkout()
                    && self.reusable(&mut backend).await
                    && self.pool_accepts_checkout()
                    && self.capacity.can_checkout()
                {
                    return Ok(backend);
                }
                drop(backend);
                continue;
            }

            if let Some((error, remaining)) = self.failed_login() {
                if !self.has_usable_established() && !self.capacity.has_connecting() {
                    if retrying_failed_login
                        && txn_startup::is_retryable_backend_login_failure(&error)
                    {
                        if !remaining.is_zero() {
                            self.wait_for_retry_or_backend(remaining).await;
                        }
                        continue;
                    }
                    if retrying_failed_login {
                        return Err(error);
                    }
                    return Err(cached_login_error(error));
                }
                self.wait_for_retry_or_backend(remaining).await;
                continue;
            }

            let login_lock = self.login_serial.lock().await;
            if self.is_retired() {
                return Err(closed_error());
            }
            if self.is_paused() {
                drop(login_lock);
                self.wait_until_available().await?;
                continue;
            }
            if let Some(mut backend) = self.pop_idle() {
                drop(login_lock);
                if self.pool_accepts_checkout()
                    && self.capacity.can_checkout()
                    && self.reusable(&mut backend).await
                    && self.pool_accepts_checkout()
                    && self.capacity.can_checkout()
                {
                    return Ok(backend);
                }
                drop(backend);
                continue;
            }
            if let Some((error, remaining)) = self.failed_login() {
                if !self.has_usable_established() && !self.capacity.has_connecting() {
                    if retrying_failed_login
                        && txn_startup::is_retryable_backend_login_failure(&error)
                    {
                        drop(login_lock);
                        if !remaining.is_zero() {
                            self.wait_for_retry_or_backend(remaining).await;
                        }
                        continue;
                    }
                    if retrying_failed_login {
                        return Err(error);
                    }
                    return Err(cached_login_error(error));
                }
                drop(login_lock);
                self.wait_for_retry_or_backend(remaining).await;
                continue;
            }
            let slot = tokio::select! {
                slot = self.wait_for_slot(waiter_started, true, true, true) => match slot? {
                    Some(slot) => slot,
                    None => {
                        drop(login_lock);
                        continue;
                    }
                },
                _ = &mut returned => {
                    drop(login_lock);
                    continue;
                },
            };
            if self.is_retired() {
                drop(slot);
                return Err(closed_error());
            }
            if self.is_paused() {
                drop(slot);
                drop(login_lock);
                self.wait_until_available().await?;
                continue;
            }
            let backend = match self.open(slot, login).await {
                Ok(backend) => backend,
                Err(error) => {
                    drop(login_lock);
                    if self.is_retired() {
                        return Err(error);
                    }
                    if self.is_paused() {
                        self.wait_until_available().await?;
                        continue;
                    }
                    if !self.has_usable_established()
                        && txn_startup::is_retryable_backend_login_failure(&error)
                    {
                        retrying_failed_login = true;
                        if let Some((_, remaining)) = self.failed_login()
                            && !remaining.is_zero()
                        {
                            self.wait_for_retry_or_backend(remaining).await;
                        }
                        continue;
                    }
                    return Err(error);
                }
            };
            if self.backend_obsolete(&backend)
                || !self.pool_accepts_checkout()
                || !self.capacity.can_checkout()
            {
                drop(backend);
                drop(login_lock);
                continue;
            }
            self.cache_welcome_from_backend(&backend);
            drop(login_lock);
            return Ok(backend);
        }
    }

    async fn wait_for_retry_or_backend(&self, remaining: Duration) {
        let idle_returned = self.idle_returned.notified();
        tokio::pin!(idle_returned);
        idle_returned.as_mut().enable();
        let capacity_version = self.capacity.version();
        let capacity_changed = self.capacity.changed_since(capacity_version);
        tokio::pin!(capacity_changed);
        if !self.state().idle.is_empty() {
            return;
        }
        tokio::select! {
            _ = &mut idle_returned => {},
            _ = &mut capacity_changed => {},
            _ = tokio::time::sleep(remaining.min(Duration::from_secs(3600))) => {},
        }
    }

    async fn wait_until_available(&self) -> io::Result<()> {
        loop {
            let notified = self.idle_returned.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let paused = {
                let state = self.state();
                if state.retired {
                    return Err(closed_error());
                }
                state.paused
            };
            if !paused {
                return Ok(());
            }
            notified.await;
        }
    }

    fn pool_accepts_checkout(&self) -> bool {
        let state = self.state();
        !state.retired && !state.paused
    }

    fn store_initial_backend(
        &self,
        backend: Backend,
        welcome: Arc<Welcome>,
    ) -> Result<Arc<Welcome>, ()> {
        let mut state = self.state();
        if state.retired
            || state.paused
            || backend.generation != state.generation
            || !self.capacity.can_checkout()
        {
            return Err(());
        }
        backend.server.set_state(ServerState::Idle);
        state.idle.push_back(backend);
        let welcome = state.welcome.get_or_insert(welcome).clone();
        drop(state);
        self.capacity.notify_changed();
        Ok(welcome)
    }

    fn cache_welcome_from_backend(&self, backend: &Backend) {
        let mut state = self.state();
        if state.retired || state.paused || backend.generation != state.generation {
            return;
        }
        if state.welcome.is_none() {
            state.welcome = Some(Arc::new(Welcome::from_frames(
                &self.tracking,
                &backend.socket.welcome,
            )));
            drop(state);
            self.capacity.notify_changed();
        }
    }

    fn ensure_maintenance(self: &Arc<Self>) {
        if self
            .maintenance_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let pool = Arc::downgrade(self);
            tokio::spawn(async move { maintain_idle(pool).await });
        }
    }

    fn next_idle_deadline(&self) -> Option<Instant> {
        let timers = self.timer_policy();
        let state = self.state();
        let dns_period = self.dns.refresh_period();
        let dns_deadline = Instant::now().checked_add(dns_period);
        let idle_timeout_cutoff = self.idle_timeout_cutoff(&state.idle, None);
        let liveness_deadline = if state.idle.is_empty() {
            None
        } else {
            Instant::now().checked_add(IDLE_LIVENESS_INTERVAL)
        };
        state
            .idle
            .iter()
            .flat_map(|backend| {
                let lifetime_deadline = if timers.lifetime.is_zero() {
                    backend.used.then_some(backend.created)
                } else {
                    backend.created.checked_add(timers.lifetime)
                };
                let idle_deadline = if timers.idle_timeout.is_zero()
                    || idle_timeout_cutoff.is_some_and(|cutoff| backend.last_used >= cutoff)
                {
                    None
                } else {
                    backend.last_used.checked_add(timers.idle_timeout)
                };
                let dns_deadline = backend.dns_lease.as_ref().and(dns_deadline);
                [
                    lifetime_deadline,
                    idle_deadline,
                    dns_deadline,
                    liveness_deadline,
                ]
                .into_iter()
                .flatten()
            })
            .min()
    }

    fn prune_idle(&self) {
        let timers = self.timer_policy();
        let mut state = self.state();
        let generation = state.generation;
        let retired = state.retired;
        let paused = state.paused;
        let idle_timeout_cutoff = self.idle_timeout_cutoff(&state.idle, None);
        state.idle.retain_mut(|backend| {
            backend.generation == generation
                && !self.lifetime_expired(backend, &timers)
                && (!self.expired(backend.last_used, timers.idle_timeout)
                    || idle_timeout_cutoff.is_some_and(|cutoff| backend.last_used >= cutoff))
                && !backend.dns_lease.as_ref().is_some_and(DnsLease::is_stale)
                && !self.capacity.over_limit()
                && !retired
                && !paused
                && backend.is_alive()
        });
    }

    fn advance_host_after_failure(
        &self,
        generation: u64,
        host_index: usize,
        host_count: usize,
        strategy: LoadBalanceHosts,
    ) {
        if strategy != LoadBalanceHosts::Disable || host_count < 2 {
            return;
        }
        let mut state = self.state();
        if state.generation == generation {
            state.host_cursor = (host_index + 1) % host_count;
        }
    }

    /// Decides whether an idle backend may serve a new client. The check
    /// query runs when the backend has been idle for `server_check_delay`.
    async fn reusable(&self, backend: &mut Backend) -> bool {
        let timers = self.timer_policy();
        let usable = {
            let state = self.state();
            let idle_timeout_cutoff = self.idle_timeout_cutoff(&state.idle, Some(backend));
            !state.retired
                && !state.paused
                && backend.generation == state.generation
                && !self.lifetime_expired(backend, &timers)
                && (!self.expired(backend.last_used, timers.idle_timeout)
                    || idle_timeout_cutoff.is_some_and(|cutoff| backend.last_used >= cutoff))
                && !backend.dns_lease.as_ref().is_some_and(DnsLease::is_stale)
        };
        if !usable {
            return false;
        }
        backend.server.set_state(ServerState::Active);
        if !backend.is_alive() {
            return false;
        }
        let Some(query) = &self.check_query else {
            return true;
        };
        if !timers.check_delay.is_zero() && backend.last_used.elapsed() < timers.check_delay {
            return true;
        }
        backend.check(query).await.is_ok()
    }

    fn pop_idle(&self) -> Option<Backend> {
        self.state().idle.pop_back()
    }

    fn try_acquire_slot(&self, reserve_pool_allowed: bool) -> io::Result<Option<PoolSlot>> {
        let route = self.route();
        self.capacity.try_acquire(
            reserve_pool_allowed,
            route.limits.max_db_connections,
            route.limits.max_user_connections,
        )
    }

    fn try_acquire_slot_with_admission(
        &self,
        reserve_pool_allowed: bool,
        admission: &CapacityAdmission<'_>,
    ) -> io::Result<Option<PoolSlot>> {
        let route = self.route();
        self.capacity.try_acquire_locked(
            admission,
            reserve_pool_allowed,
            route.limits.max_db_connections,
            route.limits.max_user_connections,
        )
    }

    async fn wait_for_slot(
        &self,
        waiter_started: Instant,
        reserve_pool_allowed: bool,
        evict_if_needed: bool,
        prefer_idle: bool,
    ) -> io::Result<Option<PoolSlot>> {
        loop {
            self.wait_until_available().await?;
            if prefer_idle && !self.state().idle.is_empty() {
                return Ok(None);
            }
            let route = self.route();
            let reserve_timeout = route.limits.reserve_pool_timeout;
            let welcome_ready = self.welcome().is_some();
            let reserve_enabled = welcome_ready
                && reserve_pool_allowed
                && route.pool_size != 0
                && route.limits.reserve_pool_size != 0
                && !reserve_timeout.is_zero()
                && waiter_started.elapsed() >= reserve_timeout;
            let capacity_version = self.capacity.version();
            let slot = {
                let admission = self.capacity.admission();
                loop {
                    if let Some(slot) =
                        self.try_acquire_slot_with_admission(reserve_enabled, &admission)?
                    {
                        break Some(slot);
                    }

                    if !evict_if_needed {
                        break None;
                    }

                    let pressure = self.capacity.pressure(
                        reserve_enabled,
                        route.limits.max_db_connections,
                        route.limits.max_user_connections,
                    );
                    if pressure.local_pool_full {
                        if !prefer_idle
                            && let Some(oldest) =
                                self.oldest_idle_for(Some(&route.name), Some(&route.user))
                            && self.evict_oldest_idle_at(oldest).is_some()
                        {
                            continue;
                        }
                        break None;
                    }

                    if pressure.database_full
                        && let Some(age) = if prefer_idle {
                            self.control.evict_oldest_idle_for_database_excluding(
                                &route.name,
                                self.capacity.id(),
                            )
                        } else {
                            self.control.evict_oldest_idle_for_database(&route.name)
                        }
                    {
                        log(
                            Level::Log,
                            format!(
                                "{}: closing because: evicted for max_db_connections (age {:.3}s)",
                                route.name,
                                age.as_secs_f64()
                            ),
                        );
                        continue;
                    }

                    if pressure.user_full
                        && let Some(age) = if prefer_idle {
                            self.control.evict_oldest_idle_for_user_excluding(
                                &route.user,
                                self.capacity.id(),
                            )
                        } else {
                            self.control.evict_oldest_idle_for_user(&route.user)
                        }
                    {
                        log(
                            Level::Log,
                            format!(
                                "{}: closing because: evicted for max_user_connections (age {:.3}s)",
                                route.name,
                                age.as_secs_f64()
                            ),
                        );
                        continue;
                    }

                    break None;
                }
            };
            if let Some(slot) = slot {
                if slot.is_reserve_pool() {
                    log(
                        Level::Log,
                        format!("{}: taking connection from reserve_pool", route.name),
                    );
                }
                return Ok(Some(slot));
            }

            let changed = self.capacity.changed_since(capacity_version);
            tokio::pin!(changed);
            let reserve_deadline = (welcome_ready
                && reserve_pool_allowed
                && route.pool_size != 0
                && route.limits.reserve_pool_size != 0
                && !reserve_timeout.is_zero())
            .then(|| waiter_started.checked_add(reserve_timeout))
            .flatten()
            .filter(|deadline| *deadline > Instant::now());
            if !reserve_enabled && let Some(deadline) = reserve_deadline {
                tokio::select! {
                    _ = &mut changed => {},
                    _ = sleep_until(tokio::time::Instant::from_std(deadline)) => {},
                }
            } else {
                changed.await;
            }
        }
    }

    /// Takes a slot for a fresh login. When every slot is held, the oldest idle
    /// backend is closed to free one, because a fresh login needs its own
    /// startup from PostgreSQL.
    async fn reserve_slot(&self) -> io::Result<PoolSlot> {
        let waiter_started = Instant::now();
        loop {
            let returned = self.idle_returned.notified();
            tokio::pin!(returned);
            returned.as_mut().enable();
            tokio::select! {
                slot = self.wait_for_slot(waiter_started, false, true, false) => {
                    return slot?.ok_or_else(closed_error);
                }
                _ = &mut returned => self.wait_until_available().await?,
            }
        }
    }

    async fn open(&self, mut slot: PoolSlot, login: &Login) -> io::Result<Backend> {
        let route = self.route();
        let attempt_started = Instant::now();
        let (generation, host_index, server) = {
            let mut state = self.state();
            if state.retired || state.paused {
                return Err(closed_error());
            }
            let host_count = route.hosts.len();
            if host_count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "database route has no backend hosts",
                ));
            }
            let host_index = state.host_cursor % host_count;
            if route.load_balance_hosts == LoadBalanceHosts::RoundRobin {
                state.host_cursor = (host_index + 1) % host_count;
            }
            if let Some(failure) = state.failed_login.as_mut() {
                failure.last_attempt = attempt_started;
            }
            let host = &route.hosts[host_index];
            let server = self.control.register_server(ServerInfo {
                user: route.user.clone(),
                database: route.name.clone(),
                close_needed: Arc::clone(&state.close_needed),
                remote_addr: host.host.clone(),
                remote_port: host.port,
                local_addr: String::new(),
                local_port: 0,
            });
            slot.mark_connecting();
            (state.generation, host_index, server)
        };
        let host = route.hosts[host_index].clone();
        let mut connected = false;
        let result = {
            let mut connect = Box::pin(async {
                let addresses = if host.host.starts_with('/') {
                    Ok(Vec::new())
                } else {
                    self.dns.resolve(&host.host, host.port).await
                };
                txn_startup::connect_with_addresses(
                    &route,
                    login,
                    host_index,
                    addresses,
                    &mut connected,
                )
                .await
            });
            let result = loop {
                let timer_changed = self.idle_returned.notified();
                tokio::pin!(timer_changed);
                timer_changed.as_mut().enable();
                let connect_timeout = self.timer_policy().connect_timeout;
                let deadline = (!connect_timeout.is_zero())
                    .then(|| attempt_started.checked_add(connect_timeout))
                    .flatten();
                match deadline {
                    Some(deadline) => {
                        tokio::select! {
                            result = &mut connect => break Some(result),
                            _ = &mut timer_changed => continue,
                            _ = sleep_until(tokio::time::Instant::from_std(deadline)) => break None,
                        }
                    }
                    None => {
                        tokio::select! {
                            result = &mut connect => break Some(result),
                            _ = &mut timer_changed => continue,
                        }
                    }
                }
            };
            drop(connect);
            result
        };
        let result = result.unwrap_or_else(|| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                if connected {
                    "connect timeout"
                } else {
                    "connect failed: timed out connecting to PostgreSQL"
                },
            ))
        });
        let socket = match result {
            Ok(socket) => socket,
            Err(error) => {
                self.advance_host_after_failure(
                    generation,
                    host_index,
                    route.hosts.len(),
                    route.load_balance_hosts,
                );
                self.cache_failed_login(generation, &error, attempt_started);
                if txn_startup::has_backend_error_response(&error) {
                    log(Level::Warning, format!("server login failed: {error}"));
                }
                if txn_startup::is_password_authentication_failure(&error) {
                    log(
                        Level::Log,
                        format!("{}: closing because: {error}", route.name),
                    );
                } else if error.to_string().contains("server DNS lookup failed") {
                    log(
                        Level::Log,
                        format!("{}: closing because: server DNS lookup failed", route.name),
                    );
                } else if txn_startup::is_retryable_backend_login_failure(&error) {
                    let reason = error.to_string();
                    let reason = if reason.contains("connect failed") || reason == "connect timeout"
                    {
                        reason
                    } else {
                        format!("connect failed: {reason}")
                    };
                    log(
                        Level::Log,
                        format!("{}: closing because: {reason}", route.name),
                    );
                }
                return Err(error);
            }
        };
        self.clear_failed_login(generation);
        slot.mark_established();
        let endpoint = socket.endpoint.clone();
        let (remote_addr, remote_port, peer) = match &endpoint {
            BackendEndpoint::Tcp { address, .. } => {
                (address.ip().to_string(), address.port(), Some(*address))
            }
            BackendEndpoint::Unix { path } => (path.display().to_string(), host.port, None),
        };
        let remote = match &endpoint {
            BackendEndpoint::Tcp { address, .. } => address.to_string(),
            BackendEndpoint::Unix { path } => path.display().to_string(),
        };
        let (local_addr, local_port) = socket
            .local_addr
            .map(|address| (address.ip().to_string(), address.port()))
            .unwrap_or_default();
        server.set_endpoint(remote_addr, remote_port);
        server.set_local_endpoint(local_addr, local_port);
        server.set_remote_pid(socket.backend_key.process_id);
        if bool_option(&route.options, "log_connections", true)? {
            let message = match socket.local_addr {
                Some(address) => {
                    format!("{remote} new connection to server (from {address})")
                }
                None => format!("{remote} new connection to server"),
            };
            log(Level::Log, message);
        }
        let dns_lease = self.dns.watch(&host.host, peer);
        if let Some(lease) = &dns_lease {
            server.set_dns_staleness(lease.staleness());
        }
        let vars = Welcome::from_frames(&self.tracking, &socket.welcome)
            .vars()
            .clone();
        let now = Instant::now();
        Ok(Backend {
            backend_key: socket.backend_key,
            endpoint,
            socket,
            vars,
            statements: BackendStatements::new(),
            server,
            _slot: slot,
            created: now,
            last_used: now,
            generation,
            used: false,
            dns_lease,
        })
    }

    /// A zero limit disables the check, as upstream does.
    fn expired(&self, since: Instant, limit: Duration) -> bool {
        !limit.is_zero() && since.elapsed() >= limit
    }

    fn lifetime_expired(&self, backend: &Backend, timers: &TimerPolicy) -> bool {
        if timers.lifetime.is_zero() {
            backend.used
        } else {
            self.expired(backend.created, timers.lifetime)
        }
    }

    fn state(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn route(&self) -> Route {
        self.route
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn route_snapshot(&self) -> Route {
        self.route()
    }

    pub(crate) fn cancel_capacity(&self) -> Arc<CancelCapacity> {
        Arc::clone(&self.cancel_capacity)
    }

    pub(crate) fn capacity_id(&self) -> u64 {
        self.capacity.id()
    }

    pub(crate) fn keeps_min_pool_size(&self) -> bool {
        let route = self.route();
        route.limits.forced_user && route.limits.min_pool_size != 0
    }

    /// Starts a nonblocking warm-up task when the pool must maintain its minimum.
    pub(crate) fn maintain_min_pool_size(self: &Arc<Self>, login: Arc<Login>) {
        let route = self.route();
        let target = self.min_pool_target(&route);
        if target == 0 || (!route.limits.forced_user && !self.has_min_pool_clients(&route)) {
            return;
        }
        let login = if route.limits.forced_user {
            Arc::new(Login::for_route(&route))
        } else {
            *self
                .min_pool_login
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&login));
            login
        };
        self.schedule_min_pool_warmup(login);
    }

    /// Schedules another warm-up with the authenticated login retained by a
    /// non-forced pool. The saved login keeps SCRAM pass-through keys.
    pub(crate) fn maintain_min_pool_size_from_saved_login(self: &Arc<Self>) {
        let route = self.route();
        if route.limits.forced_user
            || self.min_pool_target(&route) == 0
            || !self.has_min_pool_clients(&route)
        {
            return;
        }
        let login = self
            .min_pool_login
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(login) = login {
            self.schedule_min_pool_warmup(login);
        }
    }

    fn schedule_min_pool_warmup(self: &Arc<Self>, login: Arc<Login>) {
        if self
            .min_pool_opening
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        self.ensure_maintenance();
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(error) = pool.warm_min_pool_size(&login).await
                && !pool.is_paused()
                && !pool.is_retired()
            {
                log(
                    Level::Warning,
                    format!(
                        "{}: min_pool_size connection failed: {error}",
                        pool.route().name
                    ),
                );
            }
            pool.min_pool_opening.store(false, Ordering::Release);
        });
    }

    async fn warm_min_pool_size(&self, login: &Login) -> io::Result<()> {
        self.wait_until_available().await?;
        let _login_lock = self.login_serial.lock().await;
        self.wait_until_available().await?;
        if let Some((_, remaining)) = self.failed_login()
            && !remaining.is_zero()
        {
            return Ok(());
        }

        if self.welcome().is_none() {
            let Some(slot) = self.try_acquire_slot(false)? else {
                return Ok(());
            };
            let backend = self.open(slot, login).await?;
            let welcome = Arc::new(Welcome::from_frames(
                &self.tracking,
                &backend.socket.welcome,
            ));
            if self.store_initial_backend(backend, welcome).is_err() {
                return Ok(());
            }
        }

        loop {
            let route = self.route();
            let target = self.min_pool_target(&route);
            if target == 0
                || (!route.limits.forced_user && !self.has_min_pool_clients(&route))
                || self.is_retired()
                || self.is_paused()
                || self.capacity.allocated() >= target
            {
                break;
            }
            let Some(slot) = self.try_acquire_slot(false)? else {
                break;
            };
            let backend = self.open(slot, login).await?;
            if self.backend_obsolete(&backend) {
                drop(backend);
                break;
            }
            self.return_clean_backend(backend);
        }
        Ok(())
    }

    fn min_pool_target(&self, route: &Route) -> usize {
        if route.pool_size == 0 {
            0
        } else {
            route.limits.min_pool_size.min(route.pool_size)
        }
    }

    fn has_min_pool_clients(&self, route: &Route) -> bool {
        self.control.has_clients_for_pool(&route.name, &route.user)
    }

    fn idle_timeout_cutoff(
        &self,
        idle: &VecDeque<Backend>,
        additional: Option<&Backend>,
    ) -> Option<Instant> {
        let minimum = self.route().limits.min_pool_size;
        if minimum == 0 {
            return None;
        }
        let idle_count = idle.len() + usize::from(additional.is_some());
        let preserve = minimum
            .saturating_sub(self.capacity.allocated().saturating_sub(idle_count))
            .min(idle_count);
        if preserve == 0 {
            return None;
        }
        let mut last_used = idle
            .iter()
            .map(|backend| backend.last_used)
            .collect::<Vec<_>>();
        last_used.extend(additional.map(|backend| backend.last_used));
        last_used.sort_unstable();
        last_used
            .get(last_used.len().saturating_sub(preserve))
            .copied()
    }

    pub(crate) fn oldest_idle_for(
        &self,
        database: Option<&str>,
        user: Option<&str>,
    ) -> Option<Instant> {
        let route = self.route();
        if database.is_some_and(|name| route.name != name)
            || user.is_some_and(|name| route.user != name)
        {
            return None;
        }
        self.state()
            .idle
            .iter()
            .map(|backend| backend.last_used)
            .min()
    }

    pub(crate) fn evict_oldest_idle_at(&self, oldest: Instant) -> Option<Duration> {
        let backend = {
            let mut state = self.state();
            let (index, _) = state
                .idle
                .iter()
                .enumerate()
                .min_by_key(|(_, backend)| backend.last_used)?;
            if state.idle[index].last_used != oldest {
                return None;
            }
            state.idle.remove(index)?
        };
        let age = backend.created.elapsed();
        drop(backend);
        self.idle_returned.notify_waiters();
        Some(age)
    }

    fn clear_route_password(&self) {
        self.route
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .password = None;
    }

    fn failed_login(&self) -> Option<(io::Error, Duration)> {
        let retry_delay = *self
            .server_login_retry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.state().failed_login.as_ref().and_then(|failure| {
            failure
                .retry_remaining(Instant::now(), retry_delay)
                .map(|remaining| (failure.clone_error(), remaining))
        })
    }

    fn has_usable_established(&self) -> bool {
        let state = self.state();
        state.welcome.is_some() && self.capacity.has_established()
    }

    fn cache_failed_login(&self, generation: u64, error: &io::Error, attempt_started: Instant) {
        let mut state = self.state();
        if state.generation == generation {
            let preserve_previous = txn_startup::is_target_session_attrs_failure(error)
                && state.failed_login.as_ref().is_some_and(|failure| {
                    !txn_startup::is_target_session_attrs_failure(&failure.error)
                });
            if !preserve_previous {
                state.failed_login = Some(CachedLoginFailure::new(error, attempt_started));
            }
        }
    }

    fn clear_failed_login(&self, generation: u64) {
        let mut state = self.state();
        if state.generation == generation {
            state.failed_login = None;
        }
    }

    fn backend_obsolete(&self, backend: &Backend) -> bool {
        let state = self.state();
        state.retired || state.paused || backend.generation != state.generation
    }
}

async fn maintain_idle(pool: Weak<Pool>) {
    loop {
        let Some(current) = pool.upgrade() else {
            return;
        };
        if current.is_retired() {
            return;
        }
        let returned = Arc::clone(&current.idle_returned);
        let notified = returned.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let deadline = current.next_idle_deadline();
        drop(current);

        if let Some(deadline) = deadline {
            tokio::select! {
                _ = &mut notified => {},
                _ = sleep_until(tokio::time::Instant::from_std(deadline)) => {},
            }
        } else {
            notified.await;
        }

        let Some(current) = pool.upgrade() else {
            return;
        };
        if current.is_retired() {
            return;
        }
        current.prune_idle();
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.idle_returned.notify_waiters();
    }
}

pub fn query_wait_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "query_wait_timeout")
}

fn cached_login_error(error: io::Error) -> io::Error {
    io::Error::other(format!(
        "server login has been failing, cached error: {error} (server_login_retry)"
    ))
}

fn reset_query_clears_prepared_statements(query: &[u8]) -> bool {
    std::str::from_utf8(query).is_ok_and(|query| {
        query.split(';').any(|statement| {
            let statement = statement.trim();
            statement.eq_ignore_ascii_case("DISCARD ALL")
                || statement.eq_ignore_ascii_case("DEALLOCATE ALL")
        })
    })
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "backend pool is closed")
}

fn protocol_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::BoxStream;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn route(pool_size: usize) -> Route {
        Route {
            limits: Default::default(),
            name: "app".to_owned(),
            host: "127.0.0.1".to_owned(),
            database: "appdb".to_owned(),
            user: "appuser".to_owned(),
            password: None,
            port: 5432,
            hosts: vec![crate::txn_config::BackendHost {
                host: "127.0.0.1".to_owned(),
                port: 5432,
            }],
            load_balance_hosts: LoadBalanceHosts::RoundRobin,
            target_session_attrs: crate::txn_config::TargetSessionAttrs::Any,
            server_tls: crate::txn_tls::ServerTlsConfig::load(&HashMap::new()).unwrap(),
            pool_size,
            server_login_retry: Duration::from_secs(15),
            options: HashMap::new(),
        }
    }

    fn limited_route(user: &str, pool_size: usize, max_db_connections: usize) -> Route {
        let mut route = route(pool_size);
        route.name = "p2".to_owned();
        route.user = user.to_owned();
        route.limits.max_db_connections = max_db_connections;
        route
    }

    fn backend(pool: &Pool) -> Backend {
        let (stream, _peer) = tokio::io::duplex(64);
        backend_with_stream(pool, Box::new(stream))
    }

    fn backend_with_peer(pool: &Pool) -> (Backend, tokio::io::DuplexStream) {
        let (stream, peer) = tokio::io::duplex(64);
        (backend_with_stream(pool, Box::new(stream)), peer)
    }

    fn backend_with_stream(pool: &Pool, stream: BoxStream) -> Backend {
        let (reader, writer) = tokio::io::split(stream);
        let route = pool.route();
        let mut slot = pool.try_acquire_slot(false).unwrap().unwrap();
        slot.mark_established();
        Backend {
            socket: BackendSocket {
                reader: crate::protocol::FrameReader::new(reader),
                writer,
                welcome: Vec::new(),
                endpoint: BackendEndpoint::Tcp {
                    address: "127.0.0.1:5432".parse().unwrap(),
                    tls_server_name: "127.0.0.1".to_owned(),
                },
                backend_key: BackendKeyData {
                    process_id: 1,
                    secret_key: 1,
                },
                local_addr: Some("127.0.0.1:40000".parse().unwrap()),
            },
            endpoint: BackendEndpoint::Tcp {
                address: "127.0.0.1:5432".parse().unwrap(),
                tls_server_name: "127.0.0.1".to_owned(),
            },
            backend_key: BackendKeyData {
                process_id: 1,
                secret_key: 1,
            },
            vars: Vars::default(),
            statements: BackendStatements::new(),
            server: pool.control.register_server(ServerInfo {
                user: route.user,
                database: route.name,
                close_needed: Arc::new(AtomicBool::new(false)),
                remote_addr: route.host,
                remote_port: route.port,
                local_addr: String::new(),
                local_port: 0,
            }),
            _slot: slot,
            created: Instant::now(),
            last_used: Instant::now(),
            generation: pool.state().generation,
            used: false,
            dns_lease: None,
        }
    }

    async fn client_login() -> Arc<Login> {
        use tokio::io::AsyncWriteExt as _;

        let (mut client, server) = tokio::io::duplex(4096);
        let mut server: BoxStream = Box::new(server);
        let parameters = b"user\0appuser\0database\0appdb\0\0";
        let mut packet = Vec::with_capacity(parameters.len() + 8);
        packet.extend_from_slice(&((parameters.len() + 8) as u32).to_be_bytes());
        packet.extend_from_slice(&196_608_u32.to_be_bytes());
        packet.extend_from_slice(parameters);
        let driver = async { client.write_all(&packet).await.unwrap() };
        let (login, ()) = tokio::join!(txn_startup::read_login(&mut server), driver);
        Arc::new(login.unwrap())
    }

    #[tokio::test]
    async fn initial_pool_size_bounds_backend_leases() {
        let pool = Pool::new(route(2), Control::new()).unwrap();
        let first = backend(&pool);
        let second = backend(&pool);
        assert!(pool.try_acquire_slot(false).unwrap().is_none());

        pool.release(first).await;
        assert!(pool.try_acquire_slot(false).unwrap().is_none());
        drop(pool.pop_idle());
        assert!(pool.try_acquire_slot(false).unwrap().is_some());

        drop(second);
    }

    #[tokio::test]
    async fn full_local_pool_does_not_evict_for_an_aggregate_limit() {
        let control = Control::new();
        let source_pools = (0..4)
            .map(|index| {
                let pool = Arc::new(
                    Pool::new(
                        limited_route(&format!("source_{index}"), 2, 4),
                        control.clone(),
                    )
                    .unwrap(),
                );
                control.register_pool(Arc::downgrade(&pool));
                pool.return_clean_backend(backend(&pool));
                pool
            })
            .collect::<Vec<_>>();
        let target = Arc::new(Pool::new(limited_route("target", 1, 4), control.clone()).unwrap());
        control.register_pool(Arc::downgrade(&target));

        let _replacement = target
            .wait_for_slot(Instant::now(), false, true, true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(control.backend_connections_for_database("p2"), 4);

        assert!(
            timeout(
                Duration::from_millis(20),
                target.wait_for_slot(Instant::now(), false, true, true),
            )
            .await
            .is_err()
        );
        assert_eq!(control.backend_connections_for_database("p2"), 4);
        drop(source_pools);
    }

    #[tokio::test]
    async fn acquire_waits_for_pool_login_before_aggregate_eviction() {
        let control = Control::new();
        let source_pools = (0..4)
            .map(|index| {
                let pool = Arc::new(
                    Pool::new(
                        limited_route(&format!("source_{index}"), 2, 4),
                        control.clone(),
                    )
                    .unwrap(),
                );
                control.register_pool(Arc::downgrade(&pool));
                pool.return_clean_backend(backend(&pool));
                pool
            })
            .collect::<Vec<_>>();
        let target = Arc::new(Pool::new(limited_route("target", 2, 4), control.clone()).unwrap());
        control.register_pool(Arc::downgrade(&target));
        let login = client_login().await;
        let login_lock = target.login_serial.lock().await;
        let acquiring = {
            let target = Arc::clone(&target);
            tokio::spawn(async move { target.acquire(&login).await })
        };

        tokio::time::sleep(Duration::from_millis(20)).await;
        let idle_count = source_pools
            .iter()
            .map(|pool| pool.state().idle.len())
            .sum::<usize>();
        acquiring.abort();
        let _ = acquiring.await;
        drop(login_lock);

        assert_eq!(idle_count, 4);
        assert_eq!(control.backend_connections_for_database("p2"), 4);
    }

    #[tokio::test]
    async fn reserve_pool_waits_for_welcome_and_reserve_timeout() {
        let mut route = route(1);
        route.limits.reserve_pool_size = 1;
        route.limits.reserve_pool_timeout = Duration::from_millis(10);
        let pool = Pool::new(route, Control::new()).unwrap();
        let _base_slot = pool.try_acquire_slot(false).unwrap().unwrap();
        let waiter_started = Instant::now();

        assert!(
            timeout(
                Duration::from_millis(30),
                pool.wait_for_slot(waiter_started, true, false, false),
            )
            .await
            .is_err()
        );
        assert_eq!(pool.capacity.allocated(), 1);

        let welcome = Welcome::from_frames(pool.tracking(), &[frame(b'Z', b"I").unwrap()]);
        pool.state().welcome = Some(Arc::new(welcome));
        let reserve = pool
            .wait_for_slot(waiter_started, true, false, false)
            .await
            .unwrap()
            .unwrap();
        assert!(reserve.is_reserve_pool());
    }

    #[tokio::test]
    async fn increasing_aggregate_limit_wakes_cancel_waiter() {
        let mut route = route(0);
        route.limits.max_db_connections = 1;
        let pool = Arc::new(Pool::new(route, Control::new()).unwrap());
        let normal_slot = pool.try_acquire_slot(false).unwrap().unwrap();
        let capacity = pool.cancel_capacity();
        let waiter = tokio::spawn(async move {
            capacity
                .acquire_until(Some(Instant::now() + Duration::from_secs(1)))
                .await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!waiter.is_finished());

        let mut route = pool.route();
        route.limits.max_db_connections = 2;
        pool.reconfigure(&route);

        let permit = timeout(Duration::from_millis(200), waiter)
            .await
            .expect("limit reload should wake the cancel waiter")
            .unwrap()
            .unwrap();
        drop(permit);
        drop(normal_slot);
    }

    #[tokio::test]
    async fn idle_maintenance_removes_closed_backends() {
        let pool = Pool::new(route(1), Control::new()).unwrap();
        pool.release(backend(&pool)).await;
        assert_eq!(pool.state().idle.len(), 1);

        pool.prune_idle();

        assert!(pool.state().idle.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_release_wakes_checkout_when_maintenance_is_waiting() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut route = route(1);
        route.host = address.ip().to_string();
        route.port = address.port();
        route.hosts = vec![crate::txn_config::BackendHost {
            host: address.ip().to_string(),
            port: address.port(),
        }];
        route
            .options
            .insert("server_tls_sslmode".to_owned(), "disable".to_owned());
        route.server_tls = crate::txn_tls::ServerTlsConfig::load(&route.options).unwrap();
        let pool = Arc::new(Pool::new(route, Control::new()).unwrap());
        let (backend, _peer) = backend_with_peer(&pool);
        pool.ensure_maintenance();
        tokio::time::sleep(Duration::from_millis(10)).await;

        let login = client_login().await;
        let checkout_pool = Arc::clone(&pool);
        let checkout = tokio::spawn(async move { checkout_pool.checkout(login).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        pool.release(backend).await;

        let backend = tokio::select! {
            result = timeout(Duration::from_secs(1), checkout) => result
                .expect("checkout must wake when the server becomes idle")
                .unwrap()
                .unwrap(),
            accepted = listener.accept() => {
                panic!("ordinary checkout opened a new backend instead of reusing the idle one: {accepted:?}");
            }
        };
        assert_eq!(backend.backend_key.process_id, 1);
        drop(backend);
    }

    #[tokio::test]
    async fn shrinking_retires_excess_idle_backends() {
        let pool = Pool::new(route(5), Control::new()).unwrap();
        for _ in 0..5 {
            pool.release(backend(&pool)).await;
        }
        assert_eq!(pool.state().idle.len(), 5);

        pool.resize(2);
        assert_eq!(pool.state().idle.len(), 2);
        assert!(!pool.capacity.over_limit());
    }

    #[test]
    fn pool_growth_waits_for_leases_that_exceed_the_new_limit() {
        let pool = Pool::new(route(5), Control::new()).unwrap();
        let mut active = (0..5).map(|_| backend(&pool)).collect::<Vec<_>>();

        pool.resize(2);
        pool.resize(4);
        assert!(pool.try_acquire_slot(false).unwrap().is_none());

        drop(active.pop());
        assert!(pool.try_acquire_slot(false).unwrap().is_none());

        drop(active.pop());
        assert!(pool.try_acquire_slot(false).unwrap().is_some());
    }

    #[tokio::test]
    async fn releases_retire_backends_until_the_current_capacity_is_met() {
        let pool = Pool::new(route(5), Control::new()).unwrap();
        let active = (0..5).map(|_| backend(&pool)).collect::<Vec<_>>();
        pool.resize(2);

        for backend in active {
            pool.release(backend).await;
        }

        assert_eq!(pool.state().idle.len(), 2);
        assert!(!pool.capacity.over_limit());
    }

    #[test]
    fn cached_login_failure_expires_from_attempt_start() {
        let now = Instant::now();
        let started = now - Duration::from_millis(750);
        let error = io::Error::new(io::ErrorKind::PermissionDenied, "login failed");
        let failure = CachedLoginFailure::new(&error, started);

        assert_eq!(
            failure.retry_remaining(now, Duration::from_secs(1)),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            failure.retry_remaining(started + Duration::from_secs(1), Duration::from_secs(1)),
            None
        );
    }

    #[test]
    fn duration_options_preserve_fractional_seconds() {
        let options = HashMap::from([("server_check_delay".to_owned(), "0.125".to_owned())]);

        assert_eq!(
            duration_option(&options, "server_check_delay", Duration::ZERO).unwrap(),
            Duration::from_millis(125)
        );
    }

    #[test]
    fn boolean_options_use_config_boolean_values() {
        for value in ["1", "yes", "true", "on"] {
            let options = HashMap::from([("server_reset_query_always".to_owned(), value.into())]);
            assert!(bool_option(&options, "server_reset_query_always", false).unwrap());
        }
        for value in ["0", "no", "false", "off"] {
            let options = HashMap::from([("server_reset_query_always".to_owned(), value.into())]);
            assert!(!bool_option(&options, "server_reset_query_always", true).unwrap());
        }
    }

    #[test]
    fn only_resets_that_deallocate_all_clear_the_backend_statement_map() {
        assert!(reset_query_clears_prepared_statements(b"DISCARD ALL"));
        assert!(reset_query_clears_prepared_statements(
            b"RESET ALL; DEALLOCATE ALL"
        ));
        assert!(!reset_query_clears_prepared_statements(b"DISCARD TEMP"));
        assert!(!reset_query_clears_prepared_statements(b"RESET ALL"));
    }

    #[tokio::test]
    async fn reconnect_does_not_treat_old_backends_as_usable_after_login_failure() {
        let pool = Arc::new(Pool::new(route(2), Control::new()).unwrap());
        let old_backend = backend(&pool);
        let welcome = Welcome::from_frames(pool.tracking(), &[frame(b'Z', b"I").unwrap()]);
        pool.state().welcome = Some(Arc::new(welcome));

        pool.reconnect();

        let error = io::Error::new(
            io::ErrorKind::PermissionDenied,
            "password authentication failed",
        );
        let generation = pool.state().generation;
        pool.cache_failed_login(generation, &error, Instant::now());

        let result = tokio::time::timeout(
            Duration::from_millis(100),
            Arc::clone(&pool).checkout(client_login().await),
        )
        .await;
        let result = match result {
            Ok(result) => result,
            Err(_) => panic!("cached login failure waited for the retry cooldown"),
        };
        let error = match result {
            Ok(_) => panic!("checkout unexpectedly succeeded"),
            Err(error) => error,
        };

        assert_eq!(
            error.to_string(),
            "server login has been failing, cached error: password authentication failed (server_login_retry)"
        );
        assert!(pool.welcome().is_none());
        drop(old_backend);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn expired_login_failure_allows_one_concurrent_retry() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tokio::sync::{Barrier, oneshot};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut route = route(5);
        route.host = address.ip().to_string();
        route.port = address.port();
        route.hosts = vec![crate::txn_config::BackendHost {
            host: address.ip().to_string(),
            port: address.port(),
        }];
        route
            .options
            .insert("server_tls_sslmode".to_owned(), "disable".to_owned());
        route.server_tls = crate::txn_tls::ServerTlsConfig::load(&route.options).unwrap();
        route.server_login_retry = Duration::from_secs(30);
        let pool = Arc::new(Pool::new(route, Control::new()).unwrap());
        let attempts = Arc::new(AtomicUsize::new(0));
        let server_attempts = Arc::clone(&attempts);
        let (ready_tx, ready_rx) = oneshot::channel();
        let (reply_tx, reply_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut ready_tx = Some(ready_tx);
            let mut reply_rx = Some(reply_rx);
            for attempt in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                server_attempts.fetch_add(1, Ordering::Relaxed);
                let mut length = [0; 4];
                stream.read_exact(&mut length).await.unwrap();
                let length = u32::from_be_bytes(length) as usize;
                let mut packet = vec![0; length - 4];
                stream.read_exact(&mut packet).await.unwrap();
                if attempt == 1 {
                    ready_tx.take().unwrap().send(()).unwrap();
                    reply_rx.take().unwrap().await.unwrap();
                }
                stream
                    .write_all(&crate::protocol::error_response(
                        "28P01",
                        "password authentication failed",
                    ))
                    .await
                    .unwrap();
            }

            loop {
                let Ok(Ok((mut extra, _))) =
                    timeout(Duration::from_millis(100), listener.accept()).await
                else {
                    break;
                };
                server_attempts.fetch_add(1, Ordering::Relaxed);
                extra
                    .write_all(&crate::protocol::error_response(
                        "28P01",
                        "password authentication failed",
                    ))
                    .await
                    .unwrap();
            }
        });

        let login = client_login().await;
        let first_error = match Arc::clone(&pool).checkout(Arc::clone(&login)).await {
            Ok(_) => panic!("initial checkout unexpectedly succeeded"),
            Err(error) => error,
        };
        assert!(
            txn_startup::is_password_authentication_failure(&first_error),
            "unexpected startup error: {first_error:?}"
        );
        pool.state().failed_login.as_mut().unwrap().last_attempt =
            Instant::now() - Duration::from_secs(60);

        let barrier = Arc::new(Barrier::new(5));
        let clients = (0..4)
            .map(|_| {
                let pool = Arc::clone(&pool);
                let login = Arc::clone(&login);
                let barrier = Arc::clone(&barrier);
                tokio::spawn(async move {
                    barrier.wait().await;
                    pool.checkout(login).await
                })
            })
            .collect::<Vec<_>>();
        barrier.wait().await;
        ready_rx.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        reply_tx.send(()).unwrap();

        for client in clients {
            let result = client.await.unwrap();
            let error = match result {
                Ok(_) => panic!("checkout unexpectedly succeeded"),
                Err(error) => error,
            };
            if !txn_startup::is_password_authentication_failure(&error) {
                assert_eq!(
                    error.to_string(),
                    "server login has been failing, cached error: password authentication failed (server_login_retry)"
                );
            }
        }
        server.await.unwrap();
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn reconfigure_updates_login_retry_without_retiring_pool() {
        let pool = Pool::new(route(2), Control::new()).unwrap();
        let mut route = route(3);
        route.server_login_retry = Duration::ZERO;

        pool.reconfigure(&route);

        assert!(!pool.is_retired());
        assert_eq!(
            *pool
                .server_login_retry
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            Duration::ZERO
        );
        let mut slots = (0..3)
            .map(|_| pool.try_acquire_slot(false).unwrap().unwrap())
            .collect::<Vec<_>>();
        assert!(pool.try_acquire_slot(false).unwrap().is_none());
        slots.clear();
    }
}
