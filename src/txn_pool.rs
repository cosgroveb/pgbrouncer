use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::{sleep_until, timeout};

use crate::protocol::{frame, frame_body, frame_kind};
use crate::txn_config::{Level, LoadBalanceHosts, Route, log};
use crate::txn_dns::{DnsCache, DnsLease};
use crate::txn_params::{Tracking, Vars, Welcome};
use crate::txn_prepared::BackendStatements;
use crate::txn_startup::{self, BackendEndpoint, BackendKeyData, BackendSocket, Login};
use crate::txn_state::{Control, ServerInfo, ServerSlot, ServerState};

const DEFAULT_QUERY_WAIT: Duration = Duration::from_secs(120);
const DEFAULT_SERVER_CHECK_DELAY: Duration = Duration::from_secs(30);
const DEFAULT_SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const DEFAULT_SERVER_LIFETIME: Duration = Duration::from_secs(3600);
const DEFAULT_SERVER_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_DNS_MAX_TTL: Duration = Duration::from_secs(15);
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

struct CapacityState {
    limit: usize,
    allocated: usize,
    established: usize,
    connecting: usize,
    closed: bool,
}

/// Counts every backend connection, including connections that are opening or
/// held by active transactions. A smaller limit blocks new leases until old
/// connections drain.
struct PoolCapacity {
    state: Mutex<CapacityState>,
    changed: Notify,
}

struct PoolSlot {
    capacity: Arc<PoolCapacity>,
    established: bool,
    connecting: bool,
}

impl PoolCapacity {
    fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new(CapacityState {
                limit,
                allocated: 0,
                established: 0,
                connecting: 0,
                closed: false,
            }),
            changed: Notify::new(),
        }
    }

    fn try_acquire(self: &Arc<Self>) -> io::Result<Option<PoolSlot>> {
        let mut state = self.state();
        if state.closed {
            return Err(closed_error());
        }
        if state.allocated >= state.limit {
            return Ok(None);
        }
        state.allocated += 1;
        Ok(Some(PoolSlot {
            capacity: Arc::clone(self),
            established: false,
            connecting: false,
        }))
    }

    async fn acquire(self: &Arc<Self>) -> io::Result<PoolSlot> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(slot) = self.try_acquire()? {
                return Ok(slot);
            }
            changed.await;
        }
    }

    fn resize(&self, limit: usize) {
        self.state().limit = limit;
        self.changed.notify_waiters();
    }

    fn close(&self) {
        self.state().closed = true;
        self.changed.notify_waiters();
    }

    fn over_limit(&self) -> bool {
        let state = self.state();
        state.allocated > state.limit
    }

    fn can_checkout(&self) -> bool {
        let state = self.state();
        !state.closed && state.allocated <= state.limit
    }

    fn has_established(&self) -> bool {
        self.state().established > 0
    }

    fn has_connecting(&self) -> bool {
        self.state().connecting > 0
    }

    fn state(&self) -> MutexGuard<'_, CapacityState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for PoolSlot {
    fn drop(&mut self) {
        let mut state = self.capacity.state();
        state.allocated -= 1;
        if self.established {
            state.established -= 1;
        }
        if self.connecting {
            state.connecting -= 1;
        }
        drop(state);
        self.capacity.changed.notify_waiters();
    }
}

impl PoolSlot {
    fn mark_connecting(&mut self) {
        if self.established || self.connecting {
            return;
        }
        self.capacity.state().connecting += 1;
        self.connecting = true;
    }

    fn mark_established(&mut self) {
        if self.established {
            return;
        }
        let mut state = self.capacity.state();
        if self.connecting {
            state.connecting -= 1;
            self.connecting = false;
        }
        state.established += 1;
        self.established = true;
    }
}

/// Backends for one route. The welcome is shared by every login on the route
/// because PostgreSQL startup depends only on the route's user and database.
pub struct Pool {
    route: Mutex<Route>,
    control: Control,
    tracking: Tracking,
    query_wait: Duration,
    reset_query: Option<Vec<u8>>,
    reset_query_always: bool,
    check_query: Option<Vec<u8>>,
    check_delay: Duration,
    server_idle_timeout: Duration,
    server_lifetime: Duration,
    server_connect_timeout: Duration,
    dns_max_ttl: Duration,
    server_login_retry: Mutex<Duration>,
    dns: DnsCache,
    capacity: Arc<PoolCapacity>,
    login_serial: AsyncMutex<()>,
    idle_returned: Arc<Notify>,
    maintenance_started: AtomicBool,
    state: Mutex<PoolState>,
}

impl Pool {
    pub fn new(route: Route, control: Control) -> io::Result<Self> {
        if route.hosts.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "database route has no backend hosts",
            ));
        }
        let options = &route.options;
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
        Ok(Self {
            query_wait: duration_option(options, "query_wait_timeout", DEFAULT_QUERY_WAIT)?,
            reset_query: (!reset_query.is_empty()).then(|| reset_query.as_bytes().to_vec()),
            reset_query_always: bool_option(options, "server_reset_query_always", false)?,
            check_query,
            check_delay: duration_option(
                options,
                "server_check_delay",
                DEFAULT_SERVER_CHECK_DELAY,
            )?,
            server_idle_timeout: duration_option(
                options,
                "server_idle_timeout",
                DEFAULT_SERVER_IDLE_TIMEOUT,
            )?,
            server_lifetime: duration_option(options, "server_lifetime", DEFAULT_SERVER_LIFETIME)?,
            server_connect_timeout: duration_option(
                options,
                "server_connect_timeout",
                DEFAULT_SERVER_CONNECT_TIMEOUT,
            )?,
            dns_max_ttl: duration_option(options, "dns_max_ttl", DEFAULT_DNS_MAX_TTL)?,
            server_login_retry: Mutex::new(route.server_login_retry),
            tracking,
            control,
            dns: DnsCache::default(),
            capacity: Arc::new(PoolCapacity::new(route.pool_size)),
            login_serial: AsyncMutex::new(()),
            route: Mutex::new(route),
            idle_returned: Arc::new(Notify::new()),
            maintenance_started: AtomicBool::new(false),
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
        self.route().same_pool_configuration(route)
    }

    /// Applies settings that can change without retiring backend connections.
    pub fn reconfigure(&self, route: &Route) {
        *self
            .server_login_retry
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = route.server_login_retry;
        *self.route.lock().unwrap_or_else(PoisonError::into_inner) = route.clone();
        self.resize(route.pool_size);
    }

    /// Changes the connection limit without replacing the pool. This keeps
    /// clients that wait during RECONNECT attached to the current pool.
    pub fn resize(&self, pool_size: usize) {
        self.capacity.resize(pool_size);
        while self.capacity.over_limit() {
            let excess = self.state().idle.pop_front();
            let Some(excess) = excess else {
                break;
            };
            drop(excess);
        }
        self.idle_returned.notify_waiters();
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
    pub async fn checkout(self: Arc<Self>, login: Arc<Login>) -> io::Result<Backend> {
        self.ensure_maintenance();
        let result = timeout(self.query_wait, self.acquire(&login))
            .await
            .map_err(|_| query_wait_error())?;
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
        let mut state = self.state();
        if state.retired
            || state.paused
            || backend.generation != state.generation
            || self.lifetime_expired(&backend)
            || backend.dns_lease.as_ref().is_some_and(DnsLease::is_stale)
            || self.capacity.over_limit()
        {
            return;
        }
        backend.last_used = Instant::now();
        backend.server.set_state(ServerState::Idle);
        state.idle.push_back(backend);
        drop(state);
        self.idle_returned.notify_waiters();
    }

    /// Opens a connection when the route has no welcome yet. The backend
    /// joins the idle list, and its welcome becomes the route's welcome.
    pub async fn login_fresh(self: Arc<Self>, login: Arc<Login>) -> io::Result<Arc<Welcome>> {
        self.ensure_maintenance();
        let result = timeout(self.query_wait, async {
            let mut retrying_failed_host = self.failed_login().is_none();
            let mut failed_host_attempts = 0;
            loop {
                self.wait_until_available().await?;
                let login_lock = self.login_serial.lock().await;
                if let Some(welcome) = self.welcome() {
                    drop(login_lock);
                    return Ok(welcome);
                }
                let route = self.route();
                if let Some((error, remaining)) = self.failed_login() {
                    drop(login_lock);
                    if retrying_failed_host
                        && !self.has_usable_established()
                        && txn_startup::is_retryable_backend_login_failure(&error)
                    {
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
                        failed_host_attempts += 1;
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
                            if failed_host_attempts >= route.hosts.len() {
                                failed_host_attempts = 0;
                            }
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
        })
        .await
        .map_err(|_| query_wait_error())?;
        match result {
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
        let mut failed_host_attempts = 0;
        let mut retrying_failed_login = self.failed_login().is_none();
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

            tokio::select! {
                slot = self.capacity.acquire() => {
                    let slot = slot?;
                    if self.is_paused() {
                        drop(slot);
                        self.wait_until_available().await?;
                        continue;
                    }
                    let login_lock = self.login_serial.lock().await;
                    if self.is_retired() {
                        return Err(closed_error());
                    }
                    if self.is_paused() {
                        drop(slot);
                        drop(login_lock);
                        self.wait_until_available().await?;
                        continue;
                    }
                    if let Some((error, remaining)) = self.failed_login() {
                        drop(slot);
                        if !self.has_usable_established()
                            && !self.capacity.has_connecting()
                            && !retrying_failed_login
                        {
                            return Err(cached_login_error(error));
                        }
                        if !txn_startup::is_retryable_backend_login_failure(&error) {
                            return Err(error);
                        }
                        drop(login_lock);
                        self.wait_for_retry_or_backend(remaining).await;
                        continue;
                    }
                    let route = self.route();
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
                            failed_host_attempts += 1;
                            if !self.has_usable_established()
                                && txn_startup::is_retryable_backend_login_failure(&error)
                            {
                                retrying_failed_login = true;
                                if failed_host_attempts >= route.hosts.len() {
                                    failed_host_attempts = 0;
                                }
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
                    drop(login_lock);
                    return Ok(backend);
                }
                _ = &mut returned => {}
            }
        }
    }

    async fn wait_for_retry_or_backend(&self, remaining: Duration) {
        let idle_returned = self.idle_returned.notified();
        tokio::pin!(idle_returned);
        idle_returned.as_mut().enable();
        let capacity_changed = self.capacity.changed.notified();
        tokio::pin!(capacity_changed);
        capacity_changed.as_mut().enable();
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
        Ok(state.welcome.get_or_insert(welcome).clone())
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
        let state = self.state();
        let dns_period = if self.dns_max_ttl.is_zero() {
            Duration::from_secs(1)
        } else {
            self.dns_max_ttl
        };
        let dns_deadline = Instant::now().checked_add(dns_period);
        let liveness_deadline = if state.idle.is_empty() {
            None
        } else {
            Instant::now().checked_add(IDLE_LIVENESS_INTERVAL)
        };
        state
            .idle
            .iter()
            .flat_map(|backend| {
                let lifetime_deadline = if self.server_lifetime.is_zero() {
                    backend.used.then_some(backend.created)
                } else {
                    backend.created.checked_add(self.server_lifetime)
                };
                let idle_deadline = if self.server_idle_timeout.is_zero() {
                    None
                } else {
                    backend.last_used.checked_add(self.server_idle_timeout)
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
        let mut state = self.state();
        let generation = state.generation;
        let retired = state.retired;
        let paused = state.paused;
        state.idle.retain_mut(|backend| {
            backend.generation == generation
                && !self.lifetime_expired(backend)
                && !self.expired(backend.last_used, self.server_idle_timeout)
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
        let usable = {
            let state = self.state();
            !state.retired
                && !state.paused
                && backend.generation == state.generation
                && !self.lifetime_expired(backend)
                && !self.expired(backend.last_used, self.server_idle_timeout)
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
        if !self.check_delay.is_zero() && backend.last_used.elapsed() < self.check_delay {
            return true;
        }
        backend.check(query).await.is_ok()
    }

    fn pop_idle(&self) -> Option<Backend> {
        self.state().idle.pop_back()
    }

    /// Takes a slot for a fresh login. When every slot is held, the oldest idle
    /// backend is closed to free one, because a fresh login needs its own
    /// startup from PostgreSQL.
    async fn reserve_slot(&self) -> io::Result<PoolSlot> {
        loop {
            self.wait_until_available().await?;
            if let Some(slot) = self.capacity.try_acquire()? {
                return Ok(slot);
            }
            let oldest = self.state().idle.pop_front();
            drop(oldest);
            let slot = self.capacity.acquire().await?;
            if self.is_paused() {
                drop(slot);
                continue;
            }
            return Ok(slot);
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
        let connect = txn_startup::connect(&route, login, host_index);
        let result = if self.server_connect_timeout.is_zero() {
            connect.await
        } else {
            match timeout(self.server_connect_timeout, connect).await {
                Ok(result) => result,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out connecting to PostgreSQL",
                )),
            }
        };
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
                    let reason = if reason.contains("connect failed") {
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
        let dns_lease = self.dns.watch(&host.host, peer, self.dns_max_ttl);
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

    fn lifetime_expired(&self, backend: &Backend) -> bool {
        if self.server_lifetime.is_zero() {
            backend.used
        } else {
            self.expired(backend.created, self.server_lifetime)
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

/// Reads a non-negative duration in seconds. A missing key uses the default.
pub fn duration_option(
    options: &HashMap<String, String>,
    name: &str,
    default: Duration,
) -> io::Result<Duration> {
    let Some(value) = options.get(name) else {
        return Ok(default);
    };
    let seconds = value.parse::<f64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} must be a non-negative number of seconds"),
        )
    })?;
    if !seconds.is_finite() || seconds < 0.0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} must be a non-negative number of seconds"),
        ));
    }
    Duration::try_from_secs_f64(seconds).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} is outside the supported duration range"),
        )
    })
}

fn bool_option(options: &HashMap<String, String>, name: &str, default: bool) -> io::Result<bool> {
    let Some(value) = options.get(name) else {
        return Ok(default);
    };
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "true" | "on" => Ok(true),
        "0" | "no" | "false" | "off" => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} must be a boolean value"),
        )),
    }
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
        let mut slot = pool.capacity.try_acquire().unwrap().unwrap();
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
        assert!(pool.capacity.try_acquire().unwrap().is_none());

        pool.release(first).await;
        assert!(pool.capacity.try_acquire().unwrap().is_none());
        drop(pool.pop_idle());
        assert!(pool.capacity.try_acquire().unwrap().is_some());

        drop(second);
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
        let pool = Arc::new(Pool::new(route(1), Control::new()).unwrap());
        let (backend, _peer) = backend_with_peer(&pool);
        pool.ensure_maintenance();
        tokio::time::sleep(Duration::from_millis(10)).await;

        let login = client_login().await;
        let checkout_pool = Arc::clone(&pool);
        let checkout = tokio::spawn(async move { checkout_pool.checkout(login).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        pool.release(backend).await;

        let backend = timeout(Duration::from_secs(1), checkout)
            .await
            .expect("checkout must wake when the server becomes idle")
            .unwrap()
            .unwrap();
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
        assert!(pool.capacity.try_acquire().unwrap().is_none());

        drop(active.pop());
        assert!(pool.capacity.try_acquire().unwrap().is_none());

        drop(active.pop());
        assert!(pool.capacity.try_acquire().unwrap().is_some());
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
        assert_eq!(pool.capacity.state().limit, 3);
    }
}
