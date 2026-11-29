use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::timeout;

use crate::protocol::{frame, frame_body, frame_kind};
use crate::txn_config::{Level, Route, log};
use crate::txn_params::{Tracking, Vars, Welcome};
use crate::txn_prepared::BackendStatements;
use crate::txn_startup::{self, BackendSocket, Login};
use crate::txn_state::{Control, ServerInfo, ServerSlot, ServerState};

const DEFAULT_QUERY_WAIT: Duration = Duration::from_secs(120);
const DEFAULT_SERVER_CHECK_DELAY: Duration = Duration::from_secs(30);
const DEFAULT_SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const DEFAULT_SERVER_LIFETIME: Duration = Duration::from_secs(3600);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// One PostgreSQL connection owned by a pool. It holds one pool slot for as
/// long as it exists, whether idle or attached.
pub struct Backend {
    pub socket: BackendSocket,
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
}

impl Backend {
    /// Reports whether an idle connection can still be used. Idle backends are
    /// not read by the session loop, so a zero-length read finds EOF, errors,
    /// or unexpected bytes without waiting.
    async fn is_alive(&mut self) -> bool {
        match timeout(Duration::ZERO, self.socket.reader.read_frame()).await {
            Err(_) => self.socket.reader.buffer_is_empty(),
            Ok(_) => false,
        }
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
}

struct PoolState {
    idle: VecDeque<Backend>,
    welcome: Option<Arc<Welcome>>,
    generation: u64,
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
}

impl PoolCapacity {
    fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new(CapacityState {
                limit,
                allocated: 0,
                established: 0,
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
        drop(state);
        self.capacity.changed.notify_waiters();
    }
}

impl PoolSlot {
    fn mark_established(&mut self) {
        if self.established {
            return;
        }
        self.capacity.state().established += 1;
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
    check_query: Option<Vec<u8>>,
    check_delay: Duration,
    server_idle_timeout: Duration,
    server_lifetime: Duration,
    server_login_retry: Mutex<Duration>,
    capacity: Arc<PoolCapacity>,
    login_serial: AsyncMutex<()>,
    idle_returned: Notify,
    state: Mutex<PoolState>,
}

impl Pool {
    pub fn new(route: Route, control: Control) -> io::Result<Self> {
        let options = &route.options;
        let tracking = Tracking::from_options(options)?;
        let check_query = match options.get("server_check_query").map(String::as_str) {
            None | Some("<empty>") => Some(Vec::new()),
            Some("") => None,
            Some(query) => Some(query.as_bytes().to_vec()),
        };
        Ok(Self {
            query_wait: duration_option(options, "query_wait_timeout", DEFAULT_QUERY_WAIT)?,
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
            server_login_retry: Mutex::new(route.server_login_retry),
            tracking,
            control,
            capacity: Arc::new(PoolCapacity::new(route.pool_size)),
            login_serial: AsyncMutex::new(()),
            route: Mutex::new(route),
            idle_returned: Notify::new(),
            state: Mutex::new(PoolState {
                idle: VecDeque::new(),
                welcome: None,
                generation: 0,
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

    pub fn route_matches(&self, route: &Route) -> bool {
        self.route().same_pool_configuration(route)
    }

    /// Applies settings that can change without retiring backend connections.
    pub fn reconfigure(&self, route: &Route) {
        *self
            .server_login_retry
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = route.server_login_retry;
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
        {
            let mut state = self.state();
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
        let result = timeout(self.query_wait, self.acquire(&login))
            .await
            .map_err(|_| query_wait_error())?;
        let backend = match result {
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
        backend.server.set_state(ServerState::Active);
        Ok(backend)
    }

    /// Returns a backend that PostgreSQL reported idle at a transaction
    /// boundary. Client settings are re-applied on the next attach, so the
    /// connection is not reset here.
    pub fn release(&self, mut backend: Backend) {
        let mut state = self.state();
        if state.retired
            || backend.generation != state.generation
            || self.expired(backend.created, self.server_lifetime)
            || self.capacity.over_limit()
        {
            return;
        }
        backend.last_used = Instant::now();
        backend.server.set_state(ServerState::Idle);
        state.idle.push_back(backend);
        drop(state);
        self.idle_returned.notify_one();
    }

    /// Opens a connection when the route has no welcome yet. The backend
    /// joins the idle list, and its welcome becomes the route's welcome.
    pub async fn login_fresh(self: Arc<Self>, login: Arc<Login>) -> io::Result<Arc<Welcome>> {
        let result = timeout(self.query_wait, async {
            let _login = self.login_serial.lock().await;
            loop {
                if let Some(welcome) = self.welcome() {
                    return Ok(welcome);
                }
                if let Some((error, _)) = self.failed_login() {
                    return Err(error);
                }
                let slot = self.reserve_slot().await?;
                let backend = self.open(slot, &login).await?;
                let welcome = Arc::new(Welcome::from_frames(
                    &self.tracking,
                    &backend.socket.welcome,
                ));
                backend.server.set_state(ServerState::Idle);
                let mut state = self.state();
                if state.retired || backend.generation != state.generation {
                    return Err(closed_error());
                }
                if !self.capacity.can_checkout() {
                    drop(state);
                    drop(backend);
                    continue;
                }
                state.idle.push_back(backend);
                let welcome = state.welcome.get_or_insert(welcome).clone();
                drop(state);
                self.idle_returned.notify_one();
                return Ok(welcome);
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
        loop {
            if self.is_retired() {
                return Err(closed_error());
            }
            if let Some(mut backend) = self.pop_idle() {
                if self.capacity.can_checkout()
                    && self.reusable(&mut backend).await
                    && self.capacity.can_checkout()
                {
                    return Ok(backend);
                }
                drop(backend);
                continue;
            }

            if let Some((error, remaining)) = self.failed_login() {
                if !self.has_usable_established() {
                    return Err(error);
                }
                self.wait_for_retry_or_backend(remaining).await;
                continue;
            }

            let returned = self.idle_returned.notified();
            tokio::pin!(returned);
            returned.as_mut().enable();
            tokio::select! {
                slot = self.capacity.acquire() => {
                    let slot = slot?;
                    let _login = self.login_serial.lock().await;
                    if self.is_retired() {
                        return Err(closed_error());
                    }
                    if let Some((error, remaining)) = self.failed_login() {
                        if !self.has_usable_established() {
                            return Err(error);
                        }
                        drop(slot);
                        drop(_login);
                        self.wait_for_retry_or_backend(remaining).await;
                        continue;
                    }
                    let backend = self.open(slot, login).await?;
                    if self.backend_obsolete(&backend) || !self.capacity.can_checkout() {
                        drop(backend);
                        continue;
                    }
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
        tokio::select! {
            _ = &mut idle_returned => {},
            _ = &mut capacity_changed => {},
            _ = tokio::time::sleep(remaining.min(Duration::from_secs(3600))) => {},
        }
    }

    /// Decides whether an idle backend may serve a new client. The check
    /// query runs when the backend has been idle for `server_check_delay`.
    async fn reusable(&self, backend: &mut Backend) -> bool {
        let usable = {
            let state = self.state();
            !state.retired
                && backend.generation == state.generation
                && !self.expired(backend.created, self.server_lifetime)
                && !self.expired(backend.last_used, self.server_idle_timeout)
        };
        if !usable {
            return false;
        }
        if !backend.is_alive().await {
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
        if self.is_retired() {
            return Err(closed_error());
        }
        if let Some(slot) = self.capacity.try_acquire()? {
            return Ok(slot);
        }
        let oldest = self.state().idle.pop_front();
        drop(oldest);
        self.capacity.acquire().await
    }

    async fn open(&self, slot: PoolSlot, login: &Login) -> io::Result<Backend> {
        let generation = {
            let state = self.state();
            if state.retired {
                return Err(closed_error());
            }
            state.generation
        };
        let route = self.route();
        let attempt_started = Instant::now();
        self.note_login_attempt(generation, attempt_started);
        let socket = match timeout(CONNECT_TIMEOUT, txn_startup::connect(&route, login)).await {
            Ok(Ok(socket)) => socket,
            Ok(Err(error)) => {
                self.cache_failed_login(generation, &error, attempt_started);
                if txn_startup::is_password_authentication_failure(&error) {
                    log(
                        Level::Log,
                        format!("{}: closing because: {error}", route.name),
                    );
                }
                return Err(error);
            }
            Err(_) => {
                let error = io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out connecting to PostgreSQL",
                );
                self.cache_failed_login(generation, &error, attempt_started);
                return Err(error);
            }
        };
        self.clear_failed_login(generation);
        let mut slot = slot;
        slot.mark_established();
        let server = self.control.register_server(ServerInfo {
            user: route.user.clone(),
            database: route.database.clone(),
            remote_addr: route.host.clone(),
            remote_port: route.port,
            local_addr: String::new(),
            local_port: 0,
        });
        let vars = Welcome::from_frames(&self.tracking, &socket.welcome)
            .vars()
            .clone();
        let now = Instant::now();
        Ok(Backend {
            socket,
            vars,
            statements: BackendStatements::new(),
            server,
            _slot: slot,
            created: now,
            last_used: now,
            generation,
        })
    }

    /// A zero limit disables the check, as upstream does.
    fn expired(&self, since: Instant, limit: Duration) -> bool {
        !limit.is_zero() && since.elapsed() >= limit
    }

    fn state(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn route(&self) -> Route {
        self.route
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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

    fn note_login_attempt(&self, generation: u64, attempt_started: Instant) {
        let mut state = self.state();
        if state.generation == generation
            && let Some(failure) = state.failed_login.as_mut()
        {
            failure.last_attempt = attempt_started;
        }
    }

    fn cache_failed_login(&self, generation: u64, error: &io::Error, attempt_started: Instant) {
        let mut state = self.state();
        if state.generation == generation {
            state.failed_login = Some(CachedLoginFailure::new(error, attempt_started));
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
        state.retired || backend.generation != state.generation
    }
}

pub fn query_wait_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "query_wait_timeout")
}

/// Reads a duration in whole seconds. A missing key uses the default.
pub fn duration_option(
    options: &HashMap<String, String>,
    name: &str,
    default: Duration,
) -> io::Result<Duration> {
    let Some(value) = options.get(name) else {
        return Ok(default);
    };
    let seconds: u64 = value.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} must be a whole number of seconds"),
        )
    })?;
    Ok(Duration::from_secs(seconds))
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
            pool_size,
            server_login_retry: Duration::from_secs(15),
            options: HashMap::new(),
        }
    }

    fn backend(pool: &Pool) -> Backend {
        let (stream, _peer) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(Box::new(stream) as BoxStream);
        let route = pool.route();
        let mut slot = pool.capacity.try_acquire().unwrap().unwrap();
        slot.mark_established();
        Backend {
            socket: BackendSocket {
                reader: crate::protocol::FrameReader::new(reader),
                writer,
                welcome: Vec::new(),
            },
            vars: Vars::default(),
            statements: BackendStatements::new(),
            server: pool.control.register_server(ServerInfo {
                user: route.user,
                database: route.database,
                remote_addr: route.host,
                remote_port: route.port,
                local_addr: String::new(),
                local_port: 0,
            }),
            _slot: slot,
            created: Instant::now(),
            last_used: Instant::now(),
            generation: pool.state().generation,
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

    #[test]
    fn initial_pool_size_bounds_backend_leases() {
        let pool = Pool::new(route(2), Control::new()).unwrap();
        let first = backend(&pool);
        let second = backend(&pool);
        assert!(pool.capacity.try_acquire().unwrap().is_none());

        pool.release(first);
        assert!(pool.capacity.try_acquire().unwrap().is_none());
        drop(pool.pop_idle());
        assert!(pool.capacity.try_acquire().unwrap().is_some());

        drop(second);
    }

    #[test]
    fn shrinking_retires_excess_idle_backends() {
        let pool = Pool::new(route(5), Control::new()).unwrap();
        for _ in 0..5 {
            pool.release(backend(&pool));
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

    #[test]
    fn releases_retire_backends_until_the_current_capacity_is_met() {
        let pool = Pool::new(route(5), Control::new()).unwrap();
        let active = (0..5).map(|_| backend(&pool)).collect::<Vec<_>>();
        pool.resize(2);

        for backend in active {
            pool.release(backend);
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

        assert_eq!(error.to_string(), "password authentication failed");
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
        assert!(txn_startup::is_password_authentication_failure(
            &first_error
        ));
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
            assert!(txn_startup::is_password_authentication_failure(&error));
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
