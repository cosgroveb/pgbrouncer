use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::{sleep_until, timeout};

use crate::protocol::{FrameReader, frame, frame_body, frame_kind};
use crate::txn_config::{self, Level, Route, TxnConfig, log};
use crate::txn_params::{Attach, Tracking, Vars, Welcome, apply_startup_param};
use crate::txn_pool::{Backend, Pool, duration_option};
use crate::txn_prepared::{ClientStatements, Counts, Exchange};
use crate::txn_registry::PoolRegistry;
use crate::txn_startup::{
    Login, authenticate, client_frame, client_welcome, pooler_error, read_login,
};
use crate::txn_state::{
    ClientInfo, ClientSlot, ClientState, Control, PreparedEvent, ShutdownMode, is_shutdown_error,
    serve_admin, shutdown_error,
};

const ADMIN_DATABASE: &str = "pgbouncer";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const ATTACH_TIMEOUT: Duration = Duration::from_secs(30);
const FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const BUFFER_LIMIT: usize = 1024 * 1024;
const INBOX_LIMIT: usize = 1024;
const DEFAULT_MAX_PREPARED_STATEMENTS: usize = 200;

/// A frontend or backend socket. Plain TCP and Unix streams both fit.
pub trait Wire: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Wire for T {}

pub type BoxStream = Box<dyn Wire>;

pub struct Runtime {
    pub config: RwLock<TxnConfig>,
    pub control: Control,
    pub registry: PoolRegistry,
    max_prepared_statements: AtomicUsize,
}

impl Runtime {
    pub fn new(config: TxnConfig) -> Arc<Self> {
        let max_prepared_statements =
            max_prepared_statements(&config.options).unwrap_or(DEFAULT_MAX_PREPARED_STATEMENTS);
        Arc::new(Self {
            config: RwLock::new(config),
            control: Control::new(),
            registry: PoolRegistry::new(),
            max_prepared_statements: AtomicUsize::new(max_prepared_statements),
        })
    }

    /// Copies only the settings authentication reads and this login's password.
    /// This avoids cloning the full password map for each client connection.
    fn authentication_config(&self, login: &Login) -> TxnConfig {
        let config = self.config.read().unwrap_or_else(PoisonError::into_inner);
        let options = [
            "admin_users",
            "auth_query",
            "auth_type",
            "ignore_startup_parameters",
            "track_extra_parameters",
        ]
        .into_iter()
        .filter_map(|name| {
            config
                .options
                .get(name)
                .map(|value| (name.to_owned(), value.clone()))
        })
        .collect();
        let databases = config
            .databases
            .get(&login.database)
            .and_then(|settings| settings.get("auth_query"))
            .map(|query| {
                HashMap::from([(
                    login.database.clone(),
                    HashMap::from([("auth_query".to_owned(), query.clone())]),
                )])
            })
            .unwrap_or_default();
        let passwords = config
            .passwords
            .get(&login.user)
            .map(|password| HashMap::from([(login.user.clone(), password.clone())]))
            .unwrap_or_default();

        TxnConfig {
            options,
            databases,
            users: HashMap::new(),
            config_path: config.config_path.clone(),
            passwords,
        }
    }

    fn route_for_login(&self, login: &Login) -> io::Result<Route> {
        let config = self.config.read().unwrap_or_else(PoisonError::into_inner);
        config.route(&login.database, &login.user)
    }

    fn pool_for_login(&self, login: &Login) -> io::Result<(Route, Arc<Pool>)> {
        let config = self.config.read().unwrap_or_else(PoisonError::into_inner);
        let route = config.route(&login.database, &login.user)?;
        if route.pool_mode() != "transaction" {
            return Err(protocol_error(&format!(
                "pool_mode {} is not served by the transaction runtime",
                route.pool_mode()
            )));
        }
        let pool = self.registry.get_or_create(&route, self.control.clone())?;
        Ok((route, pool))
    }

    /// Returns the process-wide prepared-statement limit used by new and
    /// already-open transaction clients.
    pub fn max_prepared_statements(&self) -> usize {
        self.max_prepared_statements.load(Ordering::Relaxed)
    }

    /// Reconciles backend pools with the current configuration.
    pub fn reconcile_pools(&self) {
        let config = self.config.read().unwrap_or_else(PoisonError::into_inner);
        self.registry.reconcile(&config);
        if let Ok(limit) = max_prepared_statements(&config.options) {
            self.max_prepared_statements.store(limit, Ordering::Relaxed);
        }
    }

    /// Reconnects the selected database pools, or every pool when no database
    /// name is supplied.
    pub fn reconnect_pools(&self, database: Option<&str>) {
        self.registry.reconnect(database);
    }

    /// Reloads configuration and reconciles existing backend pools.
    pub fn reload_config(&self) -> io::Result<()> {
        txn_config::reload_shared(&self.config)?;
        self.reconcile_pools();
        Ok(())
    }
}

/// Serves one frontend connection in transaction mode.
pub async fn serve(
    mut socket: BoxStream,
    rt: Arc<Runtime>,
    local_peer: Option<u32>,
) -> io::Result<()> {
    let login = match timeout(STARTUP_TIMEOUT, read_login(&mut socket)).await {
        Ok(Ok(login)) => login,
        Ok(Err(error)) => {
            reject(&mut socket, &error).await;
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

    if login.database == ADMIN_DATABASE {
        let config = rt.authentication_config(&login);
        if let Err(error) = authenticate(&mut socket, &login, &config, local_peer).await {
            reject(&mut socket, &error).await;
            return Ok(());
        }
        return serve_admin(socket, rt, login, local_peer).await;
    }

    if rt.control.shutdown_mode() != ShutdownMode::None {
        reject_with(&mut socket, "57P01", "server shutting down").await;
        return Ok(());
    }
    if let Err(error) = rt.route_for_login(&login) {
        reject(&mut socket, &error).await;
        return Ok(());
    }
    let auth_config = rt.authentication_config(&login);
    if let Err(error) = authenticate(&mut socket, &login, &auth_config, local_peer).await {
        reject(&mut socket, &error).await;
        return Ok(());
    }
    let (route, pool) = match rt.pool_for_login(&login) {
        Ok(route_and_pool) => route_and_pool,
        Err(error) => {
            reject(&mut socket, &error).await;
            return Ok(());
        }
    };

    let (limits, max_prepared) = match (
        Limits::from_options(&route.options),
        max_prepared_statements(&route.options),
    ) {
        (Ok(limits), Ok(max_prepared)) => (limits, max_prepared),
        (Err(error), _) | (_, Err(error)) => {
            reject(&mut socket, &error).await;
            return Ok(());
        }
    };
    let mut client = match client_vars(pool.tracking(), &login) {
        Ok(client) => client,
        Err(error) => {
            reject(&mut socket, &error).await;
            return Ok(());
        }
    };

    let login = Arc::new(login);
    let welcome = match pool.welcome() {
        Some(welcome) => welcome,
        None => match pool.clone().login_fresh(login.clone()).await {
            Ok(welcome) => welcome,
            Err(error) => {
                reject(&mut socket, &error).await;
                return Ok(());
            }
        },
    };
    let frames = match welcome.client_frames(&mut client) {
        Ok(frames) => frames,
        Err(error) => {
            reject(&mut socket, &error).await;
            return Ok(());
        }
    };
    let mut frames = client_welcome(&frames, route.pool_mode(), max_prepared);
    let ready = frames
        .iter()
        .rposition(|message| frame_kind(message) == b'Z')
        .unwrap_or(frames.len());
    frames.insert(ready, backend_key_data()?);
    for message in &frames {
        if socket.write_all(message).await.is_err() {
            return Ok(());
        }
    }

    let client_slot = rt.control.register_client(ClientInfo {
        user: login.user.clone(),
        database: route.name.clone(),
        remote_addr: String::new(),
        remote_port: 0,
        local_addr: String::new(),
        local_port: 0,
        application_name: login
            .params
            .get("application_name")
            .cloned()
            .unwrap_or_default(),
    });
    let (reader, writer) = tokio::io::split(socket);
    Session {
        runtime: Arc::clone(&rt),
        control: rt.control.clone(),
        database: route.name.clone(),
        pool,
        login,
        welcome,
        client,
        client_slot,
        limits,
        statements: ClientStatements::new(),
        exchange: Exchange::new(),
        last_client_at: Instant::now(),
        checkout_started: Instant::now(),
        client_reader: FrameReader::new(reader),
        client_writer: writer,
        to_client: BytesMut::new(),
        inbox: VecDeque::new(),
        backend: None,
        to_backend: BytesMut::new(),
        flow: Flow::default(),
        checkout: None,
    }
    .run()
    .await
}

type CheckoutFuture = Pin<Box<dyn Future<Output = io::Result<Box<Backend>>> + Send>>;

/// Session timeouts from the route options. A zero or missing value disables
/// the timeout.
#[derive(Clone, Copy, Debug, Default)]
struct Limits {
    client_idle: Option<Duration>,
    idle_transaction: Option<Duration>,
    transaction: Option<Duration>,
    query: Option<Duration>,
}

impl Limits {
    fn from_options(options: &HashMap<String, String>) -> io::Result<Self> {
        Ok(Self {
            client_idle: limit(options, "client_idle_timeout")?,
            idle_transaction: limit(options, "idle_transaction_timeout")?,
            transaction: limit(options, "transaction_timeout")?,
            query: limit(options, "query_timeout")?,
        })
    }
}

fn limit(options: &HashMap<String, String>, name: &str) -> io::Result<Option<Duration>> {
    let duration = duration_option(options, name, Duration::ZERO)?;
    Ok((!duration.is_zero()).then_some(duration))
}

/// Protocol state for the attached backend. A backend is released only when
/// every request it received has a ReadyForQuery, it is idle, and no
/// extended-protocol batch is still open.
struct Flow {
    ready_expected: usize,
    extended_open: bool,
    transaction: u8,
    request_started: Option<Instant>,
    transaction_started: Option<Instant>,
    idle_transaction_started: Option<Instant>,
}

impl Default for Flow {
    fn default() -> Self {
        Self {
            ready_expected: 0,
            extended_open: false,
            transaction: b'I',
            request_started: None,
            transaction_started: None,
            idle_transaction_started: None,
        }
    }
}

impl Flow {
    fn is_idle(&self) -> bool {
        self.ready_expected == 0 && !self.extended_open && self.transaction == b'I'
    }

    fn begin_request(&mut self) {
        if self.ready_expected == 0 {
            self.request_started = Some(Instant::now());
        }
        self.ready_expected += 1;
    }
}

struct Session {
    runtime: Arc<Runtime>,
    control: Control,
    database: String,
    pool: Arc<Pool>,
    login: Arc<Login>,
    welcome: Arc<Welcome>,
    client: Vars,
    client_slot: ClientSlot,
    limits: Limits,
    statements: ClientStatements,
    exchange: Exchange,
    last_client_at: Instant,
    checkout_started: Instant,
    client_reader: FrameReader<ReadHalf<BoxStream>>,
    client_writer: WriteHalf<BoxStream>,
    to_client: BytesMut,
    inbox: VecDeque<Bytes>,
    backend: Option<Backend>,
    to_backend: BytesMut,
    flow: Flow,
    checkout: Option<CheckoutFuture>,
}

enum Event {
    Done,
    Timer,
    Client(io::Result<Option<Bytes>>),
    Backend(io::Result<Option<Bytes>>),
    ToClient(io::Result<usize>),
    ToBackend(io::Result<usize>),
    Checkout(io::Result<Box<Backend>>),
}

#[derive(Debug, Eq, PartialEq)]
enum Step {
    Continue,
    Close,
}

impl Session {
    async fn run(mut self) -> io::Result<()> {
        let outcome = self.pump().await;
        // Dropping an attached backend closes it. It is never reused with
        // unknown state.
        self.backend = None;
        if let Some(frame) = outcome.as_ref().err().and_then(client_frame) {
            self.to_client.extend_from_slice(&frame);
        }
        self.flush().await;
        outcome
    }

    async fn pump(&mut self) -> io::Result<()> {
        loop {
            let client_ready =
                self.inbox.len() < INBOX_LIMIT && self.to_backend.len() < BUFFER_LIMIT;
            let backend_ready = self.backend.is_some() && self.to_client.len() < BUFFER_LIMIT;
            let to_client_ready = !self.to_client.is_empty();
            let to_backend_ready = self.backend.is_some() && !self.to_backend.is_empty();
            let checking = self.checkout.is_some();
            let deadline = self.next_deadline();
            let (backend_reader, backend_writer) = match self.backend.as_mut() {
                Some(backend) => (
                    Some(&mut backend.socket.reader),
                    Some(&mut backend.socket.writer),
                ),
                None => (None, None),
            };

            let event = tokio::select! {
                frame = self.client_reader.read_frame(), if client_ready => Event::Client(frame),
                frame = read_backend(backend_reader), if backend_ready => Event::Backend(frame),
                written = self.client_writer.write(&self.to_client[..]), if to_client_ready => {
                    Event::ToClient(written)
                }
                written = write_backend(backend_writer, &self.to_backend[..]), if to_backend_ready => {
                    Event::ToBackend(written)
                }
                ready = await_checkout(&mut self.checkout), if checking => Event::Checkout(ready),
                _ = sleep_until(deadline.map_or_else(tokio::time::Instant::now, tokio::time::Instant::from_std)),
                    if deadline.is_some() => Event::Timer,
                else => Event::Done,
            };

            match event {
                Event::Done => return Ok(()),
                Event::Timer => {
                    if let Some(message) = self.expire(Instant::now()) {
                        log(Level::Log, format!("closing because: {message}"));
                        self.to_client
                            .extend_from_slice(&pooler_error("08P01", message));
                        return Ok(());
                    }
                }
                Event::Client(Ok(Some(message))) => {
                    self.last_client_at = Instant::now();
                    if frame_kind(&message) == b'X' {
                        return Ok(());
                    }
                    if self.checkout.is_some() {
                        self.inbox.push_back(message);
                    } else if self.on_client(message)? == Step::Close {
                        return Ok(());
                    }
                }
                Event::Client(_) => return Ok(()),
                Event::Backend(Ok(Some(message))) => self.on_backend(message)?,
                Event::Backend(Ok(None)) => return Err(backend_closed()),
                Event::Backend(Err(error)) => return Err(error),
                Event::ToClient(Ok(0)) | Event::ToClient(Err(_)) => return Ok(()),
                Event::ToClient(Ok(written)) => self.to_client.advance(written),
                Event::ToBackend(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "could not write to PostgreSQL",
                    ));
                }
                Event::ToBackend(Ok(written)) => self.to_backend.advance(written),
                Event::ToBackend(Err(error)) => return Err(error),
                Event::Checkout(Ok(backend)) => {
                    self.checkout = None;
                    self.attach(*backend).await?;
                    if self.drain_inbox()? == Step::Close {
                        return Ok(());
                    }
                }
                Event::Checkout(Err(error)) => {
                    self.checkout = None;
                    if is_shutdown_error(&error) {
                        log(Level::Log, "closing because: server shutting down");
                        self.to_client
                            .extend_from_slice(&pooler_error("08P01", "server shutting down"));
                        return Ok(());
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Makes a backend match the client's settings, then exposes it. A failed
    /// attach leaves the backend in an unknown state, so it is closed.
    async fn attach(&mut self, mut backend: Backend) -> io::Result<()> {
        self.apply_settings(&mut backend).await?;
        self.control
            .record_assignment(&self.database, self.checkout_started.elapsed());
        self.client_slot.set_state(ClientState::Active);
        self.backend = Some(backend);
        self.exchange = Exchange::new();
        self.flow = Flow::default();
        Ok(())
    }

    async fn apply_settings(&mut self, backend: &mut Backend) -> io::Result<()> {
        let Some(mut attach) = Attach::plan(&backend.vars, &self.client) else {
            return Ok(());
        };
        let query = attach.query_frame()?;
        log(Level::Log, format!("varcache_apply: {}", attach.sql()));
        timeout(
            ATTACH_TIMEOUT,
            run_attach(
                &mut attach,
                &query,
                self.pool.tracking(),
                backend,
                &mut self.client,
            ),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out applying client settings",
            )
        })??;
        for message in self
            .welcome
            .finish_attach(&mut backend.vars, &mut self.client)
        {
            log(Level::Log, message);
        }
        Ok(())
    }

    fn on_client(&mut self, message: Bytes) -> io::Result<Step> {
        if frame_kind(&message) == b'X' {
            return Ok(Step::Close);
        }
        if self.backend.is_none() {
            match frame_kind(&message) {
                b'S' => self.to_client.extend_from_slice(&frame(b'Z', b"I")?),
                b'H' => {}
                _ => {
                    self.inbox.push_back(message);
                    self.start_checkout()?;
                }
            }
            return Ok(Step::Continue);
        }
        self.forward(message)?;
        Ok(Step::Continue)
    }

    /// Sends one client message through the statement translator. The
    /// translator may add backend messages or local replies, and it counts
    /// as one request for every Query, FunctionCall, or Sync sent.
    fn forward(&mut self, message: Bytes) -> io::Result<()> {
        let Some(backend) = self.backend.as_mut() else {
            return Err(protocol_error("client message arrived without a backend"));
        };
        let received = message.len() as u64;
        let out = self.exchange.client_frame(
            &mut self.statements,
            &mut backend.statements,
            self.runtime.max_prepared_statements(),
            message,
        )?;
        self.client_slot
            .set_prepared_statements(self.statements.len());
        backend
            .server
            .set_prepared_statements(backend.statements.len());

        self.control.record_client_bytes(&self.database, received);
        self.record_counts(out.counts);
        for frame in out.to_backend {
            self.count_request(&frame);
            self.control
                .record_server_bytes(&self.database, frame.len() as u64);
            self.to_backend.extend_from_slice(&frame);
        }
        for frame in out.to_client {
            self.to_client.extend_from_slice(&frame);
        }
        Ok(())
    }

    fn count_request(&mut self, frame: &[u8]) {
        match frame_kind(frame) {
            b'Q' | b'F' => self.flow.begin_request(),
            b'S' => {
                self.flow.begin_request();
                self.flow.extended_open = false;
            }
            b'P' | b'B' | b'D' | b'E' | b'C' | b'H' => self.flow.extended_open = true,
            _ => {}
        }
    }

    fn record_counts(&self, counts: Counts) {
        for _ in 0..counts.client_parse {
            self.control
                .record_prepared(&self.database, PreparedEvent::ClientParse);
        }
        for _ in 0..counts.server_parse {
            self.control
                .record_prepared(&self.database, PreparedEvent::ServerParse);
        }
        for _ in 0..counts.bind {
            self.control
                .record_prepared(&self.database, PreparedEvent::Bind);
        }
    }

    fn on_backend(&mut self, message: Bytes) -> io::Result<()> {
        let kind = frame_kind(&message);
        let Some(backend) = self.backend.as_mut() else {
            return Err(protocol_error(
                "PostgreSQL sent a message without a backend",
            ));
        };
        if kind == b'S' {
            self.pool.tracking().observe_status(
                &mut backend.vars,
                Some(&mut self.client),
                &message,
            );
        }
        let frames = self.exchange.server_frame(
            &mut self.statements,
            &mut backend.statements,
            self.runtime.max_prepared_statements(),
            message.clone(),
        )?;
        self.client_slot
            .set_prepared_statements(self.statements.len());
        backend
            .server
            .set_prepared_statements(backend.statements.len());

        for frame in &frames {
            self.to_client.extend_from_slice(frame);
        }
        if kind == b'Z' {
            self.on_ready(&message)?;
        }
        Ok(())
    }

    /// A ReadyForQuery settles one request. The backend is released when the
    /// session is idle and the translator has no pending work.
    fn on_ready(&mut self, message: &[u8]) -> io::Result<()> {
        let status = match frame_body(message) {
            [status @ (b'I' | b'T' | b'E')] => *status,
            _ => return Err(protocol_error("PostgreSQL sent an invalid ReadyForQuery")),
        };
        self.flow.ready_expected = self
            .flow
            .ready_expected
            .checked_sub(1)
            .ok_or_else(|| protocol_error("PostgreSQL sent an unexpected ReadyForQuery"))?;
        self.flow.transaction = status;

        if self.flow.ready_expected == 0
            && let Some(started) = self.flow.request_started.take()
        {
            self.control.record_query(&self.database, started.elapsed());
        }
        if status == b'I'
            && let Some(started) = self.flow.transaction_started.take()
        {
            self.control
                .record_transaction(&self.database, started.elapsed());
        }
        if status == b'I' {
            self.flow.idle_transaction_started = None;
        } else if self.flow.transaction_started.is_none() {
            self.flow.transaction_started = Some(Instant::now());
        }
        if status != b'I' && self.flow.ready_expected == 0 {
            self.flow.idle_transaction_started = Some(Instant::now());
        }

        if self.flow.is_idle() && self.exchange.is_idle() {
            self.detach()?;
        }
        Ok(())
    }

    /// Returns the backend to the idle list. Anything left in its input or
    /// output buffer means the connection is out of step, so it is closed.
    fn detach(&mut self) -> io::Result<()> {
        let Some(backend) = self.backend.take() else {
            return Ok(());
        };
        if !self.to_backend.is_empty() || !backend.socket.reader.buffer_is_empty() {
            drop(backend);
            return Err(protocol_error("PostgreSQL sent data after ReadyForQuery"));
        }
        self.pool.release(backend);
        self.client_slot.set_state(ClientState::Idle);
        self.flow = Flow::default();
        self.exchange = Exchange::new();
        Ok(())
    }

    fn start_checkout(&mut self) -> io::Result<()> {
        let (route, pool) = self.runtime.pool_for_login(&self.login)?;
        if route.pool_mode() != "transaction" {
            return Err(protocol_error(&format!(
                "pool_mode {} is not served by the transaction runtime",
                route.pool_mode()
            )));
        }
        self.limits = Limits::from_options(&route.options)?;
        self.pool = pool.clone();
        self.client_slot.set_state(ClientState::Waiting);
        self.checkout_started = Instant::now();
        let control = self.control.clone();
        let database = self.database.clone();
        let login = self.login.clone();
        self.checkout = Some(Box::pin(async move {
            let gate_control = control.clone();
            let checkout = async move {
                gate_control.wait_gate(&database).await?;
                pool.checkout(login).await
            };
            let result = tokio::select! {
                biased;
                _ = control.shutdown_requested() => Err(shutdown_error()),
                result = checkout => result,
            };
            result.map(Box::new)
        }));
        Ok(())
    }

    fn drain_inbox(&mut self) -> io::Result<Step> {
        while let Some(message) = self.inbox.pop_front() {
            if self.on_client(message)? == Step::Close {
                return Ok(Step::Close);
            }
        }
        Ok(Step::Continue)
    }

    /// Session timers that apply in the current state. Each one follows the
    /// upstream rule for when it counts.
    fn timers(&self) -> [Option<(Instant, &'static str)>; 4] {
        let flow = &self.flow;
        let waiting_for_server = flow.ready_expected > 0;
        let client_idle = self
            .limits
            .client_idle
            .filter(|_| !waiting_for_server && self.checkout.is_none())
            .map(|limit| (self.last_client_at + limit, "client_idle_timeout"));
        let idle_transaction = self
            .limits
            .idle_transaction
            .zip(flow.idle_transaction_started)
            .filter(|_| self.backend.is_some() && !waiting_for_server && flow.transaction != b'I')
            .map(|(limit, started)| (started + limit, "idle transaction timeout"));
        let transaction = match (self.limits.transaction, flow.transaction_started) {
            (Some(limit), Some(started)) => Some((started + limit, "transaction timeout")),
            _ => None,
        };
        let query = match (self.limits.query, flow.request_started) {
            (Some(limit), Some(started)) => Some((started + limit, "query timeout")),
            _ => None,
        };
        [client_idle, idle_transaction, transaction, query]
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.timers()
            .iter()
            .flatten()
            .map(|(deadline, _)| *deadline)
            .min()
    }

    /// Returns the reason for the first expired timer, matching PgBouncer's
    /// strict greater-than timeout boundary.
    fn expire(&self, now: Instant) -> Option<&'static str> {
        self.timers()
            .into_iter()
            .flatten()
            .find(|(deadline, _)| now > *deadline)
            .map(|(_, message)| message)
    }

    async fn flush(&mut self) {
        if self.to_client.is_empty() {
            return;
        }
        let _ = timeout(
            FRAME_WRITE_TIMEOUT,
            self.client_writer.write_all(&self.to_client[..]),
        )
        .await;
        self.to_client.clear();
    }
}

async fn read_backend(
    reader: Option<&mut FrameReader<ReadHalf<BoxStream>>>,
) -> io::Result<Option<Bytes>> {
    match reader {
        Some(reader) => reader.read_frame().await,
        None => std::future::pending().await,
    }
}

async fn write_backend(
    writer: Option<&mut WriteHalf<BoxStream>>,
    buffer: &[u8],
) -> io::Result<usize> {
    match writer {
        Some(writer) => writer.write(buffer).await,
        None => std::future::pending().await,
    }
}

async fn await_checkout(checkout: &mut Option<CheckoutFuture>) -> io::Result<Box<Backend>> {
    match checkout {
        Some(checkout) => checkout.await,
        None => std::future::pending().await,
    }
}

async fn run_attach(
    attach: &mut Attach,
    query: &[u8],
    tracking: &Tracking,
    backend: &mut Backend,
    client: &mut Vars,
) -> io::Result<()> {
    backend.socket.writer.write_all(query).await?;
    loop {
        let message = backend
            .socket
            .reader
            .read_frame()
            .await?
            .ok_or_else(backend_closed)?;
        if attach.observe(tracking, &mut backend.vars, client, &message)? {
            return Ok(());
        }
    }
}

/// Client values from the startup packet. Only parameters the caller owns are
/// skipped, so `options` expansions and `_pq_` negotiation stay out of Vars.
fn client_vars(tracking: &Tracking, login: &Login) -> io::Result<Vars> {
    let mut client = Vars::default();
    let mut parameters: Vec<(&String, &String)> = login.params.iter().collect();
    parameters.sort();
    for (name, value) in parameters {
        if matches!(
            name.as_str(),
            "database" | "user" | "options" | "replication"
        ) || name.starts_with("_pq_.")
        {
            continue;
        }
        apply_startup_param(tracking, &mut client, name, value.as_bytes())?;
    }
    Ok(client)
}

/// Sends the error a startup step chose, or closes silently when it has none.
async fn reject(socket: &mut BoxStream, error: &io::Error) {
    let frame = if error.kind() == io::ErrorKind::NotFound {
        Some(pooler_error("3D000", &error.to_string()))
    } else {
        client_frame(error)
    };
    if let Some(frame) = frame {
        let _ = timeout(FRAME_WRITE_TIMEOUT, socket.write_all(&frame)).await;
    }
}

async fn reject_with(socket: &mut BoxStream, sqlstate: &str, message: &str) {
    let frame = pooler_error(sqlstate, message);
    let _ = timeout(FRAME_WRITE_TIMEOUT, socket.write_all(&frame)).await;
}

/// BackendKeyData for the client. The key is not a live cancel credential,
/// because cancel requests are outside this port.
fn backend_key_data() -> io::Result<Bytes> {
    let mut body = Vec::with_capacity(8);
    body.extend_from_slice(&std::process::id().to_be_bytes());
    body.extend_from_slice(&0_u32.to_be_bytes());
    frame(b'K', &body)
}

fn max_prepared_statements(options: &HashMap<String, String>) -> io::Result<usize> {
    let Some(value) = options.get("max_prepared_statements") else {
        return Ok(DEFAULT_MAX_PREPARED_STATEMENTS);
    };
    value.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "max_prepared_statements must be a whole number",
        )
    })
}

fn backend_closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "server closed the connection unexpectedly",
    )
}

fn protocol_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
